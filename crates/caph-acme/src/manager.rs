//! Keeps a certificate for every managed name: loads stored ones, issues
//! missing ones, renews before expiry, and installs results into the shared
//! [`CertStore`] the moment they exist.
//!
//! [`Manager::configure`] runs on start and on every reload (cheap: disk reads
//! only, so a reload immediately serves certificates already on disk).
//! [`Manager::run`] is the one background task that talks to the CA. It
//! handles one name at a time, which keeps load on the CA and on our rate
//! limits predictable.
//!
//! Certificates are held per unit (`units.rs`): with `acme_dns`, a wildcard
//! `[b, *.b]` over DNS-01 can serve a whole domain while the exact names it
//! covers rest; without it every name is its own unit over HTTP-01. The
//! policy (what is due, which certificate each name gets) is `state.rs`; the
//! DNS-01 readiness of each base comes from the probe through
//! [`Manager::set_readiness`].
//!
//! When to act on each unit is its [`Plan`](crate::schedule::Plan). Renewal
//! information (RFC 9773) is fetched right after issuance, at start, and again
//! whenever the CA's `Retry-After` says; a window in the past (the CA revoking
//! certificates after an incident) renews at once. Issuing always goes before
//! renewal-information checks, which are cheap unauthenticated GETs.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use caph_http::io::race;
use caph_tls::{CertStore, x509::CertInfo};
use tokio::sync::Notify;

use crate::{
    ari::{self, AriError, RenewalInfo, Window},
    challenge::Challenges,
    client::HttpClient,
    protocol::{AcmeError, Directory, Method, Session},
    schedule::RENEW_AT,
    state::{Job, Lookup, State},
    storage::{Storage, Stored},
};

pub use crate::state::Readiness;

/// The loop re-checks at least this often even with nothing due.
const IDLE_CHECK: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// ACME directory URL.
    pub directory: String,
    pub email: Option<String>,
    /// Certificate profile to request, such as `shortlived`.
    pub profile: Option<String>,
    /// PEM bundle to trust for the ACME server instead of the system roots
    /// (a private CA, or Pebble in tests).
    pub ca_root: Option<PathBuf>,
    pub storage: Storage,
}

/// `acme_dns`, as the certificate manager needs it. Kept apart from
/// [`Settings`]: changing it re-plans the units but keeps accounts and
/// certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsSettings {
    /// The delegated zone answered for DNS-01.
    pub zone: String,
    /// Its name server host, for the readiness diagnosis.
    pub ns: String,
    /// Bases that get a wildcard certificate without a `*.x` site.
    pub wildcard: Vec<String>,
    /// The resolver readiness probes ask; `None` for the system's.
    pub resolver: Option<SocketAddr>,
}

pub struct Manager {
    certs: Arc<CertStore>,
    pub challenges: Arc<Challenges>,
    state: Mutex<State>,
    wake: Notify,
}

/// One certificate unit, for status output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertStatus {
    /// Storage key: the name, or `*.base` for a wildcard unit.
    pub name: String,
    /// The names it is ordered for.
    pub names: Vec<String>,
    pub expires: Option<SystemTime>,
    /// When renewal is planned, from the CA's window or the fallback.
    pub renew_at: Option<SystemTime>,
    /// The CA's suggested renewal window (RFC 9773), once fetched.
    pub window: Option<Window>,
    /// The CA's explanation for the window, for the operator.
    pub explanation: Option<String>,
    /// How the CA validates the name.
    pub method: &'static str,
    /// An exact unit resting on its base's wildcard.
    pub dormant: bool,
    /// With `acme_dns`: its base's readiness.
    pub dns: Option<Readiness>,
    /// Failed issuance attempts in a row.
    pub failures: usize,
    /// The last failure since the last success: when and why.
    pub last_error: Option<(SystemTime, String)>,
    /// When a failed name is tried again.
    pub retry_at: Option<SystemTime>,
}

/// The ACME account, for status and the CAA hint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountStatus {
    pub url: String,
    /// A CAA record value that lets only this account issue (RFC 8657),
    /// once the CA's CAA identity is known.
    pub caa: Option<String>,
}

impl Manager {
    pub fn new(certs: Arc<CertStore>) -> Arc<Manager> {
        Arc::new(Manager {
            certs,
            challenges: Arc::new(Challenges::default()),
            state: Mutex::new(State::default()),
            wake: Notify::new(),
        })
    }

    /// Sets the CA settings, DNS-01 settings and the names to manage. Units
    /// new to us, or all units when the CA or storage changed, are loaded
    /// from disk now.
    pub fn configure(&self, settings: Settings, names: Vec<String>, dns: Option<DnsSettings>) {
        let mut state = self.lock();
        if state.settings.as_ref() != Some(&settings) {
            state.units.clear();
            state.renewal_info = Lookup::Unknown;
            state.caa_identities.clear();
            state.account = settings
                .storage
                .load_account_url(&settings.directory)
                .unwrap_or_else(|e| {
                    caph_obs::warn!("acme: ignoring the stored account URL: {e}");
                    None
                });
        }
        state.dns = dns;
        let (storage, ca) = (&settings.storage, settings.directory.as_str());
        state.set_names(names, |key| match storage.load_certificate(ca, key) {
            Ok(cert) => cert,
            Err(e) => {
                caph_obs::warn!("acme: ignoring stored certificate: {e}");
                None
            }
        });
        let bases = state.bases();
        state.readiness.retain(|base, _| bases.contains(base));
        state.settings = Some(settings);
        self.publish(&state);
        drop(state);
        self.wake.notify_one();
    }

    /// Issues, renews and checks renewal information forever. Spawn once per
    /// process (under supervision: the state lives in `self`, so a restarted
    /// loop carries on where the crashed one stopped).
    pub async fn run(self: Arc<Self>, beat: caph_obs::tasks::Heartbeat) {
        loop {
            beat.beat();
            while let Some((settings, job)) = self.next_job() {
                beat.beat();
                match job {
                    Job::Issue(key) => self.renew(&settings, &key).await,
                    Job::Check(key, id) => self.check(&settings, &key, &id).await,
                }
            }
            let sleep = tokio::time::sleep(self.until_next_event());
            race(sleep, self.wake.notified()).await;
        }
    }

    /// Renews the certificate serving `name` now (its unit's), replacing
    /// the current one; `false` when `name` is not managed.
    pub fn renew_now(&self, name: &str) -> bool {
        let mut state = self.lock();
        let Some(key) = state.key_for(name, SystemTime::now()) else {
            return false;
        };
        let Some(unit) = state.units.get_mut(&key) else {
            return false;
        };
        unit.plan.force();
        drop(state);
        self.wake.notify_one();
        true
    }

    /// Records what the readiness probe found for `base`.
    pub fn set_readiness(&self, base: &str, readiness: Readiness) {
        let mut state = self.lock();
        let previous = state.readiness.insert(base.to_owned(), readiness.clone());
        if previous.as_ref() == Some(&readiness) {
            return;
        }
        match &readiness {
            Readiness::Ready => {
                caph_obs::info!("acme: {base} is ready for DNS validation");
                caph_obs::alert::clear(
                    &dns_alert_key(base),
                    &format!("{base} is ready for DNS validation again"),
                );
            }
            Readiness::NotReady(why) => {
                caph_obs::warn!("acme: {base} is not ready for DNS validation: {why}");
                if previous == Some(Readiness::Ready) {
                    dns_broke(base, why);
                }
            }
            Readiness::Unknown => {}
        }
        drop(state);
        self.wake.notify_one();
    }

    /// The bases DNS-01 readiness is wanted for.
    pub fn dns_bases(&self) -> Vec<String> {
        self.lock().bases().into_iter().collect()
    }

    /// Each base with its readiness, for status.
    pub fn dns_readiness(&self) -> Vec<(String, Readiness)> {
        let state = self.lock();
        state
            .bases()
            .into_iter()
            .map(|base| {
                let readiness = state.readiness.get(&base).cloned().unwrap_or_default();
                (base, readiness)
            })
            .collect()
    }

    /// The `acme_dns` settings in force, if any.
    pub fn dns_settings(&self) -> Option<DnsSettings> {
        self.lock().dns.clone()
    }

    /// Certificate units with their expiry, renewal plan and failures.
    pub fn status(&self) -> Vec<CertStatus> {
        self.lock().status(Instant::now(), SystemTime::now())
    }

    /// The account, once known (stored, or learned at the first issuance).
    pub fn account(&self) -> Option<AccountStatus> {
        let state = self.lock();
        let url = state.account.clone()?;
        let caa = state.caa_identities.first().map(|id| caa_value(id, &url));
        Some(AccountStatus { url, caa })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn next_job(&self) -> Option<(Settings, Job)> {
        let state = self.lock();
        let settings = state.settings.clone()?;
        let job = state.next_job(Instant::now(), SystemTime::now())?;
        Some((settings, job))
    }

    fn until_next_event(&self) -> Duration {
        self.lock()
            .until_next_event(Instant::now(), SystemTime::now())
            .unwrap_or(IDLE_CHECK)
            .clamp(Duration::from_secs(1), IDLE_CHECK)
    }

    /// Fetches renewal information for unit `key`'s certificate `id`.
    async fn check(&self, settings: &Settings, key: &str, id: &str) {
        let result = self.fetch_renewal_info(settings, id).await;
        let mut state = self.lock();
        if state.settings.as_ref() != Some(settings) {
            return;
        }
        let Some(plan) = state.units.get_mut(key).map(|unit| &mut unit.plan) else {
            return;
        };
        // RFC 9773 section 4.3: an answer about a replaced certificate is moot.
        if plan
            .cert
            .as_ref()
            .and_then(|c| ari::cert_id(&c.info))
            .as_deref()
            != Some(id)
        {
            return;
        }
        match result {
            Ok(Some(info)) => {
                plan.apply(info, key);
            }
            Ok(None) => {} // the CA offers none; `next_job` stops asking
            Err(error) => plan.ari_failed(&error, key),
        }
        drop(state);
        // A window already open or in the past makes renewal due now.
        self.wake.notify_one();
    }

    /// `Ok(None)` when the CA offers no renewal information.
    async fn fetch_renewal_info(
        &self,
        settings: &Settings,
        id: &str,
    ) -> Result<Option<RenewalInfo>, AriError> {
        let http = http_client(settings).map_err(AriError::LongTerm)?;
        let lookup = self.lock().renewal_info.clone();
        let url = match lookup {
            Lookup::Url(url) => url,
            Lookup::Absent => return Ok(None),
            Lookup::Unknown => {
                let directory = Directory::fetch(&http, &settings.directory)
                    .await
                    .map_err(|e| AriError::Temporary(e.to_string()))?;
                self.learn(settings, &directory);
                match directory.renewal_info {
                    Some(url) => url,
                    None => return Ok(None),
                }
            }
        };
        ari::fetch(&http, &url, id).await.map(Some)
    }

    /// Remembers what the directory says: renewal information and the CA's
    /// CAA identities.
    fn learn(&self, settings: &Settings, directory: &Directory) {
        let mut state = self.lock();
        if state.settings.as_ref() == Some(settings) {
            state.renewal_info = Lookup::from(directory);
            state.caa_identities = directory.caa_identities.clone();
        }
    }

    /// Stores a newly learned account URL and says, once, how to lock
    /// issuance for the managed names to this account.
    fn learn_account(&self, settings: &Settings, url: &str) {
        let mut state = self.lock();
        if state.settings.as_ref() != Some(settings) || state.account.as_deref() == Some(url) {
            return;
        }
        state.account = Some(url.to_owned());
        let caa = state.caa_identities.first().map(|id| caa_value(id, url));
        drop(state);
        if let Err(e) = settings.storage.save_account_url(&settings.directory, url) {
            caph_obs::warn!("acme: cannot store the account URL: {e}");
        }
        match caa {
            Some(caa) => caph_obs::info!(
                "acme: account {url}; to let only this account issue for your names, add the DNS record `CAA {caa}` (RFC 8657)"
            ),
            None => caph_obs::info!("acme: account {url}"),
        }
    }

    async fn renew(&self, settings: &Settings, key: &str) {
        let (identifiers, method, current) = {
            let state = self.lock();
            let Some(unit) = state.units.get(key) else {
                return;
            };
            let current = unit.plan.cert.as_ref().map(|c| c.info.clone());
            (unit.identifiers.clone(), state.method(key), current)
        };
        let result = self
            .renew_once(settings, key, &identifiers, method, current.as_ref())
            .await;
        let mut state = self.lock();
        if state.settings.as_ref() != Some(settings) {
            return; // reconfigured meanwhile; the new settings decide
        }
        if let Err(AcmeError::Problem(problem)) = &result
            && method == Method::Dns01
            && ["dns", "unauthorized", "incorrectResponse"]
                .iter()
                .any(|kind| problem.is(kind))
        {
            // RFC 8555 section 8.4: the CA could not find our record; the
            // record chain is broken until the probe says otherwise.
            let base = key.trim_start_matches("*.").to_owned();
            let previous = state
                .readiness
                .insert(base.clone(), Readiness::NotReady(problem.detail.clone()));
            if previous == Some(Readiness::Ready) {
                dns_broke(&base, &problem.detail);
            }
        }
        let Some(unit) = state.units.get_mut(key) else {
            return;
        };
        match result {
            Ok(Some(stored)) => {
                caph_obs::info!(
                    "acme: certificate for {} valid until {}",
                    identifiers.join(", "),
                    caph_codec::time::rfc3339_millis(stored.info.not_after)
                );
                unit.plan.issued(stored);
                self.publish(&state);
            }
            Ok(None) => unit.plan.busy(),
            Err(error) => unit.plan.issue_failed(&error, key),
        }
    }

    /// One issuance attempt, replacing `current` when there is one.
    /// `Ok(None)` means another process is issuing.
    async fn renew_once(
        &self,
        settings: &Settings,
        unit: &str,
        identifiers: &[String],
        method: Method,
        current: Option<&CertInfo>,
    ) -> Result<Option<Stored>, AcmeError> {
        let storage = &settings.storage;
        let ca = settings.directory.as_str();
        let Some(_lock) = storage.lock(ca, unit)? else {
            return Ok(None);
        };
        // Another process may have renewed while we waited for the lock.
        if let Some(stored) = storage.load_certificate(ca, unit)?
            && current.is_none_or(|c| {
                stored.info.serial != c.serial && stored.info.not_after > c.not_after
            })
            && SystemTime::now() < stored.info.lifetime_point(RENEW_AT)
            && identifiers
                .iter()
                .all(|id| stored.info.dns_names.iter().any(|n| n == id))
        {
            return Ok(Some(stored));
        }
        caph_obs::info!(
            "acme: requesting a certificate for {} from {ca} over {}",
            identifiers.join(", "),
            method.name()
        );
        let http = http_client(settings)?;
        let key = {
            let storage = storage.clone();
            let ca = ca.to_owned();
            tokio::task::spawn_blocking(move || storage.load_or_create_account_key(&ca))
                .await
                .map_err(|e| format!("account key task failed: {e}"))??
        };
        let mut session = Session::open(&http, &key, ca).await?;
        self.learn(settings, &session.directory);
        session.account(settings.email.as_deref()).await?;
        if let Some(url) = session.account_url() {
            self.learn_account(settings, url);
        }
        let replaces = current.and_then(ari::cert_id);
        let issued = session
            .obtain(
                &identifiers.iter().map(String::as_str).collect::<Vec<_>>(),
                method,
                &self.challenges,
                settings.profile.as_deref(),
                replaces.as_deref(),
            )
            .await?;
        storage.save_certificate(ca, unit, &issued.key_pkcs8, &issued.chain_pem)?;
        let info = caph_tls::x509::parse(&issued.certified.cert[0])
            .map_err(|e| format!("issued certificate: {e}"))?;
        Ok(Some(Stored {
            certified: issued.certified,
            info,
        }))
    }

    fn publish(&self, state: &State) {
        self.certs.replace_managed(state.certs(SystemTime::now()));
    }
}

/// The CAA `issue` value naming the CA and binding it to one account (RFC
/// 8659 section 4.2, RFC 8657 section 3).
fn caa_value(identity: &str, account: &str) -> String {
    format!("0 issue \"{identity}; accounturi={account}\"")
}

fn http_client(settings: &Settings) -> Result<HttpClient, String> {
    ca_client(settings.ca_root.as_deref())
}

/// A client for the CA, trusting `ca_root` (`acme_ca_root`) or the system's
/// roots.
fn dns_alert_key(base: &str) -> String {
    format!("dns validation broken: {base}")
}

/// A record chain that worked stopped working: renewals of every
/// certificate validated through it will fail until it is repaired. Bases
/// never ready (setup not done yet) are `check`'s business, not an alert.
fn dns_broke(base: &str, why: &str) {
    caph_obs::alert::raise(
        &dns_alert_key(base),
        &format!("{base} is no longer ready for DNS validation: {why}"),
    );
}

pub fn ca_client(ca_root: Option<&std::path::Path>) -> Result<HttpClient, String> {
    let roots = match ca_root {
        Some(path) => load_roots(path)?,
        None => caph_tls::config::system_roots()?,
    };
    HttpClient::new(roots)
}

fn load_roots(path: &std::path::Path) -> Result<rustls::RootCertStore, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let pem = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| format!("{}: {e}", path.display()))?;
        roots
            .add(cert)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no certificates", path.display()));
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use caph_codec::base64::pem;

    use super::*;
    use crate::schedule::tests::stored_for;

    fn settings(root: &std::path::Path) -> Settings {
        Settings {
            directory: "https://ca.test/dir".into(),
            email: None,
            profile: None,
            ca_root: None,
            storage: Storage::new(root),
        }
    }

    #[test]
    fn configure_serves_stored_certificates_at_once() {
        let root = std::env::temp_dir().join(format!("caph-manager-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let settings = settings(&root);
        let issued =
            caph_tls::selfsigned::generate(&["a.test"], Duration::from_secs(90 * 86_400), &[])
                .unwrap();
        settings
            .storage
            .save_certificate(
                &settings.directory,
                "a.test",
                &issued.key_pkcs8,
                &pem("CERTIFICATE", &issued.cert_der),
            )
            .unwrap();

        let store = Arc::new(CertStore::new());
        let manager = Manager::new(Arc::clone(&store));
        manager.configure(
            settings.clone(),
            vec!["a.test".into(), "b.test".into()],
            None,
        );
        assert!(
            store.lookup("a.test").is_some(),
            "stored certificate installed"
        );
        assert!(store.lookup("b.test").is_none());
        let due = match manager.next_job() {
            Some((_, Job::Issue(name))) => Some(name),
            _ => None,
        };
        assert_eq!(
            due.as_deref(),
            Some("b.test"),
            "only the missing one is due"
        );

        manager.configure(settings, vec!["b.test".into()], None);
        assert!(
            store.lookup("a.test").is_none(),
            "dropped names stop being served"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn issuing_goes_before_checks_and_absent_ari_stops_them() {
        let manager = Manager::new(Arc::new(CertStore::new()));
        {
            let mut state = manager.lock();
            state.settings = Some(settings(Path::new("/nonexistent")));
            state.set_names(vec!["held.test".into(), "missing.test".into()], |key| {
                (key == "held.test").then(|| stored_for(&["held.test"], 90 * 86_400))
            });
        }
        assert!(matches!(manager.next_job(), Some((_, Job::Issue(n))) if n == "missing.test"));
        manager.lock().units.remove("missing.test");
        assert!(matches!(manager.next_job(), Some((_, Job::Check(n, _))) if n == "held.test"));
        assert_eq!(
            manager.until_next_event(),
            Duration::from_secs(1),
            "a due check wakes the loop"
        );
        manager.lock().renewal_info = Lookup::Absent;
        assert!(manager.next_job().is_none());
        assert!(manager.until_next_event() > Duration::from_secs(60));
    }
}
