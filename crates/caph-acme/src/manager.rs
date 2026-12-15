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
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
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
    units::{Units, wildcard_key},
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
    /// Wakes the DNS-01 readiness probe loop when DNS settings or bases change.
    dns_wake: Notify,
    /// Incremented whenever the DNS validation chain settings (zone, ns,
    /// resolver, or on/off) change so stale readiness verdicts are discarded.
    dns_gen: AtomicU64,
    /// Cached HTTPS client keyed by `ca_root` so ARI/ACME requests do not
    /// re-read and re-parse system roots from disk on every call. Invalidated
    /// on every `configure()` reload so rotating a CA PEM at the same path
    /// takes effect immediately.
    http_cache: Mutex<HttpCache>,
}

#[derive(Default)]
struct HttpCache {
    generation: u64,
    entry: Option<(Option<PathBuf>, Arc<HttpClient>)>,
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
            dns_wake: Notify::new(),
            dns_gen: AtomicU64::new(0),
            http_cache: Mutex::new(HttpCache::default()),
        })
    }

    /// Sets the CA settings, DNS-01 settings and the names to manage. Units
    /// new to us, or all units when the CA or storage changed, are loaded
    /// from disk outside `self.state` so concurrent DNS queries never block
    /// behind disk I/O.
    pub fn configure(&self, settings: Settings, names: Vec<String>, dns: Option<DnsSettings>) {
        let wanted = planned_unit_keys(&names, dns.as_ref());
        let mut preloaded_account: Option<Option<String>> = None;
        let mut preloaded_certs: HashMap<String, Option<Stored>> = HashMap::new();
        let _settings_changed = loop {
            let (need_account, missing_keys) = {
                let state = self.lock();
                let settings_changed = state.settings.as_ref() != Some(&settings);
                let need_account = settings_changed && preloaded_account.is_none();
                let missing_keys: Vec<String> = wanted
                    .iter()
                    .filter(|(key, identifiers)| {
                        !preloaded_certs.contains_key(*key)
                            && (settings_changed
                                || state
                                    .units
                                    .get(*key)
                                    .is_none_or(|unit| &unit.identifiers != *identifiers))
                    })
                    .map(|(key, _)| key.clone())
                    .collect();
                if !need_account && missing_keys.is_empty() {
                    let mut state = state;
                    if settings_changed {
                        state.units.clear();
                        state.renewal_info = Lookup::Unknown;
                        state.caa_identities.clear();
                        state.account = preloaded_account.take().flatten();
                    }
                    let chain_changed = dns_chain_changed(state.dns.as_ref(), dns.as_ref());
                    state.dns = dns;
                    if chain_changed {
                        state.readiness.clear();
                        self.dns_gen.fetch_add(1, Ordering::AcqRel);
                    }
                    state.set_names(names, |key| preloaded_certs.get(key).cloned().flatten());
                    let bases = state.bases();
                    state.readiness.retain(|base, _| bases.contains(base));
                    state.settings = Some(settings);
                    self.publish(&state);
                    break settings_changed;
                }
                (need_account, missing_keys)
            };
            // Disk I/O runs completely outside `self.state`.
            if need_account {
                let loaded = settings
                    .storage
                    .load_account_url(&settings.directory)
                    .unwrap_or_else(|e| {
                        caph_obs::warn!("acme: ignoring the stored account URL: {e}");
                        None
                    });
                preloaded_account = Some(loaded);
            }
            for key in missing_keys {
                let cert = match settings.storage.load_certificate(&settings.directory, &key) {
                    Ok(cert) => cert,
                    Err(e) => {
                        caph_obs::warn!("acme: ignoring stored certificate: {e}");
                        None
                    }
                };
                preloaded_certs.insert(key, cert);
            }
        };
        // Always invalidate on reload so rotating a private CA PEM at the same
        // path takes effect without changing the path string; bumping
        // `generation` prevents an in-flight build from re-caching an old PEM.
        {
            let mut cache = self.http_cache.lock().unwrap_or_else(|p| p.into_inner());
            cache.generation = cache.generation.wrapping_add(1);
            cache.entry = None;
        }
        self.wake.notify_one();
        self.dns_wake.notify_one();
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
        self.apply_readiness(&mut state, base, readiness);
    }

    /// Records a probe verdict only if `DnsSettings` has not changed since
    /// `generation`, so an in-flight probe from an earlier config cannot
    /// overwrite a reloaded zone's readiness.
    pub(crate) fn set_readiness_for(
        &self,
        generation: u64,
        base: &str,
        readiness: Readiness,
    ) -> bool {
        let mut state = self.lock();
        if self.dns_gen.load(Ordering::Acquire) != generation {
            return false;
        }
        self.apply_readiness(&mut state, base, readiness);
        true
    }

    fn apply_readiness(&self, state: &mut State, base: &str, readiness: Readiness) {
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
        self.wake.notify_one();
    }

    pub(crate) fn dns_generation(&self) -> u64 {
        self.dns_gen.load(Ordering::Acquire)
    }

    pub(crate) fn dns_wake(&self) -> &Notify {
        &self.dns_wake
    }

    pub(crate) fn dns_snapshot(&self) -> (u64, Option<DnsSettings>, Vec<String>) {
        let state = self.lock();
        let generation = self.dns_gen.load(Ordering::Acquire);
        (
            generation,
            state.dns.clone(),
            state.bases().into_iter().collect(),
        )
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
        let http = self
            .http_client(settings)
            .await
            .map_err(AriError::LongTerm)?;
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

    async fn http_client(&self, settings: &Settings) -> Result<Arc<HttpClient>, String> {
        let key = settings.ca_root.clone();
        let generation = {
            let cache = self.http_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((cached_key, client)) = &cache.entry
                && *cached_key == key
            {
                return Ok(Arc::clone(client));
            }
            cache.generation
        };
        let path = key.clone();
        let client = tokio::task::spawn_blocking(move || ca_client(path.as_deref()).map(Arc::new))
            .await
            .map_err(|e| format!("HTTP client setup task failed: {e}"))??;
        let mut cache = self.http_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.generation == generation {
            cache.entry = Some((key, Arc::clone(&client)));
        }
        Ok(client)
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
    async fn learn_account(&self, settings: &Settings, url: &str) {
        let caa = {
            let mut state = self.lock();
            if state.settings.as_ref() != Some(settings) || state.account.as_deref() == Some(url) {
                return;
            }
            state.account = Some(url.to_owned());
            state.caa_identities.first().map(|id| caa_value(id, url))
        };
        let storage = settings.storage.clone();
        let ca = settings.directory.clone();
        let owned_url = url.to_owned();
        match tokio::task::spawn_blocking(move || storage.save_account_url(&ca, &owned_url)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => caph_obs::warn!("acme: cannot store the account URL: {e}"),
            Err(e) => caph_obs::warn!("acme: account URL save task failed: {e}"),
        }
        match caa {
            Some(caa) => caph_obs::info!(
                "acme: account {url}; to let only this account issue for your names, add the DNS record `CAA {caa}` (RFC 8657)"
            ),
            None => caph_obs::info!("acme: account {url}"),
        }
    }

    fn unit_matches(
        &self,
        settings: &Settings,
        key: &str,
        identifiers: &[String],
        method: Method,
        dns_gen: u64,
    ) -> bool {
        let state = self.lock();
        state.settings.as_ref() == Some(settings)
            && (method != Method::Dns01 || self.dns_gen.load(Ordering::Acquire) == dns_gen)
            && state.method(key) == method
            && state
                .units
                .get(key)
                .is_some_and(|unit| unit.identifiers == identifiers)
    }

    async fn renew(&self, settings: &Settings, key: &str) {
        let (identifiers, method, current, dns_gen) = {
            let state = self.lock();
            let Some(unit) = state.units.get(key) else {
                return;
            };
            let current = unit.plan.cert.as_ref().map(|c| c.info.clone());
            (
                unit.identifiers.clone(),
                state.method(key),
                current,
                self.dns_gen.load(Ordering::Acquire),
            )
        };
        let result = self
            .renew_once(
                settings,
                key,
                &identifiers,
                method,
                dns_gen,
                current.as_ref(),
            )
            .await;
        self.apply_renew_result(settings, key, &identifiers, method, dns_gen, result);
    }

    fn apply_renew_result(
        &self,
        settings: &Settings,
        key: &str,
        identifiers: &[String],
        method: Method,
        dns_gen: u64,
        result: Result<Option<Stored>, AcmeError>,
    ) {
        let mut state = self.lock();
        if state.settings.as_ref() != Some(settings) {
            return; // reconfigured meanwhile; the new settings decide
        }
        // Validate the job BEFORE mutating readiness or the unit's plan:
        // marking DNS not-ready can switch an exact name's `state.method(key)`
        // to HTTP-01, and a stale DNS-01 job from an older `dns_gen` must
        // neither poison readiness nor apply backoff to a reconfigured unit.
        if method == Method::Dns01 && self.dns_gen.load(Ordering::Acquire) != dns_gen {
            return;
        }
        if state.method(key) != method {
            return;
        }
        if !state
            .units
            .get(key)
            .is_some_and(|unit| unit.identifiers == identifiers)
        {
            return;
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
        dns_gen: u64,
        current: Option<&CertInfo>,
    ) -> Result<Option<Stored>, AcmeError> {
        let storage = &settings.storage;
        let ca = settings.directory.as_str();
        let (lock, existing) = {
            let storage = storage.clone();
            let ca = ca.to_owned();
            let unit = unit.to_owned();
            let locked = tokio::task::spawn_blocking(move || {
                let Some(lock) = storage.lock(&ca, &unit)? else {
                    return Ok::<_, String>(None);
                };
                let existing = storage.load_certificate(&ca, &unit)?;
                Ok(Some((lock, existing)))
            })
            .await
            .map_err(|e| format!("certificate lock task failed: {e}"))??;
            let Some(locked) = locked else {
                return Ok(None);
            };
            locked
        };
        // Another process may have renewed while we waited for the lock.
        if let Some(stored) = existing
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
        let http = self.http_client(settings).await?;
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
            self.learn_account(settings, url).await;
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
        if !self.unit_matches(settings, unit, identifiers, method, dns_gen) {
            return Ok(None);
        }
        {
            let storage = storage.clone();
            let ca = ca.to_owned();
            let unit = unit.to_owned();
            let key_pkcs8 = issued.key_pkcs8;
            let chain_pem = issued.chain_pem;
            // Move `lock` into the blocking task so cancelling the async future
            // mid-save cannot drop the file lock before `save_certificate` ends.
            tokio::task::spawn_blocking(move || {
                let _lock = lock;
                storage.save_certificate(&ca, &unit, &key_pkcs8, &chain_pem)
            })
            .await
            .map_err(|e| format!("certificate save task failed: {e}"))??;
        }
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

/// Mirrors `State::set_names`'s unit planning so `configure` can preload
/// certificates from disk before acquiring `self.state`.
fn planned_unit_keys(names: &[String], dns: Option<&DnsSettings>) -> BTreeMap<String, Vec<String>> {
    let planned = match dns {
        Some(dns) => Units::plan(names, &dns.wildcard),
        None => Units {
            wildcards: BTreeMap::new(),
            exacts: names
                .iter()
                .filter(|n| !n.starts_with("*."))
                .cloned()
                .collect(),
        },
    };
    let mut keys: BTreeMap<String, Vec<String>> = planned
        .exacts
        .into_iter()
        .map(|name| (name.clone(), vec![name]))
        .collect();
    for (base, identifiers) in planned.wildcards {
        keys.insert(wildcard_key(&base), identifiers);
    }
    keys
}

fn dns_chain_changed(old: Option<&DnsSettings>, new: Option<&DnsSettings>) -> bool {
    match (old, new) {
        (None, None) => false,
        (Some(a), Some(b)) => a.zone != b.zone || a.ns != b.ns || a.resolver != b.resolver,
        _ => true,
    }
}

/// The CAA `issue` value naming the CA and binding it to one account (RFC
/// 8659 section 4.2, RFC 8657 section 3).
fn caa_value(identity: &str, account: &str) -> String {
    format!("0 issue \"{identity}; accounturi={account}\"")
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

    #[test]
    fn stale_renewal_does_not_overwrite_updated_unit_identifiers_or_clear_forced() {
        let store = Arc::new(CertStore::new());
        let manager = Manager::new(Arc::clone(&store));
        let cfg = settings(Path::new("/nonexistent"));
        let dns = DnsSettings {
            zone: "acme.example.test".into(),
            ns: "ns.example.test".into(),
            wildcard: Vec::new(),
            resolver: None,
        };
        // Initial wildcard unit covers only `*.a.test`.
        manager.configure(cfg.clone(), vec!["*.a.test".into()], Some(dns.clone()));
        let dns_gen = manager.dns_generation();
        manager.set_readiness("a.test", Readiness::Ready);
        let old_identifiers = vec!["*.a.test".to_owned()];

        // Reload adds the apex `a.test`: unit `*.a.test` now requires both
        // `a.test` and `*.a.test` (and its plan is due).
        manager.configure(
            cfg.clone(),
            vec!["a.test".into(), "*.a.test".into()],
            Some(dns),
        );
        // Simulate an in-flight issuance for the old `["*.a.test"]` finishing now.
        let stale_cert = stored_for(&["*.a.test"], 90 * 86_400);
        manager.apply_renew_result(
            &cfg,
            "*.a.test",
            &old_identifiers,
            Method::Dns01,
            dns_gen,
            Ok(Some(stale_cert)),
        );
        // Must NOT have installed the stale cert onto the updated unit.
        assert!(store.lookup("*.a.test").is_none());
        assert!(matches!(manager.next_job(), Some((_, Job::Issue(k))) if k == "*.a.test"));
    }

    #[test]
    fn changing_dns_settings_bumps_generation_clears_readiness_and_rejects_stale_verdicts() {
        let manager = Manager::new(Arc::new(CertStore::new()));
        let cfg = settings(Path::new("/nonexistent"));
        let dns_a = DnsSettings {
            zone: "acme-a.example.test".into(),
            ns: "ns-a.example.test".into(),
            wildcard: Vec::new(),
            resolver: None,
        };
        let dns_b = DnsSettings {
            zone: "acme-b.example.test".into(),
            ns: "ns-b.example.test".into(),
            wildcard: Vec::new(),
            resolver: None,
        };
        manager.configure(cfg.clone(), vec!["*.a.test".into()], Some(dns_a));
        let gen_a = manager.dns_generation();
        assert!(manager.set_readiness_for(gen_a, "a.test", Readiness::Ready));
        assert_eq!(
            manager.dns_readiness(),
            vec![("a.test".into(), Readiness::Ready)]
        );

        manager.configure(cfg, vec!["*.a.test".into()], Some(dns_b));
        let gen_b = manager.dns_generation();
        assert_ne!(gen_a, gen_b);
        assert_eq!(
            manager.dns_readiness(),
            vec![("a.test".into(), Readiness::Unknown)],
            "changing zone clears old readiness"
        );
        assert!(
            !manager.set_readiness_for(gen_a, "a.test", Readiness::Ready),
            "stale verdict from old generation must be rejected"
        );
        assert_eq!(
            manager.dns_readiness(),
            vec![("a.test".into(), Readiness::Unknown)]
        );
        assert!(manager.set_readiness_for(gen_b, "a.test", Readiness::Ready));
    }

    #[test]
    fn exact_name_dns01_failure_marks_not_ready_and_still_records_backoff() {
        let manager = Manager::new(Arc::new(CertStore::new()));
        let cfg = settings(Path::new("/nonexistent"));
        let dns_a = DnsSettings {
            zone: "acme-a.example.test".into(),
            ns: "ns-a.example.test".into(),
            wildcard: Vec::new(),
            resolver: None,
        };
        manager.configure(cfg.clone(), vec!["a.test".into()], Some(dns_a));
        let dns_gen = manager.dns_generation();
        assert!(manager.set_readiness_for(dns_gen, "a.test", Readiness::Ready));
        assert_eq!(manager.lock().method("a.test"), Method::Dns01);

        let dns_err = AcmeError::Problem(crate::protocol::Problem {
            status: 400,
            kind: "urn:ietf:params:acme:error:dns".into(),
            detail: "no TXT record found".into(),
            retry_after: None,
        });
        manager.apply_renew_result(
            &cfg,
            "a.test",
            &["a.test".to_owned()],
            Method::Dns01,
            dns_gen,
            Err(dns_err),
        );
        assert_eq!(
            manager.dns_readiness(),
            vec![(
                "a.test".into(),
                Readiness::NotReady("no TXT record found".into())
            )]
        );
        assert_eq!(
            manager.lock().method("a.test"),
            Method::Http01,
            "exact name falls back to HTTP-01 once DNS is marked not ready"
        );
        let status = manager.status();
        assert_eq!(status.len(), 1);
        assert_eq!(
            status[0].failures, 1,
            "DNS-01 failure must still record failure/backoff despite fallback to HTTP-01"
        );
        assert!(status[0].retry_at.is_some());

        // A stale DNS-01 failure after DNS chain reload must neither mark the
        // new chain NotReady nor increment failures on a reconfigured unit.
        let dns_b = DnsSettings {
            zone: "acme-b.example.test".into(),
            ns: "ns-b.example.test".into(),
            wildcard: Vec::new(),
            resolver: None,
        };
        manager.configure(cfg.clone(), vec!["*.b.test".into()], Some(dns_b));
        let gen_b = manager.dns_generation();
        assert!(manager.set_readiness_for(gen_b, "b.test", Readiness::Ready));
        let stale_err = AcmeError::Problem(crate::protocol::Problem {
            status: 400,
            kind: "urn:ietf:params:acme:error:dns".into(),
            detail: "stale failure from old zone".into(),
            retry_after: None,
        });
        manager.apply_renew_result(
            &cfg,
            "*.b.test",
            &["*.b.test".to_owned()],
            Method::Dns01,
            dns_gen,
            Err(stale_err),
        );
        assert_eq!(
            manager.dns_readiness(),
            vec![("b.test".into(), Readiness::Ready)],
            "stale DNS-01 failure must not poison new DNS generation"
        );
        assert_eq!(manager.status()[0].failures, 0);
    }

    #[test]
    fn reload_invalidates_cached_http_client_for_same_ca_root_path() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let root = std::env::temp_dir().join(format!("caph-acme-ca-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let ca_path = root.join("ca.pem");
        let ca1 =
            caph_tls::selfsigned::generate(&["ca.test"], Duration::from_secs(3600), &[]).unwrap();
        std::fs::write(&ca_path, pem("CERTIFICATE", &ca1.cert_der)).unwrap();

        let mut cfg = settings(&root);
        cfg.ca_root = Some(ca_path.clone());
        let manager = Manager::new(Arc::new(CertStore::new()));
        manager.configure(cfg.clone(), vec!["a.test".into()], None);

        rt.block_on(async {
            let first = manager.http_client(&cfg).await.unwrap();
            let cached = manager.http_client(&cfg).await.unwrap();
            assert!(
                Arc::ptr_eq(&first, &cached),
                "unchanged config reuses cached client"
            );

            // Rotate PEM at the same path and reload with identical `Settings`.
            let ca2 = caph_tls::selfsigned::generate(&["ca.test"], Duration::from_secs(7200), &[])
                .unwrap();
            std::fs::write(&ca_path, pem("CERTIFICATE", &ca2.cert_der)).unwrap();
            manager.configure(cfg.clone(), vec!["a.test".into()], None);

            let reloaded = manager.http_client(&cfg).await.unwrap();
            assert!(
                !Arc::ptr_eq(&first, &reloaded),
                "reload must invalidate cached HttpClient even when ca_root path is unchanged"
            );
        });
        let _ = std::fs::remove_dir_all(&root);
    }
}
