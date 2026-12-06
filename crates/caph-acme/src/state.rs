//! The certificate manager's state and the policy over it: one [`Plan`] per
//! certificate unit (`units.rs`), the DNS-01 readiness of each base, and what
//! follows: which job is due, when to wake, which certificate each name is
//! served with, and the status rows. No I/O; the manager feeds results in.
//!
//! Without `acme_dns` every managed name is its own exact unit validated over
//! HTTP-01, exactly as before DNS-01 existed. With it:
//! - a wildcard unit is ordered only while its base is ready, since an order
//!   against a missing record only spends the CA's failed-validation budget;
//! - an exact unit rests while dormant, and at start waits for its base's
//!   first readiness probe (at most [`FIRST_PROBE_WAIT`]) rather than ordering
//!   a certificate the wildcard makes redundant a minute later;
//! - each exact name is served the covering certificate that lasts longest,
//!   and wildcard entries are published only for `*.x` sites, because the
//!   store prefers exact entries and a stale exact one would shadow a fresh
//!   wildcard.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use caph_tls::Certs;

use crate::{
    ari::Window,
    manager::{CertStatus, DnsSettings, Settings},
    protocol::{Directory, Method},
    schedule::Plan,
    storage::Stored,
    units::{self, Units, wildcard_key},
};

/// How long exact units wait at start for their base's first probe.
pub(crate) const FIRST_PROBE_WAIT: Duration = Duration::from_secs(2 * 60);

/// Whether a base's `_acme-challenge` record leads to our zone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Readiness {
    /// Not probed yet.
    #[default]
    Unknown,
    Ready,
    /// The broken link, for the operator.
    NotReady(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Lookup {
    #[default]
    Unknown,
    /// The CA offers no renewal information.
    Absent,
    Url(String),
}

impl From<&Directory> for Lookup {
    fn from(directory: &Directory) -> Lookup {
        directory
            .renewal_info
            .clone()
            .map_or(Lookup::Absent, Lookup::Url)
    }
}

pub(crate) enum Job {
    /// Order a certificate for the unit with this storage key.
    Issue(String),
    /// Fetch renewal information: unit key and certificate id.
    Check(String, String),
}

pub(crate) struct Unit {
    /// Identifiers in CSR order (the first is the common name).
    pub(crate) identifiers: Vec<String>,
    /// `Some(base)` for a wildcard unit.
    pub(crate) wildcard: Option<String>,
    pub(crate) plan: Plan,
}

pub(crate) struct State {
    pub(crate) settings: Option<Settings>,
    /// The CA's renewalInfo URL, learned from its directory.
    pub(crate) renewal_info: Lookup,
    /// The account URL: stored, or learned when a session opens.
    pub(crate) account: Option<String>,
    /// The CA's CAA identities, learned from its directory.
    pub(crate) caa_identities: Vec<String>,
    pub(crate) dns: Option<DnsSettings>,
    /// Every managed name, `*.x` included.
    pub(crate) managed: BTreeSet<String>,
    /// DNS-01 readiness per base, from the probe.
    pub(crate) readiness: BTreeMap<String, Readiness>,
    /// Storage key -> unit.
    pub(crate) units: BTreeMap<String, Unit>,
    /// When the current names were configured (see [`FIRST_PROBE_WAIT`]).
    pub(crate) configured_at: Instant,
}

impl Default for State {
    fn default() -> State {
        State {
            settings: None,
            renewal_info: Lookup::Unknown,
            account: None,
            caa_identities: Vec::new(),
            dns: None,
            managed: BTreeSet::new(),
            readiness: BTreeMap::new(),
            units: BTreeMap::new(),
            configured_at: Instant::now(),
        }
    }
}

impl State {
    /// Rebuilds the units for `names`, keeping every plan whose unit is
    /// unchanged; new units start from `load(key)`, the stored certificate.
    pub(crate) fn set_names(&mut self, names: Vec<String>, load: impl Fn(&str) -> Option<Stored>) {
        self.managed = names.iter().cloned().collect();
        let planned = match &self.dns {
            Some(dns) => Units::plan(&names, &dns.wildcard),
            // HTTP-01 only: every exact name is its own unit.
            None => Units {
                wildcards: BTreeMap::new(),
                exacts: names.into_iter().filter(|n| !n.starts_with("*.")).collect(),
            },
        };
        let mut wanted: BTreeMap<String, (Vec<String>, Option<String>)> = planned
            .exacts
            .into_iter()
            .map(|name| (name.clone(), (vec![name], None)))
            .collect();
        for (base, identifiers) in planned.wildcards {
            wanted.insert(wildcard_key(&base), (identifiers, Some(base)));
        }
        let mut old = std::mem::take(&mut self.units);
        for (key, (identifiers, wildcard)) in wanted {
            let unit = match old.remove(&key) {
                Some(unit) if unit.identifiers == identifiers => unit,
                _ => {
                    let cert = load(&key);
                    // A stored certificate that misses an identifier (a site
                    // was added under the base) still serves what it covers
                    // while its replacement is ordered.
                    let incomplete = cert.as_ref().is_some_and(|c| {
                        !identifiers
                            .iter()
                            .all(|id| c.info.dns_names.iter().any(|n| n == id))
                    });
                    let mut plan = Plan::holding(cert);
                    if incomplete {
                        plan.force();
                    }
                    Unit {
                        identifiers,
                        wildcard,
                        plan,
                    }
                }
            };
            self.units.insert(key, unit);
        }
        self.configured_at = Instant::now();
    }

    fn base_of(&self, name: &str) -> String {
        units::base(name, &self.managed)
    }

    fn readiness(&self, base: &str) -> &Readiness {
        const UNKNOWN: &Readiness = &Readiness::Unknown;
        self.readiness.get(base).unwrap_or(UNKNOWN)
    }

    fn ready(&self, base: &str) -> bool {
        self.dns.is_some() && *self.readiness(base) == Readiness::Ready
    }

    /// Whether the exact unit `key` rests on its base's wildcard.
    pub(crate) fn dormant(&self, key: &str, clock: SystemTime) -> bool {
        let Some(unit) = self.units.get(key) else {
            return false;
        };
        if unit.wildcard.is_some() || self.dns.is_none() {
            return false;
        }
        let base = self.base_of(key);
        let wildcard = self.units.get(&wildcard_key(&base)).map(|w| {
            (
                w.identifiers.as_slice(),
                w.plan.cert.as_ref().map(|c| &c.info),
            )
        });
        units::dormant(key, self.ready(&base), wildcard, clock)
    }

    /// How the CA validates the unit `key`.
    pub(crate) fn method(&self, key: &str) -> Method {
        match self.units.get(key) {
            Some(unit) if unit.wildcard.is_some() => Method::Dns01,
            // A name that is its own base validates at its own record.
            _ if self.base_of(key) == key && self.ready(key) => Method::Dns01,
            _ => Method::Http01,
        }
    }

    /// Not to be ordered yet: a wildcard whose base is not ready, or an exact
    /// unit waiting at start for its base's first probe.
    fn waiting(&self, key: &str, unit: &Unit, now: Instant) -> bool {
        match &unit.wildcard {
            Some(base) => !self.ready(base),
            None => {
                self.dns.is_some()
                    && *self.readiness(&self.base_of(key)) == Readiness::Unknown
                    && now < self.configured_at + FIRST_PROBE_WAIT
            }
        }
    }

    /// Issuing first; renewal-information checks when nothing needs issuing.
    pub(crate) fn next_job(&self, now: Instant, clock: SystemTime) -> Option<Job> {
        let active = || {
            self.units
                .iter()
                .filter(|(key, _)| !self.dormant(key, clock))
        };
        if let Some((key, _)) = active()
            .find(|(key, unit)| unit.plan.issue_due(now, clock) && !self.waiting(key, unit, now))
        {
            return Some(Job::Issue(key.clone()));
        }
        if self.renewal_info == Lookup::Absent {
            return None;
        }
        active().find_map(|(key, unit)| {
            let (at, id) = unit.plan.ari_check(clock)?;
            (at <= now).then(|| Job::Check(key.clone(), id))
        })
    }

    /// Until the next job could be due. Readiness changes wake the loop
    /// themselves, so a wildcard waiting for its base adds no timer.
    pub(crate) fn until_next_event(&self, now: Instant, clock: SystemTime) -> Option<Duration> {
        let checks = self.renewal_info != Lookup::Absent;
        self.units
            .iter()
            .filter(|(key, _)| !self.dormant(key, clock))
            .flat_map(|(key, unit)| {
                let issue = if self.waiting(key, unit, now) {
                    unit.wildcard.is_none().then(|| {
                        (self.configured_at + FIRST_PROBE_WAIT).saturating_duration_since(now)
                    })
                } else {
                    Some(unit.plan.until_issue(now, clock))
                };
                let check = unit
                    .plan
                    .ari_check(clock)
                    .filter(|_| checks)
                    .map(|(at, _)| at.saturating_duration_since(now));
                [issue, check]
            })
            .flatten()
            .min()
    }

    /// The certificate each managed name is served: the valid covering one
    /// that lasts longest. `*.x` entries only for `*.x` sites.
    pub(crate) fn certs(&self, clock: SystemTime) -> Certs {
        let mut certs = Certs::default();
        for name in &self.managed {
            let own = self.units.get(name);
            let wildcard = self.units.get(&wildcard_key(&self.base_of(name)));
            let best = own
                .into_iter()
                .chain(wildcard)
                .filter_map(|unit| unit.plan.cert.as_ref())
                .filter(|stored| {
                    clock < stored.info.not_after && units::covers(&stored.info.dns_names, name)
                })
                .max_by_key(|stored| stored.info.not_after);
            if let Some(stored) = best {
                certs.insert(name, Arc::clone(&stored.certified));
            }
        }
        certs
    }

    /// The storage key of the unit `caph renew <name>` renews.
    pub(crate) fn key_for(&self, name: &str, clock: SystemTime) -> Option<String> {
        if self.dns.is_none() {
            return self.units.contains_key(name).then(|| name.to_owned());
        }
        let planned = Units {
            wildcards: self
                .units
                .values()
                .filter_map(|u| Some((u.wildcard.clone()?, u.identifiers.clone())))
                .collect(),
            exacts: self
                .units
                .iter()
                .filter(|(_, u)| u.wildcard.is_none())
                .map(|(k, _)| k.clone())
                .collect(),
        };
        planned.key_for(name, self.dormant(name, clock), &self.managed)
    }

    pub(crate) fn status(&self, now: Instant, clock: SystemTime) -> Vec<CertStatus> {
        self.units
            .iter()
            .map(|(key, unit)| {
                let plan = &unit.plan;
                let base = unit.wildcard.clone().unwrap_or_else(|| self.base_of(key));
                CertStatus {
                    name: key.clone(),
                    names: unit.identifiers.clone(),
                    expires: plan.cert.as_ref().map(|c| c.info.not_after),
                    renew_at: plan.renew_at(),
                    window: plan.window().map(|(window, _): (Window, _)| window),
                    explanation: plan
                        .window()
                        .and_then(|(_, explanation)| explanation.map(str::to_owned)),
                    method: self.method(key).name(),
                    dormant: self.dormant(key, clock),
                    dns: self.dns.as_ref().map(|_| self.readiness(&base).clone()),
                    failures: plan.failures(),
                    last_error: plan.last_error().cloned(),
                    retry_at: plan.retry_at(now, clock),
                }
            })
            .collect()
    }

    /// The bases DNS-01 is wanted for: every wildcard unit's, and every
    /// exact name that is its own base (it may validate at its own record).
    pub(crate) fn bases(&self) -> BTreeSet<String> {
        if self.dns.is_none() {
            return BTreeSet::new();
        }
        self.units
            .iter()
            .filter_map(|(key, unit)| match &unit.wildcard {
                Some(base) => Some(base.clone()),
                None => (self.base_of(key) == *key).then(|| key.clone()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::tests::stored_for;

    fn dns() -> DnsSettings {
        DnsSettings {
            zone: "acme.test".into(),
            ns: "acme-ns.test".into(),
            wildcard: Vec::new(),
            resolver: None,
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn state(dns: Option<DnsSettings>, list: &[&str]) -> State {
        let mut state = State {
            dns,
            ..State::default()
        };
        state.set_names(names(list), |_| None);
        state
    }

    #[test]
    fn without_acme_dns_every_name_is_its_own_http01_unit() {
        let state = state(None, &["a.example.com", "example.com"]);
        assert_eq!(
            state.units.keys().collect::<Vec<_>>(),
            ["a.example.com", "example.com"]
        );
        assert_eq!(state.method("a.example.com"), Method::Http01);
        let (now, clock) = (Instant::now(), SystemTime::now());
        assert!(matches!(state.next_job(now, clock), Some(Job::Issue(k)) if k == "a.example.com"));
    }

    #[test]
    fn a_wildcard_waits_for_its_base_and_exact_names_wait_for_the_first_probe() {
        let mut state = state(Some(dns()), &["example.com", "www.example.com"]);
        let (now, clock) = (Instant::now(), SystemTime::now());
        assert!(state.units.contains_key("*.example.com"));
        assert_eq!(
            state.bases(),
            crate::units::bases(&names(&["example.com", "www.example.com"]), &[]),
            "`caph check` asks for the bases the manager probes"
        );
        // Unknown readiness: nothing is ordered yet, and the loop wakes when
        // the first-probe wait ends.
        assert!(state.next_job(now, clock).is_none());
        assert!(state.until_next_event(now, clock).unwrap() <= FIRST_PROBE_WAIT);
        // Ready: the wildcard is due and the exact units rest on it.
        state
            .readiness
            .insert("example.com".into(), Readiness::Ready);
        assert!(matches!(state.next_job(now, clock), Some(Job::Issue(k)) if k == "*.example.com"));
        assert!(state.dormant("www.example.com", clock));
        assert_eq!(state.method("*.example.com"), Method::Dns01);
        // Not ready (the record is missing): exact names go their own way over
        // HTTP-01 after the wait; the wildcard is not ordered.
        state
            .readiness
            .insert("example.com".into(), Readiness::NotReady("no CNAME".into()));
        let later = now + FIRST_PROBE_WAIT;
        assert!(matches!(state.next_job(later, clock), Some(Job::Issue(k)) if k == "example.com"));
        assert_eq!(state.method("www.example.com"), Method::Http01);
    }

    #[test]
    fn each_name_gets_the_longest_lasting_covering_certificate() {
        let mut state = state(
            Some(dns()),
            &["example.com", "www.example.com", "*.example.com"],
        );
        state
            .readiness
            .insert("example.com".into(), Readiness::Ready);
        let wildcard = stored_for(&["example.com", "*.example.com"], 60 * 86_400);
        let exact = stored_for(&["www.example.com"], 30 * 86_400);
        state.units.get_mut("*.example.com").unwrap().plan = Plan::holding(Some(wildcard));
        state.units.get_mut("www.example.com").unwrap().plan = Plan::holding(Some(exact));
        let certs = state.certs(SystemTime::now());
        let served: BTreeMap<_, _> = certs
            .entries()
            .map(|(n, c)| (n, c.cert[0].clone()))
            .collect();
        let wildcard_der = &state.units["*.example.com"]
            .plan
            .cert
            .as_ref()
            .unwrap()
            .certified
            .cert[0];
        assert_eq!(
            &served["www.example.com"], wildcard_der,
            "the wildcard lasts longer"
        );
        assert_eq!(&served["example.com"], wildcard_der);
        assert_eq!(
            &served["*.example.com"], wildcard_der,
            "a *.x site gets its entry"
        );
        assert_eq!(
            state
                .key_for("www.example.com", SystemTime::now())
                .as_deref(),
            Some("*.example.com")
        );
    }

    #[test]
    fn a_stored_wildcard_missing_a_new_identifier_is_replaced() {
        let mut state = State {
            dns: Some(dns()),
            ..State::default()
        };
        // Stored for [*.example.com] alone; example.com became a site since.
        state.set_names(names(&["example.com", "www.example.com"]), |key| {
            (key == "*.example.com").then(|| stored_for(&["*.example.com"], 60 * 86_400))
        });
        state
            .readiness
            .insert("example.com".into(), Readiness::Ready);
        let (now, clock) = (Instant::now(), SystemTime::now());
        assert!(matches!(state.next_job(now, clock), Some(Job::Issue(k)) if k == "*.example.com"));
    }
}
