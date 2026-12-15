//! When to act on one managed name: its [`Plan`] holds the certificate being
//! served, when to renew it, when to ask the CA about it again, and the
//! backoff after failures. Pure policy on explicit times; the manager does the
//! talking to the CA and feeds the results in.
//!
//! Renewal time is a uniformly random point inside the CA's suggested window
//! (RFC 9773 section 4.2) once one is known, kept while that window stays the
//! same. Without one it is two thirds of the way through the certificate's
//! lifetime (day 60 of 90, day 4 of a 6-day certificate). A window that runs
//! past expiry is ignored rather than trusted to keep the certificate valid.

use std::time::{Duration, Instant, SystemTime};

use caph_codec::time::rfc3339_millis;

use crate::{
    ari::{self, AriError, RenewalInfo, Window},
    protocol::{AcmeError, MAX_RETRY_AFTER},
    storage::Stored,
};

/// Without renewal information, renew once this fraction of the lifetime has
/// passed.
pub(crate) const RENEW_AT: f64 = 2.0 / 3.0;
/// Waits after failed issuance attempts; the last repeats.
const BACKOFF: &[Duration] = &[
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(3 * 60 * 60),
    Duration::from_secs(6 * 60 * 60),
];
/// Waits after temporary renewal-information failures (RFC 9773 section
/// 4.3.3: exponential and capped); beyond the last it counts as long-term.
const ARI_BACKOFF: &[Duration] = &[
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
];

fn deadline_after(now: Instant, wait: Duration) -> Instant {
    now.checked_add(wait)
        .unwrap_or_else(|| now + BACKOFF[BACKOFF.len() - 1])
}

#[derive(Default)]
pub(crate) struct Plan {
    pub(crate) cert: Option<Stored>,
    failures: usize,
    /// No issuance before this instant (backoff or another process issuing).
    not_before: Option<Instant>,
    /// The CA's window for `cert` and the time chosen in it, once fetched.
    ari: Option<Schedule>,
    /// When to fetch renewal information for `cert` next.
    ari_check: Option<Instant>,
    ari_failures: usize,
    /// The operator asked for a renewal now (`caph renew`).
    forced: bool,
    /// The last failed issuance since the last success: when and why.
    last_error: Option<(SystemTime, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Schedule {
    window: Window,
    renew_at: SystemTime,
    explanation: Option<String>,
}

impl Plan {
    /// A fresh plan; a certificate's renewal information is fetched at once.
    pub(crate) fn holding(cert: Option<Stored>) -> Plan {
        Plan {
            ari_check: cert.as_ref().map(|_| Instant::now()),
            cert,
            ..Plan::default()
        }
    }

    /// When `cert` should be renewed; `None` without a certificate.
    pub(crate) fn renew_at(&self) -> Option<SystemTime> {
        let cert = self.cert.as_ref()?;
        Some(match &self.ari {
            Some(schedule) => schedule.renew_at,
            None => cert.info.lifetime_point(RENEW_AT),
        })
    }

    fn renewal_due(&self, clock: SystemTime) -> bool {
        self.forced || self.renew_at().is_none_or(|at| clock >= at)
    }

    /// Renews on the next pass, without waiting out an earlier backoff; a
    /// failure still backs off as usual.
    pub(crate) fn force(&mut self) {
        self.forced = true;
        self.not_before = None;
    }

    /// Whether to issue now: renewal is due and no backoff holds it back.
    pub(crate) fn issue_due(&self, now: Instant, clock: SystemTime) -> bool {
        self.renewal_due(clock) && self.not_before.is_none_or(|t| t <= now)
    }

    /// Time until issuing becomes due.
    pub(crate) fn until_issue(&self, now: Instant, clock: SystemTime) -> Duration {
        let backoff = self.not_before.map_or(Duration::ZERO, |t| t - now.min(t));
        let renewal = if self.forced {
            Duration::ZERO
        } else {
            self.renew_at().map_or(Duration::ZERO, |at| {
                at.duration_since(clock).unwrap_or_default()
            })
        };
        backoff.max(renewal)
    }

    /// The next renewal-information check and the certificate id to ask
    /// about. Never for an expired certificate (RFC 9773 section 4.3).
    pub(crate) fn ari_check(&self, clock: SystemTime) -> Option<(Instant, String)> {
        let cert = self.cert.as_ref().filter(|c| clock < c.info.not_after)?;
        Some((self.ari_check?, ari::cert_id(&cert.info)?))
    }

    /// Failed issuance attempts in a row.
    pub(crate) fn failures(&self) -> usize {
        self.failures
    }

    pub(crate) fn last_error(&self) -> Option<&(SystemTime, String)> {
        self.last_error.as_ref()
    }

    /// When a failed name is tried again; `None` when no backoff holds it.
    pub(crate) fn retry_at(&self, now: Instant, clock: SystemTime) -> Option<SystemTime> {
        let at = self.not_before.filter(|_| self.failures > 0)?;
        Some(clock + (at - now.min(at)))
    }

    /// The CA's window and its explanation, once known.
    pub(crate) fn window(&self) -> Option<(Window, Option<&str>)> {
        let schedule = self.ari.as_ref()?;
        Some((schedule.window, schedule.explanation.as_deref()))
    }

    /// Takes a fresh answer for `cert`: keeps the chosen time while the window
    /// is unchanged, otherwise chooses anew. Returns whether it changed.
    pub(crate) fn apply(&mut self, info: RenewalInfo, name: &str) -> bool {
        self.ari_failures = 0;
        self.ari_check = Some(deadline_after(
            Instant::now(),
            info.recheck.min(MAX_RETRY_AFTER),
        ));
        let Some(cert) = &self.cert else {
            return false;
        };
        if info.window.end > cert.info.not_after {
            caph_obs::warn!(
                "acme: ignoring the renewal window for {name}: it ends after the certificate expires"
            );
            return self.ari.take().is_some();
        }
        if let Some(schedule) = &mut self.ari
            && schedule.window == info.window
        {
            schedule.explanation = info.explanation;
            return false;
        }
        let renew_at = ari::choose(&info.window, ari::random_fraction());
        let explanation = info
            .explanation
            .as_deref()
            .map(|url| format!(" (explanation: {url})"))
            .unwrap_or_default();
        caph_obs::info!(
            "acme: the CA suggests renewing {name} between {} and {}; renewing {}{explanation}",
            rfc3339_millis(info.window.start),
            rfc3339_millis(info.window.end),
            if renew_at <= SystemTime::now() {
                "now".to_owned()
            } else {
                format!("at {}", rfc3339_millis(renew_at))
            }
        );
        self.ari = Some(Schedule {
            window: info.window,
            renew_at,
            explanation: info.explanation,
        });
        true
    }

    /// Schedules the next check after a failed fetch.
    pub(crate) fn ari_failed(&mut self, error: &AriError, name: &str) {
        let wait = match error {
            AriError::Temporary(_) => {
                self.ari_failures += 1;
                ARI_BACKOFF
                    .get(self.ari_failures - 1)
                    .copied()
                    .unwrap_or(ari::LONG_TERM_RETRY)
            }
            AriError::LongTerm(_) => ari::LONG_TERM_RETRY,
        };
        self.ari_check = Some(deadline_after(Instant::now(), wait));
        caph_obs::warn!(
            "acme: renewal information for {name} unavailable, asking again in {}s: {error}",
            wait.as_secs()
        );
    }

    /// Serves `stored` from now on.
    pub(crate) fn issued(&mut self, stored: Stored) {
        let replaced = self
            .cert
            .as_ref()
            .is_none_or(|c| c.info.serial != stored.info.serial);
        self.cert = Some(stored);
        self.failures = 0;
        self.last_error = None;
        self.forced = false;
        if replaced {
            // RFC 9773 section 4.3: the old answers are moot; ask about the
            // new certificate right after issuance.
            self.ari = None;
            self.ari_check = Some(Instant::now());
            self.ari_failures = 0;
        }
        // A floor even after success: a certificate already past its renewal
        // point (clock skew) must not spin against the CA.
        self.not_before = Some(Instant::now() + BACKOFF[0]);
    }

    /// Another process holds the issuing lock; look again shortly.
    pub(crate) fn busy(&mut self) {
        self.not_before = Some(Instant::now() + BACKOFF[0]);
    }

    /// Backs off after a failed attempt, never sooner than a rate limit's
    /// `Retry-After` (clamped so huge CA values cannot overflow `Instant`).
    pub(crate) fn issue_failed(&mut self, error: &AcmeError, name: &str) {
        let retry = error.retry_after().unwrap_or_default().min(MAX_RETRY_AFTER);
        let backoff = BACKOFF[self.failures.min(BACKOFF.len() - 1)].max(retry);
        self.failures += 1;
        self.not_before = Some(deadline_after(Instant::now(), backoff));
        self.last_error = Some((SystemTime::now(), error.to_string()));
        caph_obs::error!(
            "acme: certificate for {name} failed (attempt {}), retrying in {}s: {error}",
            self.failures,
            backoff.as_secs()
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A stored certificate valid for `seconds` (plus the hour `selfsigned`
    /// backdates), with an AKI so it has a renewal-information id.
    pub(crate) fn stored(seconds: u64) -> Stored {
        stored_for(&["a.test"], seconds)
    }

    /// A stored self-signed certificate for `names`, valid `seconds`.
    pub(crate) fn stored_for(names: &[&str], seconds: u64) -> Stored {
        let issued =
            caph_tls::selfsigned::generate(names, Duration::from_secs(seconds), &[]).unwrap();
        let mut info = caph_tls::x509::parse(&issued.cert_der).unwrap();
        info.authority_key_id = Some(vec![0x69, 0x88]);
        let certified = caph_tls::store::certified_key(
            vec![issued.cert_der.clone().into()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(issued.key_pkcs8.clone().into()),
        )
        .unwrap();
        Stored { certified, info }
    }

    fn answer(start: SystemTime, end: SystemTime) -> RenewalInfo {
        RenewalInfo {
            window: Window { start, end },
            explanation: None,
            recheck: Duration::from_secs(21_600),
        }
    }

    #[test]
    fn renewal_is_due_two_thirds_through_the_lifetime() {
        let plan = Plan::holding(Some(stored(9000)));
        let info = plan.cert.as_ref().unwrap().info.clone();
        // Validity is 12,600 s (9000 plus one hour backdated): due at 8,400 s.
        assert!(!plan.renewal_due(info.not_before + Duration::from_secs(8399)));
        assert!(plan.renewal_due(info.not_before + Duration::from_secs(8400)));
        assert!(
            Plan::default().renewal_due(SystemTime::now()),
            "missing is due"
        );
    }

    #[test]
    fn the_cas_window_decides_when_to_renew() {
        let mut plan = Plan::holding(Some(stored(90 * 86_400)));
        let info = plan.cert.as_ref().unwrap().info.clone();
        let (start, end) = (
            info.not_before + Duration::from_secs(40 * 86_400),
            info.not_before + Duration::from_secs(41 * 86_400),
        );
        assert!(plan.apply(answer(start, end), "a.test"));
        let chosen = plan.renew_at().unwrap();
        assert!(start <= chosen && chosen < end, "inside the window");
        assert!(!plan.renewal_due(start - Duration::from_secs(1)));
        assert!(plan.renewal_due(end));
        assert!(
            plan.ari_check.unwrap() > Instant::now() + Duration::from_secs(21_000),
            "next check follows Retry-After"
        );

        assert!(
            !plan.apply(answer(start, end), "a.test"),
            "an unchanged window keeps its time"
        );
        assert_eq!(plan.renew_at(), Some(chosen));

        // An incident: the CA moves the window into the past.
        let now = SystemTime::now();
        assert!(plan.apply(
            answer(
                now - Duration::from_secs(7200),
                now - Duration::from_secs(3600)
            ),
            "a.test"
        ));
        assert!(plan.renewal_due(now), "renew at once");

        // A window running past expiry is ignored for the fallback.
        assert!(plan.apply(
            answer(start, info.not_after + Duration::from_secs(1)),
            "a.test"
        ));
        assert_eq!(plan.renew_at(), Some(info.lifetime_point(RENEW_AT)));
    }

    #[test]
    fn renewal_information_failures_back_off() {
        let mut plan = Plan::holding(Some(stored(90 * 86_400)));
        let temporary = AriError::Temporary("timed out".into());
        for expected in [60, 300, 900, 3600, 21_600, 21_600] {
            let before = Instant::now();
            plan.ari_failed(&temporary, "a.test");
            let wait = plan.ari_check.unwrap() - before;
            assert!(
                wait >= Duration::from_secs(expected) && wait < Duration::from_secs(expected + 5),
                "{wait:?} for {expected}"
            );
        }
        plan.apply(
            answer(
                SystemTime::now(),
                SystemTime::now() + Duration::from_secs(60),
            ),
            "a.test",
        );
        assert_eq!(plan.ari_failures, 0, "success resets the backoff");
        let before = Instant::now();
        plan.ari_failed(&AriError::LongTerm("HTTP 404".into()), "a.test");
        assert!(plan.ari_check.unwrap() - before >= ari::LONG_TERM_RETRY);
    }

    #[test]
    fn checks_only_unexpired_certificates_with_an_id() {
        let plan = Plan::holding(Some(stored(90 * 86_400)));
        let (at, id) = plan.ari_check(SystemTime::now()).expect("checked at once");
        assert!(at <= Instant::now());
        assert_eq!(id, ari::cert_id(&plan.cert.as_ref().unwrap().info).unwrap());
        let expiry = plan.cert.as_ref().unwrap().info.not_after;
        assert!(plan.ari_check(expiry).is_none(), "never after expiry");
        let mut no_aki = stored(90 * 86_400);
        no_aki.info.authority_key_id = None;
        assert!(
            Plan::holding(Some(no_aki))
                .ari_check(SystemTime::now())
                .is_none()
        );
        assert!(Plan::holding(None).ari_check(SystemTime::now()).is_none());
    }

    #[test]
    fn a_new_certificate_starts_a_new_schedule() {
        let mut plan = Plan::holding(Some(stored(90 * 86_400)));
        let now = SystemTime::now();
        plan.apply(answer(now, now + Duration::from_secs(3600)), "a.test");
        plan.ari_check = None;
        plan.issued(stored(90 * 86_400));
        assert!(plan.window().is_none(), "the old window is dropped");
        assert!(
            plan.ari_check(SystemTime::now())
                .is_some_and(|(at, _)| at <= Instant::now())
        );
        assert!(
            !plan.issue_due(Instant::now(), SystemTime::now()),
            "a floor holds even a due renewal back"
        );
        plan.force();
        assert!(
            plan.issue_due(Instant::now(), SystemTime::now()),
            "the operator overrides window and floor"
        );
        plan.issued(stored(90 * 86_400));
        plan.not_before = None;
        assert!(!plan.issue_due(Instant::now(), SystemTime::now()), "once");
    }

    #[test]
    fn failures_keep_their_error_and_next_attempt_until_a_success() {
        let mut plan = Plan::holding(None);
        let (now, clock) = (Instant::now(), SystemTime::now());
        assert_eq!((plan.failures(), plan.retry_at(now, clock)), (0, None));
        plan.issue_failed(&AcmeError::Other("connection refused".into()), "a.test");
        plan.issue_failed(&AcmeError::Other("dns: no such host".into()), "a.test");
        assert_eq!(plan.failures(), 2);
        let (at, message) = plan.last_error().unwrap();
        assert_eq!(message, "dns: no such host", "the latest one");
        assert!(*at <= SystemTime::now());
        let retry = plan.retry_at(Instant::now(), SystemTime::now()).unwrap();
        let wait = retry.duration_since(SystemTime::now()).unwrap();
        assert!(
            wait > Duration::from_secs(290) && wait <= BACKOFF[1],
            "{wait:?}"
        );

        plan.issued(stored(90 * 86_400));
        assert_eq!(plan.failures(), 0);
        assert!(plan.last_error().is_none());
        assert_eq!(
            plan.retry_at(Instant::now(), SystemTime::now()),
            None,
            "the floor after success is no retry"
        );
    }

    #[test]
    fn forced_renewal_wait_uses_backoff_not_normal_schedule() {
        let mut plan = Plan::holding(Some(stored(90 * 86_400)));
        plan.force();
        assert_eq!(
            plan.until_issue(Instant::now(), SystemTime::now()),
            Duration::ZERO
        );
        plan.issue_failed(&AcmeError::Other("transient".into()), "a.test");
        let wait = plan.until_issue(Instant::now(), SystemTime::now());
        assert!(
            wait <= BACKOFF[0],
            "forced renewal must retry after backoff, not wait 60 days: {wait:?}"
        );
    }

    #[test]
    fn huge_retry_after_does_not_panic_and_is_clamped() {
        let mut plan = Plan::holding(None);
        let fourteen_days = Duration::from_secs(14 * 24 * 60 * 60);
        let rate_limit = AcmeError::Problem(crate::protocol::Problem {
            status: 429,
            kind: "urn:ietf:params:acme:error:rateLimited".into(),
            detail: "two-week rate limit".into(),
            retry_after: Some(fourteen_days),
        });
        plan.issue_failed(&rate_limit, "a.test");
        let wait = plan.until_issue(Instant::now(), SystemTime::now());
        assert!(
            wait <= fourteen_days && wait >= fourteen_days - Duration::from_secs(5),
            "valid >7d CA rate limit must be honored: {wait:?}"
        );

        let err = AcmeError::Problem(crate::protocol::Problem {
            status: 429,
            kind: "urn:ietf:params:acme:error:rateLimited".into(),
            detail: "too many requests".into(),
            retry_after: Some(Duration::MAX),
        });
        plan.issue_failed(&err, "a.test");
        let wait = plan.until_issue(Instant::now(), SystemTime::now());
        assert!(wait <= MAX_RETRY_AFTER, "clamped backoff: {wait:?}");
        assert!(wait >= MAX_RETRY_AFTER - Duration::from_secs(5));
    }
}
