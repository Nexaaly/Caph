//! Passive health of one upstream: a circuit breaker fed by real traffic.
//!
//! Two kinds of failure open it, each counted in a row:
//! - [`CONNECT_FAILURES`] failed connects (refused, timed out, TLS failed);
//! - [`GATEWAY_FAILURES`] gateway failures once connected: the upstream
//!   answered 502, 503 or 504, did not answer within `response_header`, or
//!   closed or broke the protocol before a response head.
//!
//! Open means balancers skip the upstream for a window (10 s, doubling per
//! ejection in a row, at most 60 s). When the window ends the breaker is half
//! open: the next request that picks it is the probe, and one more failure
//! reopens it at once for twice as long, while a success closes it (a
//! connect for connect failures, a response that is not a gateway failure for
//! either). Failures of requests that were already in flight while it was
//! open do not extend the window.
//!
//! Skipping an open upstream only narrows the choice: if every candidate is
//! down, balancers still try them, since a request that fails fast is no
//! better than one that might succeed. Everything is atomics; a healthy
//! upstream costs every response two loads and no store.

use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Consecutive connect failures that open the breaker.
pub const CONNECT_FAILURES: u32 = 3;
/// Consecutive gateway failures that open the breaker (Envoy's outlier
/// detection default for consecutive gateway failures).
pub const GATEWAY_FAILURES: u32 = 5;
/// First ejection window; doubles per ejection in a row.
const FIRST_DOWN: Duration = Duration::from_secs(10);
const MAX_DOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
pub struct Health {
    connect_failures: AtomicU32,
    gateway_failures: AtomicU32,
    /// Ejections without a success in between; doubles the window.
    ejections: AtomicU32,
    /// Milliseconds since [`epoch`] until which the upstream is skipped.
    down_until: AtomicU64,
}

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn now_ms() -> u64 {
    epoch().elapsed().as_millis() as u64
}

impl Health {
    /// Whether balancers should skip it for now.
    pub fn is_down(&self) -> bool {
        self.down_until.load(Ordering::Relaxed) > now_ms()
    }

    /// Time left in the current ejection window.
    pub fn down_for(&self) -> Duration {
        Duration::from_millis(
            self.down_until
                .load(Ordering::Relaxed)
                .saturating_sub(now_ms()),
        )
    }

    pub fn connect_failures(&self) -> u32 {
        self.connect_failures.load(Ordering::Relaxed)
    }

    pub fn gateway_failures(&self) -> u32 {
        self.gateway_failures.load(Ordering::Relaxed)
    }

    /// Records a failed connect. Returns the ejection window when this
    /// failure opens the breaker.
    pub fn connect_failed(&self) -> Option<Duration> {
        let failures = self.connect_failures.fetch_add(1, Ordering::Relaxed) + 1;
        (failures >= CONNECT_FAILURES)
            .then(|| self.eject())
            .flatten()
    }

    /// Records a gateway failure. Returns the ejection window when this
    /// failure opens the breaker.
    pub fn gateway_failed(&self) -> Option<Duration> {
        let failures = self.gateway_failures.fetch_add(1, Ordering::Relaxed) + 1;
        (failures >= GATEWAY_FAILURES)
            .then(|| self.eject())
            .flatten()
    }

    /// Records a successful connect. Returns whether that closed a breaker
    /// that connect failures had opened; one opened by gateway failures
    /// waits for a good response.
    pub fn connected(&self) -> bool {
        if self.connect_failures.load(Ordering::Relaxed) == 0 {
            return false;
        }
        self.connect_failures.store(0, Ordering::Relaxed);
        self.gateway_failures.load(Ordering::Relaxed) < GATEWAY_FAILURES && self.close()
    }

    /// Records a response that was not a gateway failure: the upstream
    /// serves. Returns whether that closed an open breaker. The hot path:
    /// two loads when nothing failed.
    pub fn responded(&self) -> bool {
        if self.gateway_failures.load(Ordering::Relaxed) == 0
            && self.connect_failures.load(Ordering::Relaxed) == 0
        {
            return false;
        }
        self.gateway_failures.store(0, Ordering::Relaxed);
        self.connect_failures.store(0, Ordering::Relaxed);
        self.close()
    }

    /// Opens the breaker unless it already is, so failures of requests in
    /// flight when it opened do not stack up windows.
    fn eject(&self) -> Option<Duration> {
        if self.is_down() {
            return None;
        }
        let doublings = self.ejections.fetch_add(1, Ordering::Relaxed).min(8);
        let window = FIRST_DOWN.saturating_mul(1 << doublings).min(MAX_DOWN);
        self.down_until
            .store(now_ms() + window.as_millis() as u64, Ordering::Relaxed);
        Some(window)
    }

    /// Returns whether it had been ejected.
    fn close(&self) -> bool {
        self.down_until.store(0, Ordering::Relaxed);
        self.ejections.swap(0, Ordering::Relaxed) > 0
    }

    /// Ends the current window, as time passing would.
    #[cfg(test)]
    fn expire(&self) {
        self.down_until.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_failed_connects_open_it_and_a_connect_closes_it() {
        let health = Health::default();
        assert_eq!(
            (health.connect_failed(), health.connect_failed()),
            (None, None)
        );
        assert!(!health.is_down(), "two failures are tolerated");
        assert_eq!(health.connect_failed(), Some(FIRST_DOWN));
        assert!(health.is_down());
        assert_eq!(health.connect_failed(), None, "in flight: no second window");

        health.expire();
        assert_eq!(
            health.connect_failed(),
            Some(2 * FIRST_DOWN),
            "the half-open probe failed: reopened at once, twice as long"
        );
        for _ in 0..10 {
            health.expire();
            health.connect_failed();
        }
        health.expire();
        assert_eq!(health.connect_failed(), Some(MAX_DOWN), "capped");
        assert!(health.connected(), "it was ejected");
        assert!(!health.is_down() && health.connect_failures() == 0);
        assert!(!health.connected());
        health.expire();
        assert_eq!(health.connect_failed(), None, "a fresh run of failures");
    }

    #[test]
    fn five_gateway_failures_open_it_and_only_a_response_closes_it() {
        let health = Health::default();
        for _ in 0..4 {
            assert_eq!(health.gateway_failed(), None);
        }
        assert!(!health.responded(), "four failures tolerated, then reset");
        assert_eq!(health.gateway_failures(), 0);
        for _ in 0..4 {
            health.gateway_failed();
        }
        assert_eq!(health.gateway_failed(), Some(FIRST_DOWN));
        assert!(health.is_down());

        // The window ends; the probe connects, which is not yet a good answer.
        health.expire();
        health.connect_failed();
        assert!(!health.connected(), "a connect does not close it");
        assert_eq!(health.gateway_failed(), Some(2 * FIRST_DOWN));
        health.expire();
        assert!(health.responded(), "a good response closes it");
        assert!(!health.is_down());
        assert_eq!(
            (health.gateway_failures(), health.connect_failures()),
            (0, 0)
        );
    }
}
