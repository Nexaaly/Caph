//! Best-effort allocator reclaim after connection load falls. A burst must
//! reach 128 connections and fall to at most one eighth for 30 seconds;
//! trims are at least a minute apart. The supervised task holds no request
//! locks and runs the libc call on a blocking thread. Live buffers, pooled
//! connections, certificates and cached responses remain allocated.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use caph_obs::tasks::Heartbeat;
use caph_proxy::admission::Admission;

const POLL_EVERY: Duration = Duration::from_secs(5);
const QUIET_FOR: Duration = Duration::from_secs(30);
const BETWEEN_TRIMS: Duration = Duration::from_secs(60);
const BURST_CONNECTIONS: usize = 128;

#[derive(Default)]
struct Reclaim {
    peak: usize,
    quiet_since: Option<Instant>,
    last_trim: Option<Instant>,
}

impl Reclaim {
    /// Claims one trim after a sustained drop, then forgets the old peak so
    /// a steady low load never causes repeated arena walks.
    fn due(&mut self, open: usize, now: Instant) -> bool {
        self.peak = self.peak.max(open);
        if self.peak < BURST_CONNECTIONS || open > self.peak / 8 {
            self.quiet_since = None;
            return false;
        }
        let quiet_since = *self.quiet_since.get_or_insert(now);
        if now.duration_since(quiet_since) < QUIET_FOR
            || self
                .last_trim
                .is_some_and(|last| now.duration_since(last) < BETWEEN_TRIMS)
        {
            return false;
        }
        self.last_trim = Some(now);
        self.quiet_since = None;
        self.peak = open;
        true
    }
}

pub async fn run(admission: Arc<Admission>, beat: Heartbeat) {
    let mut reclaim = Reclaim::default();
    loop {
        beat.beat();
        if reclaim.due(admission.open(), Instant::now()) {
            match tokio::task::spawn_blocking(caph_sys::trim_allocator).await {
                Ok(released) => caph_obs::debug!("allocator reclaim: released pages={released}"),
                Err(e) if e.is_cancelled() => return,
                Err(e) => panic!("allocator reclaim task panicked: {e}"),
            }
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steady_load_and_small_bursts_never_trim() {
        let mut reclaim = Reclaim::default();
        let start = Instant::now();
        for seconds in 0..300 {
            assert!(!reclaim.due(127, start + Duration::from_secs(seconds)));
        }
        for seconds in 300..600 {
            assert!(!reclaim.due(512, start + Duration::from_secs(seconds)));
        }
    }

    #[test]
    fn trims_once_after_sustained_drop_including_remaining_connections() {
        let mut reclaim = Reclaim::default();
        let start = Instant::now();
        let mut due = |open, seconds| reclaim.due(open, start + Duration::from_secs(seconds));
        assert!(!due(1200, 0));
        assert!(!due(150, 5));
        assert!(!due(150, 34));
        assert!(due(150, 35));
        assert!(!due(150, 95));
        assert!(!due(0, 100));
        assert!(due(0, 130));
        assert!(!due(0, 190));
    }

    #[test]
    fn renewed_load_resets_quiet_period_and_trims_are_throttled() {
        let mut reclaim = Reclaim::default();
        let start = Instant::now();
        let mut due = |open, seconds| reclaim.due(open, start + Duration::from_secs(seconds));
        assert!(!due(512, 0));
        assert!(!due(0, 5));
        assert!(!due(128, 34));
        assert!(!due(0, 35));
        assert!(!due(0, 64));
        assert!(due(0, 65));
        assert!(!due(512, 66));
        assert!(!due(0, 67));
        assert!(!due(0, 97));
        assert!(!due(0, 124));
        assert!(due(0, 125));
    }
}
