//! Token buckets for what a peer may spend: HTTP/2 junk frames and resets,
//! HTTP/3 cancelled requests. A peer staying under `rate` never notices; one
//! spending faster runs dry and the connection is closed.

use std::time::Instant;

/// A token bucket: `take` fails once the peer spends faster than `rate`.
#[derive(Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Option<Instant>,
}

impl Bucket {
    pub(crate) fn new(cap: f64, rate: f64) -> Bucket {
        Bucket {
            tokens: cap,
            cap,
            rate,
            last: None,
        }
    }

    pub(crate) fn take(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.rate).min(self.cap);
        }
        self.last = Some(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_burst_is_allowed_then_the_rate_holds() {
        let mut bucket = Bucket::new(3.0, 10.0);
        let start = Instant::now();
        assert!((0..3).all(|_| bucket.take(start)));
        assert!(!bucket.take(start), "burst spent");
        assert!(
            bucket.take(start + Duration::from_millis(100)),
            "one token per 100 ms"
        );
        assert!(!bucket.take(start + Duration::from_millis(100)));
    }
}
