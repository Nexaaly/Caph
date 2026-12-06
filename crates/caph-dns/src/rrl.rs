//! Bounded per-prefix DNS response rate limiting. A full bucket drops the
//! query; clients retry on their own schedule. A full table is swept of
//! idle prefixes (amortized O(1) per query).

use std::{collections::HashMap, net::IpAddr, time::Duration};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Prefix {
    V4([u8; 3]),
    V6([u8; 7]),
}

impl From<IpAddr> for Prefix {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v) => {
                let x = v.octets();
                Self::V4([x[0], x[1], x[2]])
            }
            IpAddr::V6(v) => {
                let x = v.octets();
                if let Some(v4) = v.to_ipv4_mapped() {
                    return Self::from(IpAddr::V4(v4));
                }
                Self::V6([x[0], x[1], x[2], x[3], x[4], x[5], x[6]])
            }
        }
    }
}

struct Bucket {
    tokens: f64,
    at: Duration,
}

pub struct Limiter {
    rate: f64,
    burst: f64,
    max_entries: usize,
    entries: HashMap<Prefix, Bucket>,
}

impl Limiter {
    pub fn new(rate_per_second: u32, burst: u32, max_entries: usize) -> Self {
        Self {
            rate: rate_per_second as f64,
            burst: burst as f64,
            max_entries,
            entries: HashMap::new(),
        }
    }

    /// `now` is injected by callers, allowing exact clock tests.
    pub fn allow(&mut self, ip: IpAddr, now: Duration) -> bool {
        if self.max_entries == 0 || self.burst == 0.0 {
            return false;
        }
        let key = Prefix::from(ip);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            // Sweep once per filling, not once per insert: a flood of new
            // (spoofed) prefixes then costs O(1) amortized per query instead
            // of a full scan each. Buckets back to full have no state worth
            // keeping; if every one is active, start over (bounded memory
            // beats exactness).
            let (rate, burst) = (self.rate, self.burst);
            self.entries
                .retain(|_, b| b.tokens + now.saturating_sub(b.at).as_secs_f64() * rate < burst);
            if self.entries.len() >= self.max_entries {
                self.entries.clear();
            }
        }
        let b = self.entries.entry(key).or_insert(Bucket {
            tokens: self.burst,
            at: now,
        });
        b.tokens = (b.tokens + now.saturating_sub(b.at).as_secs_f64() * self.rate).min(self.burst);
        b.at = now;
        if b.tokens < 1.0 {
            false
        } else {
            b.tokens -= 1.0;
            true
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv4_24_shares_tokens_and_refills() {
        let mut r = Limiter::new(1, 2, 4);
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.200".parse().unwrap();
        assert!(r.allow(a, Duration::ZERO));
        assert!(r.allow(b, Duration::ZERO));
        assert!(!r.allow(a, Duration::ZERO));
        assert!(r.allow(b, Duration::from_secs(1)));
    }
    #[test]
    fn ipv6_56_shares_tokens() {
        let mut r = Limiter::new(1, 1, 4);
        assert!(r.allow("2001:db8:abcd:1200::1".parse().unwrap(), Duration::ZERO));
        assert!(!r.allow("2001:db8:abcd:12ff::2".parse().unwrap(), Duration::ZERO));
    }
    #[test]
    fn table_stays_bounded_and_keeps_active_prefixes() {
        let mut r = Limiter::new(1, 1, 2);
        for i in 0..100 {
            let a = IpAddr::V4(std::net::Ipv4Addr::new(10, i, 0, 1));
            assert!(r.allow(a, Duration::ZERO));
            assert!(r.len() <= 2);
        }
        // An active (drained) prefix survives a sweep that idle ones do not.
        let mut r = Limiter::new(1, 2, 2);
        let busy = "192.0.2.1".parse().unwrap();
        assert!(r.allow(busy, Duration::ZERO));
        assert!(r.allow("198.51.100.1".parse().unwrap(), Duration::ZERO));
        let later = Duration::from_secs(5); // the second prefix refilled
        assert!(r.allow(busy, later) && r.allow(busy, later));
        assert!(r.allow("203.0.113.1".parse().unwrap(), later));
        assert!(
            !r.allow(busy, later),
            "the busy prefix kept its empty bucket"
        );
    }
    #[test]
    fn mapped_ipv4_uses_ipv4_bucket() {
        let mut r = Limiter::new(1, 1, 2);
        assert!(r.allow("192.0.2.1".parse().unwrap(), Duration::ZERO));
        assert!(!r.allow("::ffff:192.0.2.2".parse().unwrap(), Duration::ZERO));
    }
}
