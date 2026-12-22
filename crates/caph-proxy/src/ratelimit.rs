//! Per-visitor HTTP request rate limiting (`rateLimit`).
//!
//! Enforces configured request rates using exact integer nanosecond GCRA
//! (Generic Cell Rate Algorithm) over a fixed-capacity, 64-shard, cache-line
//! padded, 8-way set-associative table (32,768 slots, ~576 KiB per rule).
//!
//! Invariants:
//! - Bounded memory: all shard storage is allocated once at construction;
//!   checks, inserts, and evictions allocate zero bytes on the heap.
//! - Exact integer nanosecond math: no floats, no subtraction underflow, and
//!   `u128` intermediates prevent overflow near clock boundaries. Representable
//!   timestamps satisfy `now_ns + tau_ns <= u64::MAX` (and `now_ns +
//!   burst_window_ns <= u64::MAX` for a full burst window); whenever `new_tat`
//!   would exceed `u64::MAX`, checks fail closed conservatively without
//!   mutating table state rather than saturating stored `tat` downward.
//!   Rejected requests never advance a visitor's theoretical arrival time
//!   (`tat`).
//! - Spray-resistant eviction: misses fill empty slots first, then evict the
//!   minimum-`tat` slot in the 8-way set (reclaiming already-refilled entries
//!   losslessly before touching active visitors, and pinning heavy abusers
//!   with large `tat` under one-off IP spray floods).
//! - Fail-closed visitor identity: direct connections always key on the
//!   canonical socket peer IP (`admission::Client`: IPv4 `/32`, IPv6 `/64`,
//!   IPv4-mapped IPv6 canonicalized). Only peers matching `trustedProxies`
//!   consult `X-Forwarded-For`, using a zero-allocation single pass equivalent
//!   to a right-to-left trusted-proxy walk that fails closed on malformed or
//!   empty tokens.
//! - HTTP semantics: rejected requests answer `429 Too Many Requests`
//!   (RFC 6585 section 4) with `Retry-After` integer delta-seconds >= 1
//!   (RFC 9110 section 10.2.3).

use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

use caph_config::{Global, PathMatcher, RateLimitSpec};

use crate::admission::Client;

/// Independent cache-line-aligned shards so thread-per-core workers do not
/// contend or false-share cache lines. Must be a power of two.
const SHARDS: usize = 64;
/// 8-way associative sets per shard: 64 * 64 * 8 = 32,768 slots (~576 KiB).
/// Must be a power of two.
const SETS_PER_SHARD: usize = 64;
/// Associative ways per set (keys + tats + metadata sit in ~2-3 cache lines).
const WAYS: usize = 8;
/// Nanoseconds per second for RFC 9110 section 10.2.3 `Retry-After` rounding.
const NS_PER_SEC: u128 = 1_000_000_000;

const KIND_EMPTY: u8 = 0;
const KIND_V4: u8 = 1;
const KIND_V6: u8 = 2;

/// Verdict for one request against a rate limit rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// RFC 6585 section 4 (`429 Too Many Requests`) + RFC 9110 section 10.2.3
    /// (`Retry-After` integer delta-seconds, always `>= 1`).
    Deny {
        retry_after_secs: u64,
    },
}

/// Live counters for one rate limit rule, reported by `caph status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub allowed: u64,
    pub limited: u64,
    /// Visitors currently holding an unrefilled bucket (`tat > now`).
    pub active_clients: usize,
}

#[repr(align(64))]
struct PaddedShard {
    inner: Mutex<Shard<SETS_PER_SHARD>>,
}

struct Shard<const SETS: usize = SETS_PER_SHARD> {
    sets: Box<[Set; SETS]>,
    allowed: u64,
    limited: u64,
}

#[derive(Clone, Copy)]
struct Set {
    keys: [u64; WAYS],
    tats: [u64; WAYS],
    /// `KIND_EMPTY` (0), `KIND_V4` (1), or `KIND_V6` (2).
    kind: [u8; WAYS],
    /// Rotating tie-breaker across equal-`tat` slots during eviction.
    hand: u8,
}

impl Default for Set {
    fn default() -> Self {
        Set {
            keys: [0; WAYS],
            tats: [0; WAYS],
            kind: [KIND_EMPTY; WAYS],
            hand: 0,
        }
    }
}

impl<const SETS: usize> Shard<SETS> {
    fn new() -> Shard<SETS> {
        const { assert!(SETS > 0 && SETS.is_power_of_two()) };
        let sets: Box<[Set; SETS]> = vec![Set::default(); SETS]
            .into_boxed_slice()
            .try_into()
            .ok()
            .expect("vec length matches SETS");
        Shard {
            sets,
            allowed: 0,
            limited: 0,
        }
    }

    fn check(
        &mut self,
        set_idx: usize,
        kind: u8,
        key: u64,
        now_ns: u64,
        tau_ns: u64,
        burst_window_ns: u64,
    ) -> Decision {
        const { assert!(SETS > 0 && SETS.is_power_of_two()) };
        let set = &mut self.sets[set_idx & (SETS - 1)];
        let mut hit: Option<usize> = None;
        let mut empty: Option<usize> = None;
        let start = usize::from(set.hand) & (WAYS - 1);
        let mut min_idx = start;
        let mut min_tat = set.tats[start];

        for offset in 0..WAYS {
            let i = (start + offset) & (WAYS - 1);
            let slot_kind = set.kind[i];
            if slot_kind == kind && set.keys[i] == key {
                hit = Some(i);
                break;
            }
            if slot_kind == KIND_EMPTY {
                if empty.is_none() {
                    empty = Some(i);
                }
            } else if set.tats[i] < min_tat {
                min_tat = set.tats[i];
                min_idx = i;
            }
        }

        let (slot, prior_tat) = match hit {
            Some(i) => (i, set.tats[i]),
            None => (empty.unwrap_or(min_idx), 0),
        };

        // Exact integer nanosecond GCRA with `u128` intermediates so neither
        // `base + tau_ns` nor `now_ns + burst_window_ns` can overflow.
        // Representable timestamps require `new_tat <= u64::MAX` (at minimum
        // `now_ns + tau_ns <= u64::MAX`); if no headroom remains in `u64`,
        // fail closed without mutating table state rather than saturating
        // `stored_tat` downward to `u64::MAX` and spuriously re-accepting.
        let base = u128::from(prior_tat.max(now_ns));
        let new_tat = base + u128::from(tau_ns);
        let limit = u128::from(now_ns) + u128::from(burst_window_ns);
        if new_tat <= limit
            && let Ok(stored_tat) = u64::try_from(new_tat)
        {
            if hit.is_none() {
                set.kind[slot] = kind;
                set.keys[slot] = key;
                if empty.is_none() {
                    set.hand = ((slot + 1) & (WAYS - 1)) as u8;
                }
            }
            set.tats[slot] = stored_tat;
            self.allowed = self.allowed.saturating_add(1);
            Decision::Allow
        } else {
            // Rejected requests do not advance `tat`, so retrying during
            // backoff cannot extend a visitor's lockout. When denied only
            // because `new_tat` exceeded `u64::MAX`, report one emission
            // interval (rounded up to >= 1s) without mutating state.
            let wait_ns = if new_tat > limit {
                new_tat - limit
            } else {
                u128::from(tau_ns)
            };
            // RFC 9110 section 10.2.3: Retry-After delta-seconds is a
            // non-negative decimal integer; round up so a client waiting that
            // many seconds will pass on retry.
            let retry_after_secs = u64::try_from(wait_ns.div_ceil(NS_PER_SEC))
                .unwrap_or(u64::MAX)
                .max(1);
            self.limited = self.limited.saturating_add(1);
            Decision::Deny { retry_after_secs }
        }
    }
}

/// Fixed-memory sharded GCRA limiter for one configured `rateLimit` rule.
pub struct RateLimiter {
    epoch: Instant,
    tau_ns: u64,
    burst_window_ns: u64,
    hasher: RandomState,
    shards: Box<[PaddedShard; SHARDS]>,
}

impl RateLimiter {
    /// Allocates a fixed-capacity limiter (64 shards * 64 sets * 8 ways =
    /// 32,768 slots, ~576 KiB) for `spec`.
    pub fn new(spec: &RateLimitSpec) -> RateLimiter {
        const { assert!(SHARDS.is_power_of_two()) };
        const { assert!(SETS_PER_SHARD.is_power_of_two()) };
        const { assert!(WAYS.is_power_of_two()) };
        let tau_ns = spec.emission_interval_ns.max(1);
        let burst_window_ns = spec.burst_window_ns.max(tau_ns);
        let shards: Box<[PaddedShard; SHARDS]> = (0..SHARDS)
            .map(|_| PaddedShard {
                inner: Mutex::new(Shard::<SETS_PER_SHARD>::new()),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice()
            .try_into()
            .ok()
            .expect("shard count matches SHARDS");
        RateLimiter {
            epoch: Instant::now(),
            tau_ns,
            burst_window_ns,
            hasher: RandomState::new(),
            shards,
        }
    }

    /// Evaluates one request from `visitor` against the monotonic clock.
    pub fn check(&self, visitor: Client) -> Decision {
        self.check_at(visitor, self.now_ns())
    }

    /// Evaluates one request from `visitor` at an explicit nanosecond
    /// timestamp relative to `epoch` (deterministic for unit tests).
    ///
    /// Representable timestamps satisfy `now_ns + tau_ns <= u64::MAX` (and
    /// `now_ns + burst_window_ns <= u64::MAX` for a full burst window). Calls
    /// whose next theoretical arrival time would exceed `u64::MAX` fail closed
    /// with `Decision::Deny` without mutating table state.
    pub fn check_at(&self, visitor: Client, now_ns: u64) -> Decision {
        let (kind, key) = encode_client(visitor);
        let hash = self.hasher.hash_one(visitor);
        let shard_idx = (hash as usize) & (SHARDS - 1);
        let set_idx = ((hash >> 6) as usize) & (SETS_PER_SHARD - 1);
        let mut shard = self.shards[shard_idx]
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        shard.check(
            set_idx,
            kind,
            key,
            now_ns,
            self.tau_ns,
            self.burst_window_ns,
        )
    }

    /// Returns a live snapshot of allowed, limited, and currently active
    /// visitor counts for `caph status`.
    pub fn stats(&self) -> Stats {
        self.stats_at(self.now_ns())
    }

    /// Returns a stats snapshot evaluated at an explicit nanosecond timestamp.
    pub fn stats_at(&self, now_ns: u64) -> Stats {
        let mut allowed = 0u64;
        let mut limited = 0u64;
        let mut active_clients = 0usize;
        for shard in self.shards.iter() {
            let guard = shard.inner.lock().unwrap_or_else(|p| p.into_inner());
            allowed = allowed.saturating_add(guard.allowed);
            limited = limited.saturating_add(guard.limited);
            for set in guard.sets.iter() {
                for i in 0..WAYS {
                    if set.kind[i] != KIND_EMPTY && set.tats[i] > now_ns {
                        active_clients += 1;
                    }
                }
            }
        }
        Stats {
            allowed,
            limited,
            active_clients,
        }
    }

    /// Total fixed visitor slot capacity across all shards.
    pub fn capacity(&self) -> usize {
        SHARDS * SETS_PER_SHARD * WAYS
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

#[inline]
fn encode_client(client: Client) -> (u8, u64) {
    match client {
        Client::V4(ip) => (KIND_V4, u64::from(ip)),
        Client::V6(prefix) => (KIND_V6, prefix),
    }
}

/// Registry key for reload preservation: excludes `Pos` so editing unrelated
/// lines or sites preserves live visitor buckets across reloads.
pub type RateLimitKey = (String, PathMatcher, RateLimitSpec);

/// Every active rate limit rule across sites, preserved across live reloads
/// while `(site.name, rule.paths, rule.spec)` stays unchanged.
#[derive(Default)]
pub struct RateLimiters {
    map: Mutex<HashMap<RateLimitKey, Arc<RateLimiter>>>,
}

impl RateLimiters {
    pub fn get(&self, site: &str, paths: &PathMatcher, spec: &RateLimitSpec) -> Arc<RateLimiter> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let key = (site.to_owned(), paths.clone(), spec.clone());
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(RateLimiter::new(spec))),
        )
    }

    /// Drops limiters whose rules are no longer present in the active config.
    pub fn retain(&self, used: &HashSet<RateLimitKey>) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|key, _| used.contains(key));
    }

    /// Each active limiter with its site, path matcher, and spec, in stable
    /// order for `caph status`.
    pub fn all(&self) -> Vec<(String, PathMatcher, RateLimitSpec, Arc<RateLimiter>)> {
        let map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let mut all: Vec<_> = map
            .iter()
            .map(|((site, paths, spec), limiter)| {
                (
                    site.clone(),
                    paths.clone(),
                    spec.clone(),
                    Arc::clone(limiter),
                )
            })
            .collect();
        all.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.summary().cmp(&b.1.summary()))
                .then_with(|| a.2.count.cmp(&b.2.count))
                .then_with(|| a.2.period.cmp(&b.2.period))
                .then_with(|| a.2.burst.cmp(&b.2.burst))
        });
        all
    }
}

/// Resolves the rate-limit visitor identity for one request with zero heap
/// allocations.
///
/// - Direct peers (`!trusted`): always keys on canonical `peer`, ignoring all
///   forwarding headers so untrusted clients cannot spoof their IP.
/// - Trusted proxies (`trusted`): performs a single pass over all
///   `X-Forwarded-For` header values that is mathematically equivalent to a
///   right-to-left trusted-proxy walk: skips valid trailing trusted hops,
///   stops at the rightmost valid untrusted IP, and fails closed on any
///   malformed or empty token (never trusting entries to its left).
pub fn resolve_visitor<'h>(
    peer: IpAddr,
    trusted: bool,
    global: &Global,
    headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
) -> Client {
    let peer = peer.to_canonical();
    if !trusted {
        return Client::of(peer);
    }
    let mut untrusted: Option<IpAddr> = None;
    let mut trusted_run_start: Option<IpAddr> = None;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case(b"x-forwarded-for") {
            continue;
        }
        for raw in value.split(|&b| b == b',') {
            let token = trim_ows(raw);
            let parsed = std::str::from_utf8(token)
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical());
            match parsed {
                Some(ip) if global.trusts(ip) => {
                    trusted_run_start.get_or_insert(ip);
                }
                Some(ip) => {
                    untrusted = Some(ip);
                    trusted_run_start = None;
                }
                None => {
                    // Fail closed: discard everything left of a malformed or
                    // empty token so corrupted chains never honor spoofed IPs.
                    untrusted = None;
                    trusted_run_start = None;
                }
            }
        }
    }
    let visitor = untrusted.or(trusted_run_start).unwrap_or(peer);
    Client::of(visitor)
}

/// Trims RFC 9110 section 5.6.3 optional whitespace (SP / HTAB) only.
#[inline]
fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t') {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if matches!(last, b' ' | b'\t') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Formats `n` into ASCII decimal digits in a stack buffer (zero allocations),
/// for RFC 9110 section 10.2.3 `Retry-After`.
pub(crate) fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
        thread,
        time::Duration,
    };

    use caph_config::{Global, RateLimitSpec};

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn client(text: &str) -> Client {
        Client::of(ip(text))
    }

    fn global_with_trusted(cidrs: &str) -> Global {
        let caphfile =
            format!("{{\n  trustedProxies {cidrs}\n}}\nhttp://a.test {{\n  respond \"ok\"\n}}\n");
        caph_config::load_str("Caphfile", &caphfile, &|_| None)
            .unwrap()
            .global
    }

    #[test]
    fn shards_are_cache_line_aligned_and_fixed_capacity() {
        assert!(std::mem::align_of::<PaddedShard>() >= 64);
        assert_eq!(std::mem::size_of::<PaddedShard>() % 64, 0);

        let spec = RateLimitSpec::new(60, Duration::from_secs(60), 10).unwrap();
        let limiter = RateLimiter::new(&spec);
        assert_eq!(limiter.capacity(), SHARDS * SETS_PER_SHARD * WAYS);
        assert_eq!(limiter.capacity(), 32_768);
    }

    #[test]
    fn exact_gcra_burst_refill_and_retry_after_rounding() {
        // 5/m -> tau = 12s, burst = 5 -> burst_window = 60s.
        let spec = RateLimitSpec::new(5, Duration::from_secs(60), 5).unwrap();
        let limiter = RateLimiter::new(&spec);
        let visitor = client("198.51.100.7");

        // All 5 burst requests succeed at t = 0 without underflow.
        for _ in 0..5 {
            assert_eq!(limiter.check_at(visitor, 0), Decision::Allow);
        }
        // 6th at t = 0 is denied with exact Retry-After = 12s.
        assert_eq!(
            limiter.check_at(visitor, 0),
            Decision::Deny {
                retry_after_secs: 12
            }
        );
        // Repeated retries during backoff must NOT advance tat.
        for _ in 0..5 {
            assert_eq!(
                limiter.check_at(visitor, 0),
                Decision::Deny {
                    retry_after_secs: 12
                }
            );
        }

        // At t = 11s - 1ns: wait is 1s + 1ns -> ceil to 2s.
        assert_eq!(
            limiter.check_at(visitor, 10_999_999_999),
            Decision::Deny {
                retry_after_secs: 2
            }
        );
        // At t = 11s exactly: wait is 1s exactly -> 1s.
        assert_eq!(
            limiter.check_at(visitor, 11_000_000_000),
            Decision::Deny {
                retry_after_secs: 1
            }
        );
        // At t = 12s - 1ns: wait is 1ns -> ceil to 1s.
        assert_eq!(
            limiter.check_at(visitor, 11_999_999_999),
            Decision::Deny {
                retry_after_secs: 1
            }
        );
        // At t = 12s exactly: 1 token refilled -> allowed, tat advances to 72s.
        assert_eq!(limiter.check_at(visitor, 12_000_000_000), Decision::Allow);
        // Immediate next request at t = 12s is denied again with 12s wait.
        assert_eq!(
            limiter.check_at(visitor, 12_000_000_000),
            Decision::Deny {
                retry_after_secs: 12
            }
        );

        let stats = limiter.stats_at(12_000_000_000);
        assert_eq!(stats.allowed, 6);
        assert_eq!(stats.limited, 10);
        assert_eq!(stats.active_clients, 1);

        // Once clock passes tat (72s), bucket is fully refilled and inactive.
        assert_eq!(limiter.stats_at(72_000_000_000).active_clients, 0);
        for _ in 0..5 {
            assert_eq!(limiter.check_at(visitor, 72_000_000_000), Decision::Allow);
        }
        assert_eq!(
            limiter.check_at(visitor, 72_000_000_000),
            Decision::Deny {
                retry_after_secs: 12
            }
        );
    }

    #[test]
    fn burst_one_and_high_timestamp_boundaries_fail_closed_without_saturation() {
        let spec = RateLimitSpec::new(1, Duration::from_secs(1), 1).unwrap();
        let tau_ns = 1_000_000_000u64;
        let limiter = RateLimiter::new(&spec);
        let v = client("203.0.113.1");

        assert_eq!(limiter.check_at(v, 0), Decision::Allow);
        assert_eq!(
            limiter.check_at(v, 500_000_000),
            Decision::Deny {
                retry_after_secs: 1
            }
        );
        assert_eq!(limiter.check_at(v, 1_000_000_000), Decision::Allow);

        // Largest representable timestamp for a single request (`u64::MAX - tau_ns`):
        // 1st succeeds with exact stored `tat == u64::MAX`, 2nd is denied.
        let max_valid = u64::MAX - tau_ns;
        let v_exact = client("203.0.113.2");
        assert_eq!(limiter.check_at(v_exact, max_valid), Decision::Allow);
        assert_eq!(
            limiter.check_at(v_exact, max_valid),
            Decision::Deny {
                retry_after_secs: 1
            }
        );
        assert_eq!(
            limiter.check_at(v_exact, u64::MAX - 1),
            Decision::Deny {
                retry_after_secs: 1
            }
        );
        assert_eq!(
            limiter.check_at(v_exact, u64::MAX),
            Decision::Deny {
                retry_after_secs: 1
            }
        );

        // Past the representable domain (`> u64::MAX - tau_ns`), including
        // `u64::MAX - 1` and `u64::MAX`, must fail closed conservatively
        // without saturating `tat` downward or mutating table state.
        let fresh = RateLimiter::new(&spec);
        for (idx, ts) in [
            max_valid + 1,
            u64::MAX - 500_000_000,
            u64::MAX - 1,
            u64::MAX,
        ]
        .into_iter()
        .enumerate()
        {
            let visitor = client(&format!("203.0.113.{}", 10 + idx));
            for _ in 0..3 {
                assert_eq!(
                    fresh.check_at(visitor, ts),
                    Decision::Deny {
                        retry_after_secs: 1
                    },
                    "timestamp {ts} past representable domain must fail closed"
                );
            }
        }
        let stats = fresh.stats_at(0);
        assert_eq!(stats.allowed, 0);
        assert_eq!(stats.limited, 12);
        assert_eq!(
            stats.active_clients, 0,
            "failed-closed checks past u64::MAX must not mutate table state"
        );
    }

    #[test]
    fn multi_burst_full_window_ceiling_and_one_ns_past_boundary() {
        // 5/m -> tau = 12s, burst = 5 -> burst_window = 60s.
        let spec = RateLimitSpec::new(5, Duration::from_secs(60), 5).unwrap();
        let tau_ns = 12_000_000_000u64;
        let burst_window_ns = 60_000_000_000u64;
        let limiter = RateLimiter::new(&spec);

        // Right below the largest representable full burst window: all 5 burst
        // requests succeed and advance `tat` to `u64::MAX - 1`.
        let below = u64::MAX - burst_window_ns - 1;
        let v_below = client("198.51.100.10");
        for _ in 0..5 {
            assert_eq!(limiter.check_at(v_below, below), Decision::Allow);
        }
        assert_eq!(
            limiter.check_at(v_below, below),
            Decision::Deny {
                retry_after_secs: 12
            }
        );

        // Exact largest representable full burst window (`u64::MAX - 60s`):
        // all 5 burst requests succeed, storing exact `tat == u64::MAX`, and
        // the 6th is denied with exact 12s wait.
        let at_max_burst = u64::MAX - burst_window_ns;
        let v_at = client("198.51.100.11");
        for _ in 0..5 {
            assert_eq!(limiter.check_at(v_at, at_max_burst), Decision::Allow);
        }
        assert_eq!(
            limiter.check_at(v_at, at_max_burst),
            Decision::Deny {
                retry_after_secs: 12
            }
        );

        // 1 ns past largest full burst window (`u64::MAX - 60s + 1`): the first
        // 4 requests fit in `u64` (`tat = u64::MAX - 12s + 1`), while the 5th
        // would require `u64::MAX + 1` and fails closed without mutating `tat`.
        let past_max_burst = u64::MAX - burst_window_ns + 1;
        let v_past = client("198.51.100.12");
        for _ in 0..4 {
            assert_eq!(limiter.check_at(v_past, past_max_burst), Decision::Allow);
        }
        for _ in 0..3 {
            assert_eq!(
                limiter.check_at(v_past, past_max_burst),
                Decision::Deny {
                    retry_after_secs: 12
                }
            );
        }
        // Advancing to `u64::MAX - 1` and `u64::MAX` continues to fail closed.
        assert_eq!(
            limiter.check_at(v_past, u64::MAX - 1),
            Decision::Deny {
                retry_after_secs: 12
            }
        );
        assert_eq!(
            limiter.check_at(v_past, u64::MAX),
            Decision::Deny {
                retry_after_secs: 12
            }
        );

        // At `u64::MAX - tau_ns`, a new visitor gets exactly 1 representable
        // request (`tat == u64::MAX`), and `u64::MAX - tau_ns + 1` gets 0.
        let v_single = client("198.51.100.13");
        assert_eq!(
            limiter.check_at(v_single, u64::MAX - tau_ns),
            Decision::Allow
        );
        assert_eq!(
            limiter.check_at(v_single, u64::MAX - tau_ns),
            Decision::Deny {
                retry_after_secs: 12
            }
        );
        let v_over = client("198.51.100.14");
        assert_eq!(
            limiter.check_at(v_over, u64::MAX - tau_ns + 1),
            Decision::Deny {
                retry_after_secs: 12
            }
        );
    }

    #[test]
    fn zero_address_clients_are_tracked_and_distinct_from_empty_slots() {
        let spec = RateLimitSpec::new(1, Duration::from_secs(60), 1).unwrap();
        let limiter = RateLimiter::new(&spec);
        let v4_zero = client("0.0.0.0");
        let v6_zero = client("::");

        assert_eq!(limiter.check_at(v4_zero, 1), Decision::Allow);
        assert_eq!(
            limiter.check_at(v4_zero, 1),
            Decision::Deny {
                retry_after_secs: 60
            }
        );
        // IPv6 :: has key 0 too, but KIND_V6 keeps it isolated from 0.0.0.0.
        assert_eq!(limiter.check_at(v6_zero, 1), Decision::Allow);
        assert_eq!(
            limiter.check_at(v6_zero, 1),
            Decision::Deny {
                retry_after_secs: 60
            }
        );
        assert_eq!(limiter.stats_at(1).active_clients, 2);
    }

    #[test]
    fn ipv4_mapped_and_ipv6_prefix_bucketing() {
        let spec = RateLimitSpec::new(2, Duration::from_secs(60), 2).unwrap();
        let limiter = RateLimiter::new(&spec);

        // ::ffff:192.0.2.7 shares bucket with 192.0.2.7.
        assert_eq!(limiter.check_at(client("192.0.2.7"), 0), Decision::Allow);
        assert_eq!(
            limiter.check_at(client("::ffff:192.0.2.7"), 0),
            Decision::Allow
        );
        assert!(matches!(
            limiter.check_at(client("192.0.2.7"), 0),
            Decision::Deny { .. }
        ));
        // Distinct IPv4 is isolated.
        assert_eq!(limiter.check_at(client("192.0.2.8"), 0), Decision::Allow);

        // Two IPv6 addresses in the same /64 share one bucket.
        assert_eq!(
            limiter.check_at(client("2001:db8:a:b::1"), 0),
            Decision::Allow
        );
        assert_eq!(
            limiter.check_at(client("2001:db8:a:b:ffff::99"), 0),
            Decision::Allow
        );
        assert!(matches!(
            limiter.check_at(client("2001:db8:a:b::42"), 0),
            Decision::Deny { .. }
        ));
        // Different /64 is isolated.
        assert_eq!(
            limiter.check_at(client("2001:db8:a:c::1"), 0),
            Decision::Allow
        );
    }

    #[test]
    fn min_tat_eviction_reclaims_refilled_slots_first_and_pins_heavy_abuser_in_set() {
        // Direct single-set eviction test on Shard to exercise all 8 ways
        // deterministically without hash luck.
        let tau_ns = 1_000_000_000u64; // 1s
        let burst_window_ns = 5_000_000_000u64; // burst 5
        let mut shard = Shard::<1>::new();

        // Heavy abuser exhausts burst 5 at t = 0 -> tat = 5s.
        let abuser_key = 999_999u64;
        for _ in 0..5 {
            assert_eq!(
                shard.check(0, KIND_V4, abuser_key, 0, tau_ns, burst_window_ns),
                Decision::Allow
            );
        }
        assert_eq!(
            shard.check(0, KIND_V4, abuser_key, 0, tau_ns, burst_window_ns),
            Decision::Deny {
                retry_after_secs: 1
            }
        );

        // Spray 500 distinct one-off IPs into the exact same 8-way set at
        // t = 0..500ms (each gets tat <= 1.5s << abuser's 5s).
        for spray in 1u64..=500 {
            let now = spray * 1_000_000; // 1ms apart, total 500ms
            assert_eq!(
                shard.check(0, KIND_V4, spray, now, tau_ns, burst_window_ns),
                Decision::Allow
            );
        }

        // Heavy abuser MUST still be pinned in the set and still denied!
        assert_eq!(
            shard.check(0, KIND_V4, abuser_key, 500_000_000, tau_ns, burst_window_ns),
            Decision::Deny {
                retry_after_secs: 1
            }
        );

        // Now verify lossless reclamation of a refilled slot before active ones.
        let mut shard2 = Shard::<1>::new();
        // Slot 0: visitor 1 at t = 0 -> tat = 1s (will refill by t = 2s).
        assert_eq!(
            shard2.check(0, KIND_V4, 1, 0, tau_ns, burst_window_ns),
            Decision::Allow
        );
        // Slots 1..=7: visitors 2..=8 exhaust burst at t = 2s -> tat = 7s.
        for key in 2u64..=8 {
            for _ in 0..5 {
                assert_eq!(
                    shard2.check(0, KIND_V4, key, 2_000_000_000, tau_ns, burst_window_ns),
                    Decision::Allow
                );
            }
        }
        // Visitor 9 arrives at t = 2s: must evict refilled visitor 1 (tat 1s),
        // keeping ALL 7 active visitors 2..=8 denied!
        assert_eq!(
            shard2.check(0, KIND_V4, 9, 2_000_000_000, tau_ns, burst_window_ns),
            Decision::Allow
        );
        for key in 2u64..=8 {
            assert_eq!(
                shard2.check(0, KIND_V4, key, 2_000_000_000, tau_ns, burst_window_ns),
                Decision::Deny {
                    retry_after_secs: 1
                },
                "active visitor {key} should not have been evicted while refilled slot existed"
            );
        }
    }

    #[test]
    fn full_table_ip_spray_keeps_memory_bounded_and_abuser_limited() {
        let spec = RateLimitSpec::new(5, Duration::from_secs(60), 5).unwrap();
        let limiter = RateLimiter::new(&spec);
        let abuser = client("198.51.100.42");

        // Abuser exhausts burst at t = 0 -> tat = 60s.
        for _ in 0..5 {
            assert_eq!(limiter.check_at(abuser, 0), Decision::Allow);
        }
        assert_eq!(
            limiter.check_at(abuser, 0),
            Decision::Deny {
                retry_after_secs: 12
            }
        );

        // Spray 100,000 unique IPs over 1 second (each gets tat <= 13s << 60s).
        for n in 0u32..100_000 {
            let spray_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + n));
            let now = u64::from(n) * 10_000; // 10us spacing, 1s total
            assert_eq!(limiter.check_at(Client::of(spray_ip), now), Decision::Allow);
        }

        // Fixed capacity never grows and active_clients never exceeds 32,768.
        let stats = limiter.stats_at(1_000_000_000);
        assert_eq!(limiter.capacity(), 32_768);
        assert!(
            stats.active_clients <= limiter.capacity(),
            "active_clients {} exceeded fixed capacity {}",
            stats.active_clients,
            limiter.capacity()
        );
        assert_eq!(stats.allowed, 100_005);
        assert_eq!(stats.limited, 1);

        // Heavy abuser is STILL pinned and denied after 100,000 spray IPs!
        assert_eq!(
            limiter.check_at(abuser, 1_000_000_000),
            Decision::Deny {
                retry_after_secs: 11
            }
        );
    }

    #[test]
    fn resolve_visitor_ignores_xff_from_untrusted_peers() {
        let global = global_with_trusted("10.0.0.0/8");
        let headers = [(&b"X-Forwarded-For"[..], &b"198.51.100.5"[..])];
        let peer = ip("203.0.113.9");
        assert!(!global.trusts(peer));
        assert_eq!(
            resolve_visitor(peer, false, &global, headers.into_iter()),
            client("203.0.113.9")
        );
        // Even IPv4-mapped direct peer canonicalizes cleanly.
        assert_eq!(
            resolve_visitor(
                ip("::ffff:203.0.113.9"),
                false,
                &global,
                headers.into_iter()
            ),
            client("203.0.113.9")
        );
    }

    #[test]
    fn resolve_visitor_trusted_proxy_right_to_left_and_fail_closed() {
        let global = global_with_trusted("10.0.0.0/8 2001:db8:ff::/48");
        let peer = ip("10.0.0.1");
        assert!(global.trusts(peer));

        let resolve =
            |hdrs: &[(&[u8], &[u8])]| resolve_visitor(peer, true, &global, hdrs.iter().copied());

        // No XFF -> falls back to peer.
        assert_eq!(resolve(&[]), client("10.0.0.1"));

        // Spoofed left entry ignored; rightmost untrusted IP wins.
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"1.2.3.4, 198.51.100.7")]),
            client("198.51.100.7")
        );

        // Spoofed trusted entry on the left cannot fool the walk.
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"10.0.0.9, 198.51.100.7")]),
            client("198.51.100.7")
        );

        // Multiple trusted hops skipped right-to-left.
        assert_eq!(
            resolve(&[(
                b"x-forwarded-for",
                b"1.2.3.4, 198.51.100.7, 10.0.0.2, \t10.0.0.3 "
            )]),
            client("198.51.100.7")
        );

        // Multiple X-Forwarded-For headers concatenated in order.
        assert_eq!(
            resolve(&[
                (b"X-Forwarded-For", b"1.2.3.4, 198.51.100.7"),
                (b"X-Forwarded-For", b"10.0.0.2"),
            ]),
            client("198.51.100.7")
        );

        // All-trusted chain resolves to leftmost trusted hop.
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"10.0.0.2, 10.0.0.3")]),
            client("10.0.0.2")
        );

        // Malformed trailing entry fails closed to immediate peer (never trusts
        // the IP to the left of garbage).
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"198.51.100.7, garbage")]),
            client("10.0.0.1")
        );
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"198.51.100.7, ")]),
            client("10.0.0.1")
        );
        assert_eq!(resolve(&[(b"X-Forwarded-For", b"")]), client("10.0.0.1"));
        // Port/bracket or non-OWS control bytes are rejected fail-closed.
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"198.51.100.7, 198.51.100.8:1234")]),
            client("10.0.0.1")
        );

        // Malformed token followed by valid trusted hops stops at leftmost
        // valid trusted hop after the malformed entry.
        assert_eq!(
            resolve(&[(
                b"X-Forwarded-For",
                b"198.51.100.7, garbage, 10.0.0.2, 10.0.0.3"
            )]),
            client("10.0.0.2")
        );

        // Client-spoofed garbage on the left of a real untrusted IP does NOT
        // let the attacker collapse all CDN traffic onto the trusted proxy IP.
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"garbage, 198.51.100.7, 10.0.0.2")]),
            client("198.51.100.7")
        );
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b", 198.51.100.7")]),
            client("198.51.100.7")
        );

        // IPv4-mapped IPv6 and IPv6 /64 inside XFF.
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"::ffff:198.51.100.7, 2001:db8:ff::5")]),
            client("198.51.100.7")
        );
        assert_eq!(
            resolve(&[(b"X-Forwarded-For", b"2001:db8:1:2::beef, 2001:db8:ff::5")]),
            client("2001:db8:1:2::1")
        );
    }

    #[test]
    fn concurrent_checks_account_every_request_exactly() {
        let spec = RateLimitSpec::new(10, Duration::from_secs(60), 25).unwrap();
        let limiter = Arc::new(RateLimiter::new(&spec));
        let visitor = client("198.51.100.88");
        let threads = 8;
        let per_thread = 100;

        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let limiter = Arc::clone(&limiter);
                thread::spawn(move || {
                    let mut allowed = 0u64;
                    let mut denied = 0u64;
                    for _ in 0..per_thread {
                        match limiter.check_at(visitor, 1_000) {
                            Decision::Allow => allowed += 1,
                            Decision::Deny { .. } => denied += 1,
                        }
                    }
                    (allowed, denied)
                })
            })
            .collect();

        let (total_allowed, total_denied) = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .fold((0, 0), |(a, d), (xa, xd)| (a + xa, d + xd));
        assert_eq!(total_allowed, 25);
        assert_eq!(total_denied, threads * per_thread - 25);
        let stats = limiter.stats_at(1_000);
        assert_eq!(stats.allowed, 25);
        assert_eq!(stats.limited, threads * per_thread - 25);
        assert_eq!(stats.active_clients, 1);
    }

    #[test]
    fn format_u64_writes_exact_decimal() {
        let mut buf = [0u8; 20];
        assert_eq!(format_u64(0, &mut buf), b"0");
        assert_eq!(format_u64(1, &mut buf), b"1");
        assert_eq!(format_u64(12, &mut buf), b"12");
        assert_eq!(format_u64(u64::MAX, &mut buf), b"18446744073709551615");
    }
}
