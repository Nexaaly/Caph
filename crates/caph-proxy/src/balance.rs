//! Choosing an upstream for one attempt.
//!
//! Every policy skips upstreams already tried for this request and, while any
//! healthy one remains, ones whose circuit breaker is open ([`crate::health`])
//! or whose active checks failed ([`crate::checks`]); if every candidate is
//! down they are still tried. The request path pays no
//! lock and no allocation:
//!
//! - `weighted` walks a schedule computed once per route when the config
//!   loads: nginx's smooth weighted round robin run over one full cycle, so
//!   weights 5:1:1 give `a a b a c a a`, never five `a` in a row.
//! - The hash policies use rendezvous (highest random weight) hashing: every
//!   upstream scores `mix(key, upstream)` and the highest wins, so adding or
//!   removing an upstream moves only its own share of keys, and a retry falls
//!   to the next-best upstream for the same key.
//! - `p2c_ewma` compares two random upstreams by a peak-sensitive moving
//!   average of their time to first response byte times their requests in
//!   flight (Finagle's and Linkerd's "peak EWMA"): a slow or overloaded
//!   upstream gets less traffic within a few requests, without probing.

use std::{
    cell::Cell,
    hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use caph_config::Balance;

use crate::runtime::ProxyRuntime;

/// How fast the latency average forgets: after this long a sample weighs
/// about a third.
const DECAY: Duration = Duration::from_secs(10);

/// What a request offers to the hash policies.
#[derive(Clone, Copy, Debug, Default)]
pub struct Key(Option<u64>);

impl Key {
    /// A key from any bytes (a client address, a URI, a header value).
    pub fn of(bytes: &[u8]) -> Key {
        // A fixed-key hash, so a client maps to the same upstream on every
        // worker and after a restart (a cache behind uri_hash stays warm).
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        Key(Some(hasher.finish()))
    }

    pub fn none() -> Key {
        Key(None)
    }
}

/// Chooses an upstream index, skipping `tried`.
pub fn pick(proxy: &ProxyRuntime, balance: &Balance, key: Key, tried: &[usize]) -> Option<usize> {
    pick_from(proxy, balance, key, |i| {
        !tried.contains(&i) && proxy.healthy(i)
    })
    .or_else(|| pick_from(proxy, balance, key, |i| !tried.contains(&i)))
}

fn pick_from(
    proxy: &ProxyRuntime,
    balance: &Balance,
    key: Key,
    usable: impl Fn(usize) -> bool,
) -> Option<usize> {
    let count = proxy.upstreams.len();
    match balance {
        Balance::First => (0..count).find(|&i| usable(i)),
        Balance::RoundRobin => round_robin(proxy, &usable),
        Balance::Random => {
            // Single-pass reservoir sampling: evaluates `usable(i)` once per
            // upstream so concurrent health flips can never panic.
            let mut chosen = None;
            let mut seen = 0u64;
            for i in 0..count {
                if !usable(i) {
                    continue;
                }
                seen += 1;
                if seen == 1 || random().is_multiple_of(seen) {
                    chosen = Some(i);
                }
            }
            chosen
        }
        Balance::LeastConn => {
            // Ties rotate so equal upstreams share load.
            let start = proxy.cursor.fetch_add(1, Ordering::Relaxed);
            (0..count)
                .map(|k| (start + k) % count)
                .filter(|&i| usable(i))
                .min_by_key(|&i| proxy.upstreams[i].in_flight())
        }
        Balance::Weighted(_) => {
            let schedule = &proxy.schedule;
            let start = proxy.cursor.fetch_add(1, Ordering::Relaxed);
            (0..schedule.len())
                .map(|k| schedule[(start + k) % schedule.len()])
                .find(|&i| usable(i))
        }
        Balance::P2cEwma => {
            // Single-pass k=2 reservoir sampling avoids TOCTOU panics when
            // health flips concurrently while sampling two distinct usable
            // upstreams uniformly at random.
            let mut chosen = [0usize; 2];
            let mut seen = 0u64;
            for i in 0..count {
                if !usable(i) {
                    continue;
                }
                if seen < 2 {
                    chosen[seen as usize] = i;
                } else {
                    let j = random() % (seen + 1);
                    if j < 2 {
                        chosen[j as usize] = i;
                    }
                }
                seen += 1;
            }
            match seen {
                0 => None,
                1 => Some(chosen[0]),
                _ => {
                    let (a, b) = (chosen[0], chosen[1]);
                    let cost = |i: usize| {
                        let upstream = &proxy.upstreams[i];
                        upstream.latency.get() * (upstream.in_flight() as u64 + 1)
                    };
                    Some(match cost(a).cmp(&cost(b)) {
                        std::cmp::Ordering::Less => a,
                        std::cmp::Ordering::Greater => b,
                        std::cmp::Ordering::Equal => {
                            if random() & 1 == 0 {
                                a
                            } else {
                                b
                            }
                        }
                    })
                }
            }
        }
        Balance::IpHash | Balance::UriHash | Balance::Header(_) => match key.0 {
            Some(key) => (0..count)
                .filter(|&i| usable(i))
                .max_by_key(|&i| mix(key ^ proxy.upstreams[i].label_hash)),
            // No key (the header is absent): spread like round robin.
            None => round_robin(proxy, &usable),
        },
    }
}

fn round_robin(proxy: &ProxyRuntime, usable: &impl Fn(usize) -> bool) -> Option<usize> {
    let count = proxy.upstreams.len();
    let start = proxy.cursor.fetch_add(1, Ordering::Relaxed);
    (0..count).map(|k| (start + k) % count).find(|&i| usable(i))
}

/// One full cycle of smooth weighted round robin (nginx's algorithm): each
/// step every upstream gains its weight, the one with the most is chosen and
/// pays back the total. Upstream `i` appears `weights[i]` times, spread out.
pub fn weighted_schedule(weights: &[u32]) -> Vec<usize> {
    let total: i64 = weights.iter().map(|&w| i64::from(w)).sum();
    let mut current = vec![0i64; weights.len()];
    (0..total)
        .map(|_| {
            for (c, &w) in current.iter_mut().zip(weights) {
                *c += i64::from(w);
            }
            let chosen = (0..weights.len())
                .max_by_key(|&i| (current[i], std::cmp::Reverse(i)))
                .expect("at least one upstream");
            current[chosen] -= total;
            chosen
        })
        .collect()
}

/// The hash of an upstream's identity, mixed with a request's key.
pub fn label_hash(label: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    label.hash(&mut hasher);
    hasher.finish()
}

/// SplitMix64's finalizer: every input bit affects every output bit, so
/// `key ^ upstream` scores are independent across upstreams.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// An upstream's peak-sensitive moving average of time to the response head,
/// in nanoseconds. A slower sample takes over at once (so a stall is seen
/// immediately); faster ones pull it down with a time-based decay. Updates
/// race benignly: the average is a load hint, not an accounting figure.
#[derive(Debug, Default)]
pub struct Latency {
    nanos: AtomicU64,
    /// Milliseconds since `epoch()` of the last sample.
    at: AtomicU64,
}

impl Latency {
    pub fn get(&self) -> u64 {
        self.nanos.load(Ordering::Relaxed)
    }

    pub fn observe(&self, sample: Duration) {
        let sample = u64::try_from(sample.as_nanos()).unwrap_or(u64::MAX);
        let now = epoch().elapsed().as_millis() as u64;
        let previous = self.nanos.load(Ordering::Relaxed);
        let since = now.saturating_sub(self.at.swap(now, Ordering::Relaxed));
        let next = if previous == 0 || sample >= previous {
            sample
        } else {
            // weight of the old average: e^(-elapsed / DECAY)
            let keep = (-(since as f64) / DECAY.as_millis() as f64).exp();
            (previous as f64 * keep + sample as f64 * (1.0 - keep)) as u64
        };
        self.nanos.store(next.max(1), Ordering::Relaxed);
    }
}

fn epoch() -> Instant {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Fast per-thread pseudo-random numbers (xorshift64*), seeded from std's
/// randomly keyed hasher. Only used to spread load, never for security.
fn random() -> u64 {
    thread_local! {
        static STATE: Cell<u64> = Cell::new(RandomState::new().hash_one(std::thread::current().id()) | 1);
    }
    STATE.with(|state| {
        let mut x = state.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        state.set(x);
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    })
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::atomic::AtomicUsize};

    use caph_config::UpstreamAddr;

    use super::*;
    use crate::upstream::Registry;

    /// A route with `count` upstreams, each actively checked (and up).
    fn runtime(count: usize, balance: &Balance) -> ProxyRuntime {
        let registry = Registry::default();
        let upstreams: Vec<_> = (0..count)
            .map(|i| {
                registry.get(
                    &UpstreamAddr {
                        host: "127.0.0.1".into(),
                        port: 9000 + i as u16,
                        tls: None,
                        transport: Default::default(),
                    },
                    None,
                )
            })
            .collect();
        let checks = crate::checks::Checks::default();
        let settings = caph_config::HealthCheck::new("/healthz".into());
        ProxyRuntime {
            checks: upstreams.iter().map(|u| checks.get(u, &settings)).collect(),
            upstreams,
            cursor: AtomicUsize::new(0),
            schedule: match balance {
                Balance::Weighted(w) => weighted_schedule(w),
                _ => Vec::new(),
            },
            owner: std::sync::Weak::new(),
            site: 0,
            route: 0,
        }
    }

    fn all_policies() -> Vec<Balance> {
        vec![
            Balance::RoundRobin,
            Balance::LeastConn,
            Balance::Random,
            Balance::First,
            Balance::Weighted(vec![1, 2, 3]),
            Balance::P2cEwma,
            Balance::IpHash,
            Balance::UriHash,
            Balance::Header("x-tenant".into()),
        ]
    }

    #[test]
    fn every_policy_skips_ejected_upstreams_unless_all_are_down() {
        for (balance, active) in all_policies()
            .into_iter()
            .flat_map(|b| [(b.clone(), false), (b, true)])
        {
            let r = runtime(3, &balance);
            if active {
                r.checks[1].record(Err("status 503".into()));
            } else {
                for _ in 0..crate::health::CONNECT_FAILURES {
                    r.upstreams[1].health.connect_failed();
                }
            }
            for n in 0..30u32 {
                let key = Key::of(&n.to_be_bytes());
                assert_ne!(
                    pick(&r, &balance, key, &[]),
                    Some(1),
                    "{balance:?} picked the ejected one"
                );
            }
            assert_eq!(
                pick(&r, &balance, Key::of(b"k"), &[0, 2]),
                Some(1),
                "{balance:?}: still tried as a last resort"
            );
            assert_eq!(
                pick(&r, &balance, Key::none(), &[0, 1, 2]),
                None,
                "{balance:?}"
            );
        }
    }

    #[test]
    fn round_robin_rotates_least_conn_prefers_idle() {
        let rr = Balance::RoundRobin;
        let r = runtime(3, &rr);
        let picks: Vec<_> = (0..6)
            .map(|_| pick(&r, &rr, Key::none(), &[]).unwrap())
            .collect();
        assert_eq!(picks, [0, 1, 2, 0, 1, 2]);
        let r = runtime(3, &Balance::LeastConn);
        let _busy0 = r.upstreams[0].begin();
        let _busy1 = r.upstreams[1].begin();
        assert_eq!(pick(&r, &Balance::LeastConn, Key::none(), &[]), Some(2));
        let mut seen = HashSet::new();
        let r = runtime(4, &Balance::Random);
        for _ in 0..200 {
            seen.insert(pick(&r, &Balance::Random, Key::none(), &[3]).unwrap());
        }
        assert_eq!(seen, HashSet::from([0, 1, 2]));
    }

    #[test]
    fn weighted_is_proportional_and_smooth() {
        assert_eq!(
            weighted_schedule(&[5, 1, 1]),
            [0, 0, 1, 0, 2, 0, 0],
            "nginx's sequence"
        );
        let schedule = weighted_schedule(&[3, 1]);
        assert_eq!(schedule, [0, 0, 1, 0], "ties go to the first, as in nginx");
        let balance = Balance::Weighted(vec![3, 1, 2]);
        let r = runtime(3, &balance);
        let mut counts = [0; 3];
        for _ in 0..600 {
            counts[pick(&r, &balance, Key::none(), &[]).unwrap()] += 1;
        }
        assert_eq!(counts, [300, 100, 200]);
    }

    #[test]
    fn hashing_is_sticky_and_moves_only_the_removed_upstreams_keys() {
        let balance = Balance::IpHash;
        let r = runtime(5, &balance);
        let keys: Vec<Key> = (0..2000u32).map(|n| Key::of(&n.to_be_bytes())).collect();
        let before: Vec<usize> = keys
            .iter()
            .map(|&k| pick(&r, &balance, k, &[]).unwrap())
            .collect();
        for (k, &b) in keys.iter().zip(&before) {
            assert_eq!(
                pick(&r, &balance, *k, &[]),
                Some(b),
                "the same key, the same upstream"
            );
        }
        let mut counts = [0; 5];
        for &b in &before {
            counts[b] += 1;
        }
        assert!(
            counts.iter().all(|&c| (300..=500).contains(&c)),
            "spread evenly: {counts:?}"
        );
        // Upstream 2 goes down: only its keys move, each to its next best.
        for _ in 0..crate::health::CONNECT_FAILURES {
            r.upstreams[2].health.connect_failed();
        }
        for (k, &b) in keys.iter().zip(&before) {
            let now = pick(&r, &balance, *k, &[]).unwrap();
            if b != 2 {
                assert_eq!(now, b, "keys of healthy upstreams stay");
            } else {
                assert_ne!(now, 2);
            }
        }
        // Without a key (header absent), requests still spread.
        let header = Balance::Header("x-tenant".into());
        let r = runtime(3, &header);
        let picks: HashSet<_> = (0..6)
            .map(|_| pick(&r, &header, Key::none(), &[]).unwrap())
            .collect();
        assert_eq!(picks.len(), 3);
    }

    #[test]
    fn p2c_ewma_avoids_a_slow_upstream() {
        let balance = Balance::P2cEwma;
        let r = runtime(3, &balance);
        r.upstreams[0].latency.observe(Duration::from_millis(2));
        r.upstreams[1].latency.observe(Duration::from_millis(200)); // slow
        r.upstreams[2].latency.observe(Duration::from_millis(2));
        let mut counts = [0; 3];
        for _ in 0..3000 {
            counts[pick(&r, &balance, Key::none(), &[]).unwrap()] += 1;
        }
        // The slow one only wins when both choices are it, which p2c never
        // draws twice: it gets nothing while two fast ones exist.
        assert_eq!(counts[1], 0, "{counts:?}");
        assert!(counts[0] > 1000 && counts[2] > 1000, "{counts:?}");
        // Load counts too: 500 requests in flight make the fast upstream
        // cost more than the slow idle one, so it is never chosen.
        let _busy: Vec<_> = (0..500).map(|_| r.upstreams[0].begin()).collect();
        let picks: HashSet<_> = (0..300)
            .map(|_| pick(&r, &balance, Key::none(), &[]).unwrap())
            .collect();
        assert!(!picks.contains(&0), "{picks:?}");
    }

    #[test]
    fn latency_jumps_up_at_once_and_decays_down_over_time() {
        let latency = Latency::default();
        latency.observe(Duration::from_millis(10));
        assert_eq!(latency.get(), 10_000_000);
        latency.observe(Duration::from_millis(500));
        assert_eq!(latency.get(), 500_000_000, "a stall shows at once");
        latency.observe(Duration::from_millis(10));
        assert!(
            latency.get() > 400_000_000,
            "one fast sample right after barely moves it"
        );
    }

    #[test]
    fn random_and_p2c_evaluate_usability_in_a_single_pass() {
        for balance in [Balance::Random, Balance::P2cEwma] {
            let r = runtime(4, &balance);
            let calls = Cell::new(0usize);
            // If pick_from evaluated `usable` in two passes, flipping to false
            // after the first pass would panic.
            let picked = pick_from(&r, &balance, Key::none(), |_| {
                let n = calls.get();
                calls.set(n + 1);
                n < 4
            });
            assert!(picked.is_some(), "{balance:?}");
            assert_eq!(calls.get(), 4, "{balance:?}: one evaluation per upstream");
        }
    }
}
