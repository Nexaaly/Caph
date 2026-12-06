//! Connection admission: caps on client connections open at once, in total
//! and per client, so one client (or a flood) cannot take every file
//! descriptor and break the server for everyone.
//!
//! A connection is admitted when it is accepted (TCP, before the TLS
//! handshake, so slow handshakes count) or when its first QUIC Initial
//! creates it, and holds an [`Admitted`] guard until it closes. Clients are
//! keyed by IPv4 address or IPv6 /64, a subscriber's usual allocation;
//! IPv4-mapped peers from the dual-stack sockets count as IPv4.
//!
//! TCP's handshake proves the peer address, so the per-client check runs at
//! accept. A QUIC Initial's source address can be forged (RFC 9000 section
//! 8), so there the per-client check waits for the handshake to finish, and
//! a forged Initial cannot use up another client's share. Trusted proxies
//! are exempt from the per-client cap: every client behind them shares
//! their address.
//!
//! A refused connection is closed at once, without a response: reading a
//! request would cost what the cap saves. Refusals are counted exactly; the
//! anomaly registry and the log hear about them at most once a second per
//! kind, so a flood cannot turn logging into the bottleneck.

use std::{
    collections::HashMap,
    fmt,
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use caph_config::Global;
use caph_obs::trace::{Blame, anomaly};

/// Descriptors kept back from the automatic total for listeners, logs,
/// certificate files, ACME and DNS lookups.
const RESERVED_DESCRIPTORS: u64 = 256;
/// The automatic total never goes below this, however low the limit.
const MIN_AUTO_TOTAL: usize = 64;
/// Independent locks for per-client counts, so accepts on many threads
/// rarely wait for each other.
const SHARDS: usize = 64;
/// Clients listed in status, by open connections.
const TOP_CLIENTS: usize = 5;

/// One client for the per-client cap.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Client {
    V4(u32),
    /// The /64 prefix.
    V6(u64),
}

impl Client {
    pub fn of(ip: IpAddr) -> Client {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Client::V4(u32::from(ip)),
            IpAddr::V6(ip) => Client::V6((u128::from(ip) >> 64) as u64),
        }
    }
}

impl fmt::Display for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Client::V4(ip) => write!(f, "{}", std::net::Ipv4Addr::from(ip)),
            Client::V6(prefix) => {
                write!(
                    f,
                    "{}/64",
                    std::net::Ipv6Addr::from(u128::from(prefix) << 64)
                )
            }
        }
    }
}

/// The caps in force, resolved from the config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub total: usize,
    pub per_client: Option<u32>,
}

/// Why a connection was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Total,
    PerClient,
}

/// What `caph status` shows.
#[derive(Debug)]
pub struct Stats {
    pub open: usize,
    pub clients: usize,
    pub refused_total: u64,
    pub refused_per_client: u64,
    /// The clients with the most open connections, most first.
    pub top: Vec<(Client, u32)>,
}

pub struct Admission {
    open: AtomicUsize,
    /// Derived from the open-file limit when the process started.
    auto_total: usize,
    shards: Box<[Mutex<HashMap<Client, u32>>]>,
    shard_of: RandomState,
    refused: [AtomicU64; 2],
    /// Milliseconds since `epoch` of the last report, per kind.
    reported: [AtomicU64; 2],
    epoch: Instant,
}

impl Default for Admission {
    fn default() -> Self {
        Admission::new()
    }
}

impl Admission {
    /// Reads the open-file limit for the automatic total, so raise it
    /// first (`caph_sys::raise_open_files_limit`).
    pub fn new() -> Admission {
        let descriptors = caph_sys::open_files_limit().map_or(1024, |(soft, _)| soft);
        Admission {
            open: AtomicUsize::new(0),
            auto_total: auto_total(descriptors),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            shard_of: RandomState::new(),
            refused: Default::default(),
            reported: Default::default(),
            epoch: Instant::now(),
        }
    }

    pub fn caps(&self, global: &Global) -> Caps {
        Caps {
            total: global.max_connections.unwrap_or(self.auto_total),
            per_client: global.max_connections_per_ip,
        }
    }

    /// Admits a connection whose peer address is proven (TCP): the total
    /// cap, then the per-client one unless `exempt` (a trusted proxy).
    pub fn admit(
        self: &Arc<Self>,
        peer: IpAddr,
        caps: Caps,
        exempt: bool,
    ) -> Result<Admitted, Refused> {
        let mut admitted = self.admit_unvalidated(caps)?;
        if !exempt {
            // On refusal `admitted` drops and gives its total slot back.
            self.claim(&mut admitted, peer, caps)?;
        }
        Ok(admitted)
    }

    /// Admits a connection against the total cap only, for a peer whose
    /// address is not proven yet (a QUIC Initial). Call [`Self::claim`]
    /// once it is.
    pub fn admit_unvalidated(self: &Arc<Self>, caps: Caps) -> Result<Admitted, Refused> {
        if self.open.fetch_add(1, Ordering::Relaxed) >= caps.total {
            self.open.fetch_sub(1, Ordering::Relaxed);
            self.refuse(Refused::Total, None, caps);
            return Err(Refused::Total);
        }
        Ok(Admitted {
            admission: Arc::clone(self),
            client: None,
        })
    }

    /// Counts an admitted connection against its client's share.
    pub fn claim(&self, admitted: &mut Admitted, peer: IpAddr, caps: Caps) -> Result<(), Refused> {
        let Some(max) = caps.per_client else {
            return Ok(());
        };
        if admitted.client.is_some() {
            return Ok(());
        }
        let client = Client::of(peer);
        {
            let mut counts = self.shard(client);
            let count = counts.entry(client).or_insert(0);
            if *count < max {
                *count += 1;
                admitted.client = Some(client);
                return Ok(());
            }
            // `max` is positive, so a full entry is never a new zero one.
        }
        self.refuse(Refused::PerClient, Some(client), caps);
        Err(Refused::PerClient)
    }

    pub fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> Stats {
        let mut clients = 0;
        let mut top: Vec<(Client, u32)> = Vec::new();
        for shard in self.shards.iter() {
            let counts = shard.lock().unwrap_or_else(|p| p.into_inner());
            clients += counts.len();
            for (&client, &count) in counts.iter() {
                if top.len() < TOP_CLIENTS || count > top[TOP_CLIENTS - 1].1 {
                    top.push((client, count));
                    top.sort_by_key(|a| std::cmp::Reverse(a.1));
                    top.truncate(TOP_CLIENTS);
                }
            }
        }
        Stats {
            open: self.open(),
            clients,
            refused_total: self.refused[Refused::Total as usize].load(Ordering::Relaxed),
            refused_per_client: self.refused[Refused::PerClient as usize].load(Ordering::Relaxed),
            top,
        }
    }

    fn shard(&self, client: Client) -> std::sync::MutexGuard<'_, HashMap<Client, u32>> {
        let index = self.shard_of.hash_one(client) as usize % SHARDS;
        self.shards[index].lock().unwrap_or_else(|p| p.into_inner())
    }

    fn release(&self, client: Client) {
        let mut counts = self.shard(client);
        if let Some(count) = counts.get_mut(&client) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&client);
            }
        }
    }

    fn refuse(&self, kind: Refused, client: Option<Client>, caps: Caps) {
        let refused = self.refused[kind as usize].fetch_add(1, Ordering::Relaxed) + 1;
        let now = self.epoch.elapsed().as_millis() as u64;
        let last = &self.reported[kind as usize];
        let previous = last.load(Ordering::Relaxed);
        if (previous != 0 && now.saturating_sub(previous) < 1000)
            || last
                .compare_exchange(previous, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        match (kind, client) {
            // At capacity: the operator needs to know, whoever caused it.
            (Refused::Total, _) => anomaly(
                Blame::Ours,
                "connection refused: max_connections reached",
                &format!(
                    "{} open; {refused} refused since start (raise max_connections or the open-file limit)",
                    caps.total
                ),
                None,
            ),
            (Refused::PerClient, client) => anomaly(
                Blame::Peer,
                "connection refused: max_connections_per_ip reached",
                &format!(
                    "{} has {} open; {refused} refused since start",
                    client.map_or_else(String::new, |c| c.to_string()),
                    caps.per_client.unwrap_or(0)
                ),
                None,
            ),
        }
    }
}

/// Half the descriptors left after the reserve: a proxied connection
/// usually holds an upstream connection too.
fn auto_total(descriptors: u64) -> usize {
    let usable = descriptors.saturating_sub(RESERVED_DESCRIPTORS) / 2;
    usize::try_from(usable)
        .unwrap_or(usize::MAX)
        .max(MIN_AUTO_TOTAL)
}

/// An admitted connection. Dropping it gives the slots back.
pub struct Admitted {
    admission: Arc<Admission>,
    client: Option<Client>,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        if let Some(client) = self.client {
            self.admission.release(client);
        }
        self.admission.open.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    const CAPS: Caps = Caps {
        total: 10,
        per_client: Some(3),
    };

    #[test]
    fn one_client_gets_its_share_and_no_more() {
        let admission = Arc::new(Admission::new());
        let mine: Vec<Admitted> = (0..3)
            .map(|_| admission.admit(ip("192.0.2.7"), CAPS, false).unwrap())
            .collect();
        assert_eq!(
            admission.admit(ip("192.0.2.7"), CAPS, false).err(),
            Some(Refused::PerClient)
        );
        assert_eq!(admission.open(), 3, "the refused one gave its slot back");
        admission.admit(ip("192.0.2.8"), CAPS, false).unwrap();
        drop(mine);
        let stats = admission.stats();
        assert_eq!(
            (stats.open, stats.clients),
            (0, 0),
            "released and forgotten"
        );
        assert_eq!(stats.refused_per_client, 1);
        admission.admit(ip("192.0.2.7"), CAPS, false).unwrap();
    }

    #[test]
    fn ipv4_mapped_peers_are_ipv4_and_ipv6_counts_per_64() {
        // The dual-stack listeners report IPv4 clients as ::ffff:a.b.c.d. As
        // IPv6 /64s they would all be one client and share one allowance.
        assert_eq!(
            Client::of(ip("::ffff:192.0.2.7")),
            Client::of(ip("192.0.2.7"))
        );
        assert_ne!(
            Client::of(ip("::ffff:192.0.2.7")),
            Client::of(ip("::ffff:192.0.2.8"))
        );
        assert_eq!(
            Client::of(ip("2001:db8:1:2::1")),
            Client::of(ip("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(
            Client::of(ip("2001:db8:1:2::1")),
            Client::of(ip("2001:db8:1:3::1"))
        );
        assert_eq!(
            Client::of(ip("2001:db8:1:2::1")).to_string(),
            "2001:db8:1:2::/64"
        );
        assert_eq!(Client::of(ip("::ffff:192.0.2.7")).to_string(), "192.0.2.7");

        let admission = Arc::new(Admission::new());
        let _held: Vec<Admitted> = (1..=3)
            .map(|n| {
                admission
                    .admit(ip(&format!("2001:db8::{n}")), CAPS, false)
                    .unwrap()
            })
            .collect();
        assert!(
            admission.admit(ip("2001:db8::99"), CAPS, false).is_err(),
            "same /64"
        );
        admission
            .admit(ip("::ffff:192.0.2.1"), CAPS, false)
            .unwrap();
    }

    #[test]
    fn the_total_cap_holds_across_clients_and_trusted_proxies_skip_the_share() {
        let admission = Arc::new(Admission::new());
        // A trusted proxy carries many clients: past the share of 3.
        let mut held: Vec<Admitted> = (0..5)
            .map(|_| admission.admit(ip("10.0.0.1"), CAPS, true).unwrap())
            .collect();
        for n in 0..5 {
            held.push(
                admission
                    .admit(ip(&format!("10.0.1.{n}")), CAPS, false)
                    .unwrap(),
            );
        }
        assert_eq!(
            admission.admit(ip("10.0.2.1"), CAPS, true).err(),
            Some(Refused::Total),
            "exempt from the share, not from the total"
        );
        assert_eq!(admission.stats().refused_total, 1);
        held.pop();
        admission.admit(ip("10.0.2.1"), CAPS, false).unwrap();
    }

    #[test]
    fn quic_is_counted_in_total_first_and_per_client_once_validated() {
        let admission = Arc::new(Admission::new());
        // Forged Initials in a victim's name take no share of theirs.
        let forged: Vec<Admitted> = (0..5)
            .map(|_| admission.admit_unvalidated(CAPS).unwrap())
            .collect();
        let victim: Vec<Admitted> = (0..3)
            .map(|_| admission.admit(ip("198.51.100.1"), CAPS, false).unwrap())
            .collect();
        assert_eq!(admission.open(), 8);
        let mut validated = admission.admit_unvalidated(CAPS).unwrap();
        assert_eq!(
            admission.claim(&mut validated, ip("198.51.100.1"), CAPS),
            Err(Refused::PerClient),
            "a real fourth connection is over the share"
        );
        drop((forged, victim, validated));
        assert_eq!(admission.stats().open, 0);
        assert_eq!(admission.stats().clients, 0);
    }

    #[test]
    fn caps_come_from_the_config_or_the_descriptor_limit() {
        assert_eq!(auto_total(1_048_576), 524_160, "systemd's LimitNOFILE");
        assert_eq!(auto_total(1024), 384);
        assert_eq!(auto_total(100), MIN_AUTO_TOTAL);
        let admission = Admission::new();
        let config = caph_config::load_str("t", "http://a.com {\n}\n", &|_| None).unwrap();
        let caps = admission.caps(&config.global);
        assert_eq!(caps.per_client, Some(512));
        let (soft, _) = caph_sys::open_files_limit().unwrap();
        assert_eq!(caps.total, auto_total(soft));
    }

    #[test]
    fn status_lists_the_heaviest_clients() {
        let admission = Arc::new(Admission::new());
        let caps = Caps {
            total: 1000,
            per_client: Some(100),
        };
        let mut held = Vec::new();
        for (n, count) in [(1, 4), (2, 9), (3, 1), (4, 7), (5, 2), (6, 8), (7, 3)] {
            for _ in 0..count {
                held.push(
                    admission
                        .admit(ip(&format!("203.0.113.{n}")), caps, false)
                        .unwrap(),
                );
            }
        }
        let top: Vec<(String, u32)> = admission
            .stats()
            .top
            .iter()
            .map(|(c, n)| (c.to_string(), *n))
            .collect();
        assert_eq!(
            top,
            [
                ("203.0.113.2".to_owned(), 9),
                ("203.0.113.6".to_owned(), 8),
                ("203.0.113.4".to_owned(), 7),
                ("203.0.113.1".to_owned(), 4),
                ("203.0.113.7".to_owned(), 3),
            ]
        );
    }
}
