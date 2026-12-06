//! Upstreams: address resolution and connection pools (the balancing
//! policies are in `balance.rs`).
//!
//! One [`Upstream`] exists per distinct address in the registry and is shared
//! by every route and every config generation that names it, so pooled
//! connections survive reloads. Host names are resolved by a background task
//! (never on the request path). Pools are LIFO so a few hot connections stay
//! warm; every checkout probes liveness first, which catches upstreams that
//! closed an idle connection. Balancers skip upstreams passive health has
//! ejected ([`crate::health`]) unless every candidate is down.

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use caph_config::{Transport, UpstreamAddr};
use tokio::net::TcpStream;

use caph_http::hpack::FieldList;

use crate::{
    balance::Latency,
    h2up::H2Conn,
    health::Health,
    upconn::{TlsFailure, TlsTarget, UpstreamStream},
};

/// Idle connections kept per upstream and worker.
const MAX_IDLE: usize = 256;
/// How often host-name upstreams are re-resolved.
const DNS_REFRESH: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Registry {
    map: Mutex<HashMap<UpstreamAddr, Arc<Upstream>>>,
}

impl Registry {
    /// The upstream for `addr`, created on first use. `tls` replaces the
    /// settings new connections use (a reloaded CA file takes effect);
    /// pooled connections were verified when they were opened.
    pub fn get(&self, addr: &UpstreamAddr, tls: Option<Arc<TlsTarget>>) -> Arc<Upstream> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let upstream = Arc::clone(
            map.entry(addr.clone())
                .or_insert_with(|| Arc::new(Upstream::new(addr.clone()))),
        );
        *upstream.tls.write().unwrap_or_else(|p| p.into_inner()) = tls;
        upstream
    }

    /// Forgets upstreams no longer named by any route. In-flight requests keep
    /// theirs alive through their own `Arc`.
    pub fn retain(&self, used: &HashSet<UpstreamAddr>) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|addr, _| used.contains(addr));
    }

    /// Every upstream, for `caph status`.
    pub fn all(&self) -> Vec<Arc<Upstream>> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Periodic housekeeping: drop expired or dead idle connections and
    /// re-resolve host names. Runs until the process exits.
    pub async fn maintain(self: Arc<Self>, beat: caph_obs::tasks::Heartbeat) {
        let mut last_dns = Instant::now();
        loop {
            beat.beat();
            tokio::time::sleep(Duration::from_secs(5)).await;
            let upstreams = self.all();
            for upstream in &upstreams {
                upstream.reap();
            }
            if last_dns.elapsed() >= DNS_REFRESH {
                last_dns = Instant::now();
                for upstream in upstreams.into_iter().filter(|u| u.dynamic) {
                    beat.beat();
                    let _ = tokio::task::spawn_blocking(move || upstream.resolve()).await;
                }
            }
        }
    }
}

pub struct Upstream {
    pub addr: UpstreamAddr,
    /// `host:port`, for logs and error messages.
    pub label: Arc<str>,
    /// True when `addr.host` is a name that needs DNS.
    dynamic: bool,
    resolved: RwLock<Arc<[SocketAddr]>>,
    in_flight: AtomicUsize,
    /// Idle connections per worker (slot 0: the main runtime): a socket is
    /// registered with the runtime that opened it, so reusing it on another
    /// thread would bring back the cross-thread wakeups workers avoid.
    idle: Box<[Mutex<Vec<Idle>>]>,
    /// HTTP/2 connections per worker, each carrying many requests at once.
    h2: Box<[Mutex<H2Slot>]>,
    /// For an `https://` upstream: how to open TLS.
    tls: RwLock<Option<Arc<TlsTarget>>>,
    pub health: Health,
    /// Time to the response head, for `p2c_ewma`.
    pub latency: Latency,
    /// Identity for the rendezvous-hash policies.
    pub label_hash: u64,
}

/// Pool slots: one per possible worker plus the main runtime.
fn pool_slots() -> usize {
    static SLOTS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SLOTS.get_or_init(|| crate::workers::Workers::default_count() + 1)
}

struct Idle {
    stream: UpstreamStream,
    expires: Instant,
}

/// One thread's HTTP/2 connections to an upstream.
#[derive(Default)]
pub struct H2Slot {
    pub conns: Vec<Arc<H2Conn>>,
    /// A connection one request is opening; others wait for it instead of
    /// each opening their own (the point of HTTP/2 is to share one).
    pub dialing: Option<Arc<Dial>>,
}

/// The outcome of a connection being opened, for the requests waiting on it.
#[derive(Default)]
pub struct Dial {
    pub done: tokio::sync::Notify,
    /// `Some` once finished: the failure's response, or `None` on success.
    pub failure: Mutex<Option<Option<crate::forward::Failure>>>,
}

#[derive(Debug)]
pub enum ConnectError {
    /// The name resolved to no address.
    NoAddress,
    Timeout,
    Io(io::Error),
    /// The TLS handshake with an `https://` upstream failed.
    Tls(TlsFailure),
    /// Connected, but the upstream does not speak what we asked for (an
    /// HTTP/2 upstream refused ALPN `h2` or answered the preface wrongly).
    Protocol(String),
}

impl Upstream {
    fn new(addr: UpstreamAddr) -> Upstream {
        let literal = addr.host.parse::<IpAddr>().ok();
        let upstream = Upstream {
            label: Arc::from(addr.label()),
            dynamic: literal.is_none(),
            resolved: RwLock::new(
                literal
                    .map(|ip| vec![SocketAddr::new(ip, addr.port)])
                    .unwrap_or_default()
                    .into(),
            ),
            in_flight: AtomicUsize::new(0),
            idle: (0..pool_slots()).map(|_| Mutex::default()).collect(),
            h2: (0..pool_slots()).map(|_| Mutex::default()).collect(),
            tls: RwLock::new(None),
            latency: Latency::default(),
            label_hash: crate::balance::label_hash(&addr.label()),
            health: Health::default(),
            addr,
        };
        if upstream.dynamic {
            // First resolution happens once, at load, off the request path.
            upstream.resolve();
        }
        upstream
    }

    /// Blocking DNS lookup; call from startup or `spawn_blocking` only.
    fn resolve(&self) {
        match (self.addr.host.as_str(), self.addr.port).to_socket_addrs() {
            Ok(addrs) => {
                let addrs: Arc<[SocketAddr]> = addrs.collect::<Vec<_>>().into();
                if !addrs.is_empty() {
                    *self.resolved.write().unwrap_or_else(|p| p.into_inner()) = addrs;
                }
            }
            Err(e) => caph_obs::warn!("resolving upstream {} failed: {e}", self.label),
        }
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Counts a request against this upstream until the guard drops.
    pub fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        InFlight(Arc::clone(self))
    }

    /// This thread's pool slot.
    fn slot() -> usize {
        // `pool_slots` is at least 2: the main runtime plus one worker.
        crate::workers::current().map_or(0, |i| 1 + i % (pool_slots() - 1))
    }

    /// This thread's slot of the idle pool.
    fn idle_here(&self) -> std::sync::MutexGuard<'_, Vec<Idle>> {
        self.idle[Self::slot()]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// This thread's HTTP/2 connections.
    pub fn h2_here(&self) -> std::sync::MutexGuard<'_, H2Slot> {
        self.h2[Self::slot()]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// A new stream on one of this thread's HTTP/2 connections that has
    /// room; connections that can take no more streams are dropped.
    pub fn h2_open(slot: &mut H2Slot, fields: &FieldList, end_stream: bool) -> crate::h2up::Open {
        slot.conns.retain(|conn| conn.is_usable());
        for conn in &slot.conns {
            match conn.open(fields, end_stream) {
                crate::h2up::Open::Full => continue,
                other => return other,
            }
        }
        crate::h2up::Open::Full
    }

    /// A pooled connection that is still open, most recent first.
    pub fn checkout(&self) -> Option<UpstreamStream> {
        let mut idle = self.idle_here();
        let now = Instant::now();
        while let Some(mut conn) = idle.pop() {
            if conn.expires > now && conn.stream.idle_and_open() {
                return Some(conn.stream);
            }
        }
        None
    }

    pub fn checkin(&self, stream: UpstreamStream, keep_for: Duration) {
        if keep_for.is_zero() {
            return;
        }
        let mut idle = self.idle_here();
        if idle.len() < MAX_IDLE {
            idle.push(Idle {
                stream,
                expires: Instant::now() + keep_for,
            });
        }
    }

    fn reap(&self) {
        let now = Instant::now();
        for slot in &self.idle {
            slot.lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain_mut(|c| c.expires > now && c.stream.idle_and_open());
        }
        for slot in &self.h2 {
            slot.lock()
                .unwrap_or_else(|p| p.into_inner())
                .conns
                .retain(|conn| conn.is_usable());
        }
    }

    /// A new connection, TLS included for an `https://` upstream, within
    /// `timeout` per address tried.
    pub async fn connect(&self, timeout: Duration) -> Result<UpstreamStream, ConnectError> {
        let addrs = Arc::clone(&self.resolved.read().unwrap_or_else(|p| p.into_inner()));
        if addrs.is_empty() {
            return Err(ConnectError::NoAddress);
        }
        let tls = self.tls.read().unwrap_or_else(|p| p.into_inner()).clone();
        let mut last = ConnectError::NoAddress;
        for addr in addrs.iter() {
            let deadline = tokio::time::Instant::now() + timeout;
            let stream = match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    last = ConnectError::Io(e);
                    continue;
                }
                Err(_) => {
                    last = ConnectError::Timeout;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let Some(tls) = &tls else {
                return Ok(UpstreamStream::Plain(stream));
            };
            let handshake = caph_tls::connect(stream, Arc::clone(&tls.config), tls.name.clone());
            match tokio::time::timeout_at(deadline, handshake).await {
                // RFC 9113 section 3.2: HTTP/2 over TLS needs ALPN "h2"; a
                // server that ignores ALPN would get a preface it cannot read.
                Ok(Ok(stream))
                    if self.addr.transport == Transport::Http2
                        && stream.alpn_protocol() != Some(b"h2") =>
                {
                    last = ConnectError::Protocol("it did not agree to HTTP/2 (ALPN h2)".into());
                }
                Ok(Ok(stream)) => return Ok(UpstreamStream::Tls(Box::new(stream))),
                Ok(Err(e)) => last = ConnectError::Tls(TlsFailure::of(&e)),
                Err(_) => last = ConnectError::Timeout,
            }
        }
        Err(last)
    }
}

pub struct InFlight(Arc<Upstream>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_flight_guard_counts() {
        let registry = Registry::default();
        let upstream = registry.get(
            &UpstreamAddr {
                host: "127.0.0.1".into(),
                port: 9000,
                tls: None,
                transport: Default::default(),
            },
            None,
        );
        let guard = upstream.begin();
        assert_eq!(upstream.in_flight(), 1);
        drop(guard);
        assert_eq!(upstream.in_flight(), 0);
    }
}
