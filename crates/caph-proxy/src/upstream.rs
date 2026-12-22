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
    future::Future,
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use caph_config::{Transport, UpstreamAddr, UpstreamTarget};
use tokio::net::{TcpStream, UnixStream};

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
/// Per-upstream bound on background DNS resolution so unreachable resolvers
/// cannot starve the supervisor heartbeat.
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Registry {
    map: Mutex<HashMap<UpstreamAddr, Arc<Upstream>>>,
}

impl Registry {
    /// The upstream for `addr`, created on first use. `tls` replaces the
    /// settings new connections use (a reloaded CA file takes effect);
    /// pooled connections were verified when they were opened.
    pub fn get(&self, addr: &UpstreamAddr, tls: Option<Arc<TlsTarget>>) -> Arc<Upstream> {
        let mut created = false;
        let upstream = {
            let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
            let upstream = Arc::clone(map.entry(addr.clone()).or_insert_with(|| {
                created = true;
                Arc::new(Upstream::new(addr.clone()))
            }));
            *upstream.tls.write().unwrap_or_else(|p| p.into_inner()) = tls;
            upstream
        };
        if created && upstream.dynamic {
            // Resolve outside `Registry::map` so slow DNS never blocks other
            // callers reading the registry.
            upstream.resolve();
        }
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
                    let UpstreamTarget::Tcp { host, port } = &upstream.addr.target else {
                        continue;
                    };
                    beat.beat();
                    let host = host.clone();
                    let port = *port;
                    refresh_bounded(&upstream, DNS_RESOLVE_TIMEOUT, move || {
                        lookup_addrs(&host, port)
                    })
                    .await;
                    beat.beat();
                }
            }
        }
    }
}

fn lookup_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// Runs a blocking DNS lookup with a hard timeout and publishes the result into
/// `upstream` ONLY on the caller side if the lookup finished in time. A slow
/// timed-out blocking thread holds no reference to `upstream`, so it can never
/// later overwrite fresher addresses, and `JoinError` is not treated as success.
async fn refresh_bounded<F>(upstream: &Upstream, limit: Duration, lookup: F) -> bool
where
    F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    match tokio::time::timeout(limit, tokio::task::spawn_blocking(lookup)).await {
        Ok(Ok(Ok(addrs))) => {
            upstream.publish_resolved(addrs);
            true
        }
        Ok(Ok(Err(e))) => {
            caph_obs::warn!("resolving upstream {} failed: {e}", upstream.label);
            true
        }
        Ok(Err(e)) => {
            caph_obs::warn!("resolving upstream {} task failed: {e}", upstream.label);
            false
        }
        Err(_) => {
            caph_obs::warn!(
                "resolving upstream {} timed out after {}s",
                upstream.label,
                limit.as_secs()
            );
            false
        }
    }
}

pub struct Upstream {
    pub addr: UpstreamAddr,
    /// Display label (such as `host:port` or `unix:/path`), for logs and errors.
    pub label: Arc<str>,
    /// True when `addr.target` is a TCP host name that needs DNS.
    dynamic: bool,
    resolved: RwLock<Arc<[SocketAddr]>>,
    in_flight: AtomicUsize,
    /// Idle connections for the main runtime and per worker thread: a socket
    /// is registered with the runtime that opened it, so keeping one slot per
    /// worker avoids cross-thread wakeups.
    idle_main: Mutex<Vec<Idle>>,
    idle_workers: Box<[Mutex<Vec<Idle>>]>,
    /// HTTP/2 connections for the main runtime and per worker thread, each
    /// carrying many requests at once.
    h2_main: Mutex<H2Slot>,
    h2_workers: Box<[Mutex<H2Slot>]>,
    /// For an `https://` upstream: how to open TLS.
    tls: RwLock<Option<Arc<TlsTarget>>>,
    pub health: Health,
    /// Time to the response head, for `p2c_ewma`.
    pub latency: Latency,
    /// Identity for the rendezvous-hash policies.
    pub label_hash: u64,
}

/// Worker pool slots: one per core (`available_parallelism`).
fn worker_slots() -> usize {
    static SLOTS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SLOTS.get_or_init(crate::workers::Workers::default_count)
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
        let (dynamic, resolved) = match &addr.target {
            UpstreamTarget::Tcp { host, port } => match host.parse::<IpAddr>().ok() {
                Some(ip) => (false, vec![SocketAddr::new(ip, *port)]),
                None => (true, Vec::new()),
            },
            UpstreamTarget::Unix(_) => (false, Vec::new()),
        };
        let slots = worker_slots();
        Upstream {
            label: Arc::from(addr.label()),
            dynamic,
            resolved: RwLock::new(resolved.into()),
            in_flight: AtomicUsize::new(0),
            idle_main: Mutex::default(),
            idle_workers: (0..slots).map(|_| Mutex::default()).collect(),
            h2_main: Mutex::default(),
            h2_workers: (0..slots).map(|_| Mutex::default()).collect(),
            tls: RwLock::new(None),
            latency: Latency::default(),
            label_hash: crate::balance::label_hash(&addr.label()),
            health: Health::default(),
            addr,
        }
    }

    fn publish_resolved(&self, addrs: Vec<SocketAddr>) {
        if !addrs.is_empty() {
            *self.resolved.write().unwrap_or_else(|p| p.into_inner()) = addrs.into();
        }
    }

    /// Blocking DNS lookup; call from startup or `spawn_blocking` only.
    fn resolve(&self) {
        let UpstreamTarget::Tcp { host, port } = &self.addr.target else {
            return;
        };
        match lookup_addrs(host, *port) {
            Ok(addrs) => self.publish_resolved(addrs),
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

    /// This thread's slot of the idle pool.
    fn idle_here(&self) -> std::sync::MutexGuard<'_, Vec<Idle>> {
        let slot = crate::workers::current()
            .and_then(|i| self.idle_workers.get(i))
            .unwrap_or(&self.idle_main);
        slot.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// This thread's HTTP/2 connections.
    pub fn h2_here(&self) -> std::sync::MutexGuard<'_, H2Slot> {
        let slot = crate::workers::current()
            .and_then(|i| self.h2_workers.get(i))
            .unwrap_or(&self.h2_main);
        slot.lock().unwrap_or_else(|p| p.into_inner())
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
        for slot in std::iter::once(&self.idle_main).chain(self.idle_workers.iter()) {
            slot.lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain_mut(|c| c.expires > now && c.stream.idle_and_open());
        }
        for slot in std::iter::once(&self.h2_main).chain(self.h2_workers.iter()) {
            slot.lock()
                .unwrap_or_else(|p| p.into_inner())
                .conns
                .retain(|conn| conn.is_usable());
        }
    }

    /// A new connection, TLS included for an `https://` upstream, within
    /// `timeout` per address tried.
    pub async fn connect(&self, timeout: Duration) -> Result<UpstreamStream, ConnectError> {
        if let UpstreamTarget::Unix(path) = &self.addr.target {
            // Defense in depth: config validation and `TlsTarget::for_upstream`
            // already reject TLS on Unix upstreams; fail closed here too.
            if self.addr.tls.is_some()
                || self.tls.read().unwrap_or_else(|p| p.into_inner()).is_some()
            {
                return Err(ConnectError::Protocol(
                    "TLS is not supported on Unix domain socket upstreams".into(),
                ));
            }
            return match tokio::time::timeout(timeout, UnixStream::connect(path)).await {
                Ok(Ok(stream)) => Ok(UpstreamStream::Unix(stream)),
                Ok(Err(e)) => Err(ConnectError::Io(e)),
                Err(_) => Err(ConnectError::Timeout),
            };
        }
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
            match connect_tls(
                stream,
                Arc::clone(tls),
                deadline,
                self.addr.transport == Transport::Http2,
            )
            .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => last = err,
            }
        }
        Err(last)
    }
}

/// Out-of-line boxed TLS upstream handshake so plain TCP and Unix upstream
/// dials do not carry `rustls::ClientConnection` (~12 KiB) on `Upstream::connect`'s stack.
#[cold]
#[inline(never)]
fn connect_tls(
    stream: TcpStream,
    tls: Arc<TlsTarget>,
    deadline: tokio::time::Instant,
    require_h2: bool,
) -> Pin<Box<dyn Future<Output = Result<UpstreamStream, ConnectError>> + Send>> {
    Box::pin(async move {
        let handshake = caph_tls::connect(stream, Arc::clone(&tls.config), tls.name.clone());
        match tokio::time::timeout_at(deadline, handshake).await {
            // RFC 9113 section 3.2: HTTP/2 over TLS needs ALPN "h2"; a
            // server that ignores ALPN would get a preface it cannot read.
            Ok(Ok(stream)) if require_h2 && stream.alpn_protocol() != Some(b"h2") => Err(
                ConnectError::Protocol("it did not agree to HTTP/2 (ALPN h2)".into()),
            ),
            Ok(Ok(stream)) => Ok(UpstreamStream::Tls(Box::new(stream))),
            Ok(Err(e)) => Err(ConnectError::Tls(TlsFailure::of(&e))),
            Err(_) => Err(ConnectError::Timeout),
        }
    })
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
        let upstream = registry.get(&UpstreamAddr::tcp("127.0.0.1", 9000), None);
        let guard = upstream.begin();
        assert_eq!(upstream.in_flight(), 1);
        drop(guard);
        assert_eq!(upstream.in_flight(), 0);
    }

    #[test]
    fn unix_upstream_skips_dns_and_rejects_tls() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let upstream = Upstream::new(UpstreamAddr::unix("/tmp/caph-nonexistent-unit.sock"));
            assert!(!upstream.dynamic);
            assert!(upstream.resolved.read().unwrap().is_empty());
            assert_eq!(&*upstream.label, "unix:/tmp/caph-nonexistent-unit.sock");

            let mut tls_addr = UpstreamAddr::unix("/tmp/caph-nonexistent-unit.sock");
            tls_addr.tls = Some(caph_config::UpstreamTls::default());
            let tls_upstream = Upstream::new(tls_addr);
            let err = tls_upstream
                .connect(Duration::from_secs(1))
                .await
                .err()
                .expect("TLS over Unix must fail closed");
            assert!(matches!(err, ConnectError::Protocol(_)), "{err:?}");
        });
    }

    #[test]
    fn bounded_resolve_times_out_and_never_overwrites_fresher_addresses() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let upstream = Upstream::new(UpstreamAddr::tcp("app.example.test", 9000));
            let stale: SocketAddr = "127.0.0.99:9000".parse().unwrap();
            let fresh: SocketAddr = "127.0.0.2:9000".parse().unwrap();

            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            let started = Instant::now();
            let completed = refresh_bounded(&upstream, Duration::from_millis(50), move || {
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
                let _ = done_tx.send(());
                Ok(vec![stale])
            })
            .await;
            assert!(!completed, "stalled lookup must time out");
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "timeout returned promptly: {:?}",
                started.elapsed()
            );

            // A newer refresh succeeds with `fresh`, then the slow timed-out
            // thread finally finishes returning `stale`.
            assert!(
                refresh_bounded(&upstream, Duration::from_secs(1), move || Ok(vec![fresh])).await
            );
            assert_eq!(upstream.resolved.read().unwrap().as_ref(), &[fresh]);

            let _ = release_tx.send(());
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("slow blocking thread finished");
            tokio::task::yield_now().await;
            assert_eq!(
                upstream.resolved.read().unwrap().as_ref(),
                &[fresh],
                "timed-out blocking lookup must never overwrite fresher addresses"
            );

            // A panicking blocking lookup returns false and leaves addresses intact.
            let panicked = refresh_bounded(
                &upstream,
                Duration::from_secs(1),
                || -> io::Result<Vec<SocketAddr>> {
                    panic!("simulated dns thread panic");
                },
            )
            .await;
            assert!(!panicked, "JoinError must not be treated as success");
            assert_eq!(upstream.resolved.read().unwrap().as_ref(), &[fresh]);
        });
    }

    #[test]
    fn pool_slots_isolate_workers_and_fall_back_safely_without_modulo() {
        let idle_addr = |u: &Upstream| &*u.idle_here() as *const Vec<Idle> as usize;
        let h2_addr = |u: &Upstream| &*u.h2_here() as *const H2Slot as usize;

        let upstream = Arc::new(Upstream::new(UpstreamAddr::tcp("127.0.0.1", 9000)));
        let main_idle_ptr = idle_addr(&upstream);
        let main_h2_ptr = h2_addr(&upstream);

        let workers = crate::workers::Workers::start(2).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        for handle in workers.handles() {
            let tx = tx.clone();
            let u = Arc::clone(&upstream);
            handle.spawn(async move {
                let idx = crate::workers::current().unwrap();
                tx.send((idx, idle_addr(&u), h2_addr(&u))).unwrap();
            });
        }
        let mut seen = [rx.recv().unwrap(), rx.recv().unwrap()];
        seen.sort_by_key(|(idx, _, _)| *idx);
        assert_ne!(seen[0].1, main_idle_ptr);
        assert_ne!(seen[0].2, main_h2_ptr);
        if upstream.idle_workers.len() >= 2 {
            assert_ne!(seen[0].1, seen[1].1);
            assert_ne!(seen[0].2, seen[1].2);
        }
        drop(workers);

        // Out-of-range worker index (e.g. inherited worker count exceeding
        // current `available_parallelism`) falls back cleanly to the main slot.
        let mut empty_workers = Upstream::new(UpstreamAddr::tcp("127.0.0.1", 9001));
        empty_workers.idle_workers = Box::new([]);
        empty_workers.h2_workers = Box::new([]);
        let empty_workers = Arc::new(empty_workers);
        let fallback_idle = idle_addr(&empty_workers);
        let fallback_h2 = h2_addr(&empty_workers);
        let workers = crate::workers::Workers::start(1).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let u = Arc::clone(&empty_workers);
        workers.handles().next().unwrap().spawn(async move {
            tx.send((idle_addr(&u), h2_addr(&u))).unwrap();
        });
        let (w_idle, w_h2) = rx.recv().unwrap();
        assert_eq!(w_idle, fallback_idle);
        assert_eq!(w_h2, fallback_h2);
    }
}
