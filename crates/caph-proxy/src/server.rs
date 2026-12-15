//! Accepting connections and serving requests on them.
//!
//! An accept loop ([`accept_on`], started by [`Listeners`](crate::listeners))
//! admits each connection and spawns [`serve_connection`]: read a head, route
//! it, run the matching handler, log it, and loop while keep-alive allows.
//! Routing walks the site's routes in file order; `rewrite` changes the path
//! and keeps walking, and the first other match answers.

use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use caph_config::{Handler, RequestVars};
use caph_http::{
    buf::RecvBuf,
    h1::Limits,
    io::shutdown,
    uri::{ParsedTarget, TargetForm, parse_target_ref},
};
use caph_obs::tasks::Heartbeat;
use tokio::{net::TcpListener, sync::watch};

use crate::{
    admission::Admitted,
    conn::{Client, HeadRead, Quiet, Stream, deadline_after, host_without_port},
    downstream::{ConnInfo, Downstream},
    files,
    forward::{self, Outcome, Request},
    local::{self, Local},
    runtime::{Runtime, Shared},
    supervise::TICK,
};

/// Bounds graceful close and error-rejection writes so a stalled peer cannot
/// pin tasks, admission slots, or shutdown drain until TCP RTO
/// (RFC 8446 section 6.1).
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// RAII counter for `Shared::connections`: increments on accept/spawn (closing
/// the accept-to-TLS-handshake drain window) and decrements on drop, including
/// on task unwind or parked-registry teardown.
pub(crate) struct ConnGuard(Arc<Shared>);

impl ConnGuard {
    pub(crate) fn new(shared: Arc<Shared>) -> ConnGuard {
        shared.connections.fetch_add(1, Ordering::Relaxed);
        ConnGuard(shared)
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves connections from an already bound listener until `stop` fires.
/// Public so tests and future socket activation can supply the listener.
pub async fn accept_loop(
    shared: Arc<Shared>,
    listener: TcpListener,
    port: u16,
    tls: bool,
    stop: watch::Receiver<bool>,
) {
    accept_on(
        shared,
        Arc::new(listener),
        port,
        tls,
        stop,
        Heartbeat::detached(),
    )
    .await;
}

/// The accept loop itself, on a shared listener so a supervised restart can
/// reuse the bound socket. Beats on every accept and every [`TICK`].
pub async fn accept_on(
    shared: Arc<Shared>,
    listener: Arc<TcpListener>,
    port: u16,
    tls: bool,
    mut stop: watch::Receiver<bool>,
    beat: Heartbeat,
) {
    use caph_http::io::{Either, race};
    let mut shutdown_signal = shared.shutdown_signal();
    let mut runtime = shared.current();
    loop {
        beat.beat();
        if *stop.borrow() || *shutdown_signal.borrow() {
            return;
        }
        // Cancel safety: `accept` is cancel-safe, so a tick or a stop loses
        // no connection.
        let accepted = race(
            listener.accept(),
            race(
                race(until_set(&mut stop), until_set(&mut shutdown_signal)),
                tokio::time::sleep(TICK),
            ),
        )
        .await;
        match accepted {
            Either::Left(Ok((stream, peer))) => {
                if runtime.generation != shared.generation() {
                    runtime = shared.current();
                }
                let global = &runtime.config.global;
                let caps = shared.admission.caps(global);
                let Ok(admitted) =
                    shared
                        .admission
                        .admit(peer.ip(), caps, global.trusts(peer.ip()))
                else {
                    continue; // dropping `stream` closes it, unread
                };
                let _ = stream.set_nodelay(true);
                let shared = Arc::clone(&shared);
                let conn = ConnGuard::new(Arc::clone(&shared));
                // Both guards live across handshake, active serving, and idle
                // parking so neither admission nor shutdown drain leaks.
                if tls {
                    tokio::spawn(async move {
                        let _admitted = admitted;
                        handshake_then_serve(shared, stream, peer, port, conn).await;
                    });
                } else {
                    tokio::spawn(serve_plain(
                        shared, stream, peer, port, admitted, conn, None,
                    ));
                }
            }
            Either::Left(Err(e)) => {
                // Out of file descriptors: back off instead of spinning.
                caph_obs::warn!("accept on port {port} failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Either::Right(Either::Left(_)) => return,
            Either::Right(Either::Right(())) => {} // heartbeat tick
        }
    }
}

/// What a parked socket brings back to a new active task.
pub(crate) struct Resumed {
    /// The idle deadline it was parked with.
    pub(crate) parked_until: Instant,
    /// Whether it holds a disarmed registration in the worker's idle epoll.
    pub(crate) cold: bool,
    /// Bytes the registry already read.
    pub(crate) buf: RecvBuf,
}

/// An active plain connection. On a quiet keep-alive boundary, move its
/// socket and admission guard to the worker's compact idle registry. No task
/// survives that handoff; a ready socket starts a new active task.
pub(crate) async fn serve_plain(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    resumed: Option<Resumed>,
) {
    let cold = resumed.as_ref().is_some_and(|r| r.cold);
    let (mut stream, park) = serve_plain_active(&shared, stream, peer, port, resumed).await;
    // Active request bursts keep their promised next request. Once genuinely
    // idle, a server may close the persistent socket (RFC 9112 section 9.6).
    if let Some((deadline, warm)) = park {
        let park = crate::idle::Park {
            deadline,
            cold,
            warm,
        };
        crate::idle::park(stream, shared, peer, port, admitted, conn, park);
        return;
    }
    // RFC 8446 section 6.1: bound close so a stalled peer cannot hold slots.
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, shutdown(&mut stream)).await;
    drop(conn);
    drop(admitted);
}

fn plain_burst_window() -> Duration {
    #[cfg(feature = "idle-profile")]
    {
        static WINDOW: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
        *WINDOW.get_or_init(|| {
            Duration::from_millis(
                std::env::var("CAPH_PROFILE_BURST_MS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10),
            )
        })
    }
    #[cfg(not(feature = "idle-profile"))]
    Duration::from_millis(10)
}

/// The slowest request rhythm that keeps a plain connection active: a client
/// back within a second is active, and parking it would cost more CPU per
/// request than the memory it frees for so short a time is worth.
const STEADY_GAP: Duration = Duration::from_secs(1);

/// How long a plain connection stays active after a response before parking.
/// A client that just paused `gap` between requests is likely to pause about
/// as long again, so a steady rhythm (a request every 17 ms, or 800 ms) stays
/// active for three times its pause instead of paying a park and a wake on
/// every request. Three, not two: the previous window's deadline stays armed
/// in the worker's driver until the next wait moves it, and at twice the pause
/// it would fall right when the next request is due, waking the worker for
/// nothing just before it. A slower rhythm parks at once: a window would only
/// cost a timer and a wake-up before the park. New connections and pipelined
/// heads use the base window, for the burst that often follows them.
fn quiet_window(gap: Option<Duration>) -> Duration {
    let base = plain_burst_window();
    match gap {
        None => base,
        Some(gap) if gap <= STEADY_GAP => (gap * 3).max(base),
        Some(_) => Duration::ZERO,
    }
}

/// A deadline means an empty, quiet connection can park (warm when its last
/// pause was short enough to expect it back soon); otherwise close it.
async fn serve_plain_active(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    resumed: Option<Resumed>,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>) {
    let (parked_until, buf) = match resumed {
        Some(resumed) => (Some(resumed.parked_until), resumed.buf),
        None => (None, RecvBuf::default()),
    };
    let mut client = Client::new(stream, ConnInfo::new(peer, port, false, None));
    client.buf = buf;
    let limits = Limits::default();
    let mut runtime = shared.current();
    let mut served = false;
    // The idle deadline, and the quiet boundary (none: park at once).
    let mut idle_deadline: Option<(Instant, Option<Instant>)> = None;
    // When the previous response completed: a parked socket was parked with
    // its idle deadline, so its pause is known without a stored timestamp.
    let mut completed =
        parked_until.and_then(|at| at.checked_sub(runtime.config.global.timeouts.idle));
    // The connection's quiet timer, re-armed per response (never polled, so
    // never registered, until the first quiet wait).
    let mut quiet_timer = std::pin::pin!(tokio::time::sleep_until(
        parked_until.unwrap_or_else(Instant::now).into()
    ));
    // The pause before the last request served: its rhythm.
    let mut rhythm: Option<Duration> = None;
    let park = loop {
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        // Waiting for the first byte belongs to the compact outer task.
        // After each response, stay active briefly for request bursts.
        let head = if !client.buf.is_empty() {
            // RFC 9112 section 9.3: pipelined bytes may already contain a
            // complete head. No wait means no header timer is needed yet.
            match client.try_buffered_head(&limits) {
                Some(head) => head,
                None => client.read_head(&timeouts, &limits).await,
            }
        } else if served {
            let (_, quiet) =
                idle_deadline.expect("a served keep-alive response has an idle deadline");
            let quiet = match quiet {
                Some(until) => Quiet::Until(until, quiet_timer.as_mut()),
                None => Quiet::Now,
            };
            client.read_head_park(&timeouts, &limits, quiet).await
        } else if let Some(at) = parked_until {
            // A resumed socket's idle clock started at its last response;
            // waking it (possibly for nothing) must not restart it.
            client.read_head_until(&timeouts, &limits, at).await
        } else {
            client.read_head(&timeouts, &limits).await
        };
        let head = if matches!(head, HeadRead::Park) && shared.is_shutting_down() {
            // This response was active when shutdown began and may have
            // promised keep-alive. Honor its next request (RFC 9112 9.6)
            // until its idle deadline, not a fresh idle timeout. Check
            // shutdown only at a quiet transition, not each request.
            let (idle_at, _) = idle_deadline.expect("a quiet wait follows a keep-alive response");
            client.read_head_until(&timeouts, &limits, idle_at).await
        } else {
            head
        };
        match head {
            HeadRead::Ready => {}
            HeadRead::Park => {
                let warm = rhythm.is_some_and(|gap| gap < crate::idle::WARM_FOR);
                break idle_deadline
                    .map(|(idle, _)| (idle, warm))
                    .filter(|(at, _)| *at > Instant::now());
            }
            HeadRead::Closed => break None,
            HeadRead::Timeout => {
                reject(&mut client, 408).await;
                break None;
            }
            HeadRead::Invalid(e) => {
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Peer,
                    &format!("h1: rejected request ({e})"),
                    &format!("from {}", client.info.remote),
                    None,
                );
                reject(&mut client, e.status).await;
                break None;
            }
        }
        let started = Instant::now();
        let gap = completed.map(|at| started.saturating_duration_since(at));
        rhythm = gap;
        let outcome = match serve_request(shared, &runtime, &mut client).await {
            Ok(outcome) => outcome,
            Err(_) => break None,
        };
        log_access(&client, &runtime, &outcome, started);
        served = true;
        if !outcome.keep_alive {
            break None;
        }
        // RFC 9112 section 9.3: buffered pipelined bytes already start the
        // next request; its head timeout, not an idle clock, bounds reading.
        // Only an empty buffer starts the keep-alive clock at response
        // completion (never restart it when the socket enters epoll).
        let now = Instant::now();
        completed = Some(now);
        idle_deadline = client.buf.is_empty().then(|| {
            let window = timeouts.idle.min(quiet_window(gap));
            (
                deadline_after(now, timeouts.idle),
                (!window.is_zero()).then(|| deadline_after(now, window)),
            )
        });
    };
    (client.stream, park)
}

/// Completes the TLS handshake (bounded by the header read timeout, so a
/// silent client cannot hold the socket) and then serves HTTP over it.
async fn handshake_then_serve(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    conn: ConnGuard,
) {
    let limit = shared.current().config.global.timeouts.read_header;
    match tokio::time::timeout(limit, caph_tls::accept(stream, Arc::clone(&shared.tls))).await {
        Ok(Ok(tls)) => {
            let sni = tls.server_name().map(str::to_owned);
            // RFC 9113 section 3.2: HTTP/2 over TLS is chosen by ALPN "h2".
            if tls.alpn_protocol() == Some(b"h2") {
                let mut info = ConnInfo::new(peer, port, true, sni);
                info.alt_svc = shared.alt_svc(port);
                crate::h2::serve(shared, tls, info, conn).await;
            } else {
                serve_connection_guarded(shared, tls, peer, port, true, sni, conn).await;
            }
        }
        // Counted by kind (a client rejecting our certificate shows up as
        // its alert); each is the client's doing, so logged at info.
        Ok(Err(e)) => caph_obs::trace::anomaly(
            caph_obs::trace::Blame::Peer,
            &caph_tls::stream::handshake_failure(&e),
            &format!("from {peer}: {e}"),
            None,
        ),
        Err(_) => caph_obs::trace::anomaly(
            caph_obs::trace::Blame::Peer,
            "tls handshake: timed out",
            &format!("from {peer}"),
            None,
        ),
    }
}

/// Resolves once the flag is true, or when its sender drops. Unlike
/// `watch::Receiver::wait_for` it holds no lock guard across an await, so the
/// caller's future stays `Send`.
async fn until_set(flag: &mut watch::Receiver<bool>) {
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            return;
        }
    }
}

/// Serves one client connection until it closes. `tls` says whether the
/// stream is TLS, stated rather than inferred from `sni`, since a TLS
/// client may send no SNI.
pub async fn serve_connection<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    tls: bool,
    sni: Option<String>,
) {
    let conn = ConnGuard::new(Arc::clone(&shared));
    serve_connection_guarded(shared, stream, peer, port, tls, sni, conn).await;
}

async fn serve_connection_guarded<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    tls: bool,
    sni: Option<String>,
    conn: ConnGuard,
) {
    serve_connection_with_shutdown(shared, stream, peer, port, tls, sni, conn, SHUTDOWN_TIMEOUT)
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection_with_shutdown<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    tls: bool,
    sni: Option<String>,
    _conn: ConnGuard,
    shutdown_limit: Duration,
) {
    let mut info = ConnInfo::new(peer, port, tls, sni);
    if tls {
        info.alt_svc = shared.alt_svc(port);
    }
    let mut client = Client::new(stream, info);
    let mut runtime = shared.current();
    let limits = Limits::default();
    loop {
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        match client.read_head(&timeouts, &limits).await {
            HeadRead::Ready => {}
            HeadRead::Park => unreachable!("TLS does not park"),
            HeadRead::Closed => break,
            HeadRead::Timeout => {
                reject_within(&mut client, 408, shutdown_limit).await;
                break;
            }
            HeadRead::Invalid(e) => {
                // Static reasons keep the signatures few and stable.
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Peer,
                    &format!("h1: rejected request ({e})"),
                    &format!("from {}", client.info.remote),
                    None,
                );
                reject_within(&mut client, e.status, shutdown_limit).await;
                break;
            }
        }
        let started = Instant::now();
        let outcome = match serve_request(&shared, &runtime, &mut client).await {
            Ok(outcome) => outcome,
            Err(_) => break, // the client connection failed mid-response
        };
        log_access(&client, &runtime, &outcome, started);
        // A response that promised keep-alive is honored even when shutdown
        // began meanwhile: closing now would race the client's next request
        // (RFC 9112 section 9.6 wants the close announced). That request is
        // answered with `Connection: close`; the drain bounds the wait.
        if !outcome.keep_alive {
            break;
        }
    }
    // RFC 8446 section 6.1: bound close_notify so a stalled peer cannot hold slots.
    let _ = tokio::time::timeout(shutdown_limit, shutdown(&mut client.stream)).await;
}

/// Answers a request we could not even parse, then the connection closes.
async fn reject<S: Stream>(client: &mut Client<S>, status: u16) {
    reject_within(client, status, SHUTDOWN_TIMEOUT).await;
}

async fn reject_within<S: Stream>(client: &mut Client<S>, status: u16, limit: Duration) {
    let vars = RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme: client.info.scheme(),
        remote_host: "",
    };
    let _ = tokio::time::timeout(
        limit,
        local::send(client, &Local::error(status, None), &[], &vars, false),
    )
    .await;
}

/// Initial capacity of a pooled per-request routing buffer: fits typical
/// canonical target, host header, lowercased host, and IPv6 remote without
/// reallocating.
const ROUTING_BUF_INIT_CAP: usize = 256;
/// Buffers grown beyond this capacity (e.g. multi-KiB targets) are freed on
/// drop rather than retained in the worker-local pool.
const ROUTING_BUF_MAX_CAP: usize = 1024;
/// Maximum idle routing buffers kept per worker thread.
const ROUTING_POOL_PER_THREAD: usize = 64;

thread_local! {
    static ROUTING_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn take_routing_buf() -> Vec<u8> {
    ROUTING_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(ROUTING_BUF_INIT_CAP))
}

fn give_back_routing_buf(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > ROUTING_BUF_MAX_CAP {
        return;
    }
    buf.clear();
    #[cfg(feature = "idle-profile")]
    if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
        return;
    }
    // `try_with`: during thread teardown the pool may already be gone.
    let _ = ROUTING_POOL.try_with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < ROUTING_POOL_PER_THREAD {
            pool.push(buf);
        }
    });
}

#[derive(Clone, Copy, Debug, Default)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    fn slice(self, buf: &[u8]) -> &[u8] {
        &buf[self.start as usize..self.end as usize]
    }

    fn text(self, buf: &[u8]) -> &str {
        std::str::from_utf8(self.slice(buf)).expect("utf-8 span in RequestBuf")
    }
}

/// Contiguous, worker-pooled storage for the request-derived slices that must
/// outlive borrowing `client` when handlers take `&mut D`.
struct RequestBuf {
    data: Vec<u8>,
    base_len: u32,
    host_header: Span,
    host: Span,
    remote: Span,
    path: Span,
    route_path: Span,
    encoded: Span,
    query: Option<Span>,
    forward: Span,
}

impl Drop for RequestBuf {
    fn drop(&mut self) {
        give_back_routing_buf(std::mem::take(&mut self.data));
    }
}

impl RequestBuf {
    fn from_request(
        host_header: &[u8],
        host: &str,
        remote: &str,
        target: &ParsedTarget<'_>,
    ) -> RequestBuf {
        let mut req = RequestBuf {
            data: take_routing_buf(),
            base_len: 0,
            host_header: Span::default(),
            host: Span::default(),
            remote: Span::default(),
            path: Span::default(),
            route_path: Span::default(),
            encoded: Span::default(),
            query: None,
            forward: Span::default(),
        };
        req.host_header = req.push_bytes(host_header);
        req.host = req.push_bytes(host.as_bytes());
        req.remote = req.push_bytes(remote.as_bytes());
        req.base_len = u32::try_from(req.data.len()).expect("routing buffer exceeded 4 GiB");
        req.set_target(target, false);
        req
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Span {
        let start = u32::try_from(self.data.len()).expect("routing buffer exceeded 4 GiB");
        self.data.extend_from_slice(bytes);
        let end = u32::try_from(self.data.len()).expect("routing buffer exceeded 4 GiB");
        Span { start, end }
    }

    fn set_target(&mut self, target: &ParsedTarget<'_>, preserve_query: bool) {
        if preserve_query
            && target.query().is_none()
            && let Some(old_query) = self.query
        {
            // Relocate the existing query in place so chained rewrites never
            // accumulate dead target bytes or push the buffer past the pool cap.
            let base = self.base_len as usize;
            let enc_bytes = target.encoded_path().as_bytes();
            let old_q_start = old_query.start as usize;
            let old_q_end = old_query.end as usize;
            let old_q_len = old_q_end - old_q_start;
            let enc_end = base + enc_bytes.len();
            let new_q_start = enc_end + 1;
            let new_q_end = new_q_start + old_q_len;
            if self.data.len() < new_q_end {
                self.data.resize(new_q_end, 0);
            }
            self.data.copy_within(old_q_start..old_q_end, new_q_start);
            self.data[base..enc_end].copy_from_slice(enc_bytes);
            self.data[enc_end] = b'?';
            self.data.truncate(new_q_end);
            let enc = Span {
                start: self.base_len,
                end: u32::try_from(enc_end).expect("routing buffer exceeded 4 GiB"),
            };
            let q_start = u32::try_from(new_q_start).expect("routing buffer exceeded 4 GiB");
            let q_end = u32::try_from(new_q_end).expect("routing buffer exceeded 4 GiB");
            let path = if target.path() == enc_bytes {
                enc
            } else {
                self.push_bytes(target.path())
            };
            let route_path = if target.route_path() == target.path() {
                path
            } else {
                self.push_bytes(target.route_path())
            };
            self.path = path;
            self.route_path = route_path;
            self.encoded = enc;
            self.query = Some(Span {
                start: q_start,
                end: q_end,
            });
            self.forward = Span {
                start: enc.start,
                end: q_end,
            };
            return;
        }

        self.data.truncate(self.base_len as usize);
        match target {
            ParsedTarget::Canonical { raw, path_len } => {
                let full = self.push_bytes(raw.as_bytes());
                let path_end =
                    full.start + u32::try_from(*path_len).expect("routing buffer exceeded 4 GiB");
                let path = Span {
                    start: full.start,
                    end: path_end,
                };
                self.path = path;
                self.route_path = path;
                self.encoded = path;
                self.query = (*path_len < raw.len()).then_some(Span {
                    start: path_end + 1,
                    end: full.end,
                });
                self.forward = full;
            }
            ParsedTarget::Owned(owned) => {
                let enc = self.push_bytes(owned.encoded_path.as_bytes());
                let (query, forward) = match &owned.query {
                    Some(q) => {
                        self.data.push(b'?');
                        let q_span = self.push_bytes(q.as_bytes());
                        (
                            Some(q_span),
                            Span {
                                start: enc.start,
                                end: q_span.end,
                            },
                        )
                    }
                    None => (None, enc),
                };
                let path = if owned.path == owned.encoded_path.as_bytes() {
                    enc
                } else {
                    self.push_bytes(&owned.path)
                };
                let route_path = if owned.route_path == owned.path {
                    path
                } else {
                    self.push_bytes(&owned.route_path)
                };
                self.path = path;
                self.route_path = route_path;
                self.encoded = enc;
                self.query = query;
                self.forward = forward;
            }
        }
    }

    fn host_header(&self) -> &[u8] {
        self.host_header.slice(&self.data)
    }

    fn host(&self) -> &str {
        self.host.text(&self.data)
    }

    fn remote(&self) -> &str {
        self.remote.text(&self.data)
    }

    fn path(&self) -> &[u8] {
        self.path.slice(&self.data)
    }

    fn route_path(&self) -> &[u8] {
        self.route_path.slice(&self.data)
    }

    fn encoded(&self) -> &str {
        self.encoded.text(&self.data)
    }

    fn query(&self) -> Option<&str> {
        self.query.map(|q| q.text(&self.data))
    }

    fn forward_target(&self) -> &str {
        self.forward.text(&self.data)
    }

    fn vars(&self, scheme: &'static str) -> RequestVars<'_> {
        RequestVars {
            path: self.encoded(),
            query: self.query(),
            host: self.host(),
            scheme,
            remote_host: self.remote(),
        }
    }
}

enum EarlyResponse {
    Error(u16, bool),
    OptionsOk,
    Http01(String),
}

/// Parses and validates target, host, HTTP-01 challenge, and TLS SNI while
/// borrowing directly from `client` (zero allocations on canonical paths),
/// then packs the detached routing slices into one pooled buffer before any
/// `.await` so `ParsedTarget` never lives inside the `serve_request` future.
fn prepare_request<D: Downstream>(
    shared: &Shared,
    config: &caph_config::Config,
    client: &D,
    keep_alive: bool,
) -> Result<(usize, RequestBuf), EarlyResponse> {
    if client.head().method() == b"CONNECT" {
        // A reverse proxy never tunnels arbitrary destinations.
        return Err(EarlyResponse::Error(405, false));
    }
    let Ok(target) = parse_target_ref(client.head().target()) else {
        return Err(EarlyResponse::Error(400, false));
    };
    match target.form() {
        TargetForm::Authority => return Err(EarlyResponse::Error(405, false)),
        TargetForm::Asterisk if client.head().method() == b"OPTIONS" => {
            return Err(EarlyResponse::OptionsOk);
        }
        TargetForm::Asterisk => return Err(EarlyResponse::Error(400, false)),
        TargetForm::Origin | TargetForm::Absolute => {}
    }

    // RFC 8555 section 8.3: HTTP-01 validation arrives over plain HTTP for
    // any of our names, so answer it before host routing or HTTPS redirects.
    if !client.info().tls
        && !client.is_extended_connect()
        && matches!(client.head().method(), b"GET" | b"HEAD")
        && let Some(key_authorization) = shared
            .acme
            .challenges
            .http01_response(target.encoded_path())
    {
        return Err(EarlyResponse::Http01(key_authorization));
    }

    let raw_host = match target.authority() {
        Some(authority) => authority.as_bytes(),
        None => client.head().host().unwrap_or_default(),
    };
    let host = host_without_port(raw_host);
    let Some(site_index) = config
        .listener(client.info().port)
        .and_then(|l| l.hosts.lookup(&host))
    else {
        // RFC 9110 section 15.5.20: not a host this listener answers for.
        return Err(EarlyResponse::Error(421, keep_alive));
    };
    // RFC 9110 section 7.4: a TLS connection may only carry requests its
    // certificate covers. Answer 421 when Host would need a different one;
    // hosts sharing the certificate may share the connection (HTTP/2 coalescing).
    if let Some(sni) = client.info().sni.as_deref()
        && !sni.eq_ignore_ascii_case(&host)
    {
        let same_certificate = match (shared.certs.lookup(sni), shared.certs.lookup(&host)) {
            (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
            _ => false,
        };
        if !same_certificate {
            return Err(EarlyResponse::Error(421, false));
        }
    }
    let req = RequestBuf::from_request(raw_host, &host, &client.info().remote, &target);
    Ok((site_index, req))
}

/// Routes one request and runs its handler, whatever protocol it came on.
pub async fn serve_request<D: Downstream>(
    shared: &Shared,
    runtime: &Runtime,
    client: &mut D,
) -> io::Result<Outcome> {
    let config = &runtime.config;
    let keep_alive = client.head().keep_alive() && !shared.is_shutting_down();
    let scheme = client.info().scheme();
    let empty_vars = || RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme,
        remote_host: "",
    };

    let (site_index, mut req) = match prepare_request(shared, config, client, keep_alive) {
        Ok(ready) => ready,
        Err(EarlyResponse::Error(status, ka)) => {
            let vars = empty_vars();
            return respond_local(client, &Local::error(status, None), &[], &vars, ka).await;
        }
        Err(EarlyResponse::OptionsOk) => {
            let vars = empty_vars();
            return respond_local(
                client,
                &Local {
                    status: 200,
                    ..Local::default()
                },
                &[],
                &vars,
                keep_alive,
            )
            .await;
        }
        Err(EarlyResponse::Http01(key_authorization)) => {
            let vars = empty_vars();
            let local = Local {
                status: 200,
                body: key_authorization.as_bytes(),
                ..Local::default()
            };
            return respond_local(client, &local, &[], &vars, keep_alive).await;
        }
    };

    let site = &config.sites[site_index];
    let trusted = config.global.trusts(client.info().peer);

    // Routing ignores path parameters (`;x`), as Java upstreams do.
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(req.route_path()) {
            continue;
        }
        match &route.handler {
            Handler::Rewrite { to } => {
                let invalid_rewrite = {
                    let rendered = {
                        let vars = req.vars(scheme);
                        to.render_string(&vars)
                    };
                    match parse_target_ref(rendered.as_bytes()) {
                        Ok(new_target) => {
                            req.set_target(&new_target, true);
                            false
                        }
                        Err(_) => {
                            caph_obs::warn!(
                                "rewrite at {}:{} produced an invalid path `{rendered}`",
                                route.pos.file,
                                route.pos.line
                            );
                            true
                        }
                    }
                };
                if invalid_rewrite {
                    let vars = req.vars(scheme);
                    return respond_local(
                        client,
                        &Local::error(500, None),
                        &site.response_headers,
                        &vars,
                        false,
                    )
                    .await;
                }
            }
            Handler::Proxy(spec) => {
                let proxy = runtime
                    .proxy(site_index, route_index)
                    .expect("every proxy route has a runtime");
                let vars = req.vars(scheme);
                let request = Request {
                    target: req.forward_target(),
                    host_header: req.host_header(),
                    vars: &vars,
                    site_rules: &site.response_headers,
                    trusted,
                    body_idle: config.global.timeouts.body_idle,
                    keep_alive,
                    encode: site.encode.as_ref(),
                    cache: runtime.cache(site_index),
                };
                return forward::proxy(client, spec, proxy, &request).await;
            }
            handler @ (Handler::Respond { .. } | Handler::Files(_) | Handler::Redirect { .. })
                if client.is_extended_connect() =>
            {
                // RFC 8441 section 4 / RFC 9220: only a proxy route can open a
                // WebSocket tunnel; local handlers must never answer 2xx or
                // act on the synthetic GET of an extended CONNECT.
                // RFC 9110 section 15.5.6: 405 MUST carry an Allow header.
                let allow: &[u8] = match handler {
                    Handler::Files(_) => b"GET, HEAD",
                    _ => b"GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS",
                };
                let vars = req.vars(scheme);
                let local = Local {
                    headers: &[(b"Allow", allow)],
                    ..Local::error(405, None)
                };
                return respond_local(client, &local, &site.response_headers, &vars, false).await;
            }
            Handler::Respond { status, body } => {
                let vars = req.vars(scheme);
                let rendered;
                let body = match body.as_literal() {
                    Some(text) => text,
                    None => {
                        rendered = body.render_string(&vars);
                        &rendered
                    }
                };
                let local = Local {
                    status: *status,
                    body: body.as_bytes(),
                    encode: site.encode.as_ref(),
                    ..Local::default()
                };
                return respond_local(client, &local, &site.response_headers, &vars, keep_alive)
                    .await;
            }
            Handler::Files(spec) => {
                let keep_alive = keep_alive && client.discard_body().await;
                let vars = req.vars(scheme);
                let request = files::FileRequest {
                    spec,
                    path: req.path(),
                    encoded: req.encoded(),
                    query: req.query(),
                    rules: &site.response_headers,
                    vars: &vars,
                    keep_alive,
                    idle: config.global.timeouts.body_idle,
                    encode: site.encode.as_ref(),
                };
                return files::serve(client, &request).await;
            }
            Handler::Redirect { to, status } => {
                let vars = req.vars(scheme);
                let location = to.render_string(&vars);
                let local = Local {
                    status: *status,
                    body: b"",
                    location: Some(&location),
                    ..Local::default()
                };
                return respond_local(client, &local, &site.response_headers, &vars, keep_alive)
                    .await;
            }
        }
    }
    let vars = req.vars(scheme);
    respond_local(
        client,
        &Local::error(404, None),
        &site.response_headers,
        &vars,
        keep_alive,
    )
    .await
}

/// Sends a response we generate, first draining a small request body so the
/// connection can carry the next request.
async fn respond_local<D: Downstream>(
    client: &mut D,
    local: &Local<'_>,
    rules: &[caph_config::HeaderOp],
    vars: &RequestVars<'_>,
    keep_alive: bool,
) -> io::Result<Outcome> {
    let keep_alive = keep_alive && client.discard_body().await;
    let bytes_out = local::send(client, local, rules, vars, keep_alive).await?;
    Ok(Outcome {
        status: local.status,
        bytes_out,
        keep_alive,
        upstream: None,
    })
}

/// Writes one access-log line for a finished request.
pub fn log_access<D: Downstream>(
    client: &D,
    runtime: &Runtime,
    outcome: &Outcome,
    started: Instant,
) {
    if !caph_obs::log::access_enabled() {
        return;
    }
    let host = client
        .head()
        .host()
        .map(host_without_port)
        .unwrap_or_default();
    let site = runtime
        .config
        .listener(client.info().port)
        .and_then(|l| l.hosts.lookup(&host))
        .map_or("", |i| runtime.config.sites[i].name.as_str());
    let text = |name: &[u8]| {
        client
            .head()
            .header(name)
            .and_then(|v| std::str::from_utf8(v).ok())
    };
    let target = String::from_utf8_lossy(client.head().target());
    let path = caph_obs::log::redact_query(&target);
    caph_obs::log::access(&caph_obs::log::Access {
        remote: &client.info().remote,
        method: client.head().method(),
        host: &host,
        path: &path,
        protocol: client.protocol().as_str(),
        user_agent: text(b"user-agent"),
        referer: text(b"referer").and_then(caph_obs::log::referer_origin),
        status: outcome.status,
        bytes_out: outcome.bytes_out,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        site,
        upstream: outcome.upstream.as_deref(),
    });
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        pin::Pin,
        sync::{Arc, atomic::Ordering},
        task::{Context, Poll},
        time::Duration,
    };

    use caph_http::io::ReadReady;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::{
        ConnGuard, ROUTING_BUF_MAX_CAP, RequestBuf, SHUTDOWN_TIMEOUT, STEADY_GAP, accept_loop,
        plain_burst_window, quiet_window, serve_connection, serve_connection_with_shutdown,
        until_set,
    };
    use crate::{conn::Stream, runtime::Shared};
    use caph_http::uri::parse_target_ref;

    fn test_shared() -> Arc<Shared> {
        let config = caph_config::load_str(
            "Caphfile",
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  respond \"ok\"\n}\n",
            &|_| None,
        )
        .unwrap();
        Shared::new(config).unwrap()
    }

    #[test]
    fn a_steady_rhythm_stays_active_and_a_slow_one_parks_at_once() {
        let base = plain_burst_window();
        let ms = Duration::from_millis;
        assert_eq!(quiet_window(None), base, "no rhythm yet: a new connection");
        assert_eq!(quiet_window(Some(ms(0))), base, "a pipelined head");
        assert_eq!(
            quiet_window(Some(ms(1))),
            base,
            "never shorter than the base"
        );
        assert_eq!(
            quiet_window(Some(ms(17))),
            ms(51),
            "three times the pause just seen"
        );
        assert_eq!(quiet_window(Some(STEADY_GAP)), STEADY_GAP * 3);
        assert_eq!(
            quiet_window(Some(STEADY_GAP + ms(1))),
            Duration::ZERO,
            "slower rhythms park at once"
        );
    }

    struct PanickingStream;
    impl ReadReady for PanickingStream {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncRead for PanickingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            panic!("simulated h1 task unwind");
        }
    }
    impl AsyncWrite for PanickingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl Stream for PanickingStream {}

    #[test]
    fn h1_connection_count_decrements_on_task_unwind() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let peer = "127.0.0.1:4321".parse().unwrap();
            let handle = tokio::spawn(serve_connection(
                Arc::clone(&shared),
                PanickingStream,
                peer,
                8080,
                false,
                None,
            ));
            let err = handle.await.unwrap_err();
            assert!(err.is_panic());
            assert_eq!(
                shared.connections.load(Ordering::Relaxed),
                0,
                "ConnGuard must decrement connections on unwind"
            );
        });
    }

    /// Serves optional incoming bytes then EOF, while stalling writes and
    /// shutdown forever (simulating a zero TCP receive window).
    struct StalledWriteStream {
        incoming: &'static [u8],
    }
    impl ReadReady for StalledWriteStream {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncRead for StalledWriteStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.incoming.is_empty() {
                let n = self.incoming.len().min(buf.remaining());
                buf.put_slice(&self.incoming[..n]);
                self.incoming = &self.incoming[n..];
            }
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for StalledWriteStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl Stream for StalledWriteStream {}

    #[test]
    fn stalled_shutdown_and_reject_writes_are_bounded() {
        assert_eq!(SHUTDOWN_TIMEOUT, Duration::from_secs(5));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let peer = "127.0.0.1:4321".parse().unwrap();
            let bound = Duration::from_millis(80);

            // Immediate EOF -> bounded shutdown().
            let t0 = std::time::Instant::now();
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                StalledWriteStream { incoming: b"" },
                peer,
                8080,
                true,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                bound,
            )
            .await;
            assert!(
                t0.elapsed() >= Duration::from_millis(70) && t0.elapsed() < Duration::from_secs(1),
                "expected ~80 ms shutdown timeout, got {:?}",
                t0.elapsed()
            );
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);

            // Malformed request -> bounded reject(400) + bounded shutdown().
            let t1 = std::time::Instant::now();
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                StalledWriteStream {
                    incoming: b"BAD REQUEST\r\n\r\n",
                },
                peer,
                8080,
                true,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                bound,
            )
            .await;
            assert!(
                t1.elapsed() >= Duration::from_millis(140) && t1.elapsed() < Duration::from_secs(1),
                "expected ~160 ms reject + shutdown timeout, got {:?}",
                t1.elapsed()
            );
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn until_set_returns_when_sender_drops() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            drop(tx);
            tokio::time::timeout(Duration::from_millis(100), until_set(&mut rx))
                .await
                .expect("until_set must return cleanly when sender drops");
        });
    }

    #[test]
    fn accept_loop_counts_connection_during_tls_handshake_and_releases_on_close() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let accept = tokio::spawn(accept_loop(
                Arc::clone(&shared),
                listener,
                8443,
                true,
                stopped,
            ));
            // Connect without sending a ClientHello: handshake stays in flight.
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            for _ in 0..50 {
                if shared.connections.load(Ordering::Relaxed) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                shared.connections.load(Ordering::Relaxed),
                1,
                "connection must be counted before TLS handshake completes"
            );
            drop(client);
            for _ in 0..50 {
                if shared.connections.load(Ordering::Relaxed) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
            // Dropping `stop` exits `accept_loop` via `until_set`.
            drop(stop);
            tokio::time::timeout(Duration::from_secs(1), accept)
                .await
                .expect("accept_loop exits when stop sender drops")
                .unwrap();
        });
    }

    #[test]
    fn request_buf_packs_targets_preserves_rewrite_queries_and_reuses_pool() {
        let canonical = parse_target_ref(b"/api/v1/items?a=b").unwrap();
        assert!(canonical.is_canonical());
        let mut req =
            RequestBuf::from_request(b"Example.COM:8080", "example.com", "127.0.0.1", &canonical);
        assert_eq!(req.host_header(), b"Example.COM:8080");
        assert_eq!(req.host(), "example.com");
        assert_eq!(req.remote(), "127.0.0.1");
        assert_eq!(req.path(), b"/api/v1/items");
        assert_eq!(req.route_path(), b"/api/v1/items");
        assert_eq!(req.encoded(), "/api/v1/items");
        assert_eq!(req.query(), Some("a=b"));
        assert_eq!(req.forward_target(), "/api/v1/items?a=b");

        // Rewrite without query preserves the original query string.
        let rewritten = parse_target_ref(b"/v2/items").unwrap();
        req.set_target(&rewritten, true);
        assert_eq!(req.path(), b"/v2/items");
        assert_eq!(req.route_path(), b"/v2/items");
        assert_eq!(req.encoded(), "/v2/items");
        assert_eq!(req.query(), Some("a=b"));
        assert_eq!(req.forward_target(), "/v2/items?a=b");

        // Rewrite with its own query replaces the old query string.
        let rewritten_q = parse_target_ref(b"/v3/items?x=1").unwrap();
        req.set_target(&rewritten_q, true);
        assert_eq!(req.encoded(), "/v3/items");
        assert_eq!(req.query(), Some("x=1"));
        assert_eq!(req.forward_target(), "/v3/items?x=1");

        // Non-canonical target with path params and non-UTF-8 decoded bytes.
        let complex = parse_target_ref(b"/admin;jsessionid=1/%FF?k=v").unwrap();
        assert!(!complex.is_canonical());
        req.set_target(&complex, false);
        assert_eq!(req.path(), b"/admin;jsessionid=1/\xff");
        assert_eq!(req.route_path(), b"/admin/\xff");
        assert_eq!(req.encoded(), "/admin;jsessionid=1/%FF");
        assert_eq!(req.query(), Some("k=v"));
        assert_eq!(req.forward_target(), "/admin;jsessionid=1/%FF?k=v");

        // Empty query preserved across rewrite.
        let empty_q = parse_target_ref(b"/old?").unwrap();
        req.set_target(&empty_q, false);
        assert_eq!(req.query(), Some(""));
        assert_eq!(req.forward_target(), "/old?");
        let new_no_q = parse_target_ref(b"/new").unwrap();
        req.set_target(&new_no_q, true);
        assert_eq!(req.query(), Some(""));
        assert_eq!(req.forward_target(), "/new?");

        // Dropping returns a normal-sized buffer to the thread-local pool.
        let ptr = req.data.as_ptr();
        drop(req);
        let root = parse_target_ref(b"/").unwrap();
        let reused = RequestBuf::from_request(b"localhost", "localhost", "::1", &root);
        assert_eq!(reused.data.as_ptr(), ptr, "pooled routing buffer reused");
        assert_eq!(reused.query(), None);
        assert_eq!(reused.forward_target(), "/");
        drop(reused);

        // Oversized routing buffers are freed instead of cached in the pool.
        let big_path = format!("/{}", "a".repeat(ROUTING_BUF_MAX_CAP + 128));
        let big = parse_target_ref(big_path.as_bytes()).unwrap();
        let big_req = RequestBuf::from_request(b"localhost", "localhost", "127.0.0.1", &big);
        assert!(big_req.data.capacity() > ROUTING_BUF_MAX_CAP);
        drop(big_req);
        let small = RequestBuf::from_request(b"localhost", "localhost", "127.0.0.1", &root);
        assert!(small.data.capacity() <= ROUTING_BUF_MAX_CAP);
    }

    #[test]
    fn chained_query_preserving_rewrites_relocate_in_place_and_stay_poolable() {
        let query = format!("q={}", "0123456789abcdef".repeat(12)); // 194 B
        let initial_path = format!("/initial/{}", "a".repeat(200)); // 209 B (~404 B total)
        let initial_raw = format!("{initial_path}?{query}");
        let initial = parse_target_ref(initial_raw.as_bytes()).unwrap();
        let mut req =
            RequestBuf::from_request(b"example.com", "example.com", "127.0.0.1", &initial);
        assert!(req.data.capacity() <= ROUTING_BUF_MAX_CAP);

        // Chain shorter, slightly longer (overlapping shift right), much longer,
        // same-length, and non-canonical rewrites without replacing the query.
        let steps = [
            format!("/s/{}", "b".repeat(40)),
            format!("/overlap/{}", "c".repeat(60)),
            format!("/longer/{}", "d".repeat(210)),
            format!("/same00/{}", "e".repeat(210)),
            format!("/admin;p=1/{}", "f".repeat(120)),
            format!("/final/{}", "g".repeat(190)),
        ];
        for step in &steps {
            let parsed = parse_target_ref(step.as_bytes()).unwrap();
            req.set_target(&parsed, true);
            assert_eq!(req.encoded(), parsed.encoded_path());
            assert_eq!(req.path(), parsed.path());
            assert_eq!(req.route_path(), parsed.route_path());
            assert_eq!(req.query(), Some(query.as_str()));
            assert_eq!(
                req.forward_target(),
                format!("{}?{query}", parsed.encoded_path())
            );
            assert!(
                req.data.capacity() <= ROUTING_BUF_MAX_CAP,
                "chained rewrite grew capacity to {} > {ROUTING_BUF_MAX_CAP}",
                req.data.capacity()
            );
        }

        // Buffer stayed within ROUTING_BUF_MAX_CAP and returns to the pool.
        let ptr = req.data.as_ptr();
        drop(req);
        let root = parse_target_ref(b"/").unwrap();
        let reused = RequestBuf::from_request(b"example.com", "example.com", "127.0.0.1", &root);
        assert_eq!(
            reused.data.as_ptr(),
            ptr,
            "rewritten buffer must remain poolable"
        );
    }
}
