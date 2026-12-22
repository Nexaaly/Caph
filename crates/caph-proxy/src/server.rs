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
    os::fd::AsRawFd,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use caph_config::{Handler, RequestVars, ServerTimeouts};
use caph_http::{
    buf::RecvBuf,
    h1::{Framing, Limits, Version},
    io::{Either, race, shutdown},
    uri::{ParsedTarget, TargetForm, parse_target_ref, split_canonical_origin},
};
use caph_obs::tasks::Heartbeat;
use tokio::{net::TcpListener, sync::watch};

use crate::{
    admission::Admitted,
    conn::{
        Client, HeadRead, Quiet, Stream, authority_port, deadline_after, host_without_port,
        same_authority, valid_authority,
    },
    downstream::{ConnInfo, Downstream, Next},
    files,
    forward::{self, Outcome, Request},
    local::{self, Local},
    module::{self, Module, ModuleHeaders, ModuleRequest, ModuleResponse, PooledModuleScratch},
    ratelimit,
    runtime::{Runtime, Shared},
    slow::RateWatch,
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
    let _ =
        caph_sys::set_tcp_notsent_lowat(listener.as_raw_fd(), caph_sys::DEFAULT_TCP_NOTSENT_LOWAT);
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
                // RFC 5482: enforce TCP_USER_TIMEOUT on accepted TCP sockets
                // (also inherited from listeners.rs, repeated here for test
                // listeners started via accept_loop).
                let _ = caph_sys::set_tcp_user_timeout(
                    stream.as_raw_fd(),
                    caph_sys::DEFAULT_TCP_USER_TIMEOUT,
                );
                let local_port = stream.local_addr().ok().map_or(port, |a| a.port());
                let shared = Arc::clone(&shared);
                let conn = ConnGuard::new(Arc::clone(&shared));
                // Both guards live across handshake, active serving, and idle
                // parking so neither admission nor shutdown drain leaks.
                if tls {
                    tokio::spawn(async move {
                        let _admitted = admitted;
                        handshake_then_serve(shared, stream, peer, port, local_port, conn).await;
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
    let (mut stream, park, aborted_slow) =
        serve_plain_active(&shared, stream, peer, port, resumed).await;
    if aborted_slow {
        // Confirmed slow-attack abort: send TCP RST and reclaim kernel socket
        // buffers immediately instead of waiting SHUTDOWN_TIMEOUT / FIN-WAIT-1.
        let _ = caph_sys::set_linger_abort(stream.as_raw_fd());
        drop(stream);
        drop(conn);
        drop(admitted);
        return;
    }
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
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let local_port = stream.local_addr().ok().map_or(port, |a| a.port());
    let (parked_until, buf) = match resumed {
        Some(resumed) => (Some(resumed.parked_until), resumed.buf),
        None => (None, RecvBuf::default()),
    };
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    client.buf = buf;
    let limits = Limits::default();
    let mut runtime = shared.current();
    let mut shutdown_rx = shared.shutdown_signal();
    let mut shutting_down = *shutdown_rx.borrow_and_update();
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
            // Brand-new silent connection before its first request: bound the
            // wait by `read_header` (10s default) rather than `idle` (60s) so
            // silent Slowloris sockets release their task and slot promptly.
            let limit = timeouts.read_header.min(timeouts.idle);
            client
                .read_head_until(&timeouts, &limits, deadline_after(Instant::now(), limit))
                .await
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
                if !reject(&mut client, 408).await {
                    client.mark_aborted_slow();
                }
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
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        let started = Instant::now();
        let gap = completed.map(|at| started.saturating_duration_since(at));
        rhythm = gap;
        client.configure_write_watch(&timeouts);
        if !shutting_down && shutdown_rx.has_changed().unwrap_or(true) {
            shutting_down = *shutdown_rx.borrow_and_update();
        }
        let keep_alive = if let Some((hit, head_only, keep_alive)) =
            try_h1_fast_static(shutting_down, &runtime, &client, started)
        {
            if send_h1_fast_static(
                &mut client,
                &hit,
                &[],
                head_only,
                keep_alive,
                timeouts.body_idle,
            )
            .await
            .is_err()
            {
                break None;
            }
            keep_alive
        } else if let Some(fast_mod) = try_h1_fast_module(shutting_down, &runtime, &client) {
            match serve_h1_fast_module(&mut client, fast_mod, &[], &timeouts).await {
                Ok(keep_alive) => keep_alive,
                Err(_) => break None,
            }
        } else {
            let outcome = match serve_request(shared, &runtime, &mut client).await {
                Ok(outcome) => outcome,
                Err(_) => break None,
            };
            log_access(&client, &runtime, &outcome, started);
            outcome.keep_alive
        };
        served = true;
        if !keep_alive || client.was_aborted_slow() {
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
    let aborted_slow = client.was_aborted_slow();
    (client.stream, park, aborted_slow)
}

/// Completes the TLS handshake (bounded by the header read timeout, so a
/// silent client cannot hold the socket) and then serves HTTP over it.
async fn handshake_then_serve(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    conn: ConnGuard,
) {
    let limit = shared.current().config.global.timeouts.read_header;
    let fd = stream.as_raw_fd();
    // Cancel safety: `accept_fut` remains alive on stack while `timer` fires,
    // so `fd` is still owned by `stream` when we set `SO_LINGER(1, 0)` right
    // before dropping `accept_fut`.
    let mut accept_fut = std::pin::pin!(caph_tls::accept(stream, shared.tls_for_port(port)));
    let mut timer = std::pin::pin!(tokio::time::sleep(limit));
    match race(&mut accept_fut, &mut timer).await {
        Either::Left(Ok(tls)) => {
            let sni = tls.server_name().map(str::to_owned);
            let leaf_cert_der = shared.certs_for_port(port).leaf_der(sni.as_deref());
            // RFC 9113 section 3.2: HTTP/2 over TLS is chosen by ALPN "h2".
            // Box each post-handshake protocol driver so TLS HTTP/1.1 tasks do
            // not reserve space for the HTTP/2 driver and `accept_on` avoids
            // copying a combined ~11.7 KiB future on stack per accept.
            if tls.alpn_protocol() == Some(b"h2") {
                let mut info = ConnInfo::new(peer, port, true, sni)
                    .with_local_port(local_port)
                    .with_leaf_cert_der(leaf_cert_der);
                info.alt_svc = shared.alt_svc(port);
                Box::pin(crate::h2::serve(shared, tls, info, conn)).await;
            } else {
                Box::pin(serve_connection_with_shutdown(
                    shared,
                    tls,
                    peer,
                    port,
                    local_port,
                    true,
                    sni,
                    leaf_cert_der,
                    conn,
                    SHUTDOWN_TIMEOUT,
                ))
                .await;
            }
        }
        // Counted by kind (a client rejecting our certificate shows up as
        // its alert); each is the client's doing, so logged at info.
        Either::Left(Err(e)) => caph_obs::trace::anomaly(
            caph_obs::trace::Blame::Peer,
            &caph_tls::stream::handshake_failure(&e),
            &format!("from {peer}: {e}"),
            None,
        ),
        Either::Right(()) => {
            // Confirmed slow TLS handshake abort: send RST on close to avoid
            // FIN-WAIT-1 orphan buildup while `stream` is still alive inside
            // `accept_fut`.
            let _ = caph_sys::set_linger_abort(fd);
            caph_obs::trace::anomaly(
                caph_obs::trace::Blame::Peer,
                "tls handshake: timed out",
                &format!("from {peer}"),
                None,
            );
        }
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
    let local_port = stream
        .as_tcp()
        .and_then(|t| t.local_addr().ok())
        .map_or(port, |a| a.port());
    let leaf_cert_der = tls
        .then(|| shared.certs_for_port(port).leaf_der(sni.as_deref()))
        .flatten();
    serve_connection_with_shutdown(
        shared,
        stream,
        peer,
        port,
        local_port,
        tls,
        sni,
        leaf_cert_der,
        conn,
        SHUTDOWN_TIMEOUT,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection_with_shutdown<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    tls: bool,
    sni: Option<String>,
    leaf_cert_der: Option<Arc<[u8]>>,
    _conn: ConnGuard,
    shutdown_limit: Duration,
) {
    let mut info = ConnInfo::new(peer, port, tls, sni)
        .with_local_port(local_port)
        .with_leaf_cert_der(leaf_cert_der);
    if tls {
        info.alt_svc = shared.alt_svc(port);
    }
    let alt_svc_h1: Box<[u8]> = info
        .alt_svc
        .as_deref()
        .map(|value| {
            let mut line = Vec::with_capacity(b"Alt-Svc: ".len() + value.len() + 2);
            caph_http::h1::write::header(&mut line, b"Alt-Svc", value.as_bytes());
            line.into_boxed_slice()
        })
        .unwrap_or_default();
    let mut client = Client::new(stream, info);
    let mut runtime = shared.current();
    let mut shutdown_rx = shared.shutdown_signal();
    let mut shutting_down = *shutdown_rx.borrow_and_update();
    let limits = Limits::default();
    let mut served = false;
    loop {
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        let head = if !served && client.buf.is_empty() {
            let limit = timeouts.read_header.min(timeouts.idle);
            client
                .read_head_until(&timeouts, &limits, deadline_after(Instant::now(), limit))
                .await
        } else {
            client.read_head(&timeouts, &limits).await
        };
        match head {
            HeadRead::Ready => {}
            HeadRead::Park => unreachable!("TLS does not park"),
            HeadRead::Closed => break,
            HeadRead::Timeout => {
                if !reject_within(&mut client, 408, shutdown_limit).await {
                    client.mark_aborted_slow();
                }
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
                let _ = reject_within(&mut client, e.status, shutdown_limit).await;
                break;
            }
        }
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        client.configure_write_watch(&timeouts);
        if !shutting_down && shutdown_rx.has_changed().unwrap_or(true) {
            shutting_down = *shutdown_rx.borrow_and_update();
        }
        let started = Instant::now();
        let keep_alive = if let Some((hit, head_only, keep_alive)) =
            try_h1_fast_static(shutting_down, &runtime, &client, started)
        {
            if send_h1_fast_static(
                &mut client,
                &hit,
                &alt_svc_h1,
                head_only,
                keep_alive,
                timeouts.body_idle,
            )
            .await
            .is_err()
            {
                break;
            }
            keep_alive
        } else if let Some(fast_mod) = try_h1_fast_module(shutting_down, &runtime, &client) {
            match serve_h1_fast_module(&mut client, fast_mod, &alt_svc_h1, &timeouts).await {
                Ok(keep_alive) => keep_alive,
                Err(_) => break,
            }
        } else {
            let outcome = match serve_request(&shared, &runtime, &mut client).await {
                Ok(outcome) => outcome,
                Err(_) => break, // the client connection failed mid-response
            };
            log_access(&client, &runtime, &outcome, started);
            outcome.keep_alive
        };
        served = true;
        // A response that promised keep-alive is honored even when shutdown
        // began meanwhile: closing now would race the client's next request
        // (RFC 9112 section 9.6 wants the close announced). That request is
        // answered with `Connection: close`; the drain bounds the wait.
        if !keep_alive || client.was_aborted_slow() {
            break;
        }
    }
    if client.was_aborted_slow() {
        if let Some(fd) = client.stream.raw_fd() {
            let _ = caph_sys::set_linger_abort(fd);
        }
        return;
    }
    // RFC 8446 section 6.1: bound close_notify so a stalled peer cannot hold slots.
    let _ = tokio::time::timeout(shutdown_limit, shutdown(&mut client.stream)).await;
}

/// Answers a request we could not even parse, then the connection closes.
/// Returns `true` if the response flushed cleanly within the timeout.
async fn reject<S: Stream>(client: &mut Client<S>, status: u16) -> bool {
    reject_within(client, status, SHUTDOWN_TIMEOUT).await
}

async fn reject_within<S: Stream>(client: &mut Client<S>, status: u16, limit: Duration) -> bool {
    let vars = RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme: client.info.scheme(),
        remote_host: "",
    };
    matches!(
        tokio::time::timeout(
            limit,
            local::send(client, &Local::error(status, None), &[], &vars, false),
        )
        .await,
        Ok(Ok(_))
    )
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
) -> Result<(usize, RequestBuf, bool), EarlyResponse> {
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

    // RFC 9112 section 3.2.2 / RFC 9110 section 7.2: validate authority syntax
    // strictly (no `..`, multi-dot, or leading-zero ports), and fail closed
    // when an HTTP/1.1 absolute-form target disagrees with the Host header.
    // HTTP/1.0 and HTTP/1.1 `Host` headers are already validated by
    // `RequestHead::parse` via the same `valid_host` check.
    let raw_host = match target.authority() {
        Some(authority) => {
            let auth = authority.as_bytes();
            if !valid_authority(auth) {
                return Err(EarlyResponse::Error(400, false));
            }
            if let Some(hdr) = client.head().host()
                && !same_authority(hdr, auth, client.info().scheme())
            {
                return Err(EarlyResponse::Error(400, false));
            }
            auth
        }
        None => {
            let hdr = client.head().host().unwrap_or_default();
            if !hdr.is_empty()
                && !matches!(
                    client.protocol(),
                    crate::downstream::Protocol::Http10 | crate::downstream::Protocol::Http11
                )
                && !valid_authority(hdr)
            {
                return Err(EarlyResponse::Error(400, false));
            }
            hdr
        }
    };
    // Prevent arbitrary port injection (`Host: example.com:1337`) from
    // untrusted clients into upstream Host / X-Forwarded-Host / cache keys.
    let trusted = config.global.trusts(client.info().peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != client.info().port
        && explicit_port != client.info().local_port
    {
        return Err(EarlyResponse::Error(421, keep_alive));
    }
    let host = host_without_port(raw_host);
    let Some(site_index) = config
        .listener(client.info().port)
        .and_then(|l| l.hosts.lookup(&host))
    else {
        // RFC 9110 section 15.5.20: not a host this listener answers for.
        return Err(EarlyResponse::Error(421, keep_alive));
    };
    // RFC 9110 section 7.4: a TLS connection may only carry requests its
    // negotiated certificate covers. Enforce this for BOTH SNI and no-SNI
    // fallback connections against the leaf certificate DER captured at
    // connect time, while remaining compatible with live on-disk cert rotation
    // underneath open keep-alive connections: accept if the connect-time leaf
    // equals the live leaf for `host`, OR if the live cert for the connection's
    // SNI/fallback matches the live leaf for `host` AND the frozen connect-time
    // leaf covers `host` by X.509 SAN.
    if client.info().tls {
        let sni_matches = client
            .info()
            .sni
            .as_deref()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(&host));
        if !sni_matches {
            let served = shared.certs_for_port(client.info().port).served();
            let live_host_leaf = served
                .get(&host)
                .and_then(|k| k.cert.first())
                .map(|c| c.as_ref());
            let live_conn_leaf = match client.info().sni.as_deref() {
                Some(sni) => served.get(sni),
                None => served.default_cert(),
            }
            .and_then(|k| k.cert.first())
            .map(|c| c.as_ref());
            let allowed = match (client.info().leaf_cert_der.as_deref(), live_host_leaf) {
                (Some(connect_leaf), Some(host_leaf)) => {
                    connect_leaf == host_leaf
                        || (live_conn_leaf == Some(host_leaf)
                            && caph_tls::x509::parse(connect_leaf)
                                .is_ok_and(|info| info.covers(&host)))
                }
                (None, Some(host_leaf)) => live_conn_leaf == Some(host_leaf),
                (_, None) => false,
            };
            if !allowed {
                return Err(EarlyResponse::Error(421, false));
            }
        }
    }
    let req = RequestBuf::from_request(raw_host, &host, &client.info().remote, &target);
    Ok((site_index, req, trusted))
}

/// Fast-path check for a canonical queryless ASCII origin-form path, reusing
/// [`caph_http::uri::is_canonical_origin_no_query`] so path safety rules can
/// never drift from `caph_http::uri` and non-canonical paths never allocate
/// before falling back to [`prepare_request`].
pub(crate) fn canonical_static_path(raw: &[u8]) -> Option<&[u8]> {
    caph_http::uri::is_canonical_origin_no_query(raw).then_some(raw)
}

/// Shared zero-allocation static fast-path router and cache lookup used by
/// HTTP/1.1 (`server.rs`), inline HTTP/2 (`h2/mod.rs`), and inline HTTP/3
/// (`h3/`).
///
/// Enforces every routing, host/port/SNI, rate-limit, access-log, static-header,
/// and disk-following cache gate. Any ineligible condition or cache miss returns
/// `None` so the request falls seamlessly through to [`serve_request`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_fast_static(
    runtime: &Runtime,
    info: &ConnInfo,
    raw_target: &[u8],
    raw_host: &[u8],
    head_only: bool,
    can_stream: bool,
    accept_encoding: Option<&[u8]>,
    now: Instant,
) -> Option<files::FastStaticHit> {
    if runtime.config.global.access_log {
        return None;
    }
    let path = canonical_static_path(raw_target)?;
    if raw_host.is_empty() {
        return None;
    }

    let config = &runtime.config;
    let trusted = config.global.trusts(info.peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != info.port
        && explicit_port != info.local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    let site_index = config.listener(info.port)?.hosts.lookup(&host)?;
    if info.tls {
        let Some(sni) = info.sni.as_deref() else {
            // Bail to slow path on no-SNI fallback connections so
            // `prepare_request` enforces RFC 9110 section 7.4 against the
            // negotiated leaf certificate.
            return None;
        };
        if !sni.eq_ignore_ascii_case(&host) {
            // Bail to slow path on SNI mismatch (including coalesced SAN certs)
            // so `shared.certs` lock stays off the hot path.
            return None;
        }
    }

    let site = &config.sites[site_index];
    if !site.rate_limits.is_empty() {
        return None;
    }
    if !crate::headers::is_static_response_rules(&site.response_headers) {
        return None;
    }

    // Exact first-match route walk; bail if any earlier Rewrite/Proxy/Respond/Redirect matches.
    let mut matched_route = None;
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(path) {
            continue;
        }
        match &route.handler {
            Handler::Files(_) => {
                matched_route = Some(route_index);
                break;
            }
            Handler::Rewrite { .. }
            | Handler::Proxy(_)
            | Handler::Respond { .. }
            | Handler::Redirect { .. }
            | Handler::Module(_) => return None,
        }
    }
    let route_index = matched_route?;

    let cache_key = files::FileCacheKey {
        instance: runtime.instance,
        generation: runtime.generation,
        site: site_index,
        route: route_index,
    };
    files::try_fast_static_hit(
        &files::FastStaticQuery {
            key: cache_key,
            path,
            head_only,
            can_stream,
            accept_encoding,
            encode: site.encode.as_ref(),
            rules: &site.response_headers,
        },
        now,
    )
}

/// Checks HTTP/1.1-specific fast-path gates and delegates to [`try_fast_static`].
fn try_h1_fast_static<S: Stream>(
    shutting_down: bool,
    runtime: &Runtime,
    client: &Client<S>,
    now: Instant,
) -> Option<(files::FastStaticHit, bool, bool)> {
    if shutting_down {
        return None;
    }
    let head = &client.head;
    if head.version() != caph_http::h1::Version::Http11
        || !matches!(
            head.framing(),
            caph_http::h1::Framing::None | caph_http::h1::Framing::Length(0)
        )
        || head.expect_continue()
    {
        return None;
    }
    let head_only = match head.method() {
        b"GET" => false,
        b"HEAD" => true,
        _ => return None,
    };
    let raw_host = head.host()?;

    let mut accept_encoding: Option<&[u8]> = None;
    for (name, value) in head.headers() {
        match name.len() {
            5 if name.eq_ignore_ascii_case(b"range") => return None,
            8 if name.eq_ignore_ascii_case(b"if-match")
                || name.eq_ignore_ascii_case(b"if-range") =>
            {
                return None;
            }
            13 if name.eq_ignore_ascii_case(b"if-none-match") => return None,
            15 if name.eq_ignore_ascii_case(b"accept-encoding") => {
                if accept_encoding.replace(value).is_some() {
                    return None;
                }
            }
            17 if name.eq_ignore_ascii_case(b"if-modified-since") => return None,
            19 if name.eq_ignore_ascii_case(b"if-unmodified-since") => return None,
            _ => {}
        }
    }

    let hit = try_fast_static(
        runtime,
        &client.info,
        head.target(),
        raw_host,
        head_only,
        true,
        accept_encoding,
        now,
    )?;
    let keep_alive = head.keep_alive();
    Some((hit, head_only, keep_alive))
}

/// Emits a preformatted HTTP/1.1 static fast-path response via vectored I/O.
async fn send_h1_fast_static<S: Stream>(
    client: &mut Client<S>,
    hit: &files::FastStaticHit,
    alt_svc_h1: &[u8],
    head_only: bool,
    keep_alive: bool,
    idle: Duration,
) -> io::Result<u64> {
    let date_line = caph_codec::time::http_date_header_line();
    let tail: &[u8] = if keep_alive {
        b"\r\n"
    } else {
        b"Connection: close\r\n\r\n"
    };
    let head_slices: [&[u8]; 4] = [hit.h1_head(), &date_line, alt_svc_h1, tail];
    let body = hit.body.as_deref().unwrap_or(&[]);
    client
        .send_static_head_and_body(
            &head_slices,
            body,
            head_only,
            keep_alive,
            idle,
            files::h1_static_chunk_size(body.len()),
        )
        .await
}

/// Resolved module route eligible for inline fast-path execution across
/// HTTP/1.1, HTTP/2, and HTTP/3.
pub(crate) struct FastModuleMatch<'r> {
    pub(crate) module: &'r Arc<dyn Module>,
    pub(crate) site_headers: &'r [caph_config::HeaderOp],
}

/// Shared zero-allocation module fast-path router used by HTTP/1.1 (`server.rs`),
/// inline HTTP/2 (`h2/mod.rs`), and inline HTTP/3 (`h3/conn.rs`).
///
/// Enforces every routing, host/port/SNI, rate-limit, access-log, static-header,
/// and compression gate. `path` must already be canonical origin-form (from
/// [`split_canonical_origin`]). Any ineligible condition returns `None` so the
/// request falls seamlessly through to [`serve_request`].
pub(crate) fn try_fast_module<'r>(
    runtime: &'r Runtime,
    info: &ConnInfo,
    path: &[u8],
    raw_host: &[u8],
) -> Option<FastModuleMatch<'r>> {
    if runtime.config.global.access_log || raw_host.is_empty() {
        return None;
    }
    let config = &runtime.config;
    let trusted = config.global.trusts(info.peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != info.port
        && explicit_port != info.local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    let site_index = config.listener(info.port)?.hosts.lookup(&host)?;
    if info.tls {
        let Some(sni) = info.sni.as_deref() else {
            // Bail to slow path on no-SNI fallback connections so
            // `prepare_request` enforces RFC 9110 section 7.4 against the
            // negotiated leaf certificate.
            return None;
        };
        if !sni.eq_ignore_ascii_case(&host) {
            // Bail to slow path on SNI mismatch (including coalesced SAN certs)
            // so the cert store lock stays off the hot path.
            return None;
        }
    }
    let site = &config.sites[site_index];
    if !site.rate_limits.is_empty()
        || site.encode.is_some()
        || !crate::headers::is_static_response_rules(&site.response_headers)
    {
        return None;
    }
    let mut matched_route = None;
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(path) {
            continue;
        }
        match &route.handler {
            Handler::Module(_) => {
                matched_route = Some(route_index);
                break;
            }
            Handler::Rewrite { .. }
            | Handler::Proxy(_)
            | Handler::Respond { .. }
            | Handler::Redirect { .. }
            | Handler::Files(_) => return None,
        }
    }
    let route_index = matched_route?;
    let module = runtime.module(site_index, route_index)?;
    Some(FastModuleMatch {
        module,
        site_headers: &site.response_headers,
    })
}

struct H1FastModuleMatch<'r> {
    module: &'r Arc<dyn Module>,
    site_headers: &'r [caph_config::HeaderOp],
    path_len: usize,
    has_query: bool,
    bodyful: bool,
    head_only: bool,
    keep_alive: bool,
}

/// Checks HTTP/1.1-specific module fast-path gates and delegates route lookup
/// to [`try_fast_module`].
fn try_h1_fast_module<'r, S: Stream>(
    shutting_down: bool,
    runtime: &'r Runtime,
    client: &Client<S>,
) -> Option<H1FastModuleMatch<'r>> {
    if shutting_down {
        return None;
    }
    let head = &client.head;
    if head.version() != Version::Http11 || head.expect_continue() || head.method() == b"CONNECT" {
        return None;
    }
    let raw_target = head.target();
    let (path, _query) = split_canonical_origin(raw_target)?;
    let raw_host = head.host()?;
    let matched = try_fast_module(runtime, &client.info, path, raw_host)?;
    let bodyful = match head.framing() {
        Framing::None | Framing::Length(0) => false,
        Framing::Length(_) | Framing::Chunked => {
            if !matched.module.accepts_body() {
                return None;
            }
            true
        }
        Framing::UntilClose => return None,
    };
    Some(H1FastModuleMatch {
        module: matched.module,
        site_headers: matched.site_headers,
        path_len: path.len(),
        has_query: path.len() < raw_target.len(),
        bodyful,
        head_only: head.method() == b"HEAD",
        keep_alive: head.keep_alive(),
    })
}

enum BodyReadError {
    TooLarge,
    SlowOrTimeout,
    Malformed,
}

/// Reads a module request body through Caph's own [`Downstream`] / `h1::body`
/// decoder, enforcing `max_bytes` (`413` on exceed), `Expect: 100-continue`
/// (RFC 9110 section 10.1.1), and [`RateWatch`] slow-upload defense.
async fn read_module_body<D: Downstream>(
    client: &mut D,
    max_bytes: usize,
    timeouts: &ServerTimeouts,
    out: &mut Vec<u8>,
) -> Result<(), BodyReadError> {
    if let Framing::Length(n) = client.head().framing()
        && n > max_bytes as u64
    {
        return Err(BodyReadError::TooLarge);
    }
    if client.head().expect_continue() && client.continue_100().await.is_err() {
        return Err(BodyReadError::Malformed);
    }
    let mut rate = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
    let idle = timeouts.body_idle;
    out.clear();
    loop {
        match client.try_next() {
            Ok(Next::Data(chunk)) => {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(BodyReadError::TooLarge);
                }
                rate.credit_bytes(chunk.len());
                out.extend_from_slice(chunk);
            }
            Ok(Next::End) => return Ok(()),
            Ok(Next::Wait) => {
                let wait = rate.next_wait(idle);
                let started = rate.is_enabled().then(Instant::now);
                match client.fill(wait).await {
                    Ok(()) => {
                        if let Some(started) = started
                            && !rate.charge(started.elapsed())
                        {
                            client.mark_aborted_slow();
                            return Err(BodyReadError::SlowOrTimeout);
                        }
                    }
                    Err(e) => {
                        if e.timed_out {
                            if rate.is_enabled() {
                                client.mark_aborted_slow();
                            }
                            return Err(BodyReadError::SlowOrTimeout);
                        }
                        return Err(BodyReadError::Malformed);
                    }
                }
            }
            Err(_) => return Err(BodyReadError::Malformed),
        }
    }
}

/// Formats ONLY the HTTP/1.1 module response head into `out` with zero heap
/// allocation when `out` has capacity so the body can be sent vectored without
/// copying it into `out`.
#[allow(clippy::too_many_arguments)]
fn format_h1_module_head(
    out: &mut Vec<u8>,
    status: u16,
    resp: &ModuleResponse,
    body_len: usize,
    no_content_status: bool,
    site_headers: &[caph_config::HeaderOp],
    alt_svc_h1: &[u8],
    keep_alive: bool,
) {
    out.clear();
    if status == 200 {
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    } else {
        caph_http::h1::write::status_line(out, status, b"");
    }
    let date_line = caph_codec::time::http_date_header_line();
    out.extend_from_slice(&date_line);

    let content_type =
        module::valid_content_type(resp.content_type).map(|ct| (&b"Content-Type"[..], ct));
    let extra = resp
        .extra_headers
        .iter()
        .filter(|(name, value)| module::is_valid_module_header(name, value))
        .map(|(name, value)| (name.as_slice(), crate::headers::trim_ows(value)));
    crate::headers::apply_static_response_rules(
        content_type.into_iter().chain(extra),
        site_headers,
        |name, value| caph_http::h1::write::header(out, name, value),
    );

    if !alt_svc_h1.is_empty() {
        out.extend_from_slice(alt_svc_h1);
    }
    if !keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    // RFC 9110 section 8.6: 204 and 304 must never carry Content-Length.
    // RFC 9110 section 15.3.6: 205 emits Content-Length: 0 (`body_len == 0`).
    if !no_content_status {
        caph_http::h1::write::content_length(out, body_len as u64);
    }
    caph_http::h1::write::end_head(out);
}

/// Runs an eligible HTTP/1.1 `Handler::Module` request inline on pooled
/// worker-local scratch buffers and writes head + body vectored with per-chunk
/// slow-read timeouts.
async fn serve_h1_fast_module<S: Stream>(
    client: &mut Client<S>,
    matched: H1FastModuleMatch<'_>,
    alt_svc_h1: &[u8],
    timeouts: &ServerTimeouts,
) -> io::Result<bool> {
    let mut scratch_guard = PooledModuleScratch::take();
    let scratch = &mut *scratch_guard;
    if matched.bodyful {
        if let Err(err) = read_module_body(
            client,
            matched.module.max_body_bytes(),
            timeouts,
            &mut scratch.req_body,
        )
        .await
        {
            let status = match err {
                BodyReadError::TooLarge => 413,
                BodyReadError::SlowOrTimeout => 408,
                BodyReadError::Malformed => 400,
            };
            let vars = RequestVars {
                path: "/",
                query: None,
                host: "",
                scheme: client.info.scheme(),
                remote_host: "",
            };
            let _ = local::send_with_timeout(
                client,
                &Local::error(status, None),
                matched.site_headers,
                &vars,
                false,
                timeouts.body_idle,
            )
            .await;
            return Ok(false);
        }
    } else {
        scratch.req_body.clear();
    }

    let raw_target = client.head.target();
    let path = &raw_target[..matched.path_len];
    let query = if matched.has_query {
        &raw_target[matched.path_len + 1..]
    } else {
        b""
    };
    scratch.resp.reset();
    let req = ModuleRequest {
        method: client.head.method(),
        path,
        query,
        headers: ModuleHeaders::Head(&client.head),
        body: &scratch.req_body,
        scheme: client.info.scheme(),
        port: client.info.port,
        remote: client.info.peer,
    };
    if module::invoke_module(
        matched.module.as_ref(),
        &req,
        &mut scratch.resp,
        format_args!("h1 fast from {}", client.info.remote),
        None,
    )
    .is_err()
    {
        scratch_guard.discard();
        let vars = RequestVars {
            path: "/",
            query: None,
            host: "",
            scheme: client.info.scheme(),
            remote_host: "",
        };
        local::send_with_timeout(
            client,
            &Local::error(500, None),
            matched.site_headers,
            &vars,
            matched.keep_alive,
            timeouts.body_idle,
        )
        .await?;
        return Ok(matched.keep_alive);
    }
    // Release request body bytes right after `Module::handle` so uploads are
    // not held across a potentially slow response write.
    scratch.req_body.clear();
    if scratch.req_body.capacity() > module::MAX_RETAINED_CAPACITY {
        scratch.req_body.shrink_to(module::MAX_RETAINED_CAPACITY);
    }

    let status = module::sanitize_status(scratch.resp.status);
    let no_content_status = matches!(status, 204 | 304);
    let suppress_body = no_content_status || status == 205;
    let body: &[u8] = if suppress_body {
        &[]
    } else {
        &scratch.resp.body
    };
    format_h1_module_head(
        &mut scratch.wire,
        status,
        &scratch.resp,
        body.len(),
        no_content_status,
        matched.site_headers,
        alt_svc_h1,
        matched.keep_alive,
    );
    client
        .send_static_head_and_body(
            &[&scratch.wire],
            body,
            matched.head_only || suppress_body,
            matched.keep_alive,
            timeouts.body_idle,
            files::h1_static_chunk_size(body.len()),
        )
        .await?;
    Ok(matched.keep_alive)
}

/// General `Handler::Module` execution path for `serve_request` (covers
/// `accessLog on`, `rateLimit`, `encode`, `HTTP/1.0`, `Expect: 100-continue`,
/// non-canonical targets, rewrites, and HTTP/2 or HTTP/3 requests carrying a
/// body or requiring request headers).
async fn serve_module_slow<D: Downstream>(
    client: &mut D,
    module: &Arc<dyn Module>,
    req: &RequestBuf,
    site: &caph_config::Site,
    scheme: &'static str,
    timeouts: &ServerTimeouts,
    mut keep_alive: bool,
) -> io::Result<Outcome> {
    let mut scratch_guard = PooledModuleScratch::take();
    let scratch = &mut *scratch_guard;
    if module.accepts_body() {
        if let Err(err) = read_module_body(
            client,
            module.max_body_bytes(),
            timeouts,
            &mut scratch.req_body,
        )
        .await
        {
            let status = match err {
                BodyReadError::TooLarge => 413,
                BodyReadError::SlowOrTimeout => 408,
                BodyReadError::Malformed => 400,
            };
            let vars = req.vars(scheme);
            let bytes_out = local::send_with_timeout(
                client,
                &Local::error(status, None),
                &site.response_headers,
                &vars,
                false,
                timeouts.body_idle,
            )
            .await?;
            return Ok(Outcome {
                status,
                bytes_out,
                keep_alive: false,
                upstream: None,
            });
        }
    } else {
        keep_alive = keep_alive && client.discard_body().await;
        scratch.req_body.clear();
    }

    scratch.resp.reset();
    let mod_req = ModuleRequest {
        method: client.head().method(),
        path: req.path(),
        query: req.query().map_or(b"", str::as_bytes),
        headers: ModuleHeaders::Head(client.head()),
        body: &scratch.req_body,
        scheme,
        port: client.info().port,
        remote: client.info().peer,
    };
    if module::invoke_module(
        module.as_ref(),
        &mod_req,
        &mut scratch.resp,
        format_args!(
            "{} from {}",
            client.protocol().as_str(),
            client.info().remote
        ),
        None,
    )
    .is_err()
    {
        scratch_guard.discard();
        let vars = req.vars(scheme);
        let bytes_out = local::send_with_timeout(
            client,
            &Local::error(500, None),
            &site.response_headers,
            &vars,
            keep_alive,
            timeouts.body_idle,
        )
        .await?;
        return Ok(Outcome {
            status: 500,
            bytes_out,
            keep_alive,
            upstream: None,
        });
    }
    scratch.req_body.clear();
    if scratch.req_body.capacity() > module::MAX_RETAINED_CAPACITY {
        scratch.req_body.shrink_to(module::MAX_RETAINED_CAPACITY);
    }

    let status = module::sanitize_status(scratch.resp.status);
    let content_type = module::valid_content_type(scratch.resp.content_type);
    let extra_headers: Vec<(&[u8], &[u8])> = scratch
        .resp
        .extra_headers
        .iter()
        .filter(|(name, value)| module::is_valid_module_header(name, value))
        .map(|(name, value)| (name.as_slice(), crate::headers::trim_ows(value)))
        .collect();
    let vars = req.vars(scheme);
    let local = Local {
        status,
        body: &scratch.resp.body,
        content_type,
        headers: &extra_headers,
        encode: site.encode.as_ref(),
        raw_body: true,
        ..Local::default()
    };
    let bytes_out = local::send_with_timeout(
        client,
        &local,
        &site.response_headers,
        &vars,
        keep_alive,
        timeouts.body_idle,
    )
    .await?;
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive,
        upstream: None,
    })
}

/// Routes one request and runs its handler, whatever protocol it came on.
pub async fn serve_request<D: Downstream>(
    shared: &Shared,
    runtime: &Runtime,
    client: &mut D,
) -> io::Result<Outcome> {
    let config = &runtime.config;
    let body_idle = config.global.timeouts.body_idle;
    let keep_alive = client.head().keep_alive() && !shared.is_shutting_down();
    let scheme = client.info().scheme();
    let empty_vars = || RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme,
        remote_host: "",
    };

    let (site_index, mut req, trusted) = match prepare_request(shared, config, client, keep_alive) {
        Ok(ready) => ready,
        Err(EarlyResponse::Error(status, ka)) => {
            let vars = empty_vars();
            return respond_local(
                client,
                &Local::error(status, None),
                &[],
                &vars,
                ka,
                body_idle,
            )
            .await;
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
                body_idle,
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
            return respond_local(client, &local, &[], &vars, keep_alive, body_idle).await;
        }
    };

    let site = &config.sites[site_index];
    let mut charged_rules = ChargedRules::default();

    if !site.rate_limits.is_empty()
        && let Err(retry_after_secs) = check_rate_limit(
            runtime,
            site_index,
            site,
            req.route_path(),
            client,
            trusted,
            &mut charged_rules,
        )
    {
        return Box::pin(reject_rate_limited(
            client,
            &site.response_headers,
            &req,
            scheme,
            keep_alive,
            retry_after_secs,
            body_idle,
        ))
        .await;
    }

    // Routing ignores raw path parameters (`;x`), as Java upstreams do.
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
                        body_idle,
                    )
                    .await;
                }
                // Re-evaluate `rateLimit` rules whenever a rewrite moves the
                // request onto a path covered by a not-yet-charged rule so
                // rewrites cannot bypass path-scoped rate limits.
                if !site.rate_limits.is_empty()
                    && let Err(retry_after_secs) = check_rate_limit(
                        runtime,
                        site_index,
                        site,
                        req.route_path(),
                        client,
                        trusted,
                        &mut charged_rules,
                    )
                {
                    return Box::pin(reject_rate_limited(
                        client,
                        &site.response_headers,
                        &req,
                        scheme,
                        keep_alive,
                        retry_after_secs,
                        body_idle,
                    ))
                    .await;
                }
            }
            Handler::Proxy(spec) => {
                // RFC 9112 section 3.2: an HTTP/1.1 upstream request requires
                // a non-empty Host; fail closed on HTTP/1.0 requests lacking
                // Host unless `header_up Host` supplies one.
                if req.host_header().is_empty()
                    && !spec
                        .header_up
                        .iter()
                        .any(|op| op.name.eq_ignore_ascii_case("host"))
                {
                    let vars = req.vars(scheme);
                    return respond_local(
                        client,
                        &Local::error(400, None),
                        &site.response_headers,
                        &vars,
                        false,
                        body_idle,
                    )
                    .await;
                }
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
                    body_idle,
                    min_body_rate: config.global.timeouts.min_body_rate,
                    keep_alive,
                    encode: site.encode.as_ref(),
                    cache: runtime.cache(site_index),
                };
                return forward::proxy(client, spec, proxy, &request).await;
            }
            handler @ (Handler::Respond { .. }
            | Handler::Files(_)
            | Handler::Redirect { .. }
            | Handler::Module(_))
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
                return respond_local(
                    client,
                    &local,
                    &site.response_headers,
                    &vars,
                    false,
                    body_idle,
                )
                .await;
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
                return respond_local(
                    client,
                    &local,
                    &site.response_headers,
                    &vars,
                    keep_alive,
                    body_idle,
                )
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
                    idle: body_idle,
                    encode: site.encode.as_ref(),
                    cache_key: Some(files::FileCacheKey {
                        instance: runtime.instance,
                        generation: runtime.generation,
                        site: site_index,
                        route: route_index,
                    }),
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
                return respond_local(
                    client,
                    &local,
                    &site.response_headers,
                    &vars,
                    keep_alive,
                    body_idle,
                )
                .await;
            }
            Handler::Module(_) => {
                let module = runtime
                    .module(site_index, route_index)
                    .expect("every module route is resolved at build time");
                return Box::pin(serve_module_slow(
                    client,
                    module,
                    &req,
                    site,
                    scheme,
                    &config.global.timeouts,
                    keep_alive,
                ))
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
        body_idle,
    )
    .await
}

/// Tracks which site `rateLimit` rule indices have already been charged for
/// the current request so post-`rewrite` re-checks never double-charge the
/// same bucket. Uses an inline `u64` bitmask for rule indices `0..64` (zero
/// heap allocations) and lazily allocates an overflow bitset only when a site
/// charges a rule at index `>= 64`.
#[derive(Default)]
struct ChargedRules {
    low: u64,
    extra: Option<Box<[u64]>>,
}

impl ChargedRules {
    #[inline]
    fn contains(&self, rule_index: usize) -> bool {
        if rule_index < 64 {
            (self.low & (1u64 << rule_index)) != 0
        } else {
            let word_idx = (rule_index - 64) / 64;
            let bit = 1u64 << (rule_index & 63);
            self.extra
                .as_deref()
                .and_then(|words| words.get(word_idx))
                .is_some_and(|word| (*word & bit) != 0)
        }
    }

    #[inline]
    fn insert(&mut self, rule_index: usize, total_rules: usize) {
        if rule_index < 64 {
            self.low |= 1u64 << rule_index;
        } else {
            self.insert_extra(rule_index, total_rules);
        }
    }

    #[cold]
    fn insert_extra(&mut self, rule_index: usize, total_rules: usize) {
        let word_idx = (rule_index - 64) / 64;
        let bit = 1u64 << (rule_index & 63);
        let needed_words = total_rules
            .saturating_sub(64)
            .div_ceil(64)
            .max(word_idx + 1);
        let words = match self.extra.as_mut() {
            Some(existing) if word_idx < existing.len() => existing,
            Some(existing) => {
                let mut grown = vec![0u64; needed_words];
                grown[..existing.len()].copy_from_slice(existing);
                *existing = grown.into_boxed_slice();
                existing
            }
            None => self
                .extra
                .insert(vec![0u64; needed_words].into_boxed_slice()),
        };
        if let Some(word) = words.get_mut(word_idx) {
            *word |= bit;
        }
    }
}

/// Evaluates the site's `rateLimit` rules in file order (first match wins).
/// Rules already recorded in `charged_rules` are skipped so post-rewrite
/// re-checks never double-charge the same bucket. Returns `Err(retry_after_secs)`
/// when the visitor has exceeded the matching rule.
fn check_rate_limit<D: Downstream>(
    runtime: &Runtime,
    site_index: usize,
    site: &caph_config::Site,
    route_path: &[u8],
    client: &D,
    trusted: bool,
    charged_rules: &mut ChargedRules,
) -> Result<(), u64> {
    let Some((rule_index, (_, limiter))) = site
        .rate_limits
        .iter()
        .zip(runtime.rate_limits(site_index))
        .enumerate()
        .find(|(_, (rule, _))| rule.paths.matches(route_path))
    else {
        return Ok(());
    };
    if charged_rules.contains(rule_index) {
        return Ok(());
    }
    let visitor = ratelimit::resolve_visitor(
        client.info().peer,
        trusted,
        &runtime.config.global,
        client.head().headers(),
    );
    match limiter.check(visitor) {
        ratelimit::Decision::Allow => {
            charged_rules.insert(rule_index, site.rate_limits.len());
            Ok(())
        }
        ratelimit::Decision::Deny { retry_after_secs } => Err(retry_after_secs),
    }
}

/// Answers a rate-limited request with RFC 6585 section 4 `429 Too Many
/// Requests` and RFC 9110 section 10.2.3 `Retry-After` (delta-seconds >= 1).
/// Never records a `Blame::Ours` anomaly: hitting a rate limit is expected
/// peer behavior. Boxed at the call site so this cold path does not grow
/// `serve_request`.
async fn reject_rate_limited<D: Downstream>(
    client: &mut D,
    site_headers: &[caph_config::HeaderOp],
    req: &RequestBuf,
    scheme: &'static str,
    keep_alive: bool,
    retry_after_secs: u64,
    idle: Duration,
) -> io::Result<Outcome> {
    let mut retry_buf = [0u8; 20];
    let retry_after = ratelimit::format_u64(retry_after_secs.max(1), &mut retry_buf);
    let headers = [(&b"Retry-After"[..], retry_after)];
    let local = Local {
        headers: &headers,
        ..Local::error(429, None)
    };
    let vars = req.vars(scheme);
    respond_local(client, &local, site_headers, &vars, keep_alive, idle).await
}

/// Sends a response we generate, first draining a small request body so the
/// connection can carry the next request.
async fn respond_local<D: Downstream>(
    client: &mut D,
    local: &Local<'_>,
    rules: &[caph_config::HeaderOp],
    vars: &RequestVars<'_>,
    keep_alive: bool,
    idle: Duration,
) -> io::Result<Outcome> {
    let keep_alive = keep_alive && client.discard_body().await;
    let bytes_out = local::send_with_timeout(client, local, rules, vars, keep_alive, idle).await?;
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
    if !runtime.config.global.access_log || !caph_obs::log::access_enabled() {
        return;
    }
    let abs_authority = parse_target_ref(client.head().target())
        .ok()
        .and_then(|t| t.authority().map(str::to_owned));
    let host = abs_authority
        .as_deref()
        .map(str::as_bytes)
        .or_else(|| client.head().host())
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
        ChargedRules, ConnGuard, ROUTING_BUF_MAX_CAP, RequestBuf, SHUTDOWN_TIMEOUT, STEADY_GAP,
        accept_loop, plain_burst_window, quiet_window, serve_connection,
        serve_connection_with_shutdown, until_set,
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
                8080,
                true,
                None,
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
                8080,
                true,
                None,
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

    #[test]
    fn charged_rules_inline_below_64_and_exact_overflow_at_and_above_64() {
        let mut charged = ChargedRules::default();
        for idx in [0usize, 1, 31, 63] {
            assert!(!charged.contains(idx));
            charged.insert(idx, 64);
            assert!(charged.contains(idx));
        }
        assert!(
            charged.extra.is_none(),
            "indices below 64 must never allocate overflow storage"
        );
        assert!(!charged.contains(2));
        assert!(!charged.contains(64));
        assert!(!charged.contains(128));

        // Charging indices >= 64 allocates lazily and tracks every bit exactly.
        for idx in [64usize, 65, 127, 128, 191, 192] {
            assert!(!charged.contains(idx));
            charged.insert(idx, 200);
            assert!(charged.contains(idx));
        }
        assert!(charged.extra.is_some());
        for untouched in [62usize, 66, 126, 129, 190, 193, 255] {
            assert!(!charged.contains(untouched));
        }
        // Earlier inline bits stay intact alongside overflow words.
        for idx in [0usize, 1, 31, 63, 64, 65, 127, 128, 191, 192] {
            assert!(charged.contains(idx));
        }
    }

    #[test]
    fn canonical_static_path_is_strict_subset_of_canonical_uri() {
        let cases: &[(&[u8], bool)] = &[
            (b"/", true),
            (b"/index.html", true),
            (b"/assets/app.v1.2.js", true),
            (b"/docs/", true),
            (b"/a/b..", true),
            (b"/v1.2/users:list/@me~-_!$&'()*+,=", true),
            // Must reject queries, percent-encoding, dot-segments, hidden files,
            // ACME challenge paths, double slashes, parameters, backslashes, controls.
            (b"/?a=1", false),
            (b"/app.js?v=1", false),
            (b"/app.js#", false),
            (b"/.", false),
            (b"/..", false),
            (b"/a/../b", false),
            (b"/a/./b", false),
            (b"/.env", false),
            (b"/.well-known/acme-challenge/tok", false),
            (b"/a//b", false),
            (b"//", false),
            (b"/a%20b", false),
            (b"/a%2e", false),
            (b"/a;p=1", false),
            (b"/a\\b", false),
            (b"/a b", false),
            (b"/a\x00b", false),
            (b"*", false),
            (b"http://app.test/a", false),
            (b"", false),
        ];
        for &(raw, expected) in cases {
            let got = super::canonical_static_path(raw);
            assert_eq!(
                got.is_some(),
                expected,
                "canonical_static_path mismatch for {:?}",
                String::from_utf8_lossy(raw)
            );
            if let Some(path) = got {
                assert_eq!(path, raw);
                let parsed = parse_target_ref(raw).expect("accepted path must parse");
                assert!(parsed.is_canonical());
                assert_eq!(parsed.path(), raw);
                assert_eq!(parsed.route_path(), raw);
                assert!(parsed.query().is_none());
            }
        }
    }

    #[test]
    fn h1_static_fast_path_matches_slow_path_and_proves_execution() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir()
                .join(format!("caph-server-h1-fast-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("app.js"), b"console.log('fast');").unwrap();
            std::fs::write(dir.join("app.js.br"), b"BROTLI_FAST_BYTES").unwrap();

            let cfg = format!(
                "{{\n  access_log off\n}}\n\
                 http://app.test:8080 {{\n  \
                   header X-Static yes\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let shared = Shared::new(caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap())
                .unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_shared = Arc::clone(&shared);
            let server_task = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_connection(server_shared, stream, peer, 8080, false, None).await;
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut buf = Vec::new();
            async fn read_resp(
                head_only: bool,
                client: &mut tokio::net::TcpStream,
                buf: &mut Vec<u8>,
            ) -> (Vec<u8>, ResponseHead, Vec<u8>) {
                let split = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = read_buf(client, buf).await.unwrap();
                    assert!(n > 0);
                };
                let raw_head = buf[..split].to_vec();
                let mut parsed = ResponseHead::new();
                parsed.parse(&raw_head, &Limits::default()).unwrap();
                let cl = if head_only || parsed.status() == 304 {
                    0
                } else {
                    parsed.content_length().unwrap_or(0) as usize
                };
                while buf.len() < split + cl {
                    let n = read_buf(client, buf).await.unwrap();
                    assert!(n > 0);
                }
                let body = buf[split..split + cl].to_vec();
                buf.drain(..split + cl);
                (raw_head, parsed, body)
            }

            let req = b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br, gzip\r\n\r\n";

            // 1. Cold request takes slow path (`Date:` capitalized).
            write_all(&mut client, req).await.unwrap();
            let (raw1, head1, body1) = read_resp(false, &mut client, &mut buf).await;
            assert!(
                raw1.windows(6).any(|w| w == b"Date: "),
                "cold request must take slow path: {}",
                String::from_utf8_lossy(&raw1)
            );
            assert_eq!(head1.status(), 200);
            assert_eq!(body1, b"BROTLI_FAST_BYTES");

            // 2. Warm request takes H1 fast path (`date:` lowercase from `http_date_header_line`).
            write_all(&mut client, req).await.unwrap();
            let (raw2, head2, body2) = read_resp(false, &mut client, &mut buf).await;
            assert!(
                raw2.windows(6).any(|w| w == b"date: "),
                "warm request must hit H1 fast path: {}",
                String::from_utf8_lossy(&raw2)
            );
            assert_eq!(head2.status(), 200);
            assert_eq!(body2, body1);
            for hdr in [
                &b"content-type"[..],
                b"content-encoding",
                b"content-length",
                b"etag",
                b"last-modified",
                b"vary",
                b"x-static",
            ] {
                assert_eq!(
                    head2.header(hdr),
                    head1.header(hdr),
                    "header parity mismatch for {}",
                    String::from_utf8_lossy(hdr)
                );
            }

            // 3. Warm HEAD hits fast path with matching Content-Length and zero body.
            write_all(
                &mut client,
                b"HEAD /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw3, head3, body3) = read_resp(true, &mut client, &mut buf).await;
            assert!(raw3.windows(6).any(|w| w == b"date: "));
            assert_eq!(head3.status(), 200);
            assert_eq!(head3.content_length(), Some(body1.len() as u64));
            assert!(body3.is_empty());

            // 4. Non-canonical path bails cleanly to slow path (`Date:`).
            write_all(
                &mut client,
                b"GET /sub/../app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw4, head4, body4) = read_resp(false, &mut client, &mut buf).await;
            assert!(raw4.windows(6).any(|w| w == b"Date: "));
            assert_eq!(head4.status(), 200);
            assert_eq!(body4, body1);

            // 5. Connection: close on warm hit still uses fast path and closes cleanly.
            write_all(
                &mut client,
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw5, head5, body5) = read_resp(false, &mut client, &mut buf).await;
            assert!(raw5.windows(6).any(|w| w == b"date: "));
            assert_eq!(head5.header(b"connection"), Some(&b"close"[..]));
            assert_eq!(body5, body1);
            assert_eq!(read_buf(&mut client, &mut buf).await.unwrap(), 0);

            server_task.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
