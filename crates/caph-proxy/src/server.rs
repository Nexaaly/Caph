//! Accepting connections and serving requests on them.
//!
//! An accept loop ([`accept_on`], started by [`Listeners`](crate::listeners))
//! admits each connection and spawns [`serve_connection`]: read a head, route
//! it, run the matching handler, log it, and loop while keep-alive allows.
//! Routing walks the site's routes in file order; `rewrite` changes the path
//! and keeps walking, and the first other match answers.

use std::{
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
    uri::{TargetForm, parse_target},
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

/// Routes one request and runs its handler, whatever protocol it came on.
pub async fn serve_request<D: Downstream>(
    shared: &Shared,
    runtime: &Runtime,
    client: &mut D,
) -> io::Result<Outcome> {
    let config = &runtime.config;
    let keep_alive = client.head().keep_alive() && !shared.is_shutting_down();
    let scheme = client.info().scheme();
    let empty_vars = RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme,
        remote_host: "",
    };
    if client.head().method() == b"CONNECT" {
        // A reverse proxy never tunnels arbitrary destinations.
        return respond_local(client, &Local::error(405, None), &[], &empty_vars, false).await;
    }
    let Ok(target) = parse_target(client.head().target()) else {
        return respond_local(client, &Local::error(400, None), &[], &empty_vars, false).await;
    };
    match target.form {
        TargetForm::Authority => {
            return respond_local(client, &Local::error(405, None), &[], &empty_vars, false).await;
        }
        TargetForm::Asterisk if client.head().method() == b"OPTIONS" => {
            return respond_local(
                client,
                &Local {
                    status: 200,
                    ..Local::default()
                },
                &[],
                &empty_vars,
                keep_alive,
            )
            .await;
        }
        TargetForm::Asterisk => {
            return respond_local(client, &Local::error(400, None), &[], &empty_vars, false).await;
        }
        TargetForm::Origin | TargetForm::Absolute => {}
    }

    // RFC 8555 section 8.3: HTTP-01 validation arrives over plain HTTP for
    // any of our names, so answer it before host routing or HTTPS redirects.
    if !client.info().tls
        && matches!(client.head().method(), b"GET" | b"HEAD")
        && let Some(key_authorization) =
            shared.acme.challenges.http01_response(&target.encoded_path)
    {
        let local = Local {
            status: 200,
            body: key_authorization.as_bytes(),
            ..Local::default()
        };
        return respond_local(client, &local, &[], &empty_vars, keep_alive).await;
    }

    let host_header: Vec<u8> = match &target.authority {
        Some(authority) => authority.as_bytes().to_vec(),
        None => client.head().host().unwrap_or_default().to_vec(),
    };
    let host = host_without_port(&host_header);
    let site_index = config
        .listener(client.info().port)
        .and_then(|l| l.hosts.lookup(&host));
    let Some(site_index) = site_index else {
        // RFC 9110 section 15.5.20: not a host this listener answers for.
        return respond_local(
            client,
            &Local::error(421, None),
            &[],
            &empty_vars,
            keep_alive,
        )
        .await;
    };
    // RFC 9110 section 7.4: a TLS connection may only carry requests its
    // certificate covers. Answer 421 when Host would need a different one;
    // hosts sharing the certificate may share the connection (HTTP/2 coalescing).
    if let Some(sni) = client.info().sni.clone()
        && !sni.eq_ignore_ascii_case(&host)
    {
        let same_certificate = match (shared.certs.lookup(&sni), shared.certs.lookup(&host)) {
            (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
            _ => false,
        };
        if !same_certificate {
            return respond_local(client, &Local::error(421, None), &[], &empty_vars, false).await;
        }
    }
    let site = &config.sites[site_index];
    let trusted = config.global.trusts(client.info().peer);

    // Routing ignores path parameters (`;x`), as Java upstreams do.
    let mut route_path = target.route_path;
    let mut path = target.path;
    let mut encoded = target.encoded_path;
    let mut query = target.query;
    let remote = client.info().remote.clone();
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(&route_path) {
            continue;
        }
        let vars = RequestVars {
            path: &encoded,
            query: query.as_deref(),
            host: &host,
            scheme,
            remote_host: &remote,
        };
        match &route.handler {
            Handler::Rewrite { to } => {
                let rendered = to.render_string(&vars);
                let Ok(new_target) = parse_target(rendered.as_bytes()) else {
                    caph_obs::warn!(
                        "rewrite at {}:{} produced an invalid path `{rendered}`",
                        route.pos.file,
                        route.pos.line
                    );
                    return respond_local(
                        client,
                        &Local::error(500, None),
                        &site.response_headers,
                        &vars,
                        false,
                    )
                    .await;
                };
                route_path = new_target.route_path;
                path = new_target.path;
                encoded = new_target.encoded_path;
                if new_target.query.is_some() {
                    query = new_target.query;
                }
            }
            Handler::Proxy(spec) => {
                let proxy = runtime
                    .proxy(site_index, route_index)
                    .expect("every proxy route has a runtime");
                let forward_target = match &query {
                    Some(q) => format!("{encoded}?{q}"),
                    None => encoded.clone(),
                };
                let request = Request {
                    target: &forward_target,
                    host_header: &host_header,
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
            Handler::Respond { status, body } => {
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
                let request = files::FileRequest {
                    spec,
                    path: &path,
                    encoded: &encoded,
                    query: query.as_deref(),
                    rules: &site.response_headers,
                    vars: &vars,
                    keep_alive,
                    idle: config.global.timeouts.body_idle,
                    encode: site.encode.as_ref(),
                };
                return files::serve(client, &request).await;
            }
            Handler::Redirect { to, status } => {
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
    let vars = RequestVars {
        path: &encoded,
        query: query.as_deref(),
        host: &host,
        scheme,
        remote_host: &remote,
    };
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
        ConnGuard, SHUTDOWN_TIMEOUT, STEADY_GAP, accept_loop, plain_burst_window, quiet_window,
        serve_connection, serve_connection_with_shutdown, until_set,
    };
    use crate::{conn::Stream, runtime::Shared};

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
}
