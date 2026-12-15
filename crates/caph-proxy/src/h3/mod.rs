//! HTTP/3 over our own QUIC (`caph-quic`, `caph_http::h3`).
//!
//! Each HTTPS port also binds UDP. One endpoint task per socket reads
//! datagrams and routes them by connection ID (`caph_quic::endpoint`):
//! known connections get theirs through a bounded channel, a padded
//! Initial creates a connection and its driver task (`driver.rs`), and the
//! rest are answered statelessly (Version Negotiation, stateless Retry,
//! `INVALID_TOKEN` close, stateless reset) or dropped. Under handshake or
//! admission pressure, unvalidated Initials receive a stateless Retry packet
//! (RFC 9000 section 8.1.2) so spoofed UDP floods cannot exhaust
//! `max_connections`. Drivers send datagrams on the shared socket themselves
//! and report connection ID changes back, so routing stays exact.
//!
//! A full channel drops the datagram, as a congested network would; QUIC
//! recovers. When the listener stops or the process shuts down, new
//! connections are refused while existing ones finish.

mod driver;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use caph_http::io::{Either, race};
use caph_quic::{
    conn::{self, Connection},
    endpoint::{Route, Router},
    packet::ConnectionId,
    retry::RetryTokens,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};

use caph_obs::tasks::Heartbeat;

use crate::{runtime::Shared as Server, supervise::TICK};

/// Datagrams queued for one connection before new ones are dropped.
const CONNECTION_QUEUE: usize = 256;
/// Connections one endpoint serves at once.
const MAX_CONNECTIONS: usize = 100_000;
/// The largest UDP payload we read (RFC 9000 section 14: 65527 at most).
const MAX_UDP_PAYLOAD: usize = 65_527;

/// A datagram for a connection's driver.
pub(crate) struct Datagram {
    pub data: Vec<u8>,
    pub remote: SocketAddr,
}

/// Controls when the HTTP/3 QUIC endpoint requires stateless Retry
/// (RFC 9000 section 8.1.2) before allocating connection state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RetryPolicy {
    /// Zero extra RTT while quiet; automatically enables stateless Retry once
    /// unvalidated in-flight handshakes or overall admission usage reach their
    /// pressure threshold.
    #[default]
    Auto,
    /// Like [`RetryPolicy::Auto`], using an explicit unvalidated-handshake
    /// threshold (helpful for deterministic pressure tests).
    AutoThreshold(usize),
    /// Require stateless Retry for every new Initial lacking a token.
    Always,
    /// Never emit stateless Retry (still validates any Retry token a client
    /// presents).
    Never,
}

/// RAII tracker for one unvalidated in-flight QUIC handshake. Released as soon
/// as the peer proves its address or the driver drops (timeout, close, panic),
/// keeping Retry activation pressure accurate without drift.
pub(super) struct HandshakeGuard {
    counter: Option<Arc<AtomicUsize>>,
}

impl HandshakeGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> HandshakeGuard {
        counter.fetch_add(1, Ordering::Relaxed);
        HandshakeGuard {
            counter: Some(Arc::clone(counter)),
        }
    }

    pub(super) fn validated() -> HandshakeGuard {
        HandshakeGuard { counter: None }
    }

    pub(super) fn release(&mut self) {
        if let Some(counter) = self.counter.take() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// What drivers tell the endpoint about routing.
pub(crate) enum RouteEvent {
    Add(ConnectionId, u64),
    Remove(ConnectionId),
    Closed {
        handle: u64,
        /// Wire DCID of the Initial that created the connection (`retry_scid`
        /// after Retry, otherwise `original_dcid`).
        initial_dcid: ConnectionId,
        remote: SocketAddr,
        cids: Vec<ConnectionId>,
    },
}

/// The `Alt-Svc` value advertising HTTP/3 on `port` (RFC 7838, RFC 9114
/// section 3.1.1), for responses over TCP.
pub fn alt_svc(port: u16) -> Arc<str> {
    Arc::from(format!("h3=\":{port}\"; ma=86400"))
}

/// Serves HTTP/3 on `socket` until `stop` fires (or the process shuts down)
/// and every connection has finished.
pub async fn endpoint(
    server: Arc<Server>,
    socket: UdpSocket,
    port: u16,
    stop: watch::Receiver<bool>,
) {
    endpoint_with_retry(server, socket, port, stop, RetryPolicy::Auto).await;
}

/// Like [`endpoint`], with an explicit [`RetryPolicy`].
pub async fn endpoint_with_retry(
    server: Arc<Server>,
    socket: UdpSocket,
    port: u16,
    stop: watch::Receiver<bool>,
    retry_policy: RetryPolicy,
) {
    serve_endpoint_with_retry(
        server,
        Arc::new(socket),
        port,
        stop,
        None,
        Heartbeat::detached(),
        retry_policy,
    )
    .await;
}

/// The endpoint loop on a shared socket, so a supervised restart can reuse
/// it. A restart loses the routing table: connections of the crashed
/// instance time out and their clients reconnect. Beats on every datagram
/// and every [`TICK`].
pub async fn serve_endpoint(
    server: Arc<Server>,
    socket: Arc<UdpSocket>,
    port: u16,
    stop: watch::Receiver<bool>,
    handover: Option<watch::Receiver<bool>>,
    beat: Heartbeat,
) {
    serve_endpoint_with_retry(
        server,
        socket,
        port,
        stop,
        handover,
        beat,
        RetryPolicy::Auto,
    )
    .await;
}

/// Like [`serve_endpoint`], with an explicit [`RetryPolicy`].
pub async fn serve_endpoint_with_retry(
    server: Arc<Server>,
    socket: Arc<UdpSocket>,
    port: u16,
    mut stop: watch::Receiver<bool>,
    mut handover: Option<watch::Receiver<bool>>,
    beat: Heartbeat,
    retry_policy: RetryPolicy,
) {
    let mut runtime = server.current();
    let mut generation = runtime.generation;
    let mut caps = server.admission.caps(&runtime.config.global);
    let timeouts = runtime.config.global.timeouts;
    // RFC 9000 section 10.1: QUIC `max_idle_timeout` intentionally stays
    // bounded by global `timeouts.idle` (not per-route proxy idle timeouts) so
    // idle UDP sessions cannot pin connection state for tens of minutes.
    let mut config = Arc::new(
        conn::Config::new(Arc::clone(&server.quic_tls))
            .with_timeouts(timeouts.idle, timeouts.read_header),
    );
    let mut shutdown = server.shutdown_signal();
    let (routes_tx, mut routes) = mpsc::unbounded_channel();
    let mut router = Router::new();
    let mut retry_tokens = RetryTokens::new(Instant::now());
    let unvalidated = Arc::new(AtomicUsize::new(0));
    let mut connections: HashMap<u64, mpsc::Sender<Datagram>> = HashMap::new();
    let mut next_handle = 0u64;
    let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
    let mut stopping = false;
    loop {
        beat.beat();
        if handover.as_ref().is_some_and(|signal| *signal.borrow()) {
            return;
        }
        apply_routes(&mut routes, &mut router, &mut connections);
        stopping |= *stop.borrow() || *shutdown.borrow();
        if stopping && connections.is_empty() {
            return;
        }
        let received = match race(until_handover(&mut handover), async {
            if stopping {
                // Cancel safety: recv_from and routes.recv() are both
                // cancel-safe; waking on RouteEvent closes the endpoint as
                // soon as the last connection ends, while TICK keeps the
                // supervisor heartbeat alive during long drains.
                match race(
                    socket.recv_from(&mut buf),
                    race(next_route(&mut routes), tokio::time::sleep(TICK)),
                )
                .await
                {
                    Either::Left(received) => EndpointWake::Datagram(received),
                    Either::Right(Either::Left(event)) => EndpointWake::Route(event),
                    Either::Right(Either::Right(())) => EndpointWake::Tick,
                }
            } else {
                // Cancel safety: recv_from, routes.recv(), and watch::changed
                // are all cancel-safe, including when handover wins; no
                // datagram or route event is dropped.
                match race(
                    socket.recv_from(&mut buf),
                    race(
                        next_route(&mut routes),
                        race(
                            race(until_set(&mut stop), until_set(&mut shutdown)),
                            tokio::time::sleep(TICK),
                        ),
                    ),
                )
                .await
                {
                    Either::Left(received) => EndpointWake::Datagram(received),
                    Either::Right(Either::Left(event)) => EndpointWake::Route(event),
                    Either::Right(Either::Right(_)) => EndpointWake::Tick,
                }
            }
        })
        .await
        {
            Either::Left(()) => return,
            Either::Right(EndpointWake::Datagram(received)) => received,
            Either::Right(EndpointWake::Route(event)) => {
                apply_route(event, &mut router, &mut connections);
                continue;
            }
            Either::Right(EndpointWake::Tick) => continue,
        };
        let Ok((n, remote)) = received else {
            continue; // ICMP errors surface here on some systems
        };
        if server.generation() != generation {
            runtime = server.current();
            generation = runtime.generation;
            caps = server.admission.caps(&runtime.config.global);
            let timeouts = runtime.config.global.timeouts;
            config = Arc::new(config.with_timeouts(timeouts.idle, timeouts.read_header));
        }
        // A driver may have issued a connection ID while we waited, and this
        // datagram may already use it: routes first, then routing.
        apply_routes(&mut routes, &mut router, &mut connections);
        let now = Instant::now();
        let require_retry = !stopping
            && should_retry(
                retry_policy,
                unvalidated.load(Ordering::Relaxed),
                server.admission.open(),
                caps.total,
                connections.len(),
            );
        match router.route_with_retry(
            &buf[..n],
            remote,
            &config.reset_key,
            &mut retry_tokens,
            require_retry,
            now,
        ) {
            Route::Connection(handle) => {
                if let Some(queue) = connections.get(&handle) {
                    let _ = queue.try_send(Datagram {
                        data: buf[..n].to_vec(),
                        remote,
                    });
                }
            }
            Route::Accept {
                original_dcid,
                retry_scid,
                client_scid,
            } => {
                if stopping || connections.len() >= MAX_CONNECTIONS {
                    continue;
                }
                let validated = retry_scid.is_some();
                // Retry already proved the client's address (RFC 9000 section
                // 8.1.2), so enforce both the total cap and the per-client
                // share before allocating TLS state. Without Retry, enforce
                // only the total cap now and check the client's share once
                // the handshake proves its address.
                let admitted = if validated {
                    server.admission.admit(
                        remote.ip(),
                        caps,
                        runtime.config.global.trusts(remote.ip()),
                    )
                } else {
                    server.admission.admit_unvalidated(caps)
                };
                let Ok(admitted) = admitted else {
                    continue;
                };
                let local = match retry_scid {
                    Some(ref rscid) => router.fresh_cid_avoiding(rscid),
                    None => router.fresh_cid(),
                };
                let conn = match retry_scid {
                    Some(retry_scid) => Connection::new_after_retry(
                        Arc::clone(&config),
                        remote,
                        original_dcid,
                        retry_scid,
                        client_scid,
                        local,
                        now,
                    ),
                    None => Connection::new(
                        Arc::clone(&config),
                        remote,
                        original_dcid,
                        client_scid,
                        local,
                        now,
                    ),
                };
                let conn = match conn {
                    Ok(conn) => conn,
                    Err(e) => {
                        caph_obs::warn!("QUIC connection setup failed: {e}");
                        continue;
                    }
                };
                let initial_dcid = conn.initial_dcid();
                let handshake_guard = if validated {
                    HandshakeGuard::validated()
                } else {
                    HandshakeGuard::acquire(&unvalidated)
                };
                let handle = next_handle;
                next_handle += 1;
                router.insert(local, handle);
                router.insert_initial(initial_dcid, remote, handle);
                let (queue, datagrams) = mpsc::channel(CONNECTION_QUEUE);
                connections.insert(handle, queue);
                let first = Datagram {
                    data: buf[..n].to_vec(),
                    remote,
                };
                // Count the connection before spawning so graceful shutdown
                // cannot observe a zero-connection window prior to driver start.
                let conn_guard = crate::server::ConnGuard::new(Arc::clone(&server));
                tokio::spawn(driver::run(
                    Arc::clone(&server),
                    Arc::clone(&socket),
                    handle,
                    conn,
                    first,
                    datagrams,
                    routes_tx.clone(),
                    port,
                    admitted,
                    conn_guard,
                    handshake_guard,
                ));
            }
            Route::Respond(bytes) => {
                // Stateless replies (Version Negotiation, stateless Retry,
                // INVALID_TOKEN close, stateless reset) are best-effort; never
                // await socket writability here and stall packet reception for
                // active connections.
                let _ = socket.try_send_to(&bytes, remote);
            }
            Route::Drop => {}
        }
    }
}

/// Decides whether new Initials without a token must pass stateless Retry.
fn should_retry(
    policy: RetryPolicy,
    unvalidated: usize,
    admission_open: usize,
    max_connections: usize,
    endpoint_conns: usize,
) -> bool {
    match policy {
        RetryPolicy::Always => true,
        RetryPolicy::Never => false,
        RetryPolicy::Auto => {
            let threshold = auto_handshake_threshold(max_connections);
            unvalidated >= threshold
                || nears_cap(admission_open, max_connections)
                || nears_cap(endpoint_conns, MAX_CONNECTIONS)
        }
        RetryPolicy::AutoThreshold(threshold) => {
            unvalidated >= threshold
                || nears_cap(admission_open, max_connections)
                || nears_cap(endpoint_conns, MAX_CONNECTIONS)
        }
    }
}

/// Automatic unvalidated-handshake threshold before Retry turns on:
/// `clamp(max_connections / 16, 16, 1024)`, capped at half of
/// `max_connections` (at least 1) so small configured caps still switch to
/// stateless Retry well before spoofed Initials can fill them.
fn auto_handshake_threshold(max_connections: usize) -> usize {
    let half = (max_connections / 2).max(1);
    (max_connections / 16).clamp(16, 1024).min(half)
}

/// True once `open` reaches 75% of `cap`, preventing unvalidated floods from
/// consuming the remaining headroom under high connection load.
fn nears_cap(open: usize, cap: usize) -> bool {
    let high_water = cap.saturating_sub(cap / 4).max(1);
    open >= high_water
}

enum EndpointWake {
    Datagram(std::io::Result<(usize, SocketAddr)>),
    Route(RouteEvent),
    Tick,
}

fn apply_route(
    event: RouteEvent,
    router: &mut Router,
    connections: &mut HashMap<u64, mpsc::Sender<Datagram>>,
) {
    match event {
        RouteEvent::Add(id, handle) => router.insert(id, handle),
        RouteEvent::Remove(id) => router.remove(&id),
        RouteEvent::Closed {
            handle,
            initial_dcid,
            remote,
            cids,
        } => {
            for id in &cids {
                router.remove(id);
            }
            router.remove_initial(initial_dcid, remote);
            connections.remove(&handle);
        }
    }
}

fn apply_routes(
    routes: &mut mpsc::UnboundedReceiver<RouteEvent>,
    router: &mut Router,
    connections: &mut HashMap<u64, mpsc::Sender<Datagram>>,
) {
    while let Ok(event) = routes.try_recv() {
        apply_route(event, router, connections);
    }
}

async fn next_route(routes: &mut mpsc::UnboundedReceiver<RouteEvent>) -> RouteEvent {
    match routes.recv().await {
        Some(event) => event,
        None => std::future::pending().await,
    }
}

/// Resolves once the flag is true.
async fn until_set(flag: &mut watch::Receiver<bool>) {
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// No handover signal is supplied to the public standalone endpoint helper.
async fn until_handover(signal: &mut Option<watch::Receiver<bool>>) {
    match signal {
        Some(signal) => until_set(signal).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn route_events_wake_endpoint_immediately_and_stateless_replies_use_try_send() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // Verify `next_route` wakes immediately on RouteEvent::Closed
                // without waiting on a polling sleep.
                let (tx, mut rx) = mpsc::unbounded_channel();
                let mut router = Router::new();
                let mut connections = HashMap::new();
                let (conn_tx, _conn_rx) = mpsc::channel(4);
                let cid = ConnectionId::new(&[1; 8]).unwrap();
                let dcid = ConnectionId::new(&[2; 8]).unwrap();
                let remote: SocketAddr = "127.0.0.1:40000".parse().unwrap();
                router.insert(cid, 7);
                router.insert_initial(dcid, remote, 7);
                connections.insert(7, conn_tx);

                let start = Instant::now();
                let handle = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let _ = tx.send(RouteEvent::Closed {
                        handle: 7,
                        initial_dcid: dcid,
                        remote,
                        cids: vec![cid],
                    });
                });
                let event = tokio::time::timeout(Duration::from_millis(200), next_route(&mut rx))
                    .await
                    .expect("route event arrived promptly");
                apply_route(event, &mut router, &mut connections);
                assert!(connections.is_empty());
                assert!(
                    start.elapsed() < Duration::from_millis(100),
                    "route cleanup must not wait on a 250ms polling sleep"
                );
                handle.await.unwrap();

                // Verify serve_endpoint answers an unknown-version packet with
                // a Version Negotiation packet (Route::Respond via try_send_to)
                // and exits immediately when `stop` fires with no connections.
                let config = caph_config::load_str(
                    "Caphfile",
                    "{\n  https_port 8443\n}\nhttp://h3.test {\n  respond / \"ok\"\n}\n",
                    &|_| None,
                )
                .unwrap();
                let server = Server::new(config).unwrap();
                let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let server_addr = server_sock.local_addr().unwrap();
                let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let (stop_tx, stop_rx) = watch::channel(false);
                let ep = tokio::spawn(serve_endpoint(
                    server,
                    server_sock,
                    8443,
                    stop_rx,
                    None,
                    Heartbeat::detached(),
                ));

                // Long header packet with unknown QUIC version 0x0a0a0a0a,
                // padded to 1200 bytes (RFC 9000 section 6).
                let mut probe = vec![0u8; 1200];
                probe[0] = 0xc0;
                probe[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
                probe[5] = 8;
                probe[6..14].copy_from_slice(&[0x11; 8]);
                probe[14] = 8;
                probe[15..23].copy_from_slice(&[0x22; 8]);
                client_sock.send_to(&probe, server_addr).await.unwrap();
                let mut reply = [0u8; 256];
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut reply))
                        .await
                        .expect("Version Negotiation received")
                        .unwrap();
                assert!(n >= 7);
                assert_eq!(
                    &reply[1..5],
                    &[0, 0, 0, 0],
                    "Version Negotiation has version 0"
                );

                let stopped_at = Instant::now();
                let _ = stop_tx.send(true);
                tokio::time::timeout(Duration::from_millis(200), ep)
                    .await
                    .expect("endpoint exited promptly on stop")
                    .unwrap();
                assert!(stopped_at.elapsed() < Duration::from_millis(100));
            });
    }

    #[test]
    fn retry_policy_thresholds_and_handshake_guard_behave_cleanly() {
        // Small caps switch to Retry before half the slots can fill.
        assert_eq!(auto_handshake_threshold(4), 2);
        assert_eq!(auto_handshake_threshold(8), 4);
        assert_eq!(auto_handshake_threshold(10), 5);
        assert_eq!(auto_handshake_threshold(16), 8);
        assert_eq!(auto_handshake_threshold(32), 16);
        assert_eq!(auto_handshake_threshold(256), 16);
        assert_eq!(auto_handshake_threshold(384), 24);
        assert_eq!(auto_handshake_threshold(1024), 64);
        assert_eq!(auto_handshake_threshold(524_160), 1024);

        // Quiet server: no Retry penalty.
        assert!(!should_retry(RetryPolicy::Auto, 0, 0, 1024, 0));
        assert!(!should_retry(RetryPolicy::Auto, 63, 63, 1024, 63));
        // Unvalidated handshake spike triggers Retry.
        assert!(should_retry(RetryPolicy::Auto, 64, 64, 1024, 64));
        // Overall admission nearing cap (75%) triggers Retry even with 0 unvalidated handshakes.
        assert!(!should_retry(RetryPolicy::Auto, 0, 767, 1024, 0));
        assert!(should_retry(RetryPolicy::Auto, 0, 768, 1024, 0));
        // Explicit policies.
        assert!(should_retry(RetryPolicy::Always, 0, 0, 1024, 0));
        assert!(!should_retry(RetryPolicy::Never, 1000, 1024, 1024, 1000));
        assert!(!should_retry(RetryPolicy::AutoThreshold(3), 2, 2, 1024, 2));
        assert!(should_retry(RetryPolicy::AutoThreshold(3), 3, 3, 1024, 3));

        // HandshakeGuard increments once, releases idempotently, and drops cleanly.
        let counter = Arc::new(AtomicUsize::new(0));
        let mut g1 = HandshakeGuard::acquire(&counter);
        let g2 = HandshakeGuard::acquire(&counter);
        let g3 = HandshakeGuard::validated();
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        g1.release();
        g1.release(); // idempotent
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        drop(g1);
        drop(g3);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        drop(g2);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
}
