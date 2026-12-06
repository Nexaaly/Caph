//! HTTP/3 over our own QUIC (`caph-quic`, `caph_http::h3`).
//!
//! Each HTTPS port also binds UDP. One endpoint task per socket reads
//! datagrams and routes them by connection ID (`caph_quic::endpoint`):
//! known connections get theirs through a bounded channel, a padded
//! Initial creates a connection and its driver task (`driver.rs`), and the
//! rest are answered statelessly (Version Negotiation, stateless reset) or
//! dropped. Drivers send datagrams on the shared socket themselves and
//! report connection ID changes back, so routing stays exact.
//!
//! A full channel drops the datagram, as a congested network would; QUIC
//! recovers. When the listener stops or the process shuts down, new
//! connections are refused while existing ones finish.

mod driver;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use caph_http::io::{Either, race};
use caph_quic::{
    conn::{self, Connection},
    endpoint::{Route, Router},
    packet::ConnectionId,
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

/// What drivers tell the endpoint about routing.
pub(crate) enum RouteEvent {
    Add(ConnectionId, u64),
    Remove(ConnectionId),
    Closed {
        handle: u64,
        original_dcid: ConnectionId,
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
    serve_endpoint(
        server,
        Arc::new(socket),
        port,
        stop,
        None,
        Heartbeat::detached(),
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
    mut stop: watch::Receiver<bool>,
    mut handover: Option<watch::Receiver<bool>>,
    beat: Heartbeat,
) {
    let timeouts = server.current().config.global.timeouts;
    let mut config = Arc::new(
        conn::Config::new(Arc::clone(&server.quic_tls))
            .with_timeouts(timeouts.idle, timeouts.read_header),
    );
    let mut generation = server.generation();
    let mut shutdown = server.shutdown_signal();
    let (routes_tx, mut routes) = mpsc::unbounded_channel();
    let mut router = Router::new();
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
                // Only waiting for connections to finish: wake now and then
                // to notice the last one go.
                match race(
                    socket.recv_from(&mut buf),
                    tokio::time::sleep(Duration::from_millis(250)),
                )
                .await
                {
                    Either::Left(received) => Some(received),
                    Either::Right(()) => None,
                }
            } else {
                // Cancel safety: recv_from is cancel-safe, including when
                // handover wins this race; no datagram was consumed.
                match race(
                    socket.recv_from(&mut buf),
                    race(
                        race(until_set(&mut stop), until_set(&mut shutdown)),
                        tokio::time::sleep(TICK),
                    ),
                )
                .await
                {
                    Either::Left(received) => Some(received),
                    Either::Right(_) => None,
                }
            }
        })
        .await
        {
            Either::Left(()) => return,
            Either::Right(Some(received)) => received,
            Either::Right(None) => continue,
        };
        let Ok((n, remote)) = received else {
            continue; // ICMP errors surface here on some systems
        };
        // A driver may have issued a connection ID while we waited, and this
        // datagram may already use it: routes first, then routing.
        apply_routes(&mut routes, &mut router, &mut connections);
        match router.route(&buf[..n], remote, &config.reset_key) {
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
                client_scid,
            } => {
                if stopping || connections.len() >= MAX_CONNECTIONS {
                    continue;
                }
                // The total cap now; the client's share once the handshake
                // proves its address (see `admission`).
                let caps = server.admission.caps(&server.current().config.global);
                let Ok(admitted) = server.admission.admit_unvalidated(caps) else {
                    continue;
                };
                if server.generation() != generation {
                    generation = server.generation();
                    let timeouts = server.current().config.global.timeouts;
                    config = Arc::new(config.with_timeouts(timeouts.idle, timeouts.read_header));
                }
                let local = router.fresh_cid();
                let conn = match Connection::new(
                    Arc::clone(&config),
                    remote,
                    original_dcid,
                    client_scid,
                    local,
                    Instant::now(),
                ) {
                    Ok(conn) => conn,
                    Err(e) => {
                        caph_obs::warn!("QUIC connection setup failed: {e}");
                        continue;
                    }
                };
                let handle = next_handle;
                next_handle += 1;
                router.insert(local, handle);
                router.insert_initial(original_dcid, remote, handle);
                let (queue, datagrams) = mpsc::channel(CONNECTION_QUEUE);
                connections.insert(handle, queue);
                let first = Datagram {
                    data: buf[..n].to_vec(),
                    remote,
                };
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
                ));
            }
            Route::Respond(bytes) => {
                let _ = socket.send_to(&bytes, remote).await;
            }
            Route::Drop => {}
        }
    }
}

fn apply_routes(
    routes: &mut mpsc::UnboundedReceiver<RouteEvent>,
    router: &mut Router,
    connections: &mut HashMap<u64, mpsc::Sender<Datagram>>,
) {
    while let Ok(event) = routes.try_recv() {
        match event {
            RouteEvent::Add(id, handle) => router.insert(id, handle),
            RouteEvent::Remove(id) => router.remove(&id),
            RouteEvent::Closed {
                handle,
                original_dcid,
                remote,
                cids,
            } => {
                for id in &cids {
                    router.remove(id);
                }
                router.remove_initial(original_dcid, remote);
                connections.remove(&handle);
            }
        }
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
