//! HTTP/3 over our own QUIC (`caph-quic`, `caph_http::h3`).
//!
//! Each HTTPS port binds one `SO_REUSEPORT` UDP socket per worker thread (with
//! 4 MiB `SO_RCVBUF`/`SO_SNDBUF`) and runs a single-task QUIC reactor per
//! worker (`reactor.rs`) on that worker's `current_thread` Tokio runtime:
//! - RX uses zero-allocation `recvmmsg_batch` (`64 x 4096 B` slab);
//! - TX uses `Connection::poll_transmit_gso` + `sendmmsg_batch` with Linux
//!   `UDP_SEGMENT` GSO and automatic runtime chunk-split fallback (`tx.rs`);
//! - Worker-tagged `LOCAL_CID`s (`CidMint`) preserve RFC 9000 connection
//!   migration and Retry tokens across workers via bounded 1-hop forwarding,
//!   while sharing one `reset_key`, `unvalidated` counter, and
//!   `active_quic_conns` counter per port;
//! - Eligible cached static `GET`/`HEAD` requests answer inline inside the
//!   reactor via stateless QPACK `PrebuiltHeads` and zero-copy
//!   `Connection::write_shared` (`conn.rs`), with every miss or gated request
//!   falling seamlessly through to a spawned `MuxStream` task.

mod conn;
mod reactor;
#[cfg(test)]
mod tests;
mod tx;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use aws_lc_rs::hmac;
use caph_obs::tasks::Heartbeat;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};

pub(crate) use self::reactor::ForwardedRxSlot;
use self::{reactor::Reactor, tx::UdpBatchSocket};
use crate::runtime::Shared as Server;

/// Total active QUIC connections allowed per port across all workers.
const MAX_CONNECTIONS: usize = 100_000;
/// Bounded per-worker forwarding queue for cross-worker connection migration
/// and retried Initials (drops on full; QUIC recovers).
const FORWARD_QUEUE: usize = 512;

/// A datagram forwarded 1 hop from a non-owning worker to the worker encoded
/// in its Destination Connection ID.
pub(crate) struct ForwardedDatagram {
    pub(crate) data: Vec<u8>,
    pub(crate) remote: SocketAddr,
}

/// Shared state across all `N` QUIC worker reactors serving one TLS port.
pub(crate) struct PortShared {
    /// Random 128-bit per-port SipHash-2-4 key used by [`caph_quic::cid::CidMint`]
    /// to PRF-mask worker indices inside local connection IDs.
    pub(crate) cid_key: [u64; 2],
    /// Shared stateless-reset HMAC key so stateless reset tokens remain valid
    /// regardless of which worker handles a migrated packet.
    pub(crate) reset_key: Arc<hmac::Key>,
    /// Global unvalidated in-flight QUIC handshakes across all workers of this
    /// port, keeping Auto-Retry pressure thresholds exact.
    pub(crate) unvalidated: Arc<AtomicUsize>,
    /// Global active QUIC connections across all workers of this port.
    pub(crate) active_quic_conns: Arc<AtomicUsize>,
    /// Per-worker bounded forwarding senders indexed by worker `0..num_workers`.
    pub(crate) peers: Vec<mpsc::Sender<ForwardedDatagram>>,
    pub(crate) num_workers: usize,
}

/// Constructs the shared port state and per-worker forwarding receivers for
/// `num_workers` QUIC reactors on one TLS port.
pub(crate) struct PortGroup;

impl PortGroup {
    pub(crate) fn create(
        num_workers: usize,
    ) -> (Arc<PortShared>, Vec<mpsc::Receiver<ForwardedDatagram>>) {
        let count = num_workers.max(1);
        let mut peers = Vec::with_capacity(count);
        let mut receivers = Vec::with_capacity(count);
        for _ in 0..count {
            let (tx, rx) = mpsc::channel(FORWARD_QUEUE);
            peers.push(tx);
            receivers.push(rx);
        }
        let cid_key = caph_quic::cid::cid_key();
        let shared = Arc::new(PortShared {
            cid_key,
            reset_key: Arc::new(caph_quic::cid::reset_key()),
            unvalidated: Arc::new(AtomicUsize::new(0)),
            active_quic_conns: Arc::new(AtomicUsize::new(0)),
            peers,
            num_workers: count,
        });
        (shared, receivers)
    }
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
/// as the peer proves its address or the connection drops (timeout, close,
/// panic), keeping Retry activation pressure accurate without drift.
pub(super) struct HandshakeGuard {
    counter: Option<Arc<AtomicUsize>>,
}

impl HandshakeGuard {
    pub(super) fn acquire(counter: &Arc<AtomicUsize>) -> HandshakeGuard {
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

/// RAII tracker for one active QUIC connection counted in
/// `PortShared::active_quic_conns`.
pub(super) struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    /// Atomically reserves one active connection slot under `max`, returning
    /// `None` if `max` is already reached across all workers of the port.
    pub(super) fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<ActiveConnGuard> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(ActiveConnGuard {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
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

/// The single-socket endpoint loop on a shared socket.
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
    stop: watch::Receiver<bool>,
    handover: Option<watch::Receiver<bool>>,
    beat: Heartbeat,
    retry_policy: RetryPolicy,
) {
    let (port_shared, mut rxs) = PortGroup::create(1);
    let rx_slot = Arc::new(std::sync::Mutex::new(rxs.pop()));
    serve_worker(
        server,
        socket,
        port,
        0,
        port_shared,
        rx_slot,
        stop,
        handover,
        beat,
        retry_policy,
    )
    .await;
}

/// Runs one worker's single-task QUIC / HTTP/3 reactor on `socket`, sharing
/// `port_shared` (port secret, reset key, unvalidated/active counters, and
/// peer forwarding channels) across all workers serving `port`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_worker(
    server: Arc<Server>,
    socket: Arc<UdpSocket>,
    port: u16,
    worker_idx: usize,
    port_shared: Arc<PortShared>,
    rx_slot: ForwardedRxSlot,
    stop: watch::Receiver<bool>,
    handover: Option<watch::Receiver<bool>>,
    beat: Heartbeat,
    retry_policy: RetryPolicy,
) {
    let mut reactor = Box::new(Reactor::new(
        server,
        UdpBatchSocket::new(socket),
        port,
        worker_idx,
        port_shared,
        Some(rx_slot),
        stop,
        handover,
        beat,
        retry_policy,
        None,
    ));
    std::future::poll_fn(|cx| reactor.poll(cx)).await;
}

/// Decides whether new Initials without a token must pass stateless Retry.
pub(super) fn should_retry(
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

/// Resolves once the flag is true.
pub(super) async fn until_set(flag: &mut watch::Receiver<bool>) {
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Resolves once the handover watch fires, or pends forever when absent.
pub(super) async fn until_handover(signal: &mut Option<&mut watch::Receiver<bool>>) {
    match signal {
        Some(signal) => until_set(signal).await,
        None => std::future::pending::<()>().await,
    }
}
