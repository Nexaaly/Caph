//! Single-task per-worker QUIC and HTTP/3 reactor.
//!
//! Each worker thread runs one [`Reactor`] task on its own `current_thread`
//! Tokio runtime (`supervise_stoppable("http3 :{port} w{i}", ...)`), owning:
//! - one `SO_REUSEPORT` UDP socket driven via zero-alloc `recvmmsg_batch` and
//!   `sendmmsg_batch` + `UDP_SEGMENT` GSO ([`super::tx`]);
//! - one pre-allocated RX slab (`64 x 4096 B`) and lazy-grown TX GSO slab;
//! - one worker-tagged [`Router`] (`CidMint`), lazily allocated [`RetryTokens`]
//!   with scaled replay capacity, and connection table (`HashMap<u64, H3Conn>`);
//! - one shared `UnboundedReceiver<(u64, Command)>` for slow-path handlers;
//! - one bounded `Receiver<ForwardedDatagram>` for strictly 1-hop cross-worker
//!   connection migration and Retry routing;
//! - one lazy-deletion `BinaryHeap` timer wheel backed by a single reusable
//!   `Pin<Box<Sleep>>` (also driving supervisor heartbeats, with zero 50 ms
//!   early-wake pacer stalls).

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_obs::tasks::Heartbeat;
use caph_quic::{
    cid::{CidMint, LOCAL_CID_LEN},
    conn::{self, Connection, MAX_UDP_PAYLOAD_SIZE, MIN_DATAGRAM_SIZE},
    endpoint::{Route, Router},
    packet::{self, Kind, Parsed},
    retry::{self, DEFAULT_KEY_ROTATION, DEFAULT_MAX_TOKEN_AGE, RetryTokens},
};
use caph_sys::{MAX_UDP_BATCH, UdpRxSlot};
use tokio::{
    sync::{
        mpsc::{self, Receiver, UnboundedReceiver, UnboundedSender},
        watch,
    },
    time::Sleep,
};

use super::{
    ActiveConnGuard, ForwardedDatagram, HandshakeGuard, MAX_CONNECTIONS, PortShared, RetryPolicy,
    conn::H3Conn,
    should_retry,
    tx::{BatchSend, TxQueue},
    until_handover, until_set,
};
use crate::{
    admission::Caps,
    module::PooledModuleScratch,
    mux::Command,
    runtime::{Runtime, Shared as Server},
    server::ConnGuard,
    supervise::TICK,
};

/// Cooperative yield bound per `poll()` invocation so TCP, HTTP/2, and
/// slow-path HTTP/3 tasks sharing this worker's `current_thread` runtime are
/// never starved under saturated QUIC load.
const MAX_TICKS_PER_POLL: usize = 8;
/// Maximum handler commands drained per reactor tick.
const MAX_COMMANDS_PER_TICK: usize = 256;
/// Maximum Tokio timer-wheel early-wake jitter handled immediately without
/// re-arming a retry sleep (eliminating the old 50 ms pacer stall).
const EARLY_WAKE_TOLERANCE: Duration = Duration::from_millis(2);
/// Gentle fallback sleep when a transmit-cleared QUIC timer (such as
/// `ack_deadline`) waits behind a `WouldBlock` UDP socket whose
/// `poll_send_ready` waker is already registered.
const BLOCKED_TIMER_RETRY: Duration = Duration::from_millis(5);
/// Per-slot RX buffer size matching advertised `MAX_UDP_PAYLOAD_SIZE` (4096 B).
const RX_BUF_SIZE: usize = MAX_UDP_PAYLOAD_SIZE as usize;

/// Shared slot holding a worker's migration receiver so a supervised restart
/// after a panic re-acquires the exact same channel without breaking peer
/// forwarding senders.
pub(crate) type ForwardedRxSlot = Arc<Mutex<Option<Receiver<ForwardedDatagram>>>>;

pub(super) struct Reactor<S: BatchSend> {
    pub(super) server: Arc<Server>,
    pub(super) runtime: Arc<Runtime>,
    pub(super) generation: u64,
    pub(super) caps: Caps,
    pub(super) config: Arc<conn::Config>,
    pub(super) port: u16,
    pub(super) local_port: u16,
    pub(super) worker_idx: usize,
    pub(super) port_shared: Arc<PortShared>,
    pub(super) cid_mint: Option<CidMint>,
    pub(super) socket: S,
    pub(super) router: Router,
    pub(super) retry_tokens: Option<RetryTokens>,
    pub(super) replay_capacity: usize,
    pub(super) retry_policy: RetryPolicy,
    pub(super) connections: HashMap<u64, H3Conn>,
    pub(super) next_handle: u64,
    pub(super) dirty: Vec<u64>,
    pub(super) wants_tx_list: Vec<u64>,
    pub(super) commands_tx: UnboundedSender<(u64, Command)>,
    pub(super) commands_rx: UnboundedReceiver<(u64, Command)>,
    pub(super) forwarded_rx: Option<Receiver<ForwardedDatagram>>,
    pub(super) rx_slot: Option<ForwardedRxSlot>,
    pub(super) rx_slots: Vec<UdpRxSlot>,
    pub(super) tx_queue: TxQueue,
    pub(super) tx_blocked: bool,
    pub(super) ready_streams: Vec<u64>,
    pub(super) timers: BinaryHeap<Reverse<(Instant, u64, u64)>>,
    pub(super) sleep: Pin<Box<Sleep>>,
    pub(super) sleep_armed: bool,
    pub(super) sleep_target: Option<Instant>,
    pub(super) next_beat: Instant,
    pub(super) beat: Heartbeat,
    pub(super) stop_fut: Pin<Box<dyn Future<Output = ()> + Send>>,
    pub(super) shutdown_fut: Pin<Box<dyn Future<Output = ()> + Send>>,
    pub(super) handover_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    pub(super) stopping: bool,
    pub(super) process_shutting_down: bool,
}

impl<S: BatchSend> Drop for Reactor<S> {
    fn drop(&mut self) {
        if let (Some(slot), Some(rx)) = (self.rx_slot.take(), self.forwarded_rx.take()) {
            *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(rx);
        }
    }
}

impl<S: BatchSend> Reactor<S> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        server: Arc<Server>,
        socket: S,
        port: u16,
        worker_idx: usize,
        port_shared: Arc<PortShared>,
        rx_slot: Option<ForwardedRxSlot>,
        stop: watch::Receiver<bool>,
        handover: Option<watch::Receiver<bool>>,
        beat: Heartbeat,
        retry_policy: RetryPolicy,
        gso_override: Option<Arc<AtomicBool>>,
    ) -> Self {
        let runtime = server.current();
        let generation = runtime.generation;
        let caps = server.admission.caps(&runtime.config.global);
        let timeouts = runtime.config.global.timeouts;
        // RFC 9000 section 10.1: QUIC `max_idle_timeout` stays bounded by
        // global `timeouts.idle` so idle UDP sessions cannot pin state.
        let mut cfg = conn::Config::new(server.quic_tls_for_port(port))
            .with_timeouts(timeouts.idle, timeouts.read_header);
        cfg.reset_key = (*port_shared.reset_key).clone();
        let config = Arc::new(cfg);

        let mint = CidMint::new(worker_idx as u16, port_shared.cid_key);
        let router = Router::with_cid_mint(mint);
        let cid_mint = Some(mint);
        let replay_capacity = (16_384 / port_shared.num_workers.max(1)).clamp(1024, 16_384);
        let local_port = socket.local_port(port);

        let (commands_tx, commands_rx) = mpsc::unbounded_channel();
        let forwarded_rx = rx_slot
            .as_ref()
            .and_then(|slot| slot.lock().unwrap_or_else(|p| p.into_inner()).take());

        let mut rx_slots = Vec::with_capacity(MAX_UDP_BATCH);
        for _ in 0..MAX_UDP_BATCH {
            rx_slots.push(UdpRxSlot::new(RX_BUF_SIZE));
        }

        let stop_fut = Box::pin(async move {
            let mut stop = stop;
            until_set(&mut stop).await;
        });
        let shutdown_signal = server.shutdown_signal();
        let shutdown_fut = Box::pin(async move {
            let mut shutdown = shutdown_signal;
            until_set(&mut shutdown).await;
        });
        let handover_fut = handover.map(|mut h| -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                until_handover(&mut Some(&mut h)).await;
            })
        });

        let now = Instant::now();
        let next_beat = now + TICK;
        Self {
            server,
            runtime,
            generation,
            caps,
            config,
            port,
            local_port,
            worker_idx,
            port_shared,
            cid_mint,
            socket,
            router,
            retry_tokens: None,
            replay_capacity,
            retry_policy,
            connections: HashMap::new(),
            next_handle: 0,
            dirty: Vec::new(),
            wants_tx_list: Vec::new(),
            commands_tx,
            commands_rx,
            forwarded_rx,
            rx_slot,
            rx_slots,
            tx_queue: TxQueue::with_gso_override(gso_override),
            tx_blocked: false,
            ready_streams: Vec::new(),
            timers: BinaryHeap::new(),
            sleep: Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
                next_beat,
            ))),
            sleep_armed: false,
            sleep_target: None,
            next_beat,
            beat,
            stop_fut,
            shutdown_fut,
            handover_fut,
            stopping: false,
            process_shutting_down: false,
        }
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut ticks = 0usize;
        loop {
            self.beat.beat();
            if let Some(handover) = self.handover_fut.as_mut()
                && handover.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(());
            }

            let now = Instant::now();
            let mut progress = false;

            if !self.stopping && self.stop_fut.as_mut().poll(cx).is_ready() {
                self.stopping = true;
                progress = true;
            }
            if !self.process_shutting_down && self.shutdown_fut.as_mut().poll(cx).is_ready() {
                self.stopping = true;
                self.process_shutting_down = true;
                self.begin_shutdown_all(now);
                progress = true;
            }
            if self.stopping && self.connections.is_empty() {
                return Poll::Ready(());
            }

            // 1. Flush any previously queued outbound datagrams first (or clear
            // `tx_blocked` if a close transition dropped all pending entries so
            // connections in `wants_tx_list`, such as `Closing` needing to send
            // `CONNECTION_CLOSE`, wake immediately once the socket is writable).
            if !self.tx_queue.is_empty() || self.tx_blocked {
                progress |= self.flush_tx(cx);
            }

            // 2. Receive one batch of datagrams via `recvmmsg_batch`.
            match self.socket.try_recv_batch(cx, &mut self.rx_slots) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.sync_runtime();
                    let rx_now = Instant::now();
                    for idx in 0..n {
                        if self.rx_slots[idx].truncated {
                            continue;
                        }
                        let from = self.rx_slots[idx].from;
                        let len = self.rx_slots[idx].len;
                        // Move the slice temporarily via split borrow through
                        // `handle_datagram_from_slot` to avoid any copy or allocation.
                        self.handle_rx_slot(idx, len, from, rx_now);
                    }
                    progress = true;
                }
                Poll::Ready(Ok(_)) => {
                    // `recvmmsg_batch` returns `Ok(0)` only if every datagram
                    // in a readable batch was skipped for an unreadable peer
                    // address; keep polling until `WouldBlock` re-arms readiness.
                    progress = true;
                }
                Poll::Ready(Err(_)) => {
                    // ICMP errors surface on some systems; keep running.
                    progress = true;
                }
                Poll::Pending => {}
            }

            // 3. Drain cross-worker migrated datagrams (strictly 1-hop,
            // `allow_forward = false` so forwarding loops are impossible).
            if let Some(mut rx) = self.forwarded_rx.take() {
                let mut forwarded_count = 0usize;
                let mut fwd_now: Option<Instant> = None;
                while forwarded_count < MAX_UDP_BATCH {
                    match rx.poll_recv(cx) {
                        Poll::Ready(Some(mut fwd)) => {
                            self.sync_runtime();
                            let ts = *fwd_now.get_or_insert_with(Instant::now);
                            self.handle_datagram(&mut fwd.data, fwd.remote, false, ts);
                            forwarded_count += 1;
                            progress = true;
                        }
                        Poll::Ready(None) | Poll::Pending => break,
                    }
                }
                self.forwarded_rx = Some(rx);
            }

            // 4. Drain handler commands from spawned slow-path `MuxStream` tasks.
            let mut cmd_count = 0usize;
            while cmd_count < MAX_COMMANDS_PER_TICK {
                match self.commands_rx.poll_recv(cx) {
                    Poll::Ready(Some((handle, cmd))) => {
                        if let Some(conn) = self.connections.get_mut(&handle) {
                            conn.apply(cmd, now);
                            if !conn.in_dirty {
                                conn.in_dirty = true;
                                self.dirty.push(handle);
                            }
                        }
                        cmd_count += 1;
                        progress = true;
                    }
                    Poll::Ready(None) | Poll::Pending => break,
                }
            }

            // 5. Fire due timers from the single min-heap timer wheel.
            let timer_now = Instant::now();
            if self.fire_due_timers(timer_now) {
                progress = true;
            }

            // 6. Drive active / dirty connections and collect GSO bursts.
            if !self.dirty.is_empty() {
                progress |= self.drive_dirty(cx, Instant::now());
            }

            // 7. Flush outbound GSO / plain batches via `sendmmsg_batch`.
            if !self.tx_queue.is_empty() || self.tx_blocked {
                progress |= self.flush_tx(cx);
            }

            if self.stopping && self.connections.is_empty() {
                return Poll::Ready(());
            }

            // 8. Poll the single reusable reactor `Sleep` (timers + heartbeat).
            if self.poll_reactor_timer(cx, Instant::now()) {
                progress = true;
            }

            if !progress {
                return Poll::Pending;
            }
            ticks += 1;
            if ticks >= MAX_TICKS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }

    fn sync_runtime(&mut self) {
        if self.server.generation() != self.generation {
            self.runtime = self.server.current();
            self.generation = self.runtime.generation;
            self.caps = self.server.admission.caps(&self.runtime.config.global);
            let timeouts = self.runtime.config.global.timeouts;
            let mut cfg = conn::Config::new(self.server.quic_tls_for_port(self.port))
                .with_timeouts(timeouts.idle, timeouts.read_header);
            cfg.reset_key = (*self.port_shared.reset_key).clone();
            self.config = Arc::new(cfg);
        }
    }

    fn begin_shutdown_all(&mut self, now: Instant) {
        let grace = self.runtime.config.global.timeouts.grace;
        for (&handle, conn) in &mut self.connections {
            conn.begin_shutdown(now, grace);
            if !conn.in_dirty {
                conn.in_dirty = true;
                self.dirty.push(handle);
            }
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn mark_dirty(&mut self, handle: u64) {
        if let Some(conn) = self.connections.get_mut(&handle)
            && !conn.in_dirty
        {
            conn.in_dirty = true;
            self.dirty.push(handle);
        }
    }

    /// Processes `self.rx_slots[idx].buf[..len]` in place without cloning.
    fn handle_rx_slot(&mut self, idx: usize, len: usize, remote: SocketAddr, now: Instant) {
        let mut slot = std::mem::take(&mut self.rx_slots[idx].buf);
        self.handle_datagram(&mut slot[..len], remote, true, now);
        self.rx_slots[idx].buf = slot;
    }

    pub(super) fn handle_datagram(
        &mut self,
        data: &mut [u8],
        remote: SocketAddr,
        allow_forward: bool,
        now: Instant,
    ) {
        let Some(parsed) = packet::parse(data, LOCAL_CID_LEN) else {
            return;
        };
        if let Parsed::Packet(ref hdr) = parsed {
            // Fast path: known local CID hits O(1) HashMap lookup directly.
            if let Some(handle) = self.router.lookup(&hdr.dcid) {
                if let Some(conn) = self.connections.get_mut(&handle) {
                    conn.quic.handle_datagram(remote, data, now);
                    if !conn.in_dirty {
                        conn.in_dirty = true;
                        self.dirty.push(handle);
                    }
                }
                return;
            }

            // Cross-worker 1-hop migration / retried Initial forwarding.
            if allow_forward && self.port_shared.num_workers > 1 {
                let forwardable = match hdr.kind {
                    Kind::OneRtt => true,
                    Kind::Handshake => hdr.dcid.len() == LOCAL_CID_LEN,
                    Kind::Initial => !hdr.token.is_empty() && hdr.dcid.len() == LOCAL_CID_LEN,
                    Kind::ZeroRtt | Kind::Retry => false,
                };
                if forwardable
                    && let Some(target) =
                        CidMint::decode_worker(hdr.dcid.as_slice(), self.port_shared.cid_key)
                {
                    let target = usize::from(target);
                    if target < self.port_shared.num_workers && target != self.worker_idx {
                        // Bounded non-blocking forward; drop on full (QUIC
                        // recovers). NEVER emit a stateless reset on a
                        // non-owning worker!
                        let _ = self.port_shared.peers[target].try_send(ForwardedDatagram {
                            data: data.to_vec(),
                            remote,
                        });
                        return;
                    }
                }
            }

            // Lazy RetryTokens fast path: before any Retry has been issued on
            // this worker, an unknown Initial carrying a non-empty token is
            // rejected statelessly with INVALID_TOKEN without allocating the
            // 16k-entry replay filter.
            if self.retry_tokens.is_none() && hdr.kind == Kind::Initial && !hdr.token.is_empty() {
                if data.len() >= MIN_DATAGRAM_SIZE && hdr.dcid.len() >= LOCAL_CID_LEN {
                    let close = retry::invalid_token_close(&hdr.dcid, &hdr.scid);
                    self.tx_queue.try_push_stateless(remote, &close);
                }
                return;
            }
        }

        let require_retry = !self.stopping
            && should_retry(
                self.retry_policy,
                self.port_shared.unvalidated.load(Ordering::Relaxed),
                self.server.admission.open(),
                self.caps.total,
                self.port_shared.active_quic_conns.load(Ordering::Relaxed),
            );

        let route = if let Some(tokens) = self.retry_tokens.as_mut() {
            self.router.route_with_retry(
                data,
                remote,
                &self.config.reset_key,
                tokens,
                require_retry,
                now,
            )
        } else if require_retry {
            let tokens = self.retry_tokens.insert(RetryTokens::with_config(
                now,
                DEFAULT_KEY_ROTATION,
                DEFAULT_MAX_TOKEN_AGE,
                self.replay_capacity,
            ));
            self.router
                .route_with_retry(data, remote, &self.config.reset_key, tokens, true, now)
        } else {
            self.router.route(data, remote, &self.config.reset_key)
        };

        match route {
            Route::Connection(handle) => {
                if let Some(conn) = self.connections.get_mut(&handle) {
                    conn.quic.handle_datagram(remote, data, now);
                    if !conn.in_dirty {
                        conn.in_dirty = true;
                        self.dirty.push(handle);
                    }
                }
            }
            Route::Accept {
                original_dcid,
                retry_scid,
                client_scid,
            } => {
                if self.stopping {
                    return;
                }
                let Some(active_guard) = ActiveConnGuard::try_acquire(
                    &self.port_shared.active_quic_conns,
                    MAX_CONNECTIONS,
                ) else {
                    return;
                };
                let validated = retry_scid.is_some();
                let admitted = if validated {
                    self.server.admission.admit(
                        remote.ip(),
                        self.caps,
                        self.runtime.config.global.trusts(remote.ip()),
                    )
                } else {
                    self.server.admission.admit_unvalidated(self.caps)
                };
                let Ok(admitted) = admitted else {
                    return;
                };
                let local = match retry_scid {
                    Some(ref rscid) => self.router.fresh_cid_avoiding(rscid),
                    None => self.router.fresh_cid(),
                };
                let conn = match retry_scid {
                    Some(retry_scid) => Connection::new_after_retry(
                        Arc::clone(&self.config),
                        remote,
                        original_dcid,
                        retry_scid,
                        client_scid,
                        local,
                        now,
                    ),
                    None => Connection::new(
                        Arc::clone(&self.config),
                        remote,
                        original_dcid,
                        client_scid,
                        local,
                        now,
                    ),
                };
                let conn = match conn {
                    Ok(conn) => conn.with_cid_mint(self.cid_mint),
                    Err(e) => {
                        caph_obs::warn!("QUIC connection setup failed: {e}");
                        return;
                    }
                };
                let initial_dcid = conn.initial_dcid();
                let handshake_guard = if validated {
                    HandshakeGuard::validated()
                } else {
                    HandshakeGuard::acquire(&self.port_shared.unvalidated)
                };
                let conn_guard = ConnGuard::new(Arc::clone(&self.server));
                let handle = self.next_handle;
                self.next_handle += 1;

                self.router.insert(local, handle);
                self.router.insert_initial(initial_dcid, remote, handle);
                let timeouts = &self.runtime.config.global.timeouts;
                let mut h3_conn = H3Conn::new(
                    handle,
                    conn,
                    self.port,
                    self.local_port,
                    timeouts,
                    admitted,
                    conn_guard,
                    active_guard,
                    handshake_guard,
                );
                h3_conn.quic.handle_datagram(remote, data, now);
                h3_conn.in_dirty = true;
                self.connections.insert(handle, h3_conn);
                self.dirty.push(handle);
            }
            Route::Respond(bytes) => {
                // Best-effort stateless reply; drop if TX queue is full.
                if !self.tx_blocked {
                    self.tx_queue.try_push_stateless(remote, &bytes);
                }
            }
            Route::Drop => {}
        }
    }

    fn drive_dirty(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let mut any = false;
        let mut batch = std::mem::take(&mut self.dirty);
        let mut module_scratch: Option<PooledModuleScratch> = None;
        for handle in batch.drain(..) {
            let mut closed = false;
            let mut next_deadline = None;
            let mut timer_changed = false;
            let mut timer_gen = 0u64;

            if let Some(conn) = self.connections.get_mut(&handle) {
                conn.in_dirty = false;
                any = true;
                conn.drive(
                    now,
                    &self.server,
                    &self.runtime,
                    self.process_shutting_down,
                    &self.commands_tx,
                    &mut self.ready_streams,
                    &mut module_scratch,
                    &mut self.router,
                    &mut self.tx_queue,
                );

                // Collect outbound GSO bursts while the TX queue is not blocked.
                let mut produced_tx = false;
                loop {
                    if conn.quic.is_closed() {
                        break;
                    }
                    if self.tx_blocked {
                        if !conn.wants_tx {
                            conn.wants_tx = true;
                            self.wants_tx_list.push(handle);
                        }
                        break;
                    }
                    if !self.tx_queue.has_room() {
                        // Release borrow of `conn` to flush TX, then re-acquire
                        // on the next iteration if needed.
                        if !conn.wants_tx {
                            conn.wants_tx = true;
                            self.wants_tx_list.push(handle);
                        }
                        break;
                    }
                    let max_segs = self.tx_queue.max_gso_segments();
                    let Some((buf_idx, buf)) = self.tx_queue.alloc_buf() else {
                        break;
                    };
                    match conn.quic.poll_transmit_gso(now, max_segs, buf) {
                        Some(tx) => {
                            produced_tx = true;
                            self.tx_queue.push_gso(handle, buf_idx, tx);
                            conn.on_close_transition(false, &mut self.tx_queue);
                        }
                        None => {
                            self.tx_queue.release_unused_buf(buf_idx);
                            conn.wants_tx = false;
                            break;
                        }
                    }
                }

                // Re-check graceful shutdown drain once outbound TX completed.
                if conn.shutting_down
                    && !conn.quic.is_closing()
                    && conn.requests.is_empty()
                    && conn.outgoing.is_empty()
                    && !self.tx_queue.has_for_conn(handle)
                    && !conn.quic.streams().has_pending_send()
                {
                    conn.quic.close(caph_http::h3::code::NO_ERROR, b"", now);
                    conn.on_close_transition(true, &mut self.tx_queue);
                    if !conn.in_dirty {
                        conn.in_dirty = true;
                        self.dirty.push(handle);
                    }
                }

                if conn.quic.is_closed() {
                    closed = true;
                } else {
                    let backoff_overdue =
                        self.tx_blocked || !self.tx_queue.has_room() || !produced_tx;
                    next_deadline = conn.next_deadline().map(|at| {
                        // Whenever a deadline is still due (`at <= now`) after a
                        // drive that could not transmit (blocked socket, full TX
                        // queue, or an unsendable packet such as an
                        // anti-amplification budget cap), back off via the short
                        // fallback timer instead of spinning the worker at 100%.
                        if backoff_overdue && at <= now {
                            now + BLOCKED_TIMER_RETRY
                        } else {
                            at
                        }
                    });
                    if next_deadline != conn.scheduled_deadline {
                        conn.scheduled_deadline = next_deadline;
                        conn.timer_gen = conn.timer_gen.wrapping_add(1);
                        timer_gen = conn.timer_gen;
                        timer_changed = true;
                    }
                }
            }

            if closed {
                self.close_conn(handle);
            } else if timer_changed && let Some(at) = next_deadline {
                self.push_timer(at, handle, timer_gen);
            }

            // If TX queue filled up mid-loop, flush right away and resume any
            // connection that paused with `wants_tx`.
            if !self.tx_queue.has_room() {
                self.flush_tx(cx);
            }
        }
        if self.dirty.is_empty() {
            // Retain allocated capacity for the next poll without re-allocating.
            self.dirty = batch;
        }
        any
    }

    fn flush_tx(&mut self, cx: &mut Context<'_>) -> bool {
        let was_blocked = self.tx_blocked;
        let Reactor {
            tx_queue,
            socket,
            connections,
            dirty,
            ..
        } = self;
        let outcome = tx_queue.flush(cx, socket, &mut |handle| {
            if let Some(conn) = connections.get_mut(&handle) {
                conn.quic.on_emsgsize();
                if !conn.in_dirty {
                    conn.in_dirty = true;
                    dirty.push(handle);
                }
            }
        });
        self.tx_blocked = outcome.blocked;
        if !self.tx_blocked && (was_blocked || !self.wants_tx_list.is_empty()) {
            let mut resumed = std::mem::take(&mut self.wants_tx_list);
            for handle in resumed.drain(..) {
                if let Some(conn) = self.connections.get_mut(&handle)
                    && conn.wants_tx
                {
                    conn.wants_tx = false;
                    if !conn.in_dirty {
                        conn.in_dirty = true;
                        self.dirty.push(handle);
                    }
                }
            }
            self.wants_tx_list = resumed;
        }
        outcome.sent_any || (was_blocked && !self.tx_blocked)
    }

    fn close_conn(&mut self, handle: u64) {
        if let Some(conn) = self.connections.remove(&handle) {
            for cid in conn.quic.local_cids() {
                self.router.remove(&cid);
            }
            self.router.remove_initial(conn.initial_dcid, conn.remote);
            self.tx_queue.drop_for_conn(handle);
        }
    }

    fn push_timer(&mut self, at: Instant, handle: u64, entry_gen: u64) {
        self.timers.push(Reverse((at, handle, entry_gen)));
        let limit = self.connections.len().saturating_mul(4).max(256);
        if self.timers.len() > limit {
            self.compact_timers();
        }
    }

    fn compact_timers(&mut self) {
        self.timers.clear();
        for (&handle, conn) in &self.connections {
            if let Some(at) = conn.scheduled_deadline {
                self.timers.push(Reverse((at, handle, conn.timer_gen)));
            }
        }
    }

    fn peek_valid_timer(&mut self) -> Option<Instant> {
        while let Some(&Reverse((at, handle, entry_gen))) = self.timers.peek() {
            if let Some(conn) = self.connections.get(&handle)
                && conn.timer_gen == entry_gen
                && conn.scheduled_deadline == Some(at)
            {
                return Some(at);
            }
            self.timers.pop();
        }
        None
    }

    pub(super) fn fire_due_timers(&mut self, now: Instant) -> bool {
        let mut fired = false;
        while let Some(&Reverse((at, handle, entry_gen))) = self.timers.peek() {
            let valid = self
                .connections
                .get(&handle)
                .is_some_and(|c| c.timer_gen == entry_gen && c.scheduled_deadline == Some(at));
            if !valid {
                self.timers.pop();
                continue;
            }
            if at > now {
                break;
            }
            self.timers.pop();
            let mut closed = false;
            if let Some(conn) = self.connections.get_mut(&handle) {
                conn.scheduled_deadline = None;
                conn.on_timeout(now, &mut self.tx_queue);
                fired = true;
                if conn.quic.is_closed() {
                    closed = true;
                } else if !conn.in_dirty {
                    // Defer rescheduling `conn.next_deadline()` until
                    // `drive_dirty` runs right after (so `poll_transmit_gso`
                    // clears transmit-cleared timers like `ack_deadline` first
                    // and `fire_due_timers` can never spin on `at <= now`).
                    conn.in_dirty = true;
                    self.dirty.push(handle);
                }
            }
            if closed {
                self.close_conn(handle);
            }
        }
        fired
    }

    /// Drives the reactor's single reusable `Pin<Box<Sleep>>` covering all
    /// connection timers (QUIC loss/idle/ACK/pacing + H3 header/slow-read/
    /// shutdown) and the supervisor heartbeat tick.
    pub(super) fn poll_reactor_timer(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        if !self.dirty.is_empty() {
            return true;
        }
        let next_conn = self.peek_valid_timer();
        let mut target = match next_conn {
            Some(at) => at.min(self.next_beat),
            None => self.next_beat,
        };
        if target <= now {
            if self.next_beat <= now {
                self.beat.beat();
                self.next_beat = now + TICK;
            }
            if let Some(conn_at) = next_conn
                && conn_at <= now
            {
                if self.tx_blocked {
                    // Transmit-cleared timer (such as `ack_deadline`) is still
                    // due behind a `WouldBlock` socket: `poll_send_ready` wakes
                    // immediately when unblocked, and this 5 ms fallback keeps
                    // the timer waker armed without spinning.
                    target = (now + BLOCKED_TIMER_RETRY).min(self.next_beat);
                } else {
                    return true;
                }
            } else {
                target = match next_conn {
                    Some(at) => at.min(self.next_beat),
                    None => self.next_beat,
                };
            }
        }

        if !self.sleep_armed || self.sleep_target != Some(target) {
            self.sleep
                .as_mut()
                .reset(tokio::time::Instant::from_std(target));
            self.sleep_armed = true;
            self.sleep_target = Some(target);
        }

        if self.sleep.as_mut().poll(cx).is_ready() {
            self.sleep_armed = false;
            self.sleep_target = None;
            let wake_now = Instant::now();
            if self.next_beat <= wake_now {
                self.beat.beat();
                self.next_beat = wake_now + TICK;
            }
            if let Some(conn_at) = self.peek_valid_timer() {
                if wake_now >= conn_at {
                    return !self.tx_blocked || self.fire_due_timers(wake_now);
                }
                if conn_at.saturating_duration_since(wake_now) <= EARLY_WAKE_TOLERANCE {
                    // Tokio's 1 ms timer wheel fired slightly ahead of
                    // `Instant::now()`: advance at `conn_at` directly so
                    // QUIC pacing wakes suffer zero 50 ms stall!
                    return self.fire_due_timers(conn_at);
                }
                // Real future deadline remaining: re-arm for exact `conn_at`.
                let rearm = conn_at.min(self.next_beat);
                self.sleep
                    .as_mut()
                    .reset(tokio::time::Instant::from_std(rearm));
                self.sleep_armed = true;
                self.sleep_target = Some(rearm);
                if self.sleep.as_mut().poll(cx).is_ready() {
                    self.sleep_armed = false;
                    self.sleep_target = None;
                    return true;
                }
                return false;
            }
            // Heartbeat-only wakeup: re-arm for next beat before returning Pending.
            self.sleep
                .as_mut()
                .reset(tokio::time::Instant::from_std(self.next_beat));
            self.sleep_armed = true;
            self.sleep_target = Some(self.next_beat);
            let _ = self.sleep.as_mut().poll(cx);
        }
        false
    }
}
