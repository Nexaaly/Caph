//! Per-connection QUIC and HTTP/3 state owned inside a worker's single-task
//! QUIC reactor (`reactor.rs`).
//!
//! Eliminates per-connection Tokio tasks, per-connection datagram channels,
//! per-connection `Sleep` allocations, and per-connection 64 KiB read buffers.
//! Eligible cached static `GET`/`HEAD` requests answer inline via
//! `h3::Connection::recv_at_with_fast_path`, `server::try_fast_static`,
//! stateless QPACK `PrebuiltHeads`, and zero-copy `Connection::write_shared`;
//! every miss or gated request spawns `run_stream` over `MuxStream::new_tagged`
//! sharing the worker's single O(1) command channel.

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use caph_http::h3::{self, Action, Event, FastH3Request, code, server as h3s};
use caph_quic::{
    conn::{CidEvent, Connection, State},
    endpoint::Router,
    packet::ConnectionId,
    streams::{BidiProgressEvent, ClosedStream, PeekChunk},
};
use tokio::sync::mpsc::UnboundedSender;

use super::{ActiveConnGuard, HandshakeGuard, tx::TxQueue};
use crate::{
    admission::Admitted,
    downstream::{ConnInfo, Protocol},
    h2::run_stream,
    module::PooledModuleScratch,
    mux::{Command, MuxStream, PayloadChunk, Shared},
    runtime::{Runtime, Shared as Server},
    server::ConnGuard,
    slow::RateWatch,
};

/// Request body bytes a spawned handler may hold unreleased before reading pauses.
pub(super) const INBOUND_LIMIT: usize = 256 * 1024;
/// Target chunk size when coalescing small inbound `DATA` events inside
/// `Shared::inbound.chunks`, bounding `VecDeque` slot overhead under
/// `INBOUND_LIMIT` regardless of peer frame granularity.
const INBOUND_COALESCE_CHUNK: usize = 16 * 1024;
/// Maximum contiguous peek slice fed into HTTP/3 per iteration so upload
/// backpressure (`INBOUND_LIMIT`) remains granular without copying into a
/// 64 KiB bounce buffer.
const MAX_PEEK_CHUNK: usize = 64 * 1024;
/// Unacknowledged bytes one slow-path QUIC stream may buffer before backpressure.
pub(super) const SEND_BUFFER: usize = 256 * 1024;
/// Maximum time graceful shutdown waits for QUIC to drain `GOAWAY` and
/// buffered response tails once all request handlers have finished.
pub(super) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// RFC 9114 section 4.2.2 uncompressed field-section size of `date`
/// (`"date"` 4 B + 29 B IMF-fixdate + 32 B per-field overhead).
const DATE_FIELD_SECTION_SIZE: u64 = 4 + 29 + 32;

/// Unwind-safe RAII scope activating a batch timestamp on `conn.quic.trace_mut()`
/// for one `drive` / `on_timeout` step, matching [`caph_obs::trace::Trace::with_batch_now`]
/// without holding a long-lived mutable borrow on `conn.quic`.
struct BatchTraceGuard<'a> {
    conn: &'a mut H3Conn,
    was_active: bool,
}

impl<'a> BatchTraceGuard<'a> {
    #[inline]
    fn enter(conn: &'a mut H3Conn, now: Instant) -> Self {
        let was_active = conn.quic.trace().batch_active();
        let _ = conn.quic.trace_mut().set_batch_now(now);
        Self { conn, was_active }
    }
}

impl Drop for BatchTraceGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.was_active {
            self.conn.quic.trace_mut().clear_batch_now();
        }
    }
}

/// Compact prefix locator for a fast-path static file response: either a
/// length into the caller's reusable `[u8; 512]` stack buffer or a rare heap
/// buffer for > 512-byte response headers.
enum StaticPrefix {
    Stack(usize),
    Heap(Vec<u8>),
}

impl StaticPrefix {
    #[inline]
    fn as_slice<'a>(&'a self, stack: &'a [u8; 512]) -> &'a [u8] {
        match *self {
            Self::Stack(len) => &stack[..len],
            Self::Heap(ref v) => v,
        }
    }
}

/// Deferred inline fast-path response produced while borrowing unread stream
/// bytes via [`caph_quic::streams::Streams::peek_chunk`], then committed to
/// `self.quic` immediately after the immutable stream borrow ends.
enum FastReply {
    Static {
        prefix: StaticPrefix,
        body: Option<Arc<[u8]>>,
    },
    /// Complete small module response (`HEADERS` + optional `DATA`, `<= SEND_BUFFER`)
    /// already encoded in the hoisted [`PooledModuleScratch::wire`].
    ModuleInline,
    /// Oversized inline module response (`> SEND_BUFFER`) queued into `outgoing`.
    ModuleQueued {
        head: Vec<u8>,
        body: Option<Vec<u8>>,
    },
    /// Cold 500 error response after catching a module panic.
    ModuleError(Vec<u8>),
    /// Module response headers exceeded peer `SETTINGS_MAX_FIELD_SECTION_SIZE`.
    ResetInternalError,
}

/// A running slow-path request's state on the reactor side.
pub(super) struct Request {
    pub(super) shared: Arc<Shared>,
    /// Body bytes handed to the task and not yet released.
    pub(super) inbound: usize,
    /// The response's end is queued; a task finishing without it resets.
    pub(super) finished: bool,
}

/// Bytes waiting to enter one QUIC stream, and whether its end follows.
#[derive(Default)]
pub(super) struct Outgoing {
    /// Each chunk with the response-data bytes to report drained once it is in
    /// QUIC (frame headers and HEADERS frames report nothing).
    pub(super) chunks: VecDeque<(PayloadChunk, usize)>,
    pub(super) fin: bool,
}

/// One active QUIC / HTTP/3 connection managed synchronously by its worker's
/// [`super::reactor::Reactor`].
pub(super) struct H3Conn {
    pub(super) handle: u64,
    pub(super) initial_dcid: ConnectionId,
    /// Address of the first Initial: the router's initial-route key.
    pub(super) remote: SocketAddr,
    pub(super) port: u16,
    pub(super) local_port: u16,
    /// Built once the handshake names the server (SNI).
    pub(super) info: Option<Arc<ConnInfo>>,
    pub(super) quic: Connection,
    pub(super) h3: h3::Connection,
    pub(super) requests: HashMap<u64, Request>,
    pub(super) outgoing: HashMap<u64, Outgoing>,
    /// FIFO queue of client bidirectional streams currently awaiting initial
    /// `HEADERS`, keeping `next_deadline` and `expire_headers` O(1) when empty.
    pub(super) pending_headers: VecDeque<(u64, Instant)>,
    /// Streams newly queued onto `outgoing` since the last `flush_outgoing`.
    pub(super) outgoing_dirty: Vec<u64>,
    /// Reusable scratch buffers for zero-allocation event-driven stream drains.
    pub(super) writable_buf: Vec<u64>,
    pub(super) closed_buf: Vec<ClosedStream>,
    pub(super) bidi_progress_buf: Vec<BidiProgressEvent>,
    /// Streams whose reading resumes after a release.
    pub(super) resume: Vec<u64>,
    /// Streams whose reading is paused for inbound backpressure.
    pub(super) paused: Vec<u64>,
    pub(super) control: Option<u64>,
    pub(super) read_header: Duration,
    pub(super) idle: Duration,
    pub(super) write_watch: RateWatch,
    pub(super) write_stall_at: Option<Instant>,
    pub(super) shutting_down: bool,
    pub(super) shutdown_deadline: Option<Instant>,
    pub(super) shutdown_drain_tightened: bool,
    pub(super) requests_cancelled_on_close: bool,
    /// Timer wheel bookkeeping inside the owning reactor.
    pub(super) scheduled_deadline: Option<Instant>,
    pub(super) timer_gen: u64,
    pub(super) in_dirty: bool,
    pub(super) wants_tx: bool,
    /// Admission and lifecycle guards released on drop.
    pub(super) admitted: Admitted,
    pub(super) _conn_guard: ConnGuard,
    pub(super) _active_guard: ActiveConnGuard,
    pub(super) unvalidated: HandshakeGuard,
    pub(super) claimed: bool,
}

impl Drop for H3Conn {
    fn drop(&mut self) {
        for request in self.requests.values() {
            if request.shared.is_reset().is_none() {
                request.shared.reset(code::REQUEST_CANCELLED);
            }
        }
        report(&self.quic);
    }
}

impl H3Conn {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        handle: u64,
        quic: Connection,
        port: u16,
        local_port: u16,
        timeouts: &caph_config::ServerTimeouts,
        admitted: Admitted,
        conn_guard: ConnGuard,
        active_guard: ActiveConnGuard,
        unvalidated: HandshakeGuard,
    ) -> Self {
        let claimed = quic.address_validated();
        let initial_dcid = quic.initial_dcid();
        let remote = quic.remote();
        let write_watch = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
        Self {
            handle,
            initial_dcid,
            remote,
            port,
            local_port,
            info: None,
            quic,
            h3: h3::Connection::new(h3::Config::default()),
            requests: HashMap::new(),
            outgoing: HashMap::new(),
            pending_headers: VecDeque::new(),
            outgoing_dirty: Vec::new(),
            writable_buf: Vec::new(),
            closed_buf: Vec::new(),
            bidi_progress_buf: Vec::new(),
            resume: Vec::new(),
            paused: Vec::new(),
            control: None,
            read_header: timeouts.read_header,
            idle: timeouts.idle,
            write_watch,
            write_stall_at: None,
            shutting_down: false,
            shutdown_deadline: None,
            shutdown_drain_tightened: false,
            requests_cancelled_on_close: false,
            scheduled_deadline: None,
            timer_gen: 0,
            in_dirty: false,
            wants_tx: false,
            admitted,
            _conn_guard: conn_guard,
            _active_guard: active_guard,
            unvalidated,
            claimed,
        }
    }

    /// Earliest deadline (QUIC transport, H3 incomplete-header, `RateWatch`
    /// slow-read stall, or graceful shutdown drain) for the reactor's timer wheel.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        let mut earliest = self.quic.poll_timeout();
        if !self.quic.is_closing() {
            if !self.pending_headers.is_empty()
                && let Some(d) = self.h3.next_header_deadline(self.read_header)
            {
                earliest = Some(earliest.map_or(d, |e| e.min(d)));
            }
            if let Some(d) = self
                .write_stall_at
                .and_then(|s| s.checked_add(self.write_watch.next_wait(self.idle)))
            {
                earliest = Some(earliest.map_or(d, |e| e.min(d)));
            }
            if let Some(d) = self.shutdown_deadline {
                earliest = Some(earliest.map_or(d, |e| e.min(d)));
            }
        }
        earliest
    }

    #[inline]
    fn record_pending_header(&mut self, id: u64, now: Instant) {
        if !self.pending_headers.iter().any(|&(stream, _)| stream == id) {
            self.pending_headers.push_back((id, now));
        }
    }

    #[inline]
    fn remove_pending_header(&mut self, id: u64) {
        if let Some(pos) = self
            .pending_headers
            .iter()
            .position(|&(stream, _)| stream == id)
        {
            self.pending_headers.remove(pos);
        }
    }

    #[cold]
    #[inline(never)]
    fn expire_due_headers(&mut self, now: Instant) -> bool {
        match self.h3.expire_headers(now, self.read_header) {
            Ok(expired) => {
                let any = !expired.is_empty();
                for id in expired {
                    self.remove_pending_header(id);
                }
                while self.pending_headers.front().is_some_and(|&(_, started)| {
                    now.saturating_duration_since(started) >= self.read_header
                }) {
                    self.pending_headers.pop_front();
                }
                any
            }
            Err(error) => {
                self.close_h3_error(error, now);
                false
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn close_h3_error(&mut self, error: h3::H3Error, now: Instant) {
        self.quic
            .trace_mut()
            .record("h3 connection error code={a:x}", error.code, 0);
        self.quic.close(error.code, error.reason.as_bytes(), now);
    }

    #[inline]
    fn mark_outgoing_dirty(&mut self, id: u64) {
        if self.outgoing_dirty.last() != Some(&id) {
            self.outgoing_dirty.push(id);
        }
    }

    /// Starts graceful HTTP/3 shutdown (`GOAWAY`, RFC 9114 section 5.2) once.
    pub(super) fn begin_shutdown(&mut self, now: Instant, grace: Duration) {
        if self.shutting_down || self.quic.is_closing() {
            return;
        }
        self.shutting_down = true;
        if self.h3.shutdown().is_none() {
            self.quic.close(code::NO_ERROR, b"", now);
        } else {
            self.shutdown_deadline = now.checked_add(grace);
        }
    }

    /// Runs one synchronous state-machine step for this connection: handshake
    /// completion, H3 stream intake (with inline static/module fast path),
    /// header expiration, H3 actions, event-driven `RateWatch` progress,
    /// outgoing flush, CID sync, shutdown drain, and close transitions.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn drive(
        &mut self,
        now: Instant,
        server: &Arc<Server>,
        runtime: &Runtime,
        process_shutting_down: bool,
        commands_tx: &UnboundedSender<(u64, Command)>,
        ready_streams: &mut Vec<u64>,
        module_scratch: &mut Option<PooledModuleScratch>,
        router: &mut Router,
        tx_queue: &mut TxQueue,
    ) {
        let guard = BatchTraceGuard::enter(self, now);
        guard.conn.drive_inner(
            now,
            server,
            runtime,
            process_shutting_down,
            commands_tx,
            ready_streams,
            module_scratch,
            router,
            tx_queue,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_inner(
        &mut self,
        now: Instant,
        server: &Arc<Server>,
        runtime: &Runtime,
        process_shutting_down: bool,
        commands_tx: &UnboundedSender<(u64, Command)>,
        ready_streams: &mut Vec<u64>,
        module_scratch: &mut Option<PooledModuleScratch>,
        router: &mut Router,
        tx_queue: &mut TxQueue,
    ) {
        let mut acked_bytes = 0usize;
        if !self.quic.is_closing() {
            if self.quic.address_validated() {
                self.unvalidated.release();
            }
            if self.quic.is_established() && !self.claimed {
                self.claimed = true;
                self.claim_share(server, runtime, now);
            }
            if !self.quic.is_closing() && self.quic.is_established() && self.info.is_none() {
                let _ = self.ensure_info(server);
            }
            if !self.quic.is_closing() && self.quic.is_established() && self.control.is_none() {
                self.open_control();
            }
            if !self.quic.is_closing()
                && let Err(error) = self.read_streams(
                    now,
                    server,
                    runtime,
                    process_shutting_down,
                    commands_tx,
                    ready_streams,
                    module_scratch,
                )
            {
                self.close_h3_error(error, now);
            }
            if !self.quic.is_closing()
                && !self.pending_headers.is_empty()
                && self.pending_headers.front().is_some_and(|&(_, started)| {
                    now.saturating_duration_since(started) >= self.read_header
                })
            {
                let _ = self.expire_due_headers(now);
            }
            if process_shutting_down && !self.shutting_down && !self.quic.is_closing() {
                self.begin_shutdown(now, runtime.config.global.timeouts.grace);
            }
            if !self.quic.is_closing() {
                self.act();
                self.bidi_progress_buf.clear();
                acked_bytes += self
                    .quic
                    .streams()
                    .drain_bidi_progress(&mut self.bidi_progress_buf);
                self.flush_outgoing();
            }
        }
        self.closed_buf.clear();
        self.quic
            .streams()
            .drain_closed_events(&mut self.closed_buf);
        for i in 0..self.closed_buf.len() {
            let ev = self.closed_buf[i];
            self.h3.forget(ev.id);
            if !self.pending_headers.is_empty() {
                self.remove_pending_header(ev.id);
            }
            acked_bytes += ev.acked_bytes;
        }
        acked_bytes += self.quic.streams().take_bidi_acked_bytes();
        // Apply CID events directly to this worker's router before any
        // `NEW_CONNECTION_ID` packet leaves the socket.
        for event in self.quic.take_cid_events() {
            match event {
                CidEvent::Issued(id) => router.insert(id, self.handle),
                CidEvent::Retired(id) => router.remove(&id),
            }
        }
        if self.shutting_down && !self.quic.is_closing() {
            if self.requests.is_empty()
                && self.outgoing.is_empty()
                && !tx_queue.has_for_conn(self.handle)
                && !self.quic.streams().has_pending_send()
            {
                self.quic.close(code::NO_ERROR, b"", now);
            } else {
                let grace = runtime.config.global.timeouts.grace;
                let deadline = *self.shutdown_deadline.get_or_insert_with(|| now + grace);
                if self.requests.is_empty() && !self.shutdown_drain_tightened {
                    self.shutdown_drain_tightened = true;
                    let tightened = now + SHUTDOWN_GRACE;
                    if tightened < deadline {
                        self.shutdown_deadline = Some(tightened);
                    }
                }
                if self.shutdown_deadline.is_some_and(|d| now >= d) {
                    self.quic.close(code::NO_ERROR, b"", now);
                }
            }
        }
        if !self.quic.is_closing() {
            self.update_slow_state(now, acked_bytes);
        }
        self.on_close_transition(true, tx_queue);
    }

    /// Fires QUIC transport timeout and checks H3 slow/shutdown timers at `now`.
    pub(super) fn on_timeout(&mut self, now: Instant, tx_queue: &mut TxQueue) {
        let guard = BatchTraceGuard::enter(self, now);
        guard.conn.on_timeout_inner(now, tx_queue);
    }

    fn on_timeout_inner(&mut self, now: Instant, tx_queue: &mut TxQueue) {
        self.quic.handle_timeout(now);
        if !self.quic.is_closing()
            && !self.pending_headers.is_empty()
            && self.expire_due_headers(now)
        {
            self.act();
        }
        if !self.quic.is_closing() {
            let write_deadline = self
                .write_stall_at
                .and_then(|started| started.checked_add(self.write_watch.next_wait(self.idle)));
            if write_deadline.is_some_and(|d| now >= d)
                && let Some(started) = self.write_stall_at.take()
            {
                self.close_slow_read(now, started);
            }
        }
        if self.shutting_down
            && !self.quic.is_closing()
            && self.shutdown_deadline.is_some_and(|d| now >= d)
        {
            self.quic.close(code::NO_ERROR, b"", now);
        }
        self.on_close_transition(true, tx_queue);
    }

    #[cold]
    #[inline(never)]
    fn close_slow_read(&mut self, now: Instant, started: Instant) {
        let _ = self
            .write_watch
            .charge(now.saturating_duration_since(started));
        self.quic.close(code::EXCESSIVE_LOAD, b"slow read", now);
    }

    #[inline]
    fn has_pending_response(&self) -> bool {
        self.quic.streams_ref().has_pending_bidi_send()
            || (!self.outgoing.is_empty()
                && self
                    .outgoing
                    .iter()
                    .any(|(&id, out)| id & 0x3 == 0 && (!out.chunks.is_empty() || out.fin)))
    }

    /// Updates `RateWatch` slow-read metering (defeating `initial_max_stream_data = 0`
    /// plus periodic QUIC `PING` keep-alives).
    fn update_slow_state(&mut self, now: Instant, acked_bytes: usize) {
        if self.has_pending_response() {
            if acked_bytes > 0 {
                if let Some(started) = self.write_stall_at.take()
                    && !self
                        .write_watch
                        .charge(now.saturating_duration_since(started))
                {
                    self.quic.close(code::EXCESSIVE_LOAD, b"slow read", now);
                    return;
                }
                self.write_watch.credit_bytes(acked_bytes);
                self.write_stall_at = Some(now);
            } else if self.write_stall_at.is_none() {
                self.write_stall_at = Some(now);
            }
        } else {
            if let Some(started) = self.write_stall_at.take()
                && !self
                    .write_watch
                    .charge(now.saturating_duration_since(started))
            {
                self.quic.close(code::EXCESSIVE_LOAD, b"slow read", now);
                return;
            }
            if acked_bytes > 0 {
                self.write_watch.credit_bytes(acked_bytes);
            }
            if self.requests.is_empty() && !self.quic.streams_ref().has_pending_bidi_send() {
                self.write_watch.reset();
            }
        }
        if !self.quic.is_closing()
            && let Some(started) = self.write_stall_at
            && let Some(deadline) = started.checked_add(self.write_watch.next_wait(self.idle))
            && now >= deadline
        {
            self.write_stall_at = None;
            self.close_slow_read(now, started);
        }
    }

    /// Cancels every running request handler as soon as QUIC starts closing or
    /// draining, and drops stale queued datagrams from `tx_queue` so
    /// `Draining`/`Closed` stays silent and `Closing` emits `CONNECTION_CLOSE`
    /// instead of pre-close application data (RFC 9000 sections 10.2.1/10.2.2).
    #[inline]
    pub(super) fn on_close_transition(
        &mut self,
        drop_unsent_if_closing: bool,
        tx_queue: &mut TxQueue,
    ) {
        if self.quic.is_closing() {
            self.on_close_transition_cold(drop_unsent_if_closing, tx_queue);
        }
    }

    #[cold]
    #[inline(never)]
    fn on_close_transition_cold(&mut self, drop_unsent_if_closing: bool, tx_queue: &mut TxQueue) {
        if !self.requests_cancelled_on_close {
            self.requests_cancelled_on_close = true;
            self.pending_headers.clear();
            self.outgoing_dirty.clear();
            self.write_stall_at = None;
            self.shutdown_deadline = None;
            if drop_unsent_if_closing {
                tx_queue.drop_for_conn(self.handle);
                self.wants_tx = false;
            }
            for request in self.requests.values() {
                if request.shared.is_reset().is_none() {
                    request.shared.reset(code::REQUEST_CANCELLED);
                }
            }
        }
        if matches!(self.quic.state(), State::Draining { .. } | State::Closed) {
            tx_queue.drop_for_conn(self.handle);
            self.wants_tx = false;
        }
    }

    #[cold]
    #[inline(never)]
    fn claim_share(&mut self, server: &Server, runtime: &Runtime, now: Instant) {
        let global = &runtime.config.global;
        let peer = self.quic.remote().ip();
        if global.trusts(peer) {
            return;
        }
        let caps = server.admission.caps(global);
        if server
            .admission
            .claim(&mut self.admitted, peer, caps)
            .is_err()
        {
            self.quic.close(code::EXCESSIVE_LOAD, b"", now);
        }
    }

    #[cold]
    #[inline(never)]
    fn open_control(&mut self) {
        if let Some(id) = self.quic.streams().open_uni() {
            self.control = Some(id);
            let grease = u64::from(u32::from_be_bytes(caph_quic::cid::random()));
            self.h3.open_control(id, grease);
        }
    }

    #[inline]
    fn ensure_info(&mut self, server: &Server) -> Arc<ConnInfo> {
        if let Some(info) = &self.info {
            return Arc::clone(info);
        }
        self.init_info(server)
    }

    #[cold]
    #[inline(never)]
    fn init_info(&mut self, server: &Server) -> Arc<ConnInfo> {
        let sni = self.quic.server_name().map(str::to_owned);
        let leaf_cert_der = server.certs_for_port(self.port).leaf_der(sni.as_deref());
        let info = Arc::new(
            ConnInfo::new(self.quic.remote(), self.port, true, sni)
                .with_local_port(self.local_port)
                .with_leaf_cert_der(leaf_cert_der),
        );
        self.info = Some(Arc::clone(&info));
        info
    }

    #[cold]
    #[inline(never)]
    fn handle_stream_reset(
        &mut self,
        id: u64,
        error: u64,
        now: Instant,
    ) -> Result<(), h3::H3Error> {
        if !self.pending_headers.is_empty() {
            self.remove_pending_header(id);
        }
        self.h3.on_reset(id, error, now)?;
        self.paused.retain(|&p| p != id);
        Ok(())
    }

    /// Reads every readable stream into HTTP/3 with zero-copy `peek_chunk` +
    /// `consume`, serving eligible cached static and module `GET`/`HEAD`
    /// requests inline with zero task spawn and zero body copy.
    #[allow(clippy::too_many_arguments)]
    fn read_streams(
        &mut self,
        now: Instant,
        server: &Arc<Server>,
        runtime: &Runtime,
        process_shutting_down: bool,
        commands_tx: &UnboundedSender<(u64, Command)>,
        ready_streams: &mut Vec<u64>,
        module_scratch: &mut Option<PooledModuleScratch>,
    ) -> Result<(), h3::H3Error> {
        for (id, code) in self.quic.streams().take_peer_stopped() {
            if !self.pending_headers.is_empty() {
                self.remove_pending_header(id);
            }
            self.h3.on_stop_sending(id, code, now)?;
        }
        self.dispatch(server, commands_tx);

        ready_streams.clear();
        {
            let streams = self.quic.streams();
            while let Some(id) = streams.accept_bidi() {
                if !streams.is_readable(id) {
                    ready_streams.push(id);
                }
            }
            while streams.accept_uni().is_some() {}
        }
        for &id in ready_streams.iter() {
            // Start `readHeader` immediately when the peer opened a bidi
            // stream without readable frame bytes (RFC 9114 section 4.1).
            self.h3.recv_at(id, &[], false, now)?;
            self.record_pending_header(id, now);
        }

        ready_streams.clear();
        self.quic.streams().drain_readable(ready_streams);
        if !self.resume.is_empty() {
            ready_streams.append(&mut self.resume);
        }
        if ready_streams.is_empty() {
            return Ok(());
        }
        // Process unidirectional streams (client control SETTINGS updating
        // `peer_max_field_section`) before client bidi request streams.
        if ready_streams.len() > 1 {
            ready_streams.sort_unstable_by_key(|&id| if id & 0x3 == 0x2 { 0u8 } else { 1u8 });
        }

        let fast_allowed = !self.shutting_down
            && !process_shutting_down
            && !runtime.config.global.access_log
            && !self.quic.is_closing();
        if fast_allowed && self.info.is_none() {
            let _ = self.ensure_info(server);
        }

        let mut static_prefix_buf = [0u8; 512];
        for &id in ready_streams.iter() {
            loop {
                if !self.requests.is_empty()
                    && self
                        .requests
                        .get(&id)
                        .is_some_and(|r| r.inbound >= INBOUND_LIMIT)
                {
                    // Check peer RESET_STREAM before the inbound backpressure gate
                    // so a client cancelling a paused upload aborts the handler at once.
                    if let Some(error) = self.quic.streams().take_reset(id) {
                        self.handle_stream_reset(id, error, now)?;
                        break;
                    }
                    if !self.paused.contains(&id) {
                        self.paused.push(id);
                    }
                    break;
                }

                let mut fast_reply: Option<FastReply> = None;
                let (consumed, chunk_fin, was_reset) = {
                    let streams = self.quic.streams_ref();
                    match streams.peek_chunk(id) {
                        Some(PeekChunk::Data { data, fin }) => {
                            let (chunk, chunk_fin) = if data.len() > MAX_PEEK_CHUNK {
                                (&data[..MAX_PEEK_CHUNK], false)
                            } else {
                                (data, fin)
                            };
                            let consumed = chunk.len();
                            let can_fast = fast_allowed
                                && (id & 0x3 == 0)
                                && chunk_fin
                                && streams.send_room(id, SEND_BUFFER).is_some();
                            if can_fast {
                                let peer_max = self.h3.peer_max_field_section();
                                let info = self.info.as_ref().expect("ensured above");
                                let trace = self.quic.trace();
                                self.h3.recv_at_with_fast_path(
                                    id,
                                    chunk,
                                    true,
                                    now,
                                    |stream_id, req| {
                                        if let Some(reply) = prepare_h3_fast(
                                            runtime,
                                            info,
                                            trace,
                                            peer_max,
                                            stream_id,
                                            req,
                                            now,
                                            &mut static_prefix_buf,
                                            module_scratch,
                                        ) {
                                            fast_reply = Some(reply);
                                            true
                                        } else {
                                            false
                                        }
                                    },
                                )?;
                            } else {
                                self.h3.recv_at(id, chunk, chunk_fin, now)?;
                            }
                            (consumed, chunk_fin, false)
                        }
                        Some(PeekChunk::Reset(_)) => (0, false, true),
                        Some(PeekChunk::Blocked) | None => break,
                    }
                };

                if was_reset {
                    if let Some(error) = self.quic.streams().take_reset(id) {
                        self.handle_stream_reset(id, error, now)?;
                    }
                    break;
                }

                let _ = self.quic.streams().consume(id, consumed);
                if let Some(reply) = fast_reply {
                    if !self.pending_headers.is_empty() {
                        self.remove_pending_header(id);
                    }
                    self.apply_fast_reply(id, reply, &static_prefix_buf, module_scratch);
                    break;
                }
                self.dispatch(server, commands_tx);
                if id & 0x3 == 0 {
                    if chunk_fin {
                        if !self.pending_headers.is_empty() {
                            self.remove_pending_header(id);
                        }
                    } else if !self.requests.contains_key(&id) {
                        self.record_pending_header(id, now);
                    }
                }
                if chunk_fin {
                    break;
                }
            }
            self.dispatch(server, commands_tx);
        }
        Ok(())
    }

    #[inline]
    fn apply_fast_reply(
        &mut self,
        stream_id: u64,
        reply: FastReply,
        static_prefix_buf: &[u8; 512],
        module_scratch: &mut Option<PooledModuleScratch>,
    ) {
        match reply {
            FastReply::ModuleInline => {
                let wire = &mut module_scratch
                    .as_mut()
                    .expect("module scratch populated on inline module hit")
                    .wire;
                self.write_or_queue_h3_inline(stream_id, wire);
            }
            FastReply::Static { prefix, body } => {
                let slice = prefix.as_slice(static_prefix_buf);
                match body {
                    Some(body) => {
                        let ok = self.quic.write_shared(stream_id, slice, body, true).is_ok();
                        debug_assert!(ok, "static fast write_shared checked send_room");
                    }
                    None => {
                        let ok = self.quic.streams().write_fin(stream_id, slice);
                        debug_assert!(ok, "static fast write_fin checked send_room");
                    }
                }
            }
            other => self.apply_fast_reply_cold(stream_id, other),
        }
    }

    #[cold]
    #[inline(never)]
    fn apply_fast_reply_cold(&mut self, stream_id: u64, reply: FastReply) {
        match reply {
            FastReply::ModuleQueued { head, body } => {
                self.queue_h3_inline_chunks(stream_id, head, body);
            }
            FastReply::ModuleError(mut err_wire) => {
                if err_wire.len() <= SEND_BUFFER {
                    self.write_or_queue_h3_inline(stream_id, &mut err_wire);
                } else {
                    self.queue_h3_inline_chunks(stream_id, err_wire, None);
                }
            }
            FastReply::ResetInternalError => {
                let streams = self.quic.streams();
                streams.reset(stream_id, code::INTERNAL_ERROR);
                streams.stop(stream_id, code::INTERNAL_ERROR);
            }
            FastReply::ModuleInline | FastReply::Static { .. } => unreachable!(),
        }
    }

    /// Writes an inline HTTP/3 response (`<= SEND_BUFFER`, including `<= 128 B`
    /// `SendBuf::Inline` zero-alloc responses) via `Streams::write_fin`,
    /// falling back to `outgoing` only if `write_fin` returns `false`.
    #[inline]
    fn write_or_queue_h3_inline(&mut self, stream_id: u64, wire: &mut Vec<u8>) {
        if self.quic.streams().write_fin(stream_id, wire) {
            return;
        }
        self.queue_h3_inline_chunks(stream_id, std::mem::take(wire), None);
    }

    /// Queues already-encoded HTTP/3 wire chunks onto `outgoing` with `fin = true`
    /// so `flush_outgoing` drains them under QUIC flow control without ever
    /// re-dispatching the request.
    #[cold]
    #[inline(never)]
    fn queue_h3_inline_chunks(&mut self, stream_id: u64, head: Vec<u8>, body: Option<Vec<u8>>) {
        if self
            .quic
            .streams_ref()
            .send_room(stream_id, SEND_BUFFER)
            .is_none()
        {
            return;
        }
        let out = self.outgoing.entry(stream_id).or_default();
        if !head.is_empty() {
            out.chunks.push_back((PayloadChunk::from_raw(head), 0));
        }
        if let Some(body) = body
            && !body.is_empty()
        {
            out.chunks.push_back((PayloadChunk::from_raw(body), 0));
        }
        out.fin = true;
        self.mark_outgoing_dirty(stream_id);
    }

    fn dispatch(&mut self, server: &Arc<Server>, commands_tx: &UnboundedSender<(u64, Command)>) {
        while let Some(event) = self.h3.poll_event() {
            match event {
                Event::Request {
                    stream,
                    request,
                    end_stream,
                } => {
                    if !self.pending_headers.is_empty() {
                        self.remove_pending_header(stream);
                    }
                    let shared = Arc::new(Shared::default());
                    shared
                        .inbound
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .ended = end_stream;
                    self.requests.insert(
                        stream,
                        Request {
                            shared: Arc::clone(&shared),
                            inbound: 0,
                            finished: false,
                        },
                    );
                    let info = self.ensure_info(server);
                    let task = MuxStream::new_tagged(
                        Protocol::Http3,
                        stream,
                        request.head,
                        request.websocket,
                        info,
                        shared,
                        self.handle,
                        commands_tx.clone(),
                    );
                    self.quic.trace_mut().record(
                        "h3 request stream={a} (body follows: {b})",
                        stream,
                        u64::from(!end_stream),
                    );
                    // The stream's slot stays taken until the handler ends
                    // (`Command::Done`), however soon the client cancels.
                    self.quic.streams().pin(stream);
                    tokio::spawn(run_stream(Arc::clone(server), task));
                }
                Event::Data { stream, data } => {
                    if let Some(request) = self.requests.get_mut(&stream) {
                        request.inbound += data.len();
                        let mut inbound = request
                            .shared
                            .inbound
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if let Some(back) = inbound.chunks.back_mut()
                            && back.len().saturating_add(data.len()) <= INBOUND_COALESCE_CHUNK
                        {
                            back.extend_from_slice(&data);
                        } else {
                            inbound.chunks.push_back(data);
                        }
                        drop(inbound);
                        request.shared.inbound_ready.notify_one();
                    }
                }
                Event::End { stream, trailers } => {
                    if let Some(request) = self.requests.get(&stream) {
                        let mut inbound = request
                            .shared
                            .inbound
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        inbound.ended = true;
                        inbound.trailers = trailers;
                        drop(inbound);
                        request.shared.inbound_ready.notify_one();
                    }
                }
                Event::Reset { stream, code } => {
                    if !self.pending_headers.is_empty() {
                        self.remove_pending_header(stream);
                    }
                    self.quic.trace_mut().record(
                        "h3 request stream={a} reset code={b:x}",
                        stream,
                        code,
                    );
                    if let Some(request) = self.requests.get(&stream) {
                        request.shared.reset(code);
                    }
                }
                Event::GoAway { id } => {
                    caph_obs::debug!("{} sent GOAWAY ({id})", self.quic.remote())
                }
            }
        }
    }

    fn act(&mut self) -> bool {
        let mut any = false;
        while let Some(action) = self.h3.poll_action() {
            any = true;
            match action {
                Action::Write { stream, data, fin } => {
                    if fin && !self.pending_headers.is_empty() {
                        self.remove_pending_header(stream);
                    }
                    let out = self.outgoing.entry(stream).or_default();
                    if !data.is_empty() {
                        out.chunks.push_back((PayloadChunk::from_raw(data), 0));
                    }
                    out.fin |= fin;
                    self.mark_outgoing_dirty(stream);
                }
                Action::Abort { stream, code } => {
                    self.act_abort_cold(stream, code);
                }
                Action::Reset { stream, code } => {
                    self.act_reset_cold(stream, code);
                }
                Action::StopReading { stream, code } => self.quic.streams().stop(stream, code),
            }
        }
        any
    }

    #[cold]
    #[inline(never)]
    fn act_abort_cold(&mut self, stream: u64, code: u64) {
        if !self.pending_headers.is_empty() {
            self.remove_pending_header(stream);
        }
        self.quic
            .trace_mut()
            .record("h3 abort stream={a} code={b:x}", stream, code);
        let streams = self.quic.streams();
        streams.reset(stream, code);
        streams.stop(stream, code);
        self.outgoing.remove(&stream);
        if let Some(request) = self.requests.get(&stream) {
            request.shared.reset(code);
        }
    }

    #[cold]
    #[inline(never)]
    fn act_reset_cold(&mut self, stream: u64, code: u64) {
        if !self.pending_headers.is_empty() {
            self.remove_pending_header(stream);
        }
        self.quic
            .trace_mut()
            .record("h3 reset stream={a} code={b:x}", stream, code);
        self.quic.streams().reset(stream, code);
        self.outgoing.remove(&stream);
    }

    #[cold]
    #[inline(never)]
    fn reject_oversized_field_section(&mut self, stream: u64, now: Instant) {
        self.quic.trace_mut().record_at(
            now,
            "h3 response exceeded peer_max_field_section stream={a}",
            stream,
            0,
        );
        let streams = self.quic.streams();
        streams.reset(stream, code::INTERNAL_ERROR);
        streams.stop(stream, code::INTERNAL_ERROR);
        self.outgoing.remove(&stream);
        if let Some(request) = self.requests.get_mut(&stream) {
            request.shared.reset(code::INTERNAL_ERROR);
        }
    }

    pub(super) fn apply(&mut self, command: Command, now: Instant) {
        match command {
            Command::Response {
                stream,
                status,
                fields,
                end,
            } => {
                // RFC 9114 section 4.2.2: never emit a field section exceeding
                // the peer's advertised SETTINGS_MAX_FIELD_SECTION_SIZE.
                if let Some(max) = self.h3.peer_max_field_section()
                    && h3s::response_field_section_size(status, fields.iter()) as u64 > max
                {
                    self.reject_oversized_field_section(stream, now);
                    return;
                }
                let mut data = Vec::with_capacity(256);
                h3s::encode_response_lower(status, fields.iter(), &mut data);
                self.queue(stream, PayloadChunk::from_raw(data), 0, end);
            }
            Command::Interim {
                stream,
                status,
                fields,
            } => {
                if let Some(max) = self.h3.peer_max_field_section()
                    && h3s::response_field_section_size(status, fields.iter()) as u64 > max
                {
                    self.reject_oversized_field_section(stream, now);
                    return;
                }
                let mut data = Vec::with_capacity(128);
                h3s::encode_response_lower(status, fields.iter(), &mut data);
                self.queue(stream, PayloadChunk::from_raw(data), 0, false);
            }
            Command::Data { stream, mut data } => {
                let len = data.len();
                if len == 0 {
                    return;
                }
                data.prepend_h3_data_frame();
                self.queue(stream, data, len, false);
            }
            Command::End { stream, trailers } => {
                let data = if trailers.is_empty() {
                    PayloadChunk::default()
                } else {
                    if let Some(max) = self.h3.peer_max_field_section()
                        && h3s::trailers_field_section_size(trailers.iter()) as u64 > max
                    {
                        self.reject_oversized_field_section(stream, now);
                        return;
                    }
                    let mut buf = Vec::with_capacity(128);
                    h3s::encode_trailers_lower(trailers.iter(), &mut buf);
                    PayloadChunk::from_raw(buf)
                };
                self.queue(stream, data, 0, true);
            }
            Command::Release { stream, bytes } => {
                if let Some(request) = self.requests.get_mut(&stream) {
                    request.inbound = request.inbound.saturating_sub(bytes);
                    if request.inbound < INBOUND_LIMIT
                        && let Some(i) = self.paused.iter().position(|&id| id == stream)
                    {
                        self.paused.swap_remove(i);
                        self.resume.push(stream);
                    }
                }
            }
            Command::Done { stream } => {
                self.h3.request_done(stream);
                self.quic.streams().unpin(stream);
                if let Some(request) = self.requests.remove(&stream) {
                    if request.finished {
                        // RFC 9114 section 4.1: a complete response may stop
                        // the rest of the request with H3_NO_ERROR.
                        self.quic.streams().stop(stream, code::NO_ERROR);
                    } else if let Some(reset_code) = request.shared.is_reset() {
                        // RFC 9114 sections 4.1.1 and 8.1: echo the client or
                        // stream reset code rather than reporting an internal error.
                        let streams = self.quic.streams();
                        streams.reset(stream, reset_code);
                        streams.stop(stream, reset_code);
                        self.outgoing.remove(&stream);
                    } else {
                        self.quic.trace_mut().record_at(
                            now,
                            "h3 handler gave up on stream={a}",
                            stream,
                            0,
                        );
                        let streams = self.quic.streams();
                        streams.reset(stream, code::INTERNAL_ERROR);
                        streams.stop(stream, code::INTERNAL_ERROR);
                        self.outgoing.remove(&stream);
                    }
                }
                self.paused.retain(|&id| id != stream);
            }
        }
    }

    fn queue(&mut self, stream: u64, data: PayloadChunk, drained: usize, fin: bool) {
        let Some(request) = self.requests.get_mut(&stream) else {
            return;
        };
        if request.finished || request.shared.is_reset().is_some() {
            request.shared.queued.fetch_sub(drained, Ordering::AcqRel);
            return;
        }
        request.finished |= fin;
        let out = self.outgoing.entry(stream).or_default();
        if !data.is_empty() || drained > 0 {
            out.chunks.push_back((data, drained));
        }
        out.fin |= fin;
        self.mark_outgoing_dirty(stream);
    }

    /// Moves queued slow-path bytes into QUIC stream buffers for newly queued
    /// or newly writable streams (via `Streams::drain_writable`), handing
    /// shared `Arc<[u8]>` bodies to `write_shared` and terminal single chunks
    /// to `write_fin` with zero heap allocation.
    pub(super) fn flush_outgoing(&mut self) {
        self.writable_buf.clear();
        self.quic.streams().drain_writable(&mut self.writable_buf);
        if self.outgoing.is_empty() {
            self.outgoing_dirty.clear();
            return;
        }
        if !self.outgoing_dirty.is_empty() {
            self.writable_buf.append(&mut self.outgoing_dirty);
        }
        for i in 0..self.writable_buf.len() {
            let id = self.writable_buf[i];
            let remove = {
                let Some(out) = self.outgoing.get_mut(&id) else {
                    continue;
                };
                let streams = self.quic.streams();
                let mut remove = false;
                loop {
                    let Some(room) = streams.send_room(id, SEND_BUFFER) else {
                        if let Some(request) = self.requests.get(&id) {
                            request.shared.reset(code::REQUEST_CANCELLED);
                        }
                        remove = true;
                        break;
                    };
                    if out.chunks.is_empty() {
                        if out.fin {
                            streams.finish(id);
                        }
                        remove = true;
                        break;
                    }
                    if room == 0 {
                        break;
                    }

                    // Zero-copy fast path for shared `Arc<[u8]>` bodies when the
                    // whole chunk fits inside `room` (or when the stream buffer is
                    // completely empty for 256..512 KiB cached files).
                    let is_last_with_fin = out.fin && out.chunks.len() == 1;
                    let shared_fit = {
                        let front_chunk = &out.chunks[0].0;
                        let chunk_len = front_chunk.len();
                        (room >= chunk_len || (room == SEND_BUFFER && chunk_len > SEND_BUFFER))
                            && front_chunk.h3_shared().is_some()
                    };
                    if shared_fit {
                        let (chunk, drained) = out.chunks.pop_front().expect("checked non-empty");
                        let (prefix, body) = chunk.h3_shared().expect("checked shared");
                        if streams
                            .write_shared(id, prefix, Arc::clone(body), is_last_with_fin)
                            .is_err()
                        {
                            if let Some(request) = self.requests.get(&id) {
                                request.shared.reset(code::REQUEST_CANCELLED);
                            }
                            remove = true;
                            break;
                        }
                        if drained > 0
                            && let Some(request) = self.requests.get(&id)
                        {
                            request.shared.queued.fetch_sub(drained, Ordering::AcqRel);
                            request.shared.drained.notify_one();
                        }
                        if is_last_with_fin {
                            remove = true;
                            break;
                        }
                        continue;
                    }

                    let (chunk, drained) = out.chunks.front_mut().expect("checked non-empty");
                    let slice = chunk.as_slice();
                    if is_last_with_fin && slice.len() == chunk.len() && slice.len() <= room {
                        if !streams.write_fin(id, slice) {
                            if let Some(request) = self.requests.get(&id) {
                                request.shared.reset(code::REQUEST_CANCELLED);
                            }
                            remove = true;
                            break;
                        }
                        let drained = *drained;
                        out.chunks.pop_front();
                        if drained > 0
                            && let Some(request) = self.requests.get(&id)
                        {
                            request.shared.queued.fetch_sub(drained, Ordering::AcqRel);
                            request.shared.drained.notify_one();
                        }
                        remove = true;
                        break;
                    }

                    let n = room.min(slice.len());
                    streams.write(id, &slice[..n]);
                    chunk.advance(n);
                    if !chunk.is_empty() {
                        if n == room {
                            break;
                        }
                        continue;
                    }
                    let drained = *drained;
                    out.chunks.pop_front();
                    if drained > 0
                        && let Some(request) = self.requests.get(&id)
                    {
                        request.shared.queued.fetch_sub(drained, Ordering::AcqRel);
                        request.shared.drained.notify_one();
                    }
                }
                remove
            };
            if remove {
                self.outgoing.remove(&id);
            }
        }
    }
}

/// Builds the cold 500 error reply after catching a module handler panic.
#[cold]
#[inline(never)]
fn build_h3_module_panic_reply(
    is_head: bool,
    site_headers: &[caph_config::HeaderOp],
    peer_max_field_section: Option<u64>,
) -> FastReply {
    let err_body = b"500 Internal Server Error\n";
    let err_resp = crate::module::ModuleResponse {
        status: 500,
        content_type: Some(b"text/plain; charset=utf-8"),
        extra_headers: Vec::new(),
        body: Vec::new(),
    };
    let mut err_wire = Vec::with_capacity(128);
    let err_size = crate::module::encode_h3_module_headers(
        &mut err_wire,
        500,
        &err_resp,
        err_body.len(),
        site_headers,
    );
    if peer_max_field_section.is_some_and(|max| err_size as u64 > max) {
        return FastReply::ResetInternalError;
    }
    if !is_head {
        let (data_buf, data_len) = caph_http::h3::encode_data_frame_prefix(err_body.len());
        err_wire.extend_from_slice(&data_buf[..data_len]);
        err_wire.extend_from_slice(err_body);
    }
    FastReply::ModuleError(err_wire)
}

/// Attempts to prepare an inline response for an RFC 9114 validated `GET`/`HEAD`
/// request inside the worker reactor using `server::try_fast_static` (static
/// files) or `server::try_fast_module` (`Handler::Module`) with stateless QPACK
/// and hoisted [`PooledModuleScratch`].
///
/// Runs while unread bytes are borrowed zero-copy via `Streams::peek_chunk`,
/// returning `Some(FastReply)` when answered inline or `None` on any miss/gate
/// so `recv_at_with_fast_path` emits the normal `Event::Request`.
#[allow(clippy::too_many_arguments)]
fn prepare_h3_fast(
    runtime: &Runtime,
    info: &ConnInfo,
    trace: &caph_obs::trace::Trace,
    peer_max_field_section: Option<u64>,
    stream_id: u64,
    req: &FastH3Request<'_>,
    now: Instant,
    static_prefix_buf: &mut [u8; 512],
    module_scratch: &mut Option<PooledModuleScratch>,
) -> Option<FastReply> {
    if !req.has_query()
        && let Some(mut hit) = crate::server::try_fast_static(
            runtime,
            info,
            req.raw_target,
            req.authority,
            req.method.is_head(),
            true,
            req.accept_encoding,
            now,
        )
    {
        if peer_max_field_section
            .is_some_and(|max| hit.h3_field_section_size() as u64 + DATE_FIELD_SECTION_SIZE > max)
        {
            return None;
        }

        let body = (!req.method.is_head())
            .then(|| hit.body.take())
            .flatten()
            .filter(|b| !b.is_empty());
        let (date_buf, date_len) = caph_http::qpack::http_date_qpack_field();
        let h3_head = hit.h3_head();
        let field_section_len = caph_http::qpack::STATELESS_PREFIX.len() + h3_head.len() + date_len;
        let (hdr_prefix, hdr_prefix_len) =
            caph_http::h3::encode_headers_frame_prefix(field_section_len);
        let headers_frame_len = hdr_prefix_len + field_section_len;

        let (data_prefix, data_prefix_len) = match &body {
            Some(b) => caph_http::h3::encode_data_frame_prefix(b.len()),
            None => ([0u8; 10], 0),
        };
        let prefix_total = headers_frame_len + data_prefix_len;

        let prefix = if prefix_total <= static_prefix_buf.len() {
            let mut pos = 0;
            static_prefix_buf[pos..pos + hdr_prefix_len]
                .copy_from_slice(&hdr_prefix[..hdr_prefix_len]);
            pos += hdr_prefix_len;
            static_prefix_buf[pos..pos + 2].copy_from_slice(&caph_http::qpack::STATELESS_PREFIX);
            pos += 2;
            static_prefix_buf[pos..pos + h3_head.len()].copy_from_slice(h3_head);
            pos += h3_head.len();
            static_prefix_buf[pos..pos + date_len].copy_from_slice(&date_buf[..date_len]);
            pos += date_len;
            if data_prefix_len > 0 {
                static_prefix_buf[pos..pos + data_prefix_len]
                    .copy_from_slice(&data_prefix[..data_prefix_len]);
                pos += data_prefix_len;
            }
            debug_assert_eq!(pos, prefix_total);
            StaticPrefix::Stack(pos)
        } else {
            let mut heap_buf = Vec::with_capacity(prefix_total);
            heap_buf.extend_from_slice(&hdr_prefix[..hdr_prefix_len]);
            heap_buf.extend_from_slice(&caph_http::qpack::STATELESS_PREFIX);
            heap_buf.extend_from_slice(h3_head);
            heap_buf.extend_from_slice(&date_buf[..date_len]);
            if data_prefix_len > 0 {
                heap_buf.extend_from_slice(&data_prefix[..data_prefix_len]);
            }
            StaticPrefix::Heap(heap_buf)
        };

        return Some(FastReply::Static { prefix, body });
    }

    let matched = crate::server::try_fast_module(runtime, info, req.path, req.authority)?;
    if req.has_multi_cookie {
        match crate::module::invoke_needs_headers(
            matched.module.as_ref(),
            format_args!("h3 stream {stream_id} from {}", info.remote),
            Some(trace),
        ) {
            Ok(true) => return None,
            Ok(false) => {}
            Err(()) => {
                return Some(build_h3_module_panic_reply(
                    req.method.is_head(),
                    matched.site_headers,
                    peer_max_field_section,
                ));
            }
        }
    }
    let scratch_guard = module_scratch.get_or_insert_with(PooledModuleScratch::take);
    scratch_guard.reset_inline();
    let mod_req = crate::module::ModuleRequest {
        method: req.method_bytes(),
        path: req.path,
        query: req.query,
        headers: crate::module::ModuleHeaders::Fields {
            fields: req.fields,
            authority: req.authority,
        },
        body: &[],
        scheme: info.scheme(),
        port: info.port,
        remote: info.peer,
    };
    if crate::module::invoke_module(
        matched.module.as_ref(),
        &mod_req,
        &mut scratch_guard.resp,
        format_args!("h3 stream {stream_id} from {}", info.remote),
        Some(trace),
    )
    .is_err()
    {
        if let Some(tainted) = module_scratch.take() {
            tainted.discard();
        }
        return Some(build_h3_module_panic_reply(
            req.method.is_head(),
            matched.site_headers,
            peer_max_field_section,
        ));
    }
    let scratch = &mut **scratch_guard;
    let status = crate::module::sanitize_status(scratch.resp.status);
    // Encode ONLY the H3 `HEADERS` frame first so `SETTINGS_MAX_FIELD_SECTION_SIZE`
    // rejects oversized header sections before touching `resp.body`, and oversized
    // bodies (> SEND_BUFFER) queue zero-copy without being copied into `scratch.wire`.
    let field_section_size = crate::module::encode_h3_module_headers(
        &mut scratch.wire,
        status,
        &scratch.resp,
        scratch.resp.body.len(),
        matched.site_headers,
    );
    if peer_max_field_section.is_some_and(|max| field_section_size as u64 > max) {
        return Some(FastReply::ResetInternalError);
    }
    // RFC 9110 section 8.6 (204/304) and section 15.3.6 (205).
    let suppress_body = req.method.is_head() || matches!(status, 204 | 205 | 304);
    let body_len = if suppress_body {
        0
    } else {
        scratch.resp.body.len()
    };
    let (data_buf, data_prefix_len) = if body_len > 0 {
        caph_http::h3::encode_data_frame_prefix(body_len)
    } else {
        ([0u8; 10], 0)
    };
    let total_len = scratch
        .wire
        .len()
        .saturating_add(data_prefix_len)
        .saturating_add(body_len);
    if total_len <= SEND_BUFFER {
        if body_len > 0 {
            scratch.wire.extend_from_slice(&data_buf[..data_prefix_len]);
            scratch.wire.extend_from_slice(&scratch.resp.body);
        }
        Some(FastReply::ModuleInline)
    } else {
        // Never copy an oversize body into `scratch.wire` and never return `None`
        // after `Module::handle` ran: queue `HEADERS` + `DATA` prefix followed by
        // the owned body `Vec` via `mem::take` so `flush_outgoing` drains them
        // with zero body copy and `Module::handle` executes at most once.
        if body_len > 0 {
            scratch.wire.extend_from_slice(&data_buf[..data_prefix_len]);
        }
        let head = std::mem::take(&mut scratch.wire);
        let body = (body_len > 0).then(|| std::mem::take(&mut scratch.resp.body));
        Some(FastReply::ModuleQueued { head, body })
    }
}

/// Logs how a connection ended, and records abnormal endings in the anomaly
/// registry with the connection's trace.
#[cold]
#[inline(never)]
fn report(quic: &Connection) {
    use caph_obs::trace::{Blame, anomaly};
    use caph_quic::{conn::Ending, error};

    let stats = quic.stats();
    let age = quic.age(Instant::now());
    let name = |close: &caph_quic::conn::Close| {
        if close.application {
            h3::code_name(close.error).to_owned()
        } else if (0x100..=0x1ff).contains(&close.error) {
            let alert = rustls::AlertDescription::from((close.error - 0x100) as u8);
            format!("CRYPTO_ERROR (TLS alert {alert:?})")
        } else {
            error::code_name(close.error).to_owned()
        }
    };
    let (summary, anomalous) = match quic.ending() {
        Ending::Open => ("the endpoint went away".to_owned(), None),
        Ending::Idle if quic.handshake_completed() => ("idle timeout".to_owned(), None),
        Ending::Idle => (
            "handshake never completed".to_owned(),
            Some((Blame::Peer, "quic: handshake never completed".to_owned())),
        ),
        Ending::Local(close) => {
            let reason = String::from_utf8_lossy(&close.reason).into_owned();
            let normal = close.error
                == if close.application {
                    code::NO_ERROR
                } else {
                    error::code::NO_ERROR
                };
            let ours = matches!(
                (close.application, close.error),
                (true, code::INTERNAL_ERROR)
                    | (
                        false,
                        error::code::INTERNAL_ERROR | error::code::AEAD_LIMIT_REACHED
                    )
            );
            let anomaly = (!normal).then(|| {
                let blame = if ours { Blame::Ours } else { Blame::Peer };
                (
                    blame,
                    format!("quic: we closed with {} ({reason})", name(close)),
                )
            });
            (format!("closed by us: {} {reason}", name(close)), anomaly)
        }
        Ending::Peer(close) => {
            let reason = String::from_utf8_lossy(&close.reason).into_owned();
            let accuses_us = if close.application {
                h3::blames_sender(close.error)
            } else {
                close.error != error::code::NO_ERROR && !(0x100..=0x1ff).contains(&close.error)
            };
            let anomaly = accuses_us.then(|| {
                (
                    Blame::Ours,
                    format!("quic: peer closed with {}", name(close)),
                )
            });
            (format!("closed by peer: {} {reason}", name(close)), anomaly)
        }
    };
    let sni = quic.server_name().unwrap_or("-");
    caph_obs::debug!(
        "QUIC connection from {} ({sni}) ended after {:.1}s: {summary}; rtt {:.1} ms, cwnd {}, packets {} sent / {} received / {} lost, bytes {} / {}",
        quic.remote(),
        age.as_secs_f64(),
        stats.smoothed_rtt.as_secs_f64() * 1000.0,
        stats.congestion_window,
        stats.packets_sent,
        stats.packets_received,
        stats.packets_lost,
        stats.bytes_sent,
        stats.bytes_received,
    );
    if let Some((blame, signature)) = anomalous {
        let detail = format!("connection from {} (SNI {sni}), {summary}", quic.remote());
        anomaly(blame, &signature, &detail, Some(quic.trace()));
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        net::SocketAddr,
        sync::{Arc, Mutex, atomic::AtomicBool},
        task::Context,
        time::Duration,
    };

    use tokio::sync::watch;

    use super::super::{
        PortGroup, RetryPolicy,
        reactor::Reactor,
        tests::{
            MockBatchSocket, TempDir, TestClient, counting_waker, decode_h3_response,
            h3_control_settings, h3_headers, run_rt,
        },
    };
    use crate::{
        module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
        runtime::Shared as Server,
    };

    #[test]
    fn fast_module_needs_headers_panic_returns_500_and_worker_serves_subsequent_connections() {
        struct PanicNeedsHeadersMod;
        impl Module for PanicNeedsHeadersMod {
            fn needs_headers(&self) -> bool {
                panic!("simulated h3 needs_headers panic");
            }

            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"handled-single-cookie-h3");
            }
        }

        struct HealthyMod;
        impl Module for HealthyMod {
            fn needs_headers(&self) -> bool {
                false
            }

            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"healthy-h3");
            }
        }

        async fn pump_client(
            reactor: &mut Reactor<MockBatchSocket>,
            socket: &MockBatchSocket,
            client: &mut TestClient,
            remote: SocketAddr,
        ) {
            let (_, waker) = counting_waker();
            for _ in 0..400 {
                let mut moved = false;
                for (to, datagram) in socket.take_sent() {
                    if to == remote {
                        client.receive(datagram);
                        moved = true;
                    }
                }
                for _ in 0..32 {
                    let Some(data) = client.datagram() else {
                        break;
                    };
                    socket.push_rx(remote, data);
                    moved = true;
                }
                let mut cx = Context::from_waker(&waker);
                let _ = reactor.poll(&mut cx);
                for (to, datagram) in socket.take_sent() {
                    if to == remote {
                        client.receive(datagram);
                        moved = true;
                    }
                }
                if !moved {
                    tokio::task::yield_now().await;
                    let mut cx = Context::from_waker(&waker);
                    let _ = reactor.poll(&mut cx);
                    if socket.state.lock().unwrap().sent.is_empty()
                        && client.actions.is_empty()
                        && !client.ack_owed.iter().any(|&a| a)
                    {
                        break;
                    }
                }
            }
        }

        async fn establish(
            reactor: &mut Reactor<MockBatchSocket>,
            socket: &MockBatchSocket,
            client: &mut TestClient,
            remote: SocketAddr,
        ) {
            while let Some(d) = client.datagram() {
                socket.push_rx(remote, d);
            }
            pump_client(reactor, socket, client, remote).await;
            client.send_stream(2, &h3_control_settings(), false);
            pump_client(reactor, socket, client, remote).await;
            assert!(
                client.streams.contains_key(&3),
                "server control stream SETTINGS received"
            );
        }

        async fn send_request(
            reactor: &mut Reactor<MockBatchSocket>,
            socket: &MockBatchSocket,
            client: &mut TestClient,
            remote: SocketAddr,
            stream_id: u64,
            fields: &[(&str, &str)],
        ) -> (BTreeMap<String, Vec<String>>, Vec<u8>) {
            let req = h3_headers(fields);
            client.send_stream(stream_id, &req, true);
            for _ in 0..80 {
                pump_client(reactor, socket, client, remote).await;
                if client.streams.get(&stream_id).is_some_and(|(_, fin)| *fin) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let (wire, fin) = client
                .streams
                .get(&stream_id)
                .unwrap_or_else(|| panic!("response missing for h3 stream {stream_id}"));
            assert!(*fin, "h3 stream {stream_id} must end with FIN");
            decode_h3_response(wire)
        }

        run_rt(async {
            let dir = TempDir(std::env::temp_dir().join(format!(
                "caph-h3-needs-headers-panic-{}",
                std::process::id()
            )));
            let _ = std::fs::remove_dir_all(&dir.0);
            std::fs::create_dir_all(&dir.0).unwrap();

            let issued =
                caph_tls::selfsigned::generate(&["h3.test"], Duration::from_secs(3600), &[])
                    .unwrap();
            std::fs::write(
                dir.0.join("cert.pem"),
                caph_codec::base64::pem("CERTIFICATE", &issued.cert_der),
            )
            .unwrap();
            std::fs::write(
                dir.0.join("key.pem"),
                caph_codec::base64::pem("PRIVATE KEY", &issued.key_pkcs8),
            )
            .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(issued.cert_der))
                .unwrap();
            let client_tls = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();

            let d = dir.0.display();
            let caphfile = format!(
                "{{\n  https_port 8443\n  accessLog off\n}}\n\
                 h3.test {{\n\
                   tls {d}/cert.pem {d}/key.pem\n\
                   header X-Site s3\n\
                   module /panic-meta panic_meta\n\
                   module /healthy healthy\n\
                 }}\n"
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let mut modules = ModuleRegistry::new();
            modules.register("panic_meta", Arc::new(PanicNeedsHeadersMod));
            modules.register("healthy", Arc::new(HealthyMod));
            let server = Server::new_with_modules(config, modules).unwrap();

            let socket = MockBatchSocket::new(false);
            let (_stop_tx, stop_rx) = watch::channel(false);
            let (port_shared, mut rxs) = PortGroup::create(1);
            let rx_slot = Arc::new(Mutex::new(rxs.pop()));
            let gso_flag = Arc::new(AtomicBool::new(true));
            let mut reactor = Box::new(Reactor::new(
                Arc::clone(&server),
                socket.clone(),
                8443,
                0,
                port_shared,
                Some(rx_slot),
                stop_rx,
                None,
                caph_obs::tasks::Heartbeat::detached(),
                RetryPolicy::Never,
                Some(gso_flag),
            ));

            // Connection 1 on this worker reactor.
            let remote1: SocketAddr = "127.0.0.1:51201".parse().unwrap();
            let mut client1 = Box::new(TestClient::with_window(
                Arc::clone(&client_tls),
                8 << 20,
                4 << 20,
            ));
            establish(&mut reactor, &socket, &mut client1, remote1).await;

            // Stream 0: multi cookie GET hits invoke_needs_headers -> caught panic -> 500.
            let (hdrs0, body0) = send_request(
                &mut reactor,
                &socket,
                &mut client1,
                remote1,
                0,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "h3.test"),
                    (":path", "/panic-meta"),
                    ("cookie", "a=1"),
                    ("cookie", "b=2"),
                ],
            )
            .await;
            assert_eq!(
                hdrs0.get(":status").map(Vec::as_slice),
                Some(&["500".into()][..])
            );
            assert_eq!(
                hdrs0.get("x-site").map(Vec::as_slice),
                Some(&["s3".into()][..])
            );
            assert_eq!(body0, b"500 Internal Server Error\n");

            // Stream 4: multi cookie HEAD hits invoke_needs_headers -> 500 with empty body.
            let (hdrs4, body4) = send_request(
                &mut reactor,
                &socket,
                &mut client1,
                remote1,
                4,
                &[
                    (":method", "HEAD"),
                    (":scheme", "https"),
                    (":authority", "h3.test"),
                    (":path", "/panic-meta"),
                    ("cookie", "a=1"),
                    ("cookie", "b=2"),
                ],
            )
            .await;
            assert_eq!(
                hdrs4.get(":status").map(Vec::as_slice),
                Some(&["500".into()][..])
            );
            assert!(body4.is_empty(), "HEAD 500 response must carry no body");

            // Stream 8: plain GET without multi cookie skips needs_headers and succeeds.
            let (hdrs8, body8) = send_request(
                &mut reactor,
                &socket,
                &mut client1,
                remote1,
                8,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "h3.test"),
                    (":path", "/panic-meta"),
                ],
            )
            .await;
            assert_eq!(
                hdrs8.get(":status").map(Vec::as_slice),
                Some(&["200".into()][..])
            );
            assert_eq!(body8, b"handled-single-cookie-h3");

            // Stream 12: healthy route on Connection 1 succeeds cleanly.
            let (hdrs12, body12) = send_request(
                &mut reactor,
                &socket,
                &mut client1,
                remote1,
                12,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "h3.test"),
                    (":path", "/healthy"),
                ],
            )
            .await;
            assert_eq!(
                hdrs12.get(":status").map(Vec::as_slice),
                Some(&["200".into()][..])
            );
            assert_eq!(body12, b"healthy-h3");

            // Connection 2 on the EXACT SAME H3 worker reactor succeeds cleanly!
            let remote2: SocketAddr = "127.0.0.1:51202".parse().unwrap();
            let mut client2 = Box::new(TestClient::with_window(client_tls, 8 << 20, 4 << 20));
            establish(&mut reactor, &socket, &mut client2, remote2).await;

            let (hdrs_c2, body_c2) = send_request(
                &mut reactor,
                &socket,
                &mut client2,
                remote2,
                0,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "h3.test"),
                    (":path", "/healthy"),
                ],
            )
            .await;
            assert_eq!(
                hdrs_c2.get(":status").map(Vec::as_slice),
                Some(&["200".into()][..])
            );
            assert_eq!(body_c2, b"healthy-h3");
            assert_eq!(
                reactor.connections.len(),
                2,
                "both H3 connections must remain alive on the same worker reactor"
            );
            drop(dir);
        });
    }
}
