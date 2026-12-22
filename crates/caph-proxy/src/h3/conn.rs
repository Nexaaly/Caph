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
    streams::ReadChunk,
};
use tokio::sync::mpsc::UnboundedSender;

use super::{ActiveConnGuard, HandshakeGuard, tx::TxQueue};
use crate::{
    admission::Admitted,
    downstream::{ConnInfo, Protocol},
    h2::run_stream,
    mux::{Command, MuxStream, PayloadChunk, Shared},
    runtime::{Runtime, Shared as Server},
    server::ConnGuard,
    slow::RateWatch,
};

/// Request body bytes a spawned handler may hold unreleased before reading pauses.
pub(super) const INBOUND_LIMIT: usize = 256 * 1024;
/// Unacknowledged bytes one slow-path QUIC stream may buffer before backpressure.
pub(super) const SEND_BUFFER: usize = 256 * 1024;
/// Maximum time graceful shutdown waits for QUIC to drain `GOAWAY` and
/// buffered response tails once all request handlers have finished.
pub(super) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// RFC 9114 section 4.2.2 uncompressed field-section size of `date`
/// (`"date"` 4 B + 29 B IMF-fixdate + 32 B per-field overhead).
const DATE_FIELD_SECTION_SIZE: u64 = 4 + 29 + 32;

/// Tracks unacknowledged bytes on a client bidirectional stream so `RateWatch`
/// meters real QUIC ACK progress (including after `fin = true` via
/// `Streams::send_buffered`) without penalizing quiet SSE/WebSocket streams.
#[derive(Default)]
pub(super) struct PendingBidi {
    /// Last observed `streams.send_buffered(id)`.
    pub(super) buffered: usize,
    /// True once `finish()` or `write_shared(..., fin = true)` was called.
    pub(super) fin_sent: bool,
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
    /// Unacknowledged response state on client bidirectional streams (`id & 3 == 0`).
    pub(super) pending_bidi: HashMap<u64, PendingBidi>,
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
            pending_bidi: HashMap::new(),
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
            if let Some(d) = self.h3.next_header_deadline(self.read_header) {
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
    /// completion, H3 stream intake (with inline static fast path), header
    /// expiration, H3 actions, `RateWatch` progress, outgoing flush, CID sync,
    /// shutdown drain, and close transitions.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn drive(
        &mut self,
        now: Instant,
        server: &Arc<Server>,
        runtime: &Runtime,
        process_shutting_down: bool,
        commands_tx: &UnboundedSender<(u64, Command)>,
        read_buf: &mut Vec<u8>,
        ready_streams: &mut Vec<u64>,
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
                    read_buf,
                    ready_streams,
                )
            {
                self.quic.trace_mut().record_at(
                    now,
                    "h3 connection error code={a:x}",
                    error.code,
                    0,
                );
                self.quic.close(error.code, error.reason.as_bytes(), now);
            }
            if !self.quic.is_closing() {
                match self.h3.expire_headers(now, self.read_header) {
                    Ok(_) => {}
                    Err(error) => {
                        self.quic.trace_mut().record_at(
                            now,
                            "h3 connection error code={a:x}",
                            error.code,
                            0,
                        );
                        self.quic.close(error.code, error.reason.as_bytes(), now);
                    }
                }
            }
            if process_shutting_down && !self.shutting_down && !self.quic.is_closing() {
                self.begin_shutdown(now, runtime.config.global.timeouts.grace);
            }
            if !self.quic.is_closing() {
                self.act(now);
                acked_bytes += self.reap_bidi_progress();
                self.flush_outgoing();
            }
        }
        for id in self.quic.streams().take_closed() {
            self.h3.forget(id);
            if let Some(entry) = self.pending_bidi.remove(&id) {
                acked_bytes += entry.buffered;
            }
        }
        // Drop any stale pending_bidi entries whose send stream no longer exists
        // (for instance after a reset that didn't emit take_closed yet).
        {
            let streams = self.quic.streams();
            self.pending_bidi
                .retain(|&id, _| streams.send_buffered(id).is_some());
        }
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
        self.quic.handle_timeout(now);
        if !self.quic.is_closing() {
            match self.h3.expire_headers(now, self.read_header) {
                Ok(expired) if !expired.is_empty() => {
                    self.act(now);
                }
                Ok(_) => {}
                Err(error) => {
                    self.quic.trace_mut().record_at(
                        now,
                        "h3 connection error code={a:x}",
                        error.code,
                        0,
                    );
                    self.quic.close(error.code, error.reason.as_bytes(), now);
                }
            }
        }
        if !self.quic.is_closing() {
            let write_deadline = self
                .write_stall_at
                .and_then(|started| started.checked_add(self.write_watch.next_wait(self.idle)));
            if write_deadline.is_some_and(|d| now >= d)
                && let Some(started) = self.write_stall_at.take()
            {
                let _ = self
                    .write_watch
                    .charge(now.saturating_duration_since(started));
                self.quic.close(code::EXCESSIVE_LOAD, b"slow read", now);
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

    fn has_pending_response(&self) -> bool {
        self.outgoing
            .iter()
            .any(|(&id, out)| id & 0x3 == 0 && (!out.chunks.is_empty() || out.fin))
            || self
                .pending_bidi
                .values()
                .any(|entry| entry.buffered > 0 || entry.fin_sent)
    }

    /// Reconciles unacknowledged QUIC send buffers for active bidi response
    /// streams (including streams with `fin = true`) and returns bytes
    /// acknowledged since the previous step.
    fn reap_bidi_progress(&mut self) -> usize {
        let mut acked = 0usize;
        let streams = self.quic.streams();
        for (&id, entry) in &mut self.pending_bidi {
            if let Some(now_buffered) = streams.send_buffered(id) {
                if now_buffered < entry.buffered {
                    acked += entry.buffered - now_buffered;
                }
                entry.buffered = now_buffered;
            }
        }
        acked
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
            if self.requests.is_empty() && self.pending_bidi.is_empty() {
                self.write_watch.reset();
            }
        }
        if !self.quic.is_closing()
            && let Some(started) = self.write_stall_at
            && let Some(deadline) = started.checked_add(self.write_watch.next_wait(self.idle))
            && now >= deadline
        {
            self.write_stall_at = None;
            let _ = self
                .write_watch
                .charge(now.saturating_duration_since(started));
            self.quic.close(code::EXCESSIVE_LOAD, b"slow read", now);
        }
    }

    /// Cancels every running request handler as soon as QUIC starts closing or
    /// draining, and drops stale queued datagrams from `tx_queue` so
    /// `Draining`/`Closed` stays silent and `Closing` emits `CONNECTION_CLOSE`
    /// instead of pre-close application data (RFC 9000 sections 10.2.1/10.2.2).
    pub(super) fn on_close_transition(
        &mut self,
        drop_unsent_if_closing: bool,
        tx_queue: &mut TxQueue,
    ) {
        if self.quic.is_closing() && !self.requests_cancelled_on_close {
            self.requests_cancelled_on_close = true;
            self.pending_bidi.clear();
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

    fn open_control(&mut self) {
        if let Some(id) = self.quic.streams().open_uni() {
            self.control = Some(id);
            let grease = u64::from(u32::from_be_bytes(caph_quic::cid::random()));
            self.h3.open_control(id, grease);
        }
    }

    fn ensure_info(&mut self, server: &Server) -> Arc<ConnInfo> {
        if let Some(info) = &self.info {
            return Arc::clone(info);
        }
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

    /// Reads every readable stream into HTTP/3, serving eligible cached static
    /// `GET`/`HEAD` requests inline with zero task spawn and zero body copy.
    #[allow(clippy::too_many_arguments)]
    fn read_streams(
        &mut self,
        now: Instant,
        server: &Arc<Server>,
        runtime: &Runtime,
        process_shutting_down: bool,
        commands_tx: &UnboundedSender<(u64, Command)>,
        read_buf: &mut Vec<u8>,
        ready_streams: &mut Vec<u64>,
    ) -> Result<(), h3::H3Error> {
        for (id, code) in self.quic.streams().take_peer_stopped() {
            self.pending_bidi.remove(&id);
            self.h3.on_stop_sending(id, code, now)?;
        }
        self.dispatch(server, commands_tx, now);

        ready_streams.clear();
        {
            let streams = self.quic.streams();
            while let Some(id) = streams.accept_bidi() {
                ready_streams.push(id);
            }
            while streams.accept_uni().is_some() {}
        }
        for &id in ready_streams.iter() {
            // Start `readHeader` immediately even if the peer opened a bidi
            // stream without sending frame bytes (RFC 9114 section 4.1).
            self.h3.recv_at(id, &[], false, now)?;
        }

        ready_streams.clear();
        ready_streams.extend(self.quic.streams().take_readable());
        ready_streams.append(&mut self.resume);
        if ready_streams.is_empty() {
            return Ok(());
        }
        if read_buf.is_empty() {
            read_buf.resize(64 * 1024, 0);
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
        if fast_allowed {
            let _ = self.ensure_info(server);
        }

        for &id in ready_streams.iter() {
            loop {
                // Check peer RESET_STREAM before the inbound backpressure gate
                // so a client cancelling a paused upload aborts the handler at once.
                if let Some(error) = self.quic.streams().take_reset(id) {
                    self.h3.on_reset(id, error, now)?;
                    self.paused.retain(|&p| p != id);
                    break;
                }
                if self
                    .requests
                    .get(&id)
                    .is_some_and(|r| r.inbound >= INBOUND_LIMIT)
                {
                    if !self.paused.contains(&id) {
                        self.paused.push(id);
                    }
                    break;
                }
                let read = self.quic.streams().read_chunk(id, read_buf);
                match read {
                    Some(ReadChunk::Data { len, fin }) => {
                        if fast_allowed && (id & 0x3 == 0) && fin {
                            let peer_max = self.h3.peer_max_field_section();
                            let info = self.info.as_ref().expect("ensured above");
                            let quic = &mut self.quic;
                            let outgoing = &mut self.outgoing;
                            let pending_bidi = &mut self.pending_bidi;
                            self.h3.recv_at_with_fast_path(
                                id,
                                &read_buf[..len],
                                true,
                                now,
                                |stream_id, req| {
                                    try_serve_h3_fast(
                                        quic,
                                        outgoing,
                                        pending_bidi,
                                        runtime,
                                        info,
                                        peer_max,
                                        stream_id,
                                        req,
                                        now,
                                    )
                                },
                            )?;
                        } else {
                            self.h3.recv_at(id, &read_buf[..len], fin, now)?;
                        }
                        if fin {
                            break;
                        }
                    }
                    Some(ReadChunk::Reset(error)) => {
                        self.h3.on_reset(id, error, now)?;
                        self.paused.retain(|&p| p != id);
                        break;
                    }
                    Some(ReadChunk::Blocked) | None => break,
                }
                self.dispatch(server, commands_tx, now);
            }
            self.dispatch(server, commands_tx, now);
        }
        Ok(())
    }

    fn dispatch(
        &mut self,
        server: &Arc<Server>,
        commands_tx: &UnboundedSender<(u64, Command)>,
        now: Instant,
    ) {
        while let Some(event) = self.h3.poll_event() {
            match event {
                Event::Request {
                    stream,
                    request,
                    end_stream,
                } => {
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
                    self.quic.trace_mut().record_at(
                        now,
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
                        request
                            .shared
                            .inbound
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .chunks
                            .push_back(data);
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
                    self.quic.trace_mut().record_at(
                        now,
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

    fn act(&mut self, now: Instant) -> bool {
        let mut any = false;
        while let Some(action) = self.h3.poll_action() {
            any = true;
            match action {
                Action::Write { stream, data, fin } => {
                    let out = self.outgoing.entry(stream).or_default();
                    if !data.is_empty() {
                        out.chunks.push_back((PayloadChunk::from_raw(data), 0));
                    }
                    out.fin |= fin;
                }
                Action::Abort { stream, code } => {
                    self.quic.trace_mut().record_at(
                        now,
                        "h3 abort stream={a} code={b:x}",
                        stream,
                        code,
                    );
                    let streams = self.quic.streams();
                    streams.reset(stream, code);
                    streams.stop(stream, code);
                    self.outgoing.remove(&stream);
                    self.pending_bidi.remove(&stream);
                    if let Some(request) = self.requests.get(&stream) {
                        request.shared.reset(code);
                    }
                }
                Action::Reset { stream, code } => {
                    self.quic.trace_mut().record_at(
                        now,
                        "h3 reset stream={a} code={b:x}",
                        stream,
                        code,
                    );
                    self.quic.streams().reset(stream, code);
                    self.outgoing.remove(&stream);
                    self.pending_bidi.remove(&stream);
                }
                Action::StopReading { stream, code } => self.quic.streams().stop(stream, code),
            }
        }
        any
    }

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
        self.pending_bidi.remove(&stream);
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
                        self.pending_bidi.remove(&stream);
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
                        self.pending_bidi.remove(&stream);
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
    }

    /// Moves queued slow-path bytes into QUIC stream buffers while they have
    /// room, handing shared `Arc<[u8]>` bodies straight to `write_shared` with
    /// zero memcpy.
    pub(super) fn flush_outgoing(&mut self) {
        let mut done = Vec::new();
        for (&id, out) in &mut self.outgoing {
            let is_bidi = id & 0x3 == 0;
            let streams = self.quic.streams();
            loop {
                let Some(room) = streams.send_room(id, SEND_BUFFER) else {
                    if let Some(request) = self.requests.get(&id) {
                        request.shared.reset(code::REQUEST_CANCELLED);
                    }
                    self.pending_bidi.remove(&id);
                    done.push(id);
                    break;
                };
                if out.chunks.is_empty() {
                    if out.fin {
                        streams.finish(id);
                        if is_bidi {
                            let entry = self.pending_bidi.entry(id).or_default();
                            entry.fin_sent = true;
                            entry.buffered = streams.send_buffered(id).unwrap_or(entry.buffered);
                        }
                    }
                    done.push(id);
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
                    let res = streams.write_shared(id, prefix, Arc::clone(body), is_last_with_fin);
                    if res.is_err() {
                        if let Some(request) = self.requests.get(&id) {
                            request.shared.reset(code::REQUEST_CANCELLED);
                        }
                        self.pending_bidi.remove(&id);
                        done.push(id);
                        break;
                    }
                    if is_bidi {
                        let entry = self.pending_bidi.entry(id).or_default();
                        entry.buffered = streams.send_buffered(id).unwrap_or(0);
                        entry.fin_sent |= is_last_with_fin;
                    }
                    if drained > 0
                        && let Some(request) = self.requests.get(&id)
                    {
                        request.shared.queued.fetch_sub(drained, Ordering::AcqRel);
                        request.shared.drained.notify_one();
                    }
                    if is_last_with_fin {
                        done.push(id);
                        break;
                    }
                    continue;
                }

                let (chunk, drained) = out.chunks.front_mut().expect("checked non-empty");
                let slice = chunk.as_slice();
                let n = room.min(slice.len());
                streams.write(id, &slice[..n]);
                if is_bidi {
                    let entry = self.pending_bidi.entry(id).or_default();
                    entry.buffered = streams.send_buffered(id).unwrap_or(0);
                }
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
        }
        for id in done {
            self.outgoing.remove(&id);
        }
    }
}

/// Queues already-encoded HTTP/3 wire chunks onto `outgoing` with `fin = true`
/// and initializes `pending_bidi` so `flush_outgoing` drains them under QUIC
/// flow control without ever re-dispatching the request.
fn queue_h3_inline_chunks(
    streams: &mut caph_quic::streams::Streams,
    outgoing: &mut HashMap<u64, Outgoing>,
    pending_bidi: &mut HashMap<u64, PendingBidi>,
    stream_id: u64,
    head: Vec<u8>,
    body: Option<Vec<u8>>,
) {
    if streams.send_room(stream_id, SEND_BUFFER).is_none() {
        return;
    }
    let out = outgoing.entry(stream_id).or_default();
    if !head.is_empty() {
        out.chunks.push_back((PayloadChunk::from_raw(head), 0));
    }
    if let Some(body) = body
        && !body.is_empty()
    {
        out.chunks.push_back((PayloadChunk::from_raw(body), 0));
    }
    out.fin = true;
    let buffered = streams.send_buffered(stream_id).unwrap_or(0);
    let entry = pending_bidi.entry(stream_id).or_default();
    entry.buffered = buffered;
}

/// Writes an inline HTTP/3 response whose total length is already known to be
/// `<= SEND_BUFFER` in a single `streams.write` attempt, falling back directly
/// to `outgoing` if `write` returns `false` (never retrying `streams.write`).
fn write_or_queue_h3_inline(
    quic: &mut Connection,
    outgoing: &mut HashMap<u64, Outgoing>,
    pending_bidi: &mut HashMap<u64, PendingBidi>,
    stream_id: u64,
    wire: &mut Vec<u8>,
) {
    let streams = quic.streams();
    if streams.write(stream_id, wire) {
        streams.finish(stream_id);
        let buffered = streams.send_buffered(stream_id).unwrap_or(wire.len());
        pending_bidi.insert(
            stream_id,
            PendingBidi {
                buffered,
                fin_sent: true,
            },
        );
        return;
    }
    queue_h3_inline_chunks(
        streams,
        outgoing,
        pending_bidi,
        stream_id,
        std::mem::take(wire),
        None,
    );
}

/// Attempts to answer an RFC 9114 validated `GET`/`HEAD` request inline inside
/// the worker reactor using `server::try_fast_static` (static files) or
/// `server::try_fast_module` (`Handler::Module`), stateless QPACK, and direct
/// QUIC stream writes.
///
/// Returns `true` when answered inline, or `false` on any miss/gate so
/// `recv_at_with_fast_path` emits the normal `Event::Request`.
#[allow(clippy::too_many_arguments)]
fn try_serve_h3_fast(
    quic: &mut Connection,
    outgoing: &mut HashMap<u64, Outgoing>,
    pending_bidi: &mut HashMap<u64, PendingBidi>,
    runtime: &Runtime,
    info: &ConnInfo,
    peer_max_field_section: Option<u64>,
    stream_id: u64,
    req: &FastH3Request<'_>,
    now: Instant,
) -> bool {
    if quic.is_closing() {
        return false;
    }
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
            return false;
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

        let mut stack_buf = [0u8; 512];
        let mut heap_buf = Vec::new();
        let prefix: &[u8] = if prefix_total <= stack_buf.len() {
            let mut pos = 0;
            stack_buf[pos..pos + hdr_prefix_len].copy_from_slice(&hdr_prefix[..hdr_prefix_len]);
            pos += hdr_prefix_len;
            stack_buf[pos..pos + 2].copy_from_slice(&caph_http::qpack::STATELESS_PREFIX);
            pos += 2;
            stack_buf[pos..pos + h3_head.len()].copy_from_slice(h3_head);
            pos += h3_head.len();
            stack_buf[pos..pos + date_len].copy_from_slice(&date_buf[..date_len]);
            pos += date_len;
            if data_prefix_len > 0 {
                stack_buf[pos..pos + data_prefix_len]
                    .copy_from_slice(&data_prefix[..data_prefix_len]);
                pos += data_prefix_len;
            }
            debug_assert_eq!(pos, prefix_total);
            &stack_buf[..pos]
        } else {
            heap_buf.reserve_exact(prefix_total);
            heap_buf.extend_from_slice(&hdr_prefix[..hdr_prefix_len]);
            heap_buf.extend_from_slice(&caph_http::qpack::STATELESS_PREFIX);
            heap_buf.extend_from_slice(h3_head);
            heap_buf.extend_from_slice(&date_buf[..date_len]);
            if data_prefix_len > 0 {
                heap_buf.extend_from_slice(&data_prefix[..data_prefix_len]);
            }
            &heap_buf
        };

        let written = match body {
            Some(body) => match quic.write_shared(stream_id, prefix, body, true) {
                Ok(n) => n,
                Err(_) => return false,
            },
            None => {
                let streams = quic.streams();
                if !streams.write(stream_id, prefix) {
                    return false;
                }
                streams.finish(stream_id);
                prefix.len()
            }
        };

        pending_bidi.insert(
            stream_id,
            PendingBidi {
                buffered: written,
                fin_sent: true,
            },
        );
        return true;
    }

    let Some(matched) = crate::server::try_fast_module(runtime, info, req.path, req.authority)
    else {
        return false;
    };
    if matched.module.needs_headers() && req.has_multi_cookie {
        return false;
    }
    let mut scratch_guard = crate::module::PooledModuleScratch::take();
    scratch_guard.resp.reset();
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
        Some(quic.trace()),
    )
    .is_err()
    {
        scratch_guard.discard();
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
            matched.site_headers,
        );
        if peer_max_field_section.is_some_and(|max| err_size as u64 > max) {
            let streams = quic.streams();
            streams.reset(stream_id, code::INTERNAL_ERROR);
            streams.stop(stream_id, code::INTERNAL_ERROR);
        } else {
            if !req.method.is_head() {
                let (data_buf, data_len) = caph_http::h3::encode_data_frame_prefix(err_body.len());
                err_wire.extend_from_slice(&data_buf[..data_len]);
                err_wire.extend_from_slice(err_body);
            }
            if err_wire.len() <= SEND_BUFFER {
                write_or_queue_h3_inline(quic, outgoing, pending_bidi, stream_id, &mut err_wire);
            } else {
                queue_h3_inline_chunks(
                    quic.streams(),
                    outgoing,
                    pending_bidi,
                    stream_id,
                    err_wire,
                    None,
                );
            }
        }
        return true;
    }
    let scratch = &mut *scratch_guard;
    let status = crate::module::sanitize_status(scratch.resp.status);
    // Encode ONLY the H3 `HEADERS` frame first so `SETTINGS_MAX_FIELD_SECTION_SIZE`
    // rejects oversized header sections before touching `resp.body`, and oversized
    // bodies (> SEND_BUFFER) queue zero-copy without being copied into `scratch.wire`.
    scratch.wire.clear();
    let field_section_size = crate::module::encode_h3_module_headers(
        &mut scratch.wire,
        status,
        &scratch.resp,
        scratch.resp.body.len(),
        matched.site_headers,
    );
    if peer_max_field_section.is_some_and(|max| field_section_size as u64 > max) {
        let streams = quic.streams();
        streams.reset(stream_id, code::INTERNAL_ERROR);
        streams.stop(stream_id, code::INTERNAL_ERROR);
        return true;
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
        write_or_queue_h3_inline(quic, outgoing, pending_bidi, stream_id, &mut scratch.wire);
    } else {
        // Never copy an oversize body into `scratch.wire` and never return `false`
        // after `Module::handle` ran: queue `HEADERS` + `DATA` prefix followed by
        // the owned body `Vec` via `mem::take` so `flush_outgoing` drains them
        // with zero body copy and `Module::handle` executes at most once.
        if body_len > 0 {
            scratch.wire.extend_from_slice(&data_buf[..data_prefix_len]);
        }
        let head = std::mem::take(&mut scratch.wire);
        let body = (body_len > 0).then(|| std::mem::take(&mut scratch.resp.body));
        queue_h3_inline_chunks(
            quic.streams(),
            outgoing,
            pending_bidi,
            stream_id,
            head,
            body,
        );
    }
    true
}

/// Logs how a connection ended, and records abnormal endings in the anomaly
/// registry with the connection's trace.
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
