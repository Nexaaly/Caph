//! One HTTP/3 connection: the task that owns its QUIC state
//! (`caph_quic::conn::Connection`) and HTTP/3 state
//! (`caph_http::h3::Connection`) and runs a hand-written poll loop (no
//! `select!`, per AGENTS.md):
//!
//! 1. feed datagrams from the endpoint into QUIC;
//! 2. apply commands from request tasks (response heads, data, ends);
//! 3. read request streams into HTTP/3 and dispatch its events: a request
//!    spawns a task over a [`MuxStream`], so routing and every handler are
//!    the ones HTTP/1.1 and HTTP/2 use;
//! 4. move queued response bytes into QUIC streams as their send buffers
//!    allow, then send datagrams and rearm the QUIC timer.
//!
//! Backpressure both ways: a stream's request body stops being read while
//! its task holds more than [`INBOUND_LIMIT`] unreleased bytes (QUIC flow
//! control then holds the client back), and response bytes move into QUIC
//! only while its send buffer is under [`SEND_BUFFER`] (the task's own
//! queue limit holds the handler back).

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_http::h3::{self, Action, Event, code, server as h3s};
use caph_quic::{
    conn::{Connection, State},
    streams::ReadChunk,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc::{self, Receiver, UnboundedReceiver, UnboundedSender},
    time::Sleep,
};

use super::{Datagram, HandshakeGuard, RouteEvent};
use crate::{
    admission::Admitted,
    downstream::{ConnInfo, Protocol},
    h2::run_stream,
    mux::{Command, MuxStream, PayloadChunk, Shared},
    runtime::Shared as Server,
    server::ConnGuard,
    slow::RateWatch,
};

/// Request body bytes a task may hold unreleased before reading pauses.
const INBOUND_LIMIT: usize = 256 * 1024;
/// Unacknowledged bytes one QUIC stream may buffer.
const SEND_BUFFER: usize = 256 * 1024;
/// Stream bytes read per call.
const READ_CHUNK: usize = 64 * 1024;
/// Maximum time graceful shutdown waits for QUIC to drain `GOAWAY` and
/// buffered response tails once all request handlers have finished.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// Hold `streams.finish(id)` on bidirectional responses above 4 KiB until
/// QUIC's unacknowledged buffer drops to `<= 4 KiB`, preserving exact
/// `send_room` ACK metering on large responses with zero extra RTT for small
/// responses (`<= 4 KiB`).
const FIN_FLUSH_THRESHOLD: usize = 4096;

/// Tracks unacknowledged bytes on a client bidirectional stream so `RateWatch`
/// meters real QUIC ACK progress without penalizing quiet SSE/WebSocket streams.
#[derive(Default)]
struct PendingBidi {
    /// Last observed `SEND_BUFFER - send_room(id, SEND_BUFFER)` before `fin_sent`.
    buffered: usize,
    /// Unacknowledged bytes remaining when `streams.finish(id)` was called;
    /// credited when QUIC retires the stream via `take_closed()`.
    tail_bytes: usize,
    /// True once `streams.finish(id)` was called on QUIC.
    fin_sent: bool,
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// Outbound datagram transport used by [`Driver`]. Production uses
/// `Arc<UdpSocket>` with `try_send_to` + `writable()` (multi-waiter readiness
/// list, avoiding `poll_send_to`'s single-waker overwrite across drivers).
trait DatagramSend {
    fn try_send_to(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize>;
    fn wait_writable(&self) -> WritableFuture;
}

impl DatagramSend for Arc<UdpSocket> {
    fn try_send_to(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        UdpSocket::try_send_to(self, buf, to)
    }

    fn wait_writable(&self) -> WritableFuture {
        let socket = Arc::clone(self);
        Box::pin(async move { UdpSocket::writable(&socket).await })
    }
}

/// A running request's state on the driver side.
struct Request {
    shared: Arc<Shared>,
    /// Body bytes handed to the task and not yet released.
    inbound: usize,
    /// The response's end is queued; a task finishing without it resets.
    finished: bool,
}

/// Bytes waiting to enter one QUIC stream, and whether its end follows.
#[derive(Default)]
struct Outgoing {
    /// Each chunk with the response-data bytes to report drained once it
    /// is in QUIC (frame headers and HEADERS frames report nothing).
    chunks: VecDeque<(PayloadChunk, usize)>,
    fin: bool,
}

/// Spawns one HTTP/3 connection driver with `Driver` boxed on the heap so
/// `run`'s future stays tiny (~72 B) and `serve_endpoint_with_retry`,
/// `driver::run`, and Tokio's `raw::poll` stay free of multi-KiB stack frames.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn spawn(
    server: Arc<Server>,
    socket: Arc<UdpSocket>,
    handle: u64,
    quic: Connection,
    first: Datagram,
    datagrams: Receiver<Datagram>,
    routes: UnboundedSender<RouteEvent>,
    port: u16,
    admitted: Admitted,
    conn_guard: ConnGuard,
    unvalidated: HandshakeGuard,
) {
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let shutdown_signal = {
        let mut signal = server.shutdown_signal();
        Box::pin(async move {
            loop {
                if *signal.borrow_and_update() {
                    return;
                }
                if signal.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        })
    };
    // Retry-validated connections already claimed their per-client share at
    // accept; unvalidated ones claim it once the handshake completes.
    let claimed = quic.address_validated();
    let local_port = socket.local_addr().ok().map_or(port, |a| a.port());
    let timeouts = server.current().config.global.timeouts;
    let write_watch = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
    let driver = Box::new(Driver {
        server: Arc::clone(&server),
        info: None,
        port,
        local_port,
        socket,
        handle,
        initial_dcid: quic.initial_dcid(),
        remote: quic.remote(),
        quic,
        h3: h3::Connection::new(h3::Config::default()),
        datagrams,
        routes,
        commands,
        commands_tx,
        requests: HashMap::new(),
        outgoing: HashMap::new(),
        pending_bidi: HashMap::new(),
        resume: Vec::new(),
        paused: Vec::new(),
        control: None,
        timer: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now())),
        timer_armed: false,
        timer_target: None,
        read_header: timeouts.read_header,
        idle: timeouts.idle,
        write_watch,
        write_stall_at: None,
        slow_timer: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now())),
        slow_timer_armed: false,
        slow_timer_target: None,
        transmit: Vec::with_capacity(1500),
        unsent: None,
        writable_wait: None,
        // Allocated lazily once the handshake completes so unvalidated Initial
        // floods do not allocate 64 KiB per datagram.
        read_buf: Vec::new(),
        shutdown_signal,
        shutting_down: false,
        shutdown_timer: None,
        shutdown_drain_tightened: false,
        requests_cancelled_on_close: false,
        admitted,
        _conn_guard: conn_guard,
        unvalidated,
        claimed,
    });
    tokio::spawn(run(driver, first));
}

async fn run(mut driver: Box<Driver>, mut first: Datagram) {
    driver
        .quic
        .handle_datagram(first.remote, &mut first.data, Instant::now());
    drop(first);
    std::future::poll_fn(|cx| driver.poll(cx)).await;
    // `Drop` resets any active requests, logs the ending, removes endpoint
    // routes, and `_conn_guard` decrements `server.connections` (even on panic/cancel).
}

impl<S: DatagramSend> Drop for Driver<S> {
    fn drop(&mut self) {
        for request in self.requests.values() {
            if request.shared.is_reset().is_none() {
                request.shared.reset(code::REQUEST_CANCELLED);
            }
        }
        report(&self.quic);
        let _ = self.routes.send(RouteEvent::Closed {
            handle: self.handle,
            initial_dcid: self.initial_dcid,
            remote: self.remote,
            cids: self.quic.local_cids().collect(),
        });
    }
}

struct Driver<S: DatagramSend = Arc<UdpSocket>> {
    server: Arc<Server>,
    /// Built once the handshake names the server (SNI).
    info: Option<Arc<ConnInfo>>,
    port: u16,
    local_port: u16,
    socket: S,
    handle: u64,
    initial_dcid: caph_quic::packet::ConnectionId,
    /// The address of the first Initial: the endpoint's initial route key.
    remote: SocketAddr,
    quic: Connection,
    h3: h3::Connection,
    datagrams: Receiver<Datagram>,
    routes: UnboundedSender<RouteEvent>,
    commands: UnboundedReceiver<Command>,
    commands_tx: UnboundedSender<Command>,
    requests: HashMap<u64, Request>,
    outgoing: HashMap<u64, Outgoing>,
    /// Unacknowledged response state on client bidirectional streams (`id & 3 == 0`).
    pending_bidi: HashMap<u64, PendingBidi>,
    /// Streams whose reading resumes after a release.
    resume: Vec<u64>,
    /// Streams whose reading is paused for backpressure.
    paused: Vec<u64>,
    control: Option<u64>,
    timer: Pin<Box<Sleep>>,
    /// Whether `timer` has been reset and not yet returned `Poll::Ready`.
    timer_armed: bool,
    /// The underlying QUIC deadline that `timer` is currently armed for
    /// (separate from `timer.deadline()`, which may be a deferred 50ms retry).
    timer_target: Option<Instant>,
    read_header: Duration,
    idle: Duration,
    write_watch: RateWatch,
    write_stall_at: Option<Instant>,
    /// Dedicated timer for H3 incomplete-header deadlines and slow-read stalls,
    /// kept independent of QUIC's transport `timer`.
    slow_timer: Pin<Box<Sleep>>,
    slow_timer_armed: bool,
    slow_timer_target: Option<Instant>,
    transmit: Vec<u8>,
    /// A datagram in `transmit` the socket was not ready for.
    unsent: Option<SocketAddr>,
    /// Multi-waiter writability future armed when `try_send_to` returns
    /// `WouldBlock`.
    writable_wait: Option<WritableFuture>,
    read_buf: Vec<u8>,
    shutdown_signal: Pin<Box<dyn Future<Output = ()> + Send>>,
    shutting_down: bool,
    /// Bounds graceful shutdown draining so silent peers cannot pin shutdown.
    shutdown_timer: Option<Pin<Box<Sleep>>>,
    /// Whether `shutdown_timer` has been tightened to [`SHUTDOWN_GRACE`] after
    /// all request handlers finished.
    shutdown_drain_tightened: bool,
    /// Whether active request handlers were already cancelled upon QUIC close.
    requests_cancelled_on_close: bool,
    /// This connection's admission; released when the driver ends.
    admitted: Admitted,
    /// Keeps `server.connections` incremented from accept/spawn until driver drop.
    _conn_guard: ConnGuard,
    /// Tracks this handshake while the peer address is still unvalidated.
    unvalidated: HandshakeGuard,
    /// Whether the client's share was checked (once, after the handshake or via Retry).
    claimed: bool,
}

impl<S: DatagramSend> Driver<S> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            let mut progress = false;
            let now = Instant::now();

            loop {
                match self.datagrams.poll_recv(cx) {
                    Poll::Ready(Some(mut datagram)) => {
                        self.quic
                            .handle_datagram(datagram.remote, &mut datagram.data, now);
                        progress = true;
                    }
                    Poll::Ready(None) => {
                        // The endpoint is gone: nothing more can arrive.
                        self.quic.close(code::NO_ERROR, b"", now);
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            while let Poll::Ready(Some(command)) = self.commands.poll_recv(cx) {
                self.apply(command);
                progress = true;
            }

            let mut acked_bytes = 0usize;
            if !self.quic.is_closing() {
                if self.quic.address_validated() {
                    self.unvalidated.release();
                }
                if self.quic.is_established() && !self.claimed {
                    self.claimed = true;
                    self.claim_share(now);
                }
                if !self.quic.is_closing() && self.quic.is_established() && self.control.is_none() {
                    self.open_control();
                }
                if !self.quic.is_closing()
                    && let Err(error) = self.read_streams(now)
                {
                    self.quic
                        .trace_mut()
                        .record("h3 connection error code={a:x}", error.code, 0);
                    self.quic.close(error.code, error.reason.as_bytes(), now);
                }
                if !self.quic.is_closing() {
                    match self.h3.expire_headers(now, self.read_header) {
                        Ok(expired) if !expired.is_empty() => progress = true,
                        Ok(_) => {}
                        Err(error) => {
                            self.quic.trace_mut().record(
                                "h3 connection error code={a:x}",
                                error.code,
                                0,
                            );
                            self.quic.close(error.code, error.reason.as_bytes(), now);
                            progress = true;
                        }
                    }
                }
                // Poll shutdown BEFORE `act()` and `flush_outgoing()` so H3's
                // GOAWAY frame enters QUIC on this turn rather than being
                // suppressed behind `CONNECTION_CLOSE` (RFC 9114 section 5.2).
                if !self.shutting_down
                    && !self.quic.is_closing()
                    && self.shutdown_signal.as_mut().poll(cx).is_ready()
                {
                    self.shutting_down = true;
                    if self.h3.shutdown().is_none() {
                        self.quic.close(code::NO_ERROR, b"", now);
                    } else {
                        let grace = self.server.current().config.global.timeouts.grace;
                        self.shutdown_timer = Some(Box::pin(tokio::time::sleep(grace)));
                    }
                    progress = true;
                }
                if !self.quic.is_closing() {
                    progress |= self.act();
                    acked_bytes += self.reap_bidi_progress();
                    self.flush_outgoing();
                }
            }
            for id in self.quic.streams().take_closed() {
                self.h3.forget(id);
                if let Some(entry) = self.pending_bidi.remove(&id) {
                    acked_bytes += if entry.fin_sent {
                        entry.tail_bytes
                    } else {
                        entry.buffered
                    };
                }
            }
            for event in self.quic.take_cid_events() {
                let event = match event {
                    caph_quic::conn::CidEvent::Issued(id) => RouteEvent::Add(id, self.handle),
                    caph_quic::conn::CidEvent::Retired(id) => RouteEvent::Remove(id),
                };
                let _ = self.routes.send(event);
            }
            if self.shutting_down && !self.quic.is_closing() {
                if self.requests.is_empty()
                    && self.outgoing.is_empty()
                    && self.unsent.is_none()
                    && !self.quic.streams().has_pending_send()
                {
                    self.quic.close(code::NO_ERROR, b"", now);
                    progress = true;
                } else {
                    let timer = self.shutdown_timer.get_or_insert_with(|| {
                        let grace = self.server.current().config.global.timeouts.grace;
                        Box::pin(tokio::time::sleep(grace))
                    });
                    if self.requests.is_empty() && !self.shutdown_drain_tightened {
                        self.shutdown_drain_tightened = true;
                        let drain_at = tokio::time::Instant::now() + SHUTDOWN_GRACE;
                        if drain_at < timer.deadline() {
                            timer.as_mut().reset(drain_at);
                        }
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        self.quic.close(code::NO_ERROR, b"", now);
                        progress = true;
                    }
                }
            }
            if !self.quic.is_closing() && self.poll_slow_timers(cx, Instant::now(), acked_bytes) {
                progress = true;
            }
            self.on_close_transition(true);

            match self.send_datagrams(cx) {
                Poll::Ready(sent) => progress |= sent,
                Poll::Pending => {}
            }
            self.on_close_transition(false);
            if self.quic.is_closed() {
                return Poll::Ready(());
            }
            match self.poll_timer(cx, Instant::now()) {
                Poll::Ready(true) => return Poll::Ready(()),
                Poll::Ready(false) => progress = true,
                Poll::Pending => {}
            }
            if !progress {
                return Poll::Pending;
            }
        }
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
    /// streams and returns bytes acknowledged since the previous poll.
    fn reap_bidi_progress(&mut self) -> usize {
        let mut acked = 0usize;
        let mut drop_ids = Vec::new();
        {
            let streams = self.quic.streams();
            for (&id, entry) in &mut self.pending_bidi {
                if entry.fin_sent {
                    continue;
                }
                match streams.send_room(id, SEND_BUFFER) {
                    Some(room) => {
                        let now_buffered = SEND_BUFFER.saturating_sub(room);
                        if now_buffered < entry.buffered {
                            acked += entry.buffered - now_buffered;
                        }
                        entry.buffered = now_buffered;
                    }
                    None => drop_ids.push(id),
                }
            }
        }
        for id in drop_ids {
            self.pending_bidi.remove(&id);
        }
        acked
    }

    /// Enforces H3 `readHeader` deadlines and response `RateWatch` slow-read
    /// stalls independently of QUIC's idle timer (defeating `initial_max_stream_data = 0`
    /// plus periodic QUIC `PING` keep-alives). Returns `true` when state changed.
    fn poll_slow_timers(&mut self, cx: &mut Context<'_>, now: Instant, acked_bytes: usize) -> bool {
        if self.has_pending_response() {
            if acked_bytes > 0 {
                if let Some(started) = self.write_stall_at.take()
                    && !self
                        .write_watch
                        .charge(now.saturating_duration_since(started))
                {
                    self.quic.close(code::EXCESSIVE_LOAD, b"slow read", now);
                    return true;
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
                return true;
            }
            if acked_bytes > 0 {
                self.write_watch.credit_bytes(acked_bytes);
            }
            if self.requests.is_empty() && self.pending_bidi.is_empty() {
                self.write_watch.reset();
            }
        }

        let header_deadline = self.h3.next_header_deadline(self.read_header);
        let write_deadline = self
            .write_stall_at
            .and_then(|started| started.checked_add(self.write_watch.next_wait(self.idle)));
        let target = match (header_deadline, write_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let Some(target) = target else {
            self.slow_timer_armed = false;
            self.slow_timer_target = None;
            return false;
        };

        let due_now = if now >= target {
            Some(now)
        } else {
            if !self.slow_timer_armed || self.slow_timer_target != Some(target) {
                self.slow_timer
                    .as_mut()
                    .reset(tokio::time::Instant::from_std(target));
                self.slow_timer_armed = true;
                self.slow_timer_target = Some(target);
            }
            if self.slow_timer.as_mut().poll(cx).is_ready() {
                self.slow_timer_armed = false;
                self.slow_timer_target = None;
                Some(Instant::now().max(target))
            } else {
                None
            }
        };

        let Some(fire_now) = due_now else {
            return false;
        };
        let mut fired = false;
        if header_deadline.is_some_and(|d| fire_now >= d) {
            match self.h3.expire_headers(fire_now, self.read_header) {
                Ok(expired) if !expired.is_empty() => {
                    fired |= self.act() || true;
                }
                Ok(_) => {}
                Err(error) => {
                    self.quic
                        .trace_mut()
                        .record("h3 connection error code={a:x}", error.code, 0);
                    self.quic
                        .close(error.code, error.reason.as_bytes(), fire_now);
                    return true;
                }
            }
        }
        if !self.quic.is_closing()
            && write_deadline.is_some_and(|d| fire_now >= d)
            && let Some(started) = self.write_stall_at.take()
        {
            let _ = self
                .write_watch
                .charge(fire_now.saturating_duration_since(started));
            self.quic
                .close(code::EXCESSIVE_LOAD, b"slow read", fire_now);
            return true;
        }
        fired
    }

    /// Drives QUIC timers and always leaves a timer waker registered whenever
    /// `self.quic.poll_timeout()` is `Some` and the driver will return Pending.
    /// Returns `Poll::Ready(true)` if closed, `Poll::Ready(false)` if progress
    /// was made, or `Poll::Pending` when waiting on the armed timer.
    fn poll_timer(&mut self, cx: &mut Context<'_>, now: Instant) -> Poll<bool> {
        let Some(target) = self.quic.poll_timeout() else {
            self.timer_armed = false;
            self.timer_target = None;
            return Poll::Pending;
        };
        if !self.timer_armed || self.timer_target != Some(target) {
            self.timer
                .as_mut()
                .reset(tokio::time::Instant::from_std(target));
            self.timer_armed = true;
            self.timer_target = Some(target);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.timer_armed = false;
            let before = self.quic.poll_timeout();
            self.quic.handle_timeout(now);
            self.on_close_transition(true);
            // Flush anything the timeout made ready (delayed ACKs, PTO probes).
            let mut progress = match self.send_datagrams(cx) {
                Poll::Ready(sent) => sent,
                Poll::Pending => false,
            };
            self.on_close_transition(false);
            if self.quic.is_closed() {
                return Poll::Ready(true);
            }
            let after = self.quic.poll_timeout();
            if after != before {
                self.timer_target = None;
                progress = true;
            } else if let Some(t) = after {
                // A transmit-cleared timer (such as ack_deadline) is still due
                // behind a Pending socket send, or `Sleep` fired before
                // `Instant::now()` reached `t` (clock jitter / virtual skew).
                // Arm a deferred retry while keeping `timer_target == Some(t)`
                // so unrelated repolls do not reset the backoff back to `t`.
                let next = tokio::time::Instant::from_std(t)
                    .max(tokio::time::Instant::now() + Duration::from_millis(50));
                self.timer.as_mut().reset(next);
                self.timer_armed = true;
                self.timer_target = Some(t);
                if self.timer.as_mut().poll(cx).is_ready() {
                    self.timer_armed = false;
                    progress = true;
                }
            }
            if progress {
                return Poll::Ready(false);
            }
        }
        Poll::Pending
    }

    /// Cancels every running request handler as soon as QUIC starts closing or
    /// draining (rather than waiting `3 * PTO`), and drops stale buffered
    /// datagrams so `Draining`/`Closed` stays silent and `Closing` emits
    /// `CONNECTION_CLOSE` instead of pre-close application data (RFC 9000
    /// sections 10.2.1 and 10.2.2).
    fn on_close_transition(&mut self, drop_unsent_if_closing: bool) {
        if self.quic.is_closing() && !self.requests_cancelled_on_close {
            self.requests_cancelled_on_close = true;
            self.pending_bidi.clear();
            self.write_stall_at = None;
            self.slow_timer_armed = false;
            self.slow_timer_target = None;
            if drop_unsent_if_closing {
                self.unsent = None;
                self.writable_wait = None;
            }
            for request in self.requests.values() {
                if request.shared.is_reset().is_none() {
                    request.shared.reset(code::REQUEST_CANCELLED);
                }
            }
        }
        if matches!(self.quic.state(), State::Draining { .. } | State::Closed) {
            self.unsent = None;
            self.writable_wait = None;
        }
    }

    /// Counts the connection against its client's share now that the
    /// handshake has proven the address; over the share, it is closed.
    fn claim_share(&mut self, now: Instant) {
        let runtime = self.server.current();
        let global = &runtime.config.global;
        let peer = self.quic.remote().ip();
        if global.trusts(peer) {
            return;
        }
        let caps = self.server.admission.caps(global);
        if self
            .server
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

    fn info(&mut self) -> Arc<ConnInfo> {
        if let Some(info) = &self.info {
            return Arc::clone(info);
        }
        let sni = self.quic.server_name().map(str::to_owned);
        let info = Arc::new(
            ConnInfo::new(self.quic.remote(), self.port, true, sni)
                .with_local_port(self.local_port),
        );
        self.info = Some(Arc::clone(&info));
        info
    }

    /// Reads every readable stream into HTTP/3, pausing request bodies
    /// whose task is behind.
    fn read_streams(&mut self, now: Instant) -> Result<(), h3::H3Error> {
        // A client that no longer wants a response cancels its handler
        // (and spends from the cancel budget).
        for (id, code) in self.quic.streams().take_peer_stopped() {
            self.pending_bidi.remove(&id);
            self.h3.on_stop_sending(id, code, now)?;
        }
        self.dispatch();
        let mut newly_opened_bidi = Vec::new();
        {
            let streams = self.quic.streams();
            while let Some(id) = streams.accept_bidi() {
                newly_opened_bidi.push(id);
            }
            while streams.accept_uni().is_some() {}
        }
        for id in newly_opened_bidi {
            // Start `readHeader` immediately even if the peer opened a bidi
            // stream without sending any frame bytes (RFC 9114 section 4.1).
            self.h3.recv_at(id, &[], false, now)?;
        }
        let streams = self.quic.streams();
        let mut ready: Vec<u64> = streams.take_readable().collect();
        ready.append(&mut self.resume);
        if !ready.is_empty() && self.read_buf.is_empty() {
            self.read_buf.resize(READ_CHUNK, 0);
        }
        for id in ready {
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
                let read = self.quic.streams().read_chunk(id, &mut self.read_buf);
                match read {
                    Some(ReadChunk::Data { len, fin }) => {
                        self.h3.recv_at(id, &self.read_buf[..len], fin, now)?;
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
                self.dispatch();
            }
            self.dispatch();
        }
        Ok(())
    }

    fn dispatch(&mut self) {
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
                    let task = MuxStream::new(
                        Protocol::Http3,
                        stream,
                        request.head,
                        request.websocket,
                        self.info(),
                        shared,
                        self.commands_tx.clone(),
                    );
                    self.quic.trace_mut().record(
                        "h3 request stream={a} (body follows: {b})",
                        stream,
                        u64::from(!end_stream),
                    );
                    // The stream's slot stays taken until the handler ends
                    // (`Command::Done`), however soon the client cancels.
                    self.quic.streams().pin(stream);
                    tokio::spawn(run_stream(Arc::clone(&self.server), task));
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

    /// Applies HTTP/3's stream actions; returns whether there were any.
    fn act(&mut self) -> bool {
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
                    self.quic
                        .trace_mut()
                        .record("h3 abort stream={a} code={b:x}", stream, code);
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
                    self.quic
                        .trace_mut()
                        .record("h3 reset stream={a} code={b:x}", stream, code);
                    self.quic.streams().reset(stream, code);
                    self.outgoing.remove(&stream);
                    self.pending_bidi.remove(&stream);
                }
                Action::StopReading { stream, code } => self.quic.streams().stop(stream, code),
            }
        }
        any
    }

    fn apply(&mut self, command: Command) {
        match command {
            Command::Response {
                stream,
                status,
                fields,
                end,
            } => {
                let mut data = Vec::with_capacity(256);
                h3s::encode_response_lower(status, fields.iter(), &mut data);
                self.queue(stream, PayloadChunk::from_raw(data), 0, end);
            }
            Command::Interim {
                stream,
                status,
                fields,
            } => {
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
                        // The handler gave up mid-response.
                        self.quic
                            .trace_mut()
                            .record("h3 handler gave up on stream={a}", stream, 0);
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

    /// Queues bytes for a request stream; `drained` response-data bytes
    /// return to the task's queue budget once they are in QUIC.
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

    /// Moves queued bytes into QUIC stream buffers while they have room.
    fn flush_outgoing(&mut self) {
        let mut done = Vec::new();
        let watch_enabled = self.write_watch.is_enabled();
        for (&id, out) in &mut self.outgoing {
            let is_bidi = id & 0x3 == 0;
            let streams = self.quic.streams();
            loop {
                let Some(room) = streams.send_room(id, SEND_BUFFER) else {
                    // The client stopped the stream (STOP_SENDING) and QUIC
                    // reset it: the handler must stop too.
                    if let Some(request) = self.requests.get(&id) {
                        request.shared.reset(code::REQUEST_CANCELLED);
                    }
                    self.pending_bidi.remove(&id);
                    done.push(id);
                    break;
                };
                let Some((chunk, drained)) = out.chunks.front_mut() else {
                    if out.fin {
                        let now_buffered = SEND_BUFFER.saturating_sub(room);
                        if is_bidi && watch_enabled && now_buffered > FIN_FLUSH_THRESHOLD {
                            let entry = self.pending_bidi.entry(id).or_default();
                            entry.buffered = now_buffered;
                            break;
                        }
                        streams.finish(id);
                        if is_bidi {
                            let entry = self.pending_bidi.entry(id).or_default();
                            entry.fin_sent = true;
                            entry.tail_bytes = now_buffered;
                            entry.buffered = 0;
                        }
                    }
                    done.push(id);
                    break;
                };
                if room == 0 {
                    break;
                }
                let slice = chunk.as_slice();
                let n = room.min(slice.len());
                streams.write(id, &slice[..n]);
                if is_bidi {
                    let entry = self.pending_bidi.entry(id).or_default();
                    entry.buffered = SEND_BUFFER.saturating_sub(room) + n;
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

    /// Sends datagrams until QUIC has none or the socket is full. Ready(true)
    /// if any went out.
    fn send_datagrams(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        // RFC 9000 section 10.2.2: a Draining or Closed connection MUST NOT
        // transmit any packets, even one retained from before the transition.
        if matches!(self.quic.state(), State::Draining { .. } | State::Closed) {
            self.unsent = None;
            self.writable_wait = None;
            return Poll::Ready(false);
        }
        let mut sent = false;
        let mut would_block_retries = 0u8;
        loop {
            if let Some(fut) = self.writable_wait.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => self.writable_wait = None,
                    // Socket/runtime error: drop the unsent datagram and let
                    // QUIC recover or close.
                    Poll::Ready(Err(_)) => {
                        self.writable_wait = None;
                        self.unsent = None;
                        sent = true;
                        continue;
                    }
                }
            }
            if let Some(to) = self.unsent {
                match self.socket.try_send_to(&self.transmit, to) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if would_block_retries >= 4 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        would_block_retries += 1;
                        // Multiple drivers share one `Arc<UdpSocket>`.
                        // `UdpSocket::poll_send_to` keeps only one write waker
                        // and overwrites concurrent waiters; `writable()` uses
                        // Tokio's multi-waiter readiness list so every driver
                        // wakes when the socket becomes writable again.
                        self.writable_wait = Some(self.socket.wait_writable());
                        continue;
                    }
                    // A failed send is a lost datagram; QUIC recovers.
                    Ok(_) | Err(_) => {
                        self.unsent = None;
                        would_block_retries = 0;
                        sent = true;
                    }
                }
            }
            match self.quic.poll_transmit(Instant::now(), &mut self.transmit) {
                Some(to) => self.unsent = Some(to),
                None => return Poll::Ready(sent),
            }
        }
    }
}

/// Logs how a connection ended, and records abnormal endings in the anomaly
/// registry with the connection's trace: our own errors and closes that
/// accuse us as bugs, a client's protocol violations as peer anomalies.
fn report(quic: &Connection) {
    use caph_obs::trace::{Blame, anomaly};
    use caph_quic::{conn::Ending, error};

    let stats = quic.stats();
    let age = quic.age(Instant::now());
    let name = |close: &caph_quic::conn::Close| {
        if close.application {
            h3::code_name(close.error).to_owned()
        } else if (0x100..=0x1ff).contains(&close.error) {
            // RFC 9001 section 4.8: the low byte is the TLS alert.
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
            // A transport error from the peer, or an HTTP/3 code that means
            // "you broke the protocol", accuses us.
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
        collections::HashMap,
        net::SocketAddr,
        path::PathBuf,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
        time::{Duration, Instant},
    };

    use caph_codec::base64::pem;
    use caph_http::{
        h3::{
            code,
            frame::{self, FrameReader, Item, kind},
            setting, stream_type,
        },
        io::{read_buf, write_all},
        qpack,
    };
    use caph_quic::{
        cid,
        conn::{self, Connection, MIN_DATAGRAM_SIZE, State},
        crypto::{self, OneRttKeys, TAG_LEN},
        frame::{self as qframe, Frame},
        packet::{self, ConnectionId, Kind, Parsed},
        params::TransportParams,
        ranges::RangeSet,
        streams::Reassembly,
        varint::Reader,
    };
    use caph_tls::selfsigned;
    use rustls::{
        RootCertStore,
        pki_types::{CertificateDer, ServerName},
        quic::{self as tls_quic, KeyChange, Keys, Version},
    };
    use tokio::{
        net::TcpListener,
        sync::{Notify, mpsc},
    };

    use super::*;

    struct CountWake(AtomicUsize);

    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<CountWake>, Waker) {
        let counter = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        (counter, waker)
    }

    #[derive(Default)]
    struct MockSocketState {
        blocked: bool,
        sent: Vec<(SocketAddr, Vec<u8>)>,
    }

    #[derive(Clone, Default)]
    struct SharedMockSocket {
        state: Arc<Mutex<MockSocketState>>,
        notify: Arc<Notify>,
    }

    impl SharedMockSocket {
        fn new(blocked: bool) -> SharedMockSocket {
            SharedMockSocket {
                state: Arc::new(Mutex::new(MockSocketState {
                    blocked,
                    sent: Vec::new(),
                })),
                notify: Arc::new(Notify::new()),
            }
        }

        fn unblock(&self) {
            self.state.lock().unwrap().blocked = false;
            self.notify.notify_waiters();
        }

        fn take_sent(&self) -> Vec<(SocketAddr, Vec<u8>)> {
            std::mem::take(&mut self.state.lock().unwrap().sent)
        }
    }

    impl DatagramSend for SharedMockSocket {
        fn try_send_to(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
            let mut state = self.state.lock().unwrap();
            if state.blocked {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            state.sent.push((to, buf.to_vec()));
            Ok(buf.len())
        }

        fn wait_writable(&self) -> WritableFuture {
            let state = Arc::clone(&self.state);
            let notify = Arc::clone(&self.notify);
            Box::pin(async move {
                loop {
                    let mut notified = std::pin::pin!(notify.notified());
                    notified.as_mut().enable();
                    if !state.lock().unwrap().blocked {
                        return Ok(());
                    }
                    notified.await;
                }
            })
        }
    }

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    static NEXT_TEST_DIR: AtomicUsize = AtomicUsize::new(0);

    fn test_server_with_global(
        global_extra: &str,
        extra_routes: &str,
    ) -> (TempDir, Arc<Server>, Arc<rustls::ClientConfig>) {
        let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("caph-h3-driver-test-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let issued = selfsigned::generate(&["h3.test"], Duration::from_secs(3600), &[]).unwrap();
        std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
        std::fs::write(dir.join("key.pem"), pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(issued.cert_der)).unwrap();
        let client_tls = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();

        let d = dir.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n{global_extra}\n}}\n\
             h3.test {{\n  tls {d}/cert.pem {d}/key.pem\n  respond /hello \"hello\"\n{extra_routes}\n}}\n"
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let server = Server::new(config).unwrap();
        (TempDir(dir), server, client_tls)
    }

    enum ClientAction {
        Stream {
            id: u64,
            offset: u64,
            data: Vec<u8>,
            fin: bool,
        },
        FlowCredit {
            stream: u64,
            stream_max: u64,
            conn_max: u64,
        },
        Reset {
            id: u64,
            error: u64,
            final_size: u64,
        },
        Close {
            application: bool,
            error: u64,
        },
        Ping,
    }

    struct TestClient {
        tls: tls_quic::ClientConnection,
        keys: [Option<Keys>; 2],
        one_rtt: Option<OneRttKeys>,
        level: usize,
        crypto_out: [Vec<u8>; 3],
        crypto_sent: [u64; 3],
        crypto_in: [Reassembly; 3],
        next_pn: [u64; 3],
        received: [RangeSet; 3],
        ack_owed: [bool; 3],
        scid: ConnectionId,
        dcid: ConnectionId,
        stream_offsets: HashMap<u64, u64>,
        actions: VecDeque<ClientAction>,
        streams: HashMap<u64, (Vec<u8>, bool)>,
        resets: Vec<(u64, u64)>,
        stop_sendings: Vec<(u64, u64)>,
        max_streams_bidi: Vec<u64>,
        closed: Option<u64>,
        goaway_before_close: Option<u64>,
        stream0_at_close: Option<(Vec<u8>, bool)>,
    }

    impl TestClient {
        fn with_window(
            config: Arc<rustls::ClientConfig>,
            initial_max_data: u64,
            initial_max_stream_data_bidi_local: u64,
        ) -> TestClient {
            let scid = cid::generate();
            let dcid = ConnectionId::new(&cid::random::<12>()).unwrap();
            let mut params = Vec::new();
            TransportParams {
                initial_source_connection_id: Some(scid),
                initial_max_data,
                initial_max_stream_data_bidi_local,
                initial_max_stream_data_uni: 1 << 16,
                initial_max_streams_uni: 4,
                max_idle_timeout: 30_000,
                ..TransportParams::default()
            }
            .encode(&mut params);
            let name = ServerName::try_from("h3.test").unwrap();
            let tls = tls_quic::ClientConnection::new(config, Version::V1, name, params).unwrap();
            let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .and_then(|s| s.quic_suite())
                .unwrap();
            let mut client = TestClient {
                tls,
                keys: [
                    Some(suite.keys(dcid.as_slice(), rustls::Side::Client, Version::V1)),
                    None,
                ],
                one_rtt: None,
                level: 0,
                crypto_out: Default::default(),
                crypto_sent: [0; 3],
                crypto_in: Default::default(),
                next_pn: [0; 3],
                received: Default::default(),
                ack_owed: [false; 3],
                scid,
                dcid,
                stream_offsets: HashMap::new(),
                actions: VecDeque::new(),
                streams: HashMap::new(),
                resets: Vec::new(),
                stop_sendings: Vec::new(),
                max_streams_bidi: Vec::new(),
                closed: None,
                goaway_before_close: None,
                stream0_at_close: None,
            };
            client.drive_tls();
            client
        }

        fn drive_tls(&mut self) {
            loop {
                let mut out = Vec::new();
                let change = self.tls.write_hs(&mut out);
                self.crypto_out[self.level].extend_from_slice(&out);
                match change {
                    Some(KeyChange::Handshake { keys }) => {
                        self.keys[1] = Some(keys);
                        self.level = 1;
                    }
                    Some(KeyChange::OneRtt { keys, next }) => {
                        self.one_rtt = Some(OneRttKeys::new(keys, next));
                        self.level = 2;
                    }
                    None => break,
                }
            }
        }

        fn send_stream(&mut self, id: u64, data: &[u8], fin: bool) {
            let mut pos = 0;
            if data.is_empty() {
                let offset = *self.stream_offsets.entry(id).or_insert(0);
                self.actions.push_back(ClientAction::Stream {
                    id,
                    offset,
                    data: Vec::new(),
                    fin,
                });
                return;
            }
            while pos < data.len() {
                let end = (pos + 8192).min(data.len());
                let offset = *self.stream_offsets.entry(id).or_insert(0);
                let chunk_fin = fin && end == data.len();
                self.actions.push_back(ClientAction::Stream {
                    id,
                    offset,
                    data: data[pos..end].to_vec(),
                    fin: chunk_fin,
                });
                *self.stream_offsets.get_mut(&id).unwrap() += (end - pos) as u64;
                pos = end;
            }
        }

        fn send_flow_credit(&mut self, stream: u64, stream_max: u64, conn_max: u64) {
            self.actions.push_back(ClientAction::FlowCredit {
                stream,
                stream_max,
                conn_max,
            });
        }

        fn send_reset(&mut self, id: u64, error: u64) {
            let final_size = *self.stream_offsets.get(&id).unwrap_or(&0);
            self.actions.push_back(ClientAction::Reset {
                id,
                error,
                final_size,
            });
        }

        fn send_close(&mut self, application: bool, error: u64) {
            self.actions
                .push_back(ClientAction::Close { application, error });
        }

        fn send_ping(&mut self) {
            self.actions.push_back(ClientAction::Ping);
        }

        fn datagram(&mut self) -> Option<Vec<u8>> {
            let mut buf = Vec::new();
            let mut initial = false;
            for level in 0..3 {
                let has_keys = if level == 2 {
                    self.one_rtt.is_some() && !self.tls.is_handshaking()
                } else {
                    self.keys[level].is_some()
                };
                let has_actions = level == 2 && !self.actions.is_empty();
                if !has_keys
                    || (self.crypto_out[level].is_empty() && !self.ack_owed[level] && !has_actions)
                {
                    continue;
                }
                let start = buf.len();
                let pn = self.next_pn[level];
                self.next_pn[level] += 1;
                let (length_at, pn_at) = if level == 2 {
                    let phase = self.one_rtt.as_ref().unwrap().phase();
                    (
                        None,
                        packet::write_short_header(&mut buf, &self.dcid, false, phase, pn, 2),
                    )
                } else {
                    let kind = if level == 0 {
                        Kind::Initial
                    } else {
                        Kind::Handshake
                    };
                    let (l, p) =
                        packet::write_long_header(&mut buf, kind, &self.dcid, &self.scid, pn, 2);
                    (Some(l), p)
                };
                let header_end = buf.len();
                if !self.received[level].is_empty() {
                    qframe::write_ack(&mut buf, &self.received[level], 0);
                    self.ack_owed[level] = false;
                }
                let room = (MIN_DATAGRAM_SIZE - TAG_LEN).saturating_sub(buf.len() + 8);
                let n = self.crypto_out[level].len().min(room);
                if n > 0 {
                    let data: Vec<u8> = self.crypto_out[level].drain(..n).collect();
                    qframe::write_crypto(&mut buf, self.crypto_sent[level], &data);
                    self.crypto_sent[level] += n as u64;
                    initial |= level == 0;
                }
                if level == 2
                    && let Some(action) = self.actions.pop_front()
                {
                    match action {
                        ClientAction::Stream {
                            id,
                            offset,
                            data,
                            fin,
                        } => qframe::write_stream(&mut buf, id, offset, &data, fin, true),
                        ClientAction::FlowCredit {
                            stream,
                            stream_max,
                            conn_max,
                        } => {
                            qframe::write_max_stream_data(&mut buf, stream, stream_max);
                            qframe::write_max_data(&mut buf, conn_max);
                        }
                        ClientAction::Reset {
                            id,
                            error,
                            final_size,
                        } => qframe::write_reset_stream(&mut buf, id, error, final_size),
                        ClientAction::Close { application, error } => {
                            qframe::write_connection_close(&mut buf, application, error, 0, b"");
                        }
                        ClientAction::Ping => {
                            qframe::write_ping(&mut buf);
                        }
                    }
                }
                if initial && level == 0 {
                    let target = MIN_DATAGRAM_SIZE - TAG_LEN;
                    buf.resize(target.max(buf.len()), 0);
                }
                if buf.len() < pn_at + 4 {
                    buf.resize(pn_at + 4, 0);
                }
                if let Some(at) = length_at {
                    let length = buf.len() - pn_at + TAG_LEN;
                    packet::patch_length(&mut buf, at, length);
                }
                if level == 2 {
                    self.one_rtt
                        .as_mut()
                        .unwrap()
                        .seal(&mut buf, start, pn_at, header_end, pn);
                } else {
                    let keys = self.keys[level].as_ref().unwrap();
                    crypto::seal(
                        &mut buf,
                        start,
                        pn_at,
                        header_end,
                        pn,
                        &*keys.local.packet,
                        &*keys.local.header,
                    );
                }
            }
            (!buf.is_empty()).then_some(buf)
        }

        fn receive(&mut self, mut datagram: Vec<u8>) {
            let mut offset = 0;
            while offset < datagram.len() {
                let packet = &mut datagram[offset..];
                let Some(Parsed::Packet(header)) = packet::parse(packet, cid::LOCAL_CID_LEN) else {
                    return;
                };
                let (kind, scid, pn_offset, end) =
                    (header.kind, header.scid, header.pn_offset, header.end);
                offset += end;
                let packet = &mut packet[..end];
                let level = match kind {
                    Kind::Initial => 0,
                    Kind::Handshake => 1,
                    _ => 2,
                };
                if level < 2 {
                    self.dcid = scid;
                }
                let largest = self.received[level].max();
                let (unmasked, len) = if level == 2 {
                    let keys = self.one_rtt.as_mut().unwrap();
                    let u =
                        crypto::unmask(packet, pn_offset, largest, keys.header_remote()).unwrap();
                    let (len, _) = keys.open(packet, &u).expect("1-RTT packet opens");
                    (u, len)
                } else {
                    let keys = self.keys[level].as_ref().expect("keys for level");
                    let u =
                        crypto::unmask(packet, pn_offset, largest, &*keys.remote.header).unwrap();
                    let len = crypto::open(packet, &u, &*keys.remote.packet).expect("packet opens");
                    (u, len)
                };
                self.received[level].insert(unmasked.pn..unmasked.pn + 1);
                let payload = packet[unmasked.header_end..unmasked.header_end + len].to_vec();
                let mut r = Reader::new(&payload);
                while !r.is_empty() {
                    let frame = qframe::parse(&mut r).expect("server frames parse");
                    if frame.is_ack_eliciting() {
                        self.ack_owed[level] = true;
                    }
                    match frame {
                        Frame::Crypto { offset, data } => {
                            self.crypto_in[level].insert(offset, data);
                            let n = self.crypto_in[level].readable();
                            if n > 0 {
                                self.tls
                                    .read_hs(self.crypto_in[level].peek())
                                    .expect("server TLS valid");
                                self.crypto_in[level].consume(n);
                                self.drive_tls();
                            }
                        }
                        Frame::Stream {
                            id,
                            offset,
                            data,
                            fin,
                        } => {
                            let entry = self.streams.entry(id).or_default();
                            let end = offset as usize + data.len();
                            if entry.0.len() < end {
                                entry.0.resize(end, 0);
                            }
                            entry.0[offset as usize..end].copy_from_slice(data);
                            entry.1 |= fin;
                        }
                        Frame::ResetStream { id, error, .. } => self.resets.push((id, error)),
                        Frame::StopSending { id, error } => self.stop_sendings.push((id, error)),
                        Frame::MaxStreams { bidi: true, max } => self.max_streams_bidi.push(max),
                        Frame::ConnectionClose { error, .. } if self.closed.is_none() => {
                            self.goaway_before_close = parse_control_goaway(&self.streams);
                            self.stream0_at_close = self.streams.get(&0).cloned();
                            self.closed = Some(error);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn parse_control_goaway(streams: &HashMap<u64, (Vec<u8>, bool)>) -> Option<u64> {
        let (bytes, _) = streams.get(&3)?;
        let (ty, used) = frame::read_varint(bytes)?;
        assert_eq!(ty, stream_type::CONTROL);
        let mut reader = FrameReader::default();
        reader.push(&bytes[used..]);
        while let Some(item) = reader
            .next(16 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
            .ok()?
        {
            if let Item::Frame {
                ty: kind::GOAWAY,
                payload,
            } = item
            {
                return frame::single_varint(&payload).ok();
            }
        }
        None
    }

    fn h3_headers(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut section = Vec::new();
        qpack::encode(
            fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut section,
        );
        let mut out = Vec::new();
        frame::write_headers(&mut out, &section);
        out
    }

    fn h3_data(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        h3s::data_header(payload.len(), &mut out);
        out.extend_from_slice(payload);
        out
    }

    fn h3_control_settings() -> Vec<u8> {
        let mut out = vec![stream_type::CONTROL as u8];
        frame::write_settings(&mut out, &[(setting::MAX_FIELD_SECTION_SIZE, 64 * 1024)]);
        out
    }

    fn decode_h3_response_body(bytes: &[u8]) -> Vec<u8> {
        let mut reader = FrameReader::default();
        reader.push(bytes);
        let mut body = Vec::new();
        while let Some(item) = reader
            .next(64 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
            .unwrap()
        {
            if let Item::Data(chunk) = item {
                body.extend_from_slice(&chunk);
            }
        }
        body
    }

    struct Harness {
        _dir: TempDir,
        server: Arc<Server>,
        socket: SharedMockSocket,
        client: Box<TestClient>,
        driver: Box<Driver<SharedMockSocket>>,
        datagrams_tx: mpsc::Sender<Datagram>,
        _routes_rx: UnboundedReceiver<RouteEvent>,
        remote: SocketAddr,
    }

    impl Harness {
        fn new(extra_routes: &str, socket: SharedMockSocket) -> Box<Harness> {
            Harness::with_window(extra_routes, socket, 4 << 20, 4 << 20)
        }

        fn with_window(
            extra_routes: &str,
            socket: SharedMockSocket,
            initial_max_data: u64,
            initial_max_stream_data_bidi_local: u64,
        ) -> Box<Harness> {
            Harness::with_config(
                "",
                extra_routes,
                socket,
                initial_max_data,
                initial_max_stream_data_bidi_local,
            )
        }

        fn with_config(
            global_extra: &str,
            extra_routes: &str,
            socket: SharedMockSocket,
            initial_max_data: u64,
            initial_max_stream_data_bidi_local: u64,
        ) -> Box<Harness> {
            let (dir, server, client_tls) = test_server_with_global(global_extra, extra_routes);
            let mut client = Box::new(TestClient::with_window(
                client_tls,
                initial_max_data,
                initial_max_stream_data_bidi_local,
            ));
            let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
            let config = Arc::new(conn::Config::new(Arc::clone(&server.quic_tls)));
            let local = cid::generate();
            let quic = Connection::new(
                config,
                remote,
                client.dcid,
                client.scid,
                local,
                Instant::now(),
            )
            .unwrap();
            let (datagrams_tx, datagrams_rx) = mpsc::channel(1024);
            let (routes_tx, routes_rx) = mpsc::unbounded_channel();
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let caps = server.admission.caps(&server.current().config.global);
            let admitted = server.admission.admit_unvalidated(caps).unwrap();
            let conn_guard = ConnGuard::new(Arc::clone(&server));
            let timeouts = server.current().config.global.timeouts;
            let write_watch = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
            let shutdown_signal = {
                let mut signal = server.shutdown_signal();
                Box::pin(async move {
                    loop {
                        if *signal.borrow_and_update() {
                            return;
                        }
                        if signal.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                })
            };
            let mut driver = Box::new(Driver {
                server: Arc::clone(&server),
                info: None,
                port: 8443,
                local_port: 8443,
                socket: socket.clone(),
                handle: 1,
                initial_dcid: quic.initial_dcid(),
                remote,
                quic,
                h3: h3::Connection::new(h3::Config::default()),
                datagrams: datagrams_rx,
                routes: routes_tx,
                commands,
                commands_tx,
                requests: HashMap::new(),
                outgoing: HashMap::new(),
                pending_bidi: HashMap::new(),
                resume: Vec::new(),
                paused: Vec::new(),
                control: None,
                timer: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now())),
                timer_armed: false,
                timer_target: None,
                read_header: timeouts.read_header,
                idle: timeouts.idle,
                write_watch,
                write_stall_at: None,
                slow_timer: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now())),
                slow_timer_armed: false,
                slow_timer_target: None,
                transmit: Vec::with_capacity(1500),
                unsent: None,
                writable_wait: None,
                read_buf: Vec::new(),
                shutdown_signal,
                shutting_down: false,
                shutdown_timer: None,
                shutdown_drain_tightened: false,
                requests_cancelled_on_close: false,
                admitted,
                _conn_guard: conn_guard,
                unvalidated: HandshakeGuard::validated(),
                claimed: false,
            });
            while let Some(data) = client.datagram() {
                datagrams_tx.try_send(Datagram { data, remote }).unwrap();
            }
            let (_, waker) = counting_waker();
            let mut cx = Context::from_waker(&waker);
            let _ = driver.poll(&mut cx);
            Box::new(Harness {
                _dir: dir,
                server,
                socket,
                client,
                driver,
                datagrams_tx,
                _routes_rx: routes_rx,
                remote,
            })
        }

        /// Pumps packets between `client` and `driver` until quiescent.
        async fn pump(&mut self) {
            let (_, waker) = counting_waker();
            for _ in 0..400 {
                let mut moved = false;
                for (_, datagram) in self.socket.take_sent() {
                    self.client.receive(datagram);
                    moved = true;
                }
                for _ in 0..32 {
                    let Some(data) = self.client.datagram() else {
                        break;
                    };
                    self.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: self.remote,
                        })
                        .unwrap();
                    moved = true;
                }
                let mut cx = Context::from_waker(&waker);
                let _ = self.driver.poll(&mut cx);
                for (_, datagram) in self.socket.take_sent() {
                    self.client.receive(datagram);
                    moved = true;
                }
                if !moved {
                    tokio::task::yield_now().await;
                    let mut cx = Context::from_waker(&waker);
                    let _ = self.driver.poll(&mut cx);
                    if self.socket.state.lock().unwrap().sent.is_empty()
                        && self.client.actions.is_empty()
                        && !self.client.ack_owed.iter().any(|&a| a)
                    {
                        break;
                    }
                }
            }
        }

        async fn establish_h3(&mut self) {
            self.pump().await;
            assert!(self.driver.quic.is_established());
            self.client.send_stream(2, &h3_control_settings(), false);
            self.pump().await;
            assert!(
                self.client.streams.contains_key(&3),
                "server control stream SETTINGS received"
            );
        }
    }

    fn run_rt<F: Future<Output = ()>>(fut: F) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);
    }

    #[test]
    fn get_with_fin_omits_chunked_te_and_critical_uni_fin_closes() {
        run_rt(async {
            // Capture the exact HTTP/1.1 request head forwarded to upstream.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let raw_head = Arc::new(Mutex::new(String::new()));
            let raw_head_srv = Arc::clone(&raw_head);
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = Vec::new();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                            break;
                        }
                    }
                    *raw_head_srv.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
                    let _ = write_all(
                        &mut stream,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                }
            });

            let mut h = Harness::new(
                &format!("  proxy /check/* {upstream}"),
                SharedMockSocket::new(false),
            );
            h.establish_h3().await;
            let get = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/check/get"),
            ]);
            h.client.send_stream(0, &get, true);
            for _ in 0..20 {
                h.pump().await;
                if h.client.streams.get(&0).is_some_and(|(_, fin)| *fin) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let (resp, fin) = h.client.streams.get(&0).expect("response on stream 0");
            assert!(*fin);
            assert_eq!(decode_h3_response_body(resp), b"ok");
            let head = raw_head.lock().unwrap().to_ascii_lowercase();
            assert!(head.starts_with("get /check/get http/1.1\r\n"), "{head}");
            assert!(
                !head.contains("transfer-encoding"),
                "H3 GET+FIN must not inject Transfer-Encoding: chunked: {head}"
            );

            // Critical uni stream (control stream 2) closing via 0-byte FIN must
            // trigger H3_CLOSED_CRITICAL_STREAM (0x104).
            h.client.send_stream(2, &[], true);
            h.pump().await;
            assert_eq!(
                h.client.closed,
                Some(code::CLOSED_CRITICAL_STREAM),
                "0-byte FIN on control stream must close with H3_CLOSED_CRITICAL_STREAM"
            );
        });

        // Critical uni stream closing via data+FIN in one frame must also trigger 0x104.
        run_rt(async {
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.pump().await;
            assert!(h.driver.quic.is_established());
            h.client.send_stream(2, &h3_control_settings(), true);
            h.pump().await;
            assert_eq!(
                h.client.closed,
                Some(code::CLOSED_CRITICAL_STREAM),
                "data+FIN on control stream must close with H3_CLOSED_CRITICAL_STREAM"
            );
        });
    }

    #[test]
    fn concurrent_drivers_under_send_backpressure_never_lose_wakeups() {
        run_rt(async {
            let shared_socket = SharedMockSocket::new(true);
            let mut a = Harness::new("", shared_socket.clone());
            let mut b = Harness::new("", shared_socket.clone());

            let (wakes_a, waker_a) = counting_waker();
            let (wakes_b, waker_b) = counting_waker();
            let mut cx_a = Context::from_waker(&waker_a);
            let mut cx_b = Context::from_waker(&waker_b);
            assert_eq!(a.driver.poll(&mut cx_a), Poll::Pending);
            assert_eq!(b.driver.poll(&mut cx_b), Poll::Pending);
            assert!(a.driver.unsent.is_some());
            assert!(b.driver.unsent.is_some());
            assert!(shared_socket.take_sent().is_empty());

            // Unblocking the shared socket once must wake BOTH parked drivers.
            wakes_a.0.store(0, Ordering::SeqCst);
            wakes_b.0.store(0, Ordering::SeqCst);
            shared_socket.unblock();
            assert!(wakes_a.0.load(Ordering::SeqCst) > 0, "driver A must wake");
            assert!(wakes_b.0.load(Ordering::SeqCst) > 0, "driver B must wake");

            let _ = a.driver.poll(&mut cx_a);
            let sent_a = shared_socket.take_sent();
            let _ = b.driver.poll(&mut cx_b);
            let sent_b = shared_socket.take_sent();
            assert!(!sent_a.is_empty(), "driver A flushed after wakeup");
            assert!(!sent_b.is_empty(), "driver B flushed after wakeup");

            // Also verify real Arc<UdpSocket>::wait_writable supports concurrent
            // tasks sharing one socket without self-recursion or lost readiness.
            let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let u1 = Arc::clone(&udp);
            let u2 = Arc::clone(&udp);
            let t1 = tokio::spawn(async move { DatagramSend::wait_writable(&u1).await });
            let t2 = tokio::spawn(async move { DatagramSend::wait_writable(&u2).await });
            tokio::time::timeout(Duration::from_secs(2), async {
                t1.await.unwrap().unwrap();
                t2.await.unwrap().unwrap();
            })
            .await
            .expect("both concurrent UdpSocket writable waiters complete");
        });
    }

    #[test]
    fn graceful_shutdown_delivers_goaway_and_drains_inflight_response() {
        // (a) Idle H3 connection receives GOAWAY(0) BEFORE CONNECTION_CLOSE(NO_ERROR).
        run_rt(async {
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.establish_h3().await;
            h.server.begin_shutdown();
            h.pump().await;
            assert_eq!(h.client.closed, Some(code::NO_ERROR));
            assert_eq!(
                h.client.goaway_before_close,
                Some(0),
                "idle H3 connection must receive GOAWAY(0) before CONNECTION_CLOSE"
            );
        });

        // (b) In-flight 512 KiB response finishes intact before CONNECTION_CLOSE.
        run_rt(async {
            let body = vec![0x5a; 512 * 1024];
            let body_srv = body.clone();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let (head_sent_tx, head_sent_rx) = tokio::sync::oneshot::channel();
            let release_tail = Arc::new(Notify::new());
            let release_tail_srv = Arc::clone(&release_tail);
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = Vec::new();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_srv.len()
                    );
                    write_all(&mut stream, head.as_bytes()).await.unwrap();
                    write_all(&mut stream, &body_srv[..64 * 1024])
                        .await
                        .unwrap();
                    let _ = head_sent_tx.send(());
                    release_tail_srv.notified().await;
                    let _ = write_all(&mut stream, &body_srv[64 * 1024..]).await;
                }
            });

            let mut h = Harness::new(
                &format!("  proxy /large/* {upstream}"),
                SharedMockSocket::new(false),
            );
            h.establish_h3().await;
            let req = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/large/body"),
            ]);
            h.client.send_stream(0, &req, true);
            for _ in 0..80 {
                h.pump().await;
                if h.client
                    .streams
                    .get(&0)
                    .is_some_and(|(bytes, _)| !bytes.is_empty())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::timeout(Duration::from_secs(5), head_sent_rx)
                .await
                .expect("upstream sent initial head")
                .unwrap();
            // Trigger graceful shutdown mid-response, then let the tail finish.
            h.server.begin_shutdown();
            h.pump().await;
            assert_eq!(
                h.client.closed, None,
                "must not send CONNECTION_CLOSE while response is still in flight"
            );
            release_tail.notify_one();
            for _ in 0..400 {
                h.pump().await;
                if h.client.closed.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            assert_eq!(h.client.closed, Some(code::NO_ERROR));
            assert_eq!(h.client.goaway_before_close, Some(4));
            let (raw, fin) = h
                .client
                .stream0_at_close
                .as_ref()
                .expect("stream 0 arrived before close");
            assert!(*fin, "response FIN must arrive before CONNECTION_CLOSE");
            assert_eq!(decode_h3_response_body(raw), body);
        });
    }

    #[test]
    fn backpressured_reset_stream_cancels_immediately() {
        run_rt(async {
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.establish_h3().await;
            let mut payload = h3_headers(&[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/hello"),
            ]);
            // Send > INBOUND_LIMIT (256 KiB) without FIN and poll synchronously
            // on the current-thread runtime so the spawned task does not drain
            // inbound bytes before stream 0 hits INBOUND_LIMIT and pauses.
            payload.extend_from_slice(&h3_data(&vec![b'a'; 300 * 1024]));
            h.client.send_stream(0, &payload, false);
            let (_, waker) = counting_waker();
            while !h.client.actions.is_empty() {
                for _ in 0..32 {
                    let Some(data) = h.client.datagram() else {
                        break;
                    };
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                let mut cx = Context::from_waker(&waker);
                let _ = h.driver.poll(&mut cx);
                for (_, datagram) in h.socket.take_sent() {
                    h.client.receive(datagram);
                }
            }
            assert!(
                h.driver.paused.contains(&0),
                "stream 0 must be backpressure-paused before RESET_STREAM (state={:?}, inbound={:?}, paused={:?}, trace={})",
                h.driver.quic.state(),
                h.driver.requests.get(&0).map(|r| r.inbound),
                h.driver.paused,
                h.driver.quic.trace().render(),
            );
            assert!(h.driver.requests.get(&0).unwrap().inbound >= INBOUND_LIMIT);
            let shared = Arc::clone(&h.driver.requests.get(&0).unwrap().shared);
            assert_eq!(shared.is_reset(), None);

            // Cancel via RESET_STREAM without STOP_SENDING while still paused
            // (zero Command::Release ever sent).
            h.client.send_reset(0, code::REQUEST_CANCELLED);
            while let Some(data) = h.client.datagram() {
                h.datagrams_tx
                    .try_send(Datagram {
                        data,
                        remote: h.remote,
                    })
                    .unwrap();
            }
            let mut cx = Context::from_waker(&waker);
            let _ = h.driver.poll(&mut cx);
            assert_eq!(
                shared.is_reset(),
                Some(code::REQUEST_CANCELLED),
                "backpressured RESET_STREAM must cancel handler immediately"
            );
            assert!(
                !h.driver.paused.contains(&0),
                "reset clears paused backpressure entry"
            );
        });
    }

    #[test]
    fn early_reset_stream_before_headers_reclaims_max_streams() {
        run_rt(async {
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.establish_h3().await;
            // Stream 0: 0-byte RESET_STREAM before any STREAM frame.
            h.client.send_reset(0, code::REQUEST_CANCELLED);
            // Stream 4: partial HEADERS, then RESET_STREAM before headers complete.
            let partial = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/hello"),
            ]);
            h.client
                .send_stream(4, &partial[..partial.len() - 1], false);
            h.pump().await;
            h.client.send_reset(4, code::REQUEST_CANCELLED);
            h.pump().await;

            assert!(
                h.client.resets.contains(&(0, code::REQUEST_CANCELLED)),
                "unseen stream 0 send half must be reset: {:?}",
                h.client.resets
            );
            assert!(
                h.client.resets.contains(&(4, code::REQUEST_CANCELLED)),
                "unannounced stream 4 send half must be reset: {:?}",
                h.client.resets
            );
            assert!(
                h.client.max_streams_bidi.contains(&130),
                "both MAX_STREAMS slots must be reclaimed (128 -> 130): {:?}",
                h.client.max_streams_bidi
            );
        });
    }

    #[test]
    fn connection_close_cancels_immediately_and_client_reset_echoes_code() {
        // (a) CONNECTION_CLOSE cancels active handlers immediately while still Draining.
        run_rt(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
            let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let _ = accepted_tx.send(());
                    let mut buf = Vec::new();
                    while read_buf(&mut stream, &mut buf).await.unwrap_or(0) > 0 {}
                    let _ = closed_tx.send(());
                }
            });

            let mut h = Harness::new(
                &format!("  proxy /slow/* {upstream}"),
                SharedMockSocket::new(false),
            );
            h.establish_h3().await;
            let req = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/slow/hang"),
            ]);
            h.client.send_stream(0, &req, true);
            for _ in 0..40 {
                h.pump().await;
                if h.driver.requests.contains_key(&0) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::timeout(Duration::from_secs(2), accepted_rx)
                .await
                .expect("upstream accepted request")
                .unwrap();
            let shared = Arc::clone(&h.driver.requests.get(&0).unwrap().shared);

            h.client.send_close(true, code::NO_ERROR);
            h.pump().await;
            assert!(matches!(h.driver.quic.state(), State::Draining { .. }));
            assert_eq!(
                shared.is_reset(),
                Some(code::REQUEST_CANCELLED),
                "active request must cancel immediately on CONNECTION_CLOSE, not after 3*PTO"
            );
            tokio::time::timeout(Duration::from_secs(2), closed_rx)
                .await
                .expect("upstream closed immediately")
                .unwrap();
        });

        // (b) Client RESET_STREAM(H3_REQUEST_CANCELLED) makes Command::Done echo
        // H3_REQUEST_CANCELLED instead of H3_INTERNAL_ERROR (and no "gave up" trace).
        run_rt(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = Vec::new();
                    while read_buf(&mut stream, &mut buf).await.unwrap_or(0) > 0 {}
                }
            });

            let mut h = Harness::new(
                &format!("  proxy /slow/* {upstream}"),
                SharedMockSocket::new(false),
            );
            h.establish_h3().await;
            let req = h3_headers(&[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/slow/post"),
            ]);
            h.client.send_stream(0, &req, false);
            for _ in 0..20 {
                h.pump().await;
                if h.driver.requests.contains_key(&0) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(h.driver.requests.contains_key(&0));

            h.client.send_reset(0, code::REQUEST_CANCELLED);
            for _ in 0..40 {
                h.pump().await;
                if !h.client.resets.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                h.client.resets,
                vec![(0, code::REQUEST_CANCELLED)],
                "server must echo H3_REQUEST_CANCELLED, never H3_INTERNAL_ERROR"
            );
            let trace = h.driver.quic.trace().render();
            assert!(
                !trace.contains("h3 handler gave up"),
                "client cancel must not log handler-gave-up: {trace}"
            );
        });
    }

    #[test]
    fn timer_waker_survives_early_sleep_wakeup_and_pending_send() {
        run_rt(async {
            // Establish H3, then block the socket and feed 1-RTT packets until
            // QUIC arms its short delayed-ACK timer (MAX_ACK_DELAY = 25ms)
            // behind a Pending socket send.
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.establish_h3().await;
            h.socket.state.lock().unwrap().blocked = true;
            let (wakes, waker) = counting_waker();
            let mut cx = Context::from_waker(&waker);
            let mut before = None;
            for _ in 0..4 {
                h.client.send_stream(0, &[], false);
                while let Some(data) = h.client.datagram() {
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                assert_eq!(h.driver.poll(&mut cx), Poll::Pending);
                if let Some(t) = h.driver.quic.poll_timeout()
                    && t.saturating_duration_since(Instant::now()) < Duration::from_millis(200)
                {
                    before = Some(t);
                    break;
                }
            }
            let before = before.expect("short delayed-ACK timer armed");
            let wait = before.saturating_duration_since(Instant::now()) + Duration::from_millis(20);
            // Wait until Tokio's Sleep genuinely fires.
            tokio::time::sleep(wait).await;
            assert!(wakes.0.load(Ordering::SeqCst) > 0, "initial Sleep fired");

            // Simulate Sleep firing while `now < before` (early wakeup / clock
            // skew): `handle_timeout(early)` leaves `after == before && after > now`.
            // `poll_timer` MUST re-arm and register a waker before Pending.
            wakes.0.store(0, Ordering::SeqCst);
            let early = before.checked_sub(Duration::from_millis(10)).unwrap();
            assert_eq!(h.driver.poll_timer(&mut cx, early), Poll::Pending);
            assert_eq!(h.driver.quic.poll_timeout(), Some(before));
            assert!(h.driver.timer_armed);
            assert_eq!(h.driver.timer_target, Some(before));
            let deferred_deadline = h.driver.timer.deadline();

            // An unrelated repoll while QUIC still reports the same `before`
            // target must NOT overwrite the 50ms deferred retry back to `before`.
            assert_eq!(h.driver.poll_timer(&mut cx, early), Poll::Pending);
            assert_eq!(
                h.driver.timer.deadline(),
                deferred_deadline,
                "unrelated repoll must preserve deferred 50ms retry deadline"
            );

            // Re-armed timer must fire and wake the counting waker (~50ms).
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(
                wakes.0.load(Ordering::SeqCst) > 0,
                "re-armed timer waker must fire after after == before && after > now"
            );

            // Also verify the Pending-send path (`after == before && after <= now`):
            // poll_timer with `now >= before` while socket is still blocked keeps
            // the timer waker registered instead of dropping it.
            wakes.0.store(0, Ordering::SeqCst);
            assert_eq!(h.driver.poll_timer(&mut cx, Instant::now()), Poll::Pending);
            assert!(h.driver.timer_armed);
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(
                wakes.0.load(Ordering::SeqCst) > 0,
                "timer waker must fire again while transmit-cleared timer waits behind Pending send"
            );
        });
    }

    #[test]
    fn draining_clears_unsent_datagram_and_stays_silent_after_unblock() {
        // (a) Peer CONNECTION_CLOSE while a datagram is parked in `self.unsent`:
        // entering Draining must drop `unsent` and send 0 packets when unblocked
        // (RFC 9000 section 10.2.2).
        run_rt(async {
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.establish_h3().await;
            h.socket.state.lock().unwrap().blocked = true;
            // Trigger an outbound response so the driver parks a datagram in `unsent`.
            let get = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/hello"),
            ]);
            h.client.send_stream(0, &get, true);
            let (_, waker) = counting_waker();
            for _ in 0..40 {
                while let Some(data) = h.client.datagram() {
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                let mut cx = Context::from_waker(&waker);
                let _ = h.driver.poll(&mut cx);
                if h.driver.unsent.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                h.driver.unsent.is_some(),
                "datagram parked behind WouldBlock"
            );
            assert!(h.driver.writable_wait.is_some());
            assert!(h.socket.take_sent().is_empty());

            // Peer sends CONNECTION_CLOSE -> driver enters Draining.
            h.client.send_close(true, code::NO_ERROR);
            while let Some(data) = h.client.datagram() {
                h.datagrams_tx
                    .try_send(Datagram {
                        data,
                        remote: h.remote,
                    })
                    .unwrap();
            }
            let mut cx = Context::from_waker(&waker);
            let _ = h.driver.poll(&mut cx);
            assert!(matches!(h.driver.quic.state(), State::Draining { .. }));
            assert!(h.driver.unsent.is_none());
            assert!(h.driver.writable_wait.is_none());

            // Unblocking UDP and repolling must transmit zero packets.
            h.socket.unblock();
            let _ = h.driver.poll(&mut cx);
            assert!(
                h.socket.take_sent().is_empty(),
                "Draining connection must transmit 0 packets after unblock"
            );
        });

        // (b) Local close transition while a pre-close application packet is parked
        // in `self.unsent`: stale packet is dropped so CONNECTION_CLOSE goes out
        // when unblocked (RFC 9000 section 10.2.1).
        run_rt(async {
            let mut h = Harness::new("", SharedMockSocket::new(false));
            h.establish_h3().await;
            h.socket.state.lock().unwrap().blocked = true;
            let get = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/hello"),
            ]);
            h.client.send_stream(0, &get, true);
            let (_, waker) = counting_waker();
            for _ in 0..40 {
                while let Some(data) = h.client.datagram() {
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                let mut cx = Context::from_waker(&waker);
                let _ = h.driver.poll(&mut cx);
                if h.driver.unsent.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(h.driver.unsent.is_some(), "stale app packet parked");

            // Close critical control stream so the server locally enters Closing.
            h.client.send_stream(2, &[], true);
            while let Some(data) = h.client.datagram() {
                h.datagrams_tx
                    .try_send(Datagram {
                        data,
                        remote: h.remote,
                    })
                    .unwrap();
            }
            let mut cx = Context::from_waker(&waker);
            let _ = h.driver.poll(&mut cx);
            assert!(matches!(h.driver.quic.state(), State::Closing { .. }));

            // Unblock UDP: the transmitted packet must carry CONNECTION_CLOSE
            // (0x104) rather than the discarded pre-close application packet.
            h.socket.unblock();
            let _ = h.driver.poll(&mut cx);
            let sent = h.socket.take_sent();
            assert_eq!(sent.len(), 1, "only CONNECTION_CLOSE should be sent");
            h.client.receive(sent[0].1.clone());
            assert_eq!(h.client.closed, Some(code::CLOSED_CRITICAL_STREAM));
            assert!(
                !h.client.streams.contains_key(&0),
                "stale pre-close application packet must not have been transmitted"
            );
        });
    }

    #[test]
    fn tight_flow_control_partial_writes_deliver_over_1_mib_with_trailers() {
        run_rt(async {
            // > 1 MiB deterministic non-repeating payload streamed across small
            // and large HTTP/1.1 chunks (covering 1-, 2-, and 4-byte H3 DATA
            // varint headers) plus trailing headers, under a tight QUIC window.
            const TOTAL: usize = 1_100_000;
            let expected: Vec<u8> = (0..TOTAL)
                .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
                .collect();
            let upstream_body = expected.clone();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    if read_buf(&mut stream, &mut req).await.unwrap() == 0 {
                        return;
                    }
                }
                let head = b"HTTP/1.1 200 OK\r\n\
                    Content-Type: application/octet-stream\r\n\
                    X-Mixed-Header: Val\r\n\
                    Connection: keep-alive\r\n\
                    Transfer-Encoding: chunked\r\n\
                    Trailer: Grpc-Status, X-Checksum\r\n\r\n";
                write_all(&mut stream, head).await.unwrap();
                let chunk_sizes = [48usize, 64, 4_000, 16_384, 65_536, 131_072];
                let mut pos = 0;
                let mut step = 0;
                while pos < upstream_body.len() {
                    let size = chunk_sizes[step % chunk_sizes.len()].min(upstream_body.len() - pos);
                    step += 1;
                    let prefix = format!("{size:x}\r\n");
                    write_all(&mut stream, prefix.as_bytes()).await.unwrap();
                    write_all(&mut stream, &upstream_body[pos..pos + size])
                        .await
                        .unwrap();
                    write_all(&mut stream, b"\r\n").await.unwrap();
                    pos += size;
                }
                write_all(
                    &mut stream,
                    b"0\r\nGrpc-Status: 0\r\nX-Checksum: sha256=ok\r\n\r\n",
                )
                .await
                .unwrap();
            });

            // Tight initial flow-control limits (4 KiB stream, 8 KiB conn) so
            // SEND_BUFFER fills and `flush_outgoing` repeatedly takes partial
            // `chunk.advance(n)` writes instead of draining whole chunks.
            let mut stream_max: u64 = 4 * 1024;
            let mut conn_max: u64 = 8 * 1024;
            let mut h = Harness::with_window(
                &format!("  proxy /bulk {upstream}"),
                SharedMockSocket::new(false),
                conn_max,
                stream_max,
            );
            h.establish_h3().await;
            let req = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/bulk"),
            ]);
            h.client.send_stream(0, &req, true);

            let (_, waker) = counting_waker();
            let mut partial_observations = 0usize;
            let mut completed = false;
            for _ in 0..8000 {
                // Yield each step so the spawned upstream and `run_stream` tasks
                // keep feeding `SEND_BUFFER` while QUIC is flow-control limited.
                tokio::task::yield_now().await;
                for _ in 0..32 {
                    let Some(data) = h.client.datagram() else {
                        break;
                    };
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                let mut cx = Context::from_waker(&waker);
                let _ = h.driver.poll(&mut cx);
                if let Some(out) = h.driver.outgoing.get(&0)
                    && let Some((front, drained)) = out.chunks.front()
                    && *drained > 0
                    && front.len() <= *drained
                {
                    partial_observations += 1;
                }
                let sent = h.socket.take_sent();
                let had_sent = !sent.is_empty();
                for (_, datagram) in sent {
                    h.client.receive(datagram);
                }

                let (seen, fin) = h
                    .client
                    .streams
                    .get(&0)
                    .map_or((0usize, false), |(b, f)| (b.len(), *f));
                if fin {
                    completed = true;
                    break;
                }
                // Advance flow control in small unaligned 3,073-byte increments
                // so multi-kilobyte chunks split across many partial writes.
                let seen_u64 = seen as u64;
                if seen_u64 + 1024 >= stream_max {
                    stream_max = seen_u64 + 3_073;
                    conn_max = conn_max.max(stream_max + 4 * 1024);
                    h.client.send_flow_credit(0, stream_max, conn_max);
                }
                if !had_sent && h.client.actions.is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            if !completed {
                server_task.abort();
                let _ = server_task.await;
                panic!("1.1 MiB H3 response must finish cleanly");
            }
            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .expect("upstream server task must finish promptly")
                .unwrap();
            assert!(
                partial_observations >= 10,
                "tight flow-control window must exercise partial cursor writes (saw {partial_observations})"
            );

            let (wire, fin) = h.client.streams.get(&0).expect("stream 0 received");
            assert!(*fin);
            let mut reader = FrameReader::default();
            reader.push(wire);
            let mut head_fields = None;
            let mut trailer_fields = None;
            let mut body = Vec::with_capacity(TOTAL);
            while let Some(item) = reader
                .next(64 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
                .unwrap()
            {
                match item {
                    Item::Frame {
                        ty: kind::HEADERS,
                        payload,
                    } => {
                        let mut list = caph_http::hpack::FieldList::default();
                        qpack::decode(&payload, 64 * 1024, &mut list).unwrap();
                        let pairs: Vec<(Vec<u8>, Vec<u8>)> =
                            list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                        if head_fields.is_none() {
                            head_fields = Some(pairs);
                        } else {
                            trailer_fields = Some(pairs);
                        }
                    }
                    Item::Data(chunk) => body.extend_from_slice(&chunk),
                    _ => {}
                }
            }
            assert!(reader.at_boundary(), "all H3 frames cleanly terminated");

            let head_fields = head_fields.expect("response HEADERS decoded");
            assert!(head_fields.contains(&(b":status".to_vec(), b"200".to_vec())));
            assert!(head_fields.contains(&(
                b"content-type".to_vec(),
                b"application/octet-stream".to_vec(),
            )));
            assert!(head_fields.contains(&(b"x-mixed-header".to_vec(), b"Val".to_vec())));
            assert!(
                !head_fields
                    .iter()
                    .any(|(n, _)| n == b"connection" || n == b"transfer-encoding"),
                "connection-specific headers must be stripped: {head_fields:?}"
            );

            assert_eq!(body.len(), TOTAL);
            assert_eq!(
                body, expected,
                "1.1 MiB payload must arrive byte-for-byte intact"
            );

            let trailer_fields = trailer_fields.expect("trailing HEADERS decoded");
            assert_eq!(
                trailer_fields,
                [
                    (b"grpc-status".to_vec(), b"0".to_vec()),
                    (b"x-checksum".to_vec(), b"sha256=ok".to_vec()),
                ]
            );
            assert!(
                h.driver.outgoing.is_empty(),
                "outgoing queue must drain completely"
            );
        });
    }

    #[test]
    fn extended_connect_idle_timeout_finishes_cleanly_with_h3_no_error() {
        run_rt(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let up_task = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    if read_buf(&mut sock, &mut head).await.unwrap() == 0 {
                        return;
                    }
                }
                let text = String::from_utf8_lossy(&head);
                let key = text
                    .lines()
                    .find_map(|l| {
                        let (n, v) = l.split_once(':')?;
                        n.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_owned())
                    })
                    .expect("upstream received synthetic Sec-WebSocket-Key");
                let accept = crate::websocket::accept_for(key.as_bytes());
                let reply = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                write_all(&mut sock, reply.as_bytes()).await.unwrap();
                let mut payload = Vec::new();
                while payload.len() < 4 {
                    if read_buf(&mut sock, &mut payload).await.unwrap() == 0 {
                        return;
                    }
                }
                write_all(&mut sock, &payload).await.unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
            });

            let route =
                format!("  proxy /ws {upstream} {{\n    timeout {{\n      idle 80ms\n    }}\n  }}");
            let mut h =
                Harness::with_window(&route, SharedMockSocket::new(false), 256 * 1024, 64 * 1024);
            h.establish_h3().await;

            let mut req = h3_headers(&[
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/ws"),
                ("sec-websocket-version", "13"),
            ]);
            h3s::data_header(4, &mut req);
            req.extend_from_slice(b"ping");
            // Keep stream open (fin = false) so idle timeout must fire.
            h.client.send_stream(0, &req, false);

            let (_, waker) = counting_waker();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                tokio::task::yield_now().await;
                while let Some(data) = h.client.datagram() {
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                let mut cx = Context::from_waker(&waker);
                let _ = h.driver.poll(&mut cx);
                for (_, datagram) in h.socket.take_sent() {
                    h.client.receive(datagram);
                }
                let fin = h.client.streams.get(&0).is_some_and(|(_, f)| *f);
                let stopped = h.client.stop_sendings.iter().any(|(id, _)| *id == 0);
                if fin && stopped {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "H3 extended CONNECT idle timeout must finish stream with FIN + H3_NO_ERROR (resets={:?}, stops={:?})",
                    h.client.resets,
                    h.client.stop_sendings
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            up_task.abort();

            assert!(
                h.client.resets.is_empty(),
                "idle timeout must not reset stream with H3_INTERNAL_ERROR: {:?}",
                h.client.resets
            );
            assert!(
                h.client.stop_sendings.contains(&(0, code::NO_ERROR)),
                "expected STOP_SENDING(H3_NO_ERROR), got {:?}",
                h.client.stop_sendings
            );
            let (wire, fin) = h.client.streams.get(&0).expect("stream 0 received");
            assert!(*fin);
            let mut reader = FrameReader::default();
            reader.push(wire);
            let mut status = None;
            let mut body = Vec::new();
            while let Some(item) = reader
                .next(64 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
                .unwrap()
            {
                match item {
                    Item::Frame {
                        ty: kind::HEADERS,
                        payload,
                    } => {
                        let mut list = caph_http::hpack::FieldList::default();
                        qpack::decode(&payload, 64 * 1024, &mut list).unwrap();
                        status = list
                            .iter()
                            .find(|(n, _)| *n == b":status")
                            .map(|(_, v)| v.to_vec());
                    }
                    Item::Data(chunk) => body.extend_from_slice(&chunk),
                    _ => {}
                }
            }
            assert_eq!(status.as_deref(), Some(&b"200"[..]));
            assert_eq!(body, b"ping");
        });
    }

    #[test]
    fn incomplete_headers_expire_at_read_header_with_request_incomplete() {
        run_rt(async {
            let mut h = Harness::with_config(
                "  timeouts {\n    readHeader 120ms\n    idle 10s\n  }",
                "",
                SharedMockSocket::new(false),
                256 * 1024,
                64 * 1024,
            );
            h.establish_h3().await;
            // Send only the opening 3 bytes of a 60-byte HEADERS frame (1-byte
            // QUIC varint length 60 < 64) on stream 0 and stall without finishing.
            h.client
                .send_stream(0, &[kind::HEADERS as u8, 60, 0x00], false);
            h.pump().await;
            assert!(
                h.client.resets.is_empty(),
                "incomplete HEADERS must not reset before readHeader"
            );

            tokio::time::sleep(Duration::from_millis(160)).await;
            h.pump().await;

            assert!(
                h.client.resets.contains(&(0, code::REQUEST_INCOMPLETE)),
                "expected RESET_STREAM(H3_REQUEST_INCOMPLETE), got resets={:?}",
                h.client.resets
            );
            assert!(
                h.client
                    .stop_sendings
                    .contains(&(0, code::REQUEST_INCOMPLETE)),
                "expected STOP_SENDING(H3_REQUEST_INCOMPLETE), got stops={:?}",
                h.client.stop_sendings
            );
        });
    }

    #[test]
    fn zero_window_slow_reader_with_pings_closes_with_excessive_load() {
        run_rt(async {
            // Peer advertises 0-byte bidi stream window (`initial_max_stream_data = 0`)
            // and keeps sending QUIC PINGs so QUIC's idle timer keeps resetting;
            // `RateWatch` must still abort with H3_EXCESSIVE_LOAD near `grace` (~200ms).
            let mut h = Harness::with_config(
                "  timeouts {\n    idle 10s\n    bodyIdle 400ms\n    minBodyRate 4KiB/s\n  }",
                "",
                SharedMockSocket::new(false),
                256 * 1024,
                0,
            );
            h.establish_h3().await;
            let req = h3_headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/hello"),
            ]);
            h.client.send_stream(0, &req, true);
            h.pump().await;

            let started = Instant::now();
            let (_, waker) = counting_waker();
            while h.client.closed.is_none() && started.elapsed() < Duration::from_secs(2) {
                h.client.send_ping();
                while let Some(data) = h.client.datagram() {
                    h.datagrams_tx
                        .try_send(Datagram {
                            data,
                            remote: h.remote,
                        })
                        .unwrap();
                }
                let mut cx = Context::from_waker(&waker);
                let _ = h.driver.poll(&mut cx);
                for (_, datagram) in h.socket.take_sent() {
                    h.client.receive(datagram);
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert_eq!(
                h.client.closed,
                Some(code::EXCESSIVE_LOAD),
                "expected CONNECTION_CLOSE(H3_EXCESSIVE_LOAD) on stalled zero-window reader"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "expected slow-read abort near grace (200ms), took {:?}",
                started.elapsed()
            );
        });
    }

    #[test]
    fn flush_outgoing_shared_chunk_handles_exact_room_boundaries_fin_and_single_drain() {
        use crate::mux::PackedFields;

        run_rt(async {
            // 20,000-byte payload gives a 5-byte H3 DATA frame prefix
            // (1-byte type 0x00 + 4-byte QUIC varint length >= 16,384), so
            // room = 0, 1, prefix - 1 (4), prefix (5), prefix + 1 (6), and
            // partial body (prefix + 100) are all distinct boundary points.
            let payload: Arc<[u8]> = Arc::from(
                (0..20_000usize)
                    .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xff) as u8)
                    .collect::<Vec<_>>(),
            );
            let mut expected_wire = Vec::new();
            h3s::data_header(payload.len(), &mut expected_wire);
            let prefix_len = expected_wire.len();
            assert_eq!(prefix_len, 5);
            expected_wire.extend_from_slice(&payload);

            let rooms: [usize; 6] = [
                0,
                1,
                prefix_len - 1,
                prefix_len,
                prefix_len + 1,
                prefix_len + 100,
            ];

            for &initial_room in &rooms {
                let mut h =
                    Harness::with_window("", SharedMockSocket::new(false), 16 << 20, 16 << 20);
                h.establish_h3().await;

                // Open client bidi stream 0 without sending HEADERS so we
                // drive `Driver::flush_outgoing` deterministically.
                let stream_id = 0u64;
                h.client.send_stream(stream_id, &[], false);
                h.pump().await;
                assert_eq!(
                    h.driver.quic.streams().send_room(stream_id, SEND_BUFFER),
                    Some(SEND_BUFFER)
                );

                // Pre-fill QUIC's stream send buffer so `send_room` equals `initial_room`.
                let filler_len = SEND_BUFFER - initial_room;
                if filler_len > 0 {
                    let filler = vec![0x5a; filler_len];
                    assert!(h.driver.quic.streams().write(stream_id, &filler));
                }
                assert_eq!(
                    h.driver.quic.streams().send_room(stream_id, SEND_BUFFER),
                    Some(initial_room)
                );

                let shared = Arc::new(Shared::default());
                shared.queued.store(payload.len(), Ordering::SeqCst);
                h.driver.requests.insert(
                    stream_id,
                    Request {
                        shared: Arc::clone(&shared),
                        inbound: 0,
                        finished: false,
                    },
                );
                // Register a drain waiter before flushing so we can verify it
                // wakes ONLY when the entire shared chunk finishes.
                let drained_flag = Arc::new(AtomicUsize::new(0));
                let waiter_shared = Arc::clone(&shared);
                let waiter_flag = Arc::clone(&drained_flag);
                let drain_waiter = tokio::spawn(async move {
                    waiter_shared.drained.notified().await;
                    waiter_flag.fetch_add(1, Ordering::SeqCst);
                });
                tokio::task::yield_now().await;

                h.driver.apply(Command::Data {
                    stream: stream_id,
                    data: PayloadChunk::from_shared(Arc::clone(&payload)),
                });
                h.driver.apply(Command::End {
                    stream: stream_id,
                    trailers: PackedFields::new(),
                });

                // Drive exactly one `flush_outgoing` at the exact boundary room.
                h.driver.flush_outgoing();

                let out = h
                    .driver
                    .outgoing
                    .get(&stream_id)
                    .expect("chunk still pending after partial room");
                assert!(out.fin, "room={initial_room}: FIN must wait for body");
                assert_eq!(out.chunks.len(), 1);
                assert_eq!(
                    out.chunks[0].0.len(),
                    prefix_len + payload.len() - initial_room,
                    "room={initial_room}: exact bytes advanced"
                );
                if initial_room == prefix_len {
                    assert_eq!(
                        out.chunks[0].0.as_slice(),
                        payload.as_ref(),
                        "room==prefix must stop exactly at body start"
                    );
                } else if initial_room == prefix_len + 1 {
                    assert_eq!(
                        out.chunks[0].0.as_slice(),
                        &payload[1..],
                        "room==prefix+1 must cross from inline prefix into shared body"
                    );
                }
                assert_eq!(
                    shared.queued.load(Ordering::SeqCst),
                    payload.len(),
                    "room={initial_room}: queued budget must not decrement before chunk completes"
                );
                tokio::task::yield_now().await;
                assert_eq!(
                    drained_flag.load(Ordering::SeqCst),
                    0,
                    "room={initial_room}: drained must not fire on partial write"
                );

                // Pump QUIC until the client receives the entire stream + FIN.
                let (_, waker) = counting_waker();
                let mut got_fin = false;
                for _ in 0..4000 {
                    while let Some(data) = h.client.datagram() {
                        h.datagrams_tx
                            .try_send(Datagram {
                                data,
                                remote: h.remote,
                            })
                            .unwrap();
                    }
                    let mut cx = Context::from_waker(&waker);
                    let _ = h.driver.poll(&mut cx);
                    for (_, datagram) in h.socket.take_sent() {
                        h.client.receive(datagram);
                    }
                    if h.client
                        .streams
                        .get(&stream_id)
                        .is_some_and(|(_, fin)| *fin)
                    {
                        got_fin = true;
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                assert!(got_fin, "room={initial_room}: client must receive FIN");
                tokio::time::timeout(Duration::from_secs(1), drain_waiter)
                    .await
                    .expect("drain notification fired")
                    .unwrap();
                assert_eq!(
                    drained_flag.load(Ordering::SeqCst),
                    1,
                    "room={initial_room}: drained must fire exactly once"
                );
                assert_eq!(
                    shared.queued.load(Ordering::SeqCst),
                    0,
                    "room={initial_room}: single exact drained credit"
                );
                assert!(
                    h.driver.outgoing.is_empty(),
                    "room={initial_room}: outgoing queue drained"
                );

                let (wire, fin) = h.client.streams.get(&stream_id).unwrap();
                assert!(*fin);
                assert_eq!(wire.len(), filler_len + expected_wire.len());
                assert_eq!(
                    &wire[filler_len..],
                    expected_wire.as_slice(),
                    "room={initial_room}: exact framed H3 DATA bytes"
                );
            }
        });
    }
}
