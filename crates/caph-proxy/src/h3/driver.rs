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
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Instant,
};

use caph_http::h3::{self, Action, Event, code, server as h3s};
use caph_quic::{conn::Connection, streams::Read};
use tokio::{
    net::UdpSocket,
    sync::mpsc::{self, Receiver, UnboundedReceiver, UnboundedSender},
    time::Sleep,
};

use super::{Datagram, RouteEvent};
use crate::{
    admission::Admitted,
    downstream::{ConnInfo, Protocol},
    h2::run_stream,
    mux::{Command, MuxStream, Shared},
    runtime::Shared as Server,
};

/// Request body bytes a task may hold unreleased before reading pauses.
const INBOUND_LIMIT: usize = 256 * 1024;
/// Unacknowledged bytes one QUIC stream may buffer.
const SEND_BUFFER: usize = 256 * 1024;
/// Stream bytes read per call.
const READ_CHUNK: usize = 64 * 1024;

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
    chunks: VecDeque<(Vec<u8>, usize)>,
    fin: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    server: Arc<Server>,
    socket: Arc<UdpSocket>,
    handle: u64,
    quic: Connection,
    first: Datagram,
    datagrams: Receiver<Datagram>,
    routes: UnboundedSender<RouteEvent>,
    port: u16,
    admitted: Admitted,
) {
    server.connections.fetch_add(1, Ordering::Relaxed);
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
    let mut driver = Driver {
        server: Arc::clone(&server),
        info: None,
        port,
        socket,
        handle,
        original_dcid: quic.original_dcid(),
        remote: quic.remote(),
        quic,
        h3: h3::Connection::new(h3::Config::default()),
        datagrams,
        routes,
        commands,
        commands_tx,
        requests: HashMap::new(),
        outgoing: HashMap::new(),
        resume: Vec::new(),
        paused: Vec::new(),
        control: None,
        timer: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now())),
        transmit: Vec::with_capacity(1500),
        unsent: None,
        // Allocated lazily once the handshake completes so unvalidated Initial
        // floods do not allocate 64 KiB per datagram.
        read_buf: Vec::new(),
        shutdown_signal,
        shutting_down: false,
        admitted,
        claimed: false,
    };
    let mut first = first;
    driver
        .quic
        .handle_datagram(first.remote, &mut first.data, Instant::now());
    std::future::poll_fn(|cx| driver.poll(cx)).await;
    // `Drop` resets any active requests, logs the ending, removes endpoint
    // routes, and decrements `server.connections` (even on panic/cancel).
}

impl Drop for Driver {
    fn drop(&mut self) {
        for request in self.requests.values() {
            request.shared.reset(code::REQUEST_CANCELLED);
        }
        report(&self.quic);
        let _ = self.routes.send(RouteEvent::Closed {
            handle: self.handle,
            original_dcid: self.original_dcid,
            remote: self.remote,
            cids: self.quic.local_cids().collect(),
        });
        self.server.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Driver {
    server: Arc<Server>,
    /// Built once the handshake names the server (SNI).
    info: Option<Arc<ConnInfo>>,
    port: u16,
    socket: Arc<UdpSocket>,
    handle: u64,
    original_dcid: caph_quic::packet::ConnectionId,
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
    /// Streams whose reading resumes after a release.
    resume: Vec<u64>,
    /// Streams whose reading is paused for backpressure.
    paused: Vec<u64>,
    control: Option<u64>,
    timer: Pin<Box<Sleep>>,
    transmit: Vec<u8>,
    /// A datagram in `transmit` the socket was not ready for.
    unsent: Option<SocketAddr>,
    read_buf: Vec<u8>,
    shutdown_signal: Pin<Box<dyn Future<Output = ()> + Send>>,
    shutting_down: bool,
    /// This connection's admission; released when the driver ends.
    admitted: Admitted,
    /// Whether the client's share was checked (once, after the handshake).
    claimed: bool,
}

impl Driver {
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

            if self.quic.is_established() && !self.claimed {
                self.claimed = true;
                self.claim_share(now);
            }
            if self.quic.is_established() && self.control.is_none() {
                self.open_control();
            }
            if let Err(error) = self.read_streams() {
                self.quic
                    .trace_mut()
                    .record("h3 connection error code={a:x}", error.code, 0);
                self.quic.close(error.code, error.reason.as_bytes(), now);
            }
            progress |= self.act();
            self.flush_outgoing();
            for id in self.quic.streams().take_closed() {
                self.h3.forget(id);
            }
            for event in self.quic.take_cid_events() {
                let event = match event {
                    caph_quic::conn::CidEvent::Issued(id) => RouteEvent::Add(id, self.handle),
                    caph_quic::conn::CidEvent::Retired(id) => RouteEvent::Remove(id),
                };
                let _ = self.routes.send(event);
            }
            if !self.shutting_down && self.shutdown_signal.as_mut().poll(cx).is_ready() {
                self.shutting_down = true;
                if self.h3.shutdown().is_none() {
                    self.quic.close(code::NO_ERROR, b"", now);
                }
                progress = true;
            }
            if self.shutting_down
                && self.requests.is_empty()
                && self.outgoing.is_empty()
                && !self.quic.is_closing()
            {
                self.quic.close(code::NO_ERROR, b"", now);
            }

            match self.send_datagrams(cx) {
                Poll::Ready(sent) => progress |= sent,
                Poll::Pending => {}
            }
            if self.quic.is_closed() {
                return Poll::Ready(());
            }
            if let Some(at) = self.quic.poll_timeout() {
                let at = tokio::time::Instant::from_std(at);
                if self.timer.deadline() != at {
                    self.timer.as_mut().reset(at);
                }
                if self.timer.as_mut().poll(cx).is_ready() {
                    let before = self.quic.poll_timeout();
                    self.quic.handle_timeout(Instant::now());
                    // Flush anything the timeout made ready (delayed ACKs, PTO probes).
                    if let Poll::Ready(sent) = self.send_datagrams(cx) {
                        progress |= sent;
                    }
                    if self.quic.is_closed() {
                        return Poll::Ready(());
                    }
                    let after = self.quic.poll_timeout();
                    if after != before {
                        progress = true;
                    } else if after.is_some_and(|t| t <= Instant::now()) {
                        // A transmit-cleared timer (such as ack_deadline) is
                        // still due behind a Pending socket send: re-arm
                        // slightly ahead so the timer waker is never dropped
                        // and `idle_deadline` still fires.
                        let next =
                            tokio::time::Instant::now() + std::time::Duration::from_millis(50);
                        self.timer.as_mut().reset(next);
                        let _ = self.timer.as_mut().poll(cx);
                    }
                }
            }
            if !progress {
                return Poll::Pending;
            }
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
        let info = Arc::new(ConnInfo::new(self.quic.remote(), self.port, true, sni));
        self.info = Some(Arc::clone(&info));
        info
    }

    /// Reads every readable stream into HTTP/3, pausing request bodies
    /// whose task is behind.
    fn read_streams(&mut self) -> Result<(), h3::H3Error> {
        // A client that no longer wants a response cancels its handler
        // (and spends from the cancel budget).
        for (id, code) in self.quic.streams().take_peer_stopped() {
            self.h3.on_stop_sending(id, code, Instant::now())?;
        }
        self.dispatch();
        let streams = self.quic.streams();
        while streams.accept_bidi().is_some() {}
        while streams.accept_uni().is_some() {}
        let mut ready: Vec<u64> = streams.take_readable().collect();
        ready.append(&mut self.resume);
        if !ready.is_empty() && self.read_buf.is_empty() {
            self.read_buf.resize(READ_CHUNK, 0);
        }
        for id in ready {
            loop {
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
                let read = self.quic.streams().read(id, &mut self.read_buf);
                match read {
                    Some(Read::Data(n)) => {
                        let data = self.read_buf[..n].to_vec();
                        self.h3.recv(id, &data, false)?;
                    }
                    Some(Read::Finished) => {
                        self.h3.recv(id, &[], true)?;
                        break;
                    }
                    Some(Read::Reset(error)) => {
                        self.h3.on_reset(id, error, Instant::now())?;
                        break;
                    }
                    Some(Read::Blocked) | None => break,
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
                    out.chunks.push_back((data, 0));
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
                    if let Some(request) = self.requests.get(&stream) {
                        request.shared.reset(code);
                    }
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
                let mut data = Vec::new();
                h3s::encode_response(
                    status,
                    fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
                    &mut data,
                );
                self.queue(stream, data, 0, end);
            }
            Command::Interim {
                stream,
                status,
                fields,
            } => {
                let mut data = Vec::new();
                h3s::encode_response(
                    status,
                    fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
                    &mut data,
                );
                self.queue(stream, data, 0, false);
            }
            Command::Data { stream, data } => {
                let len = data.len();
                let mut framed = Vec::with_capacity(len + 9);
                h3s::data_header(len, &mut framed);
                framed.extend_from_slice(&data);
                self.queue(stream, framed, len, false);
            }
            Command::End { stream, trailers } => {
                let mut data = Vec::new();
                if !trailers.is_empty() {
                    h3s::encode_trailers(
                        trailers.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
                        &mut data,
                    );
                }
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
                    } else {
                        // The handler gave up mid-response.
                        self.quic
                            .trace_mut()
                            .record("h3 handler gave up on stream={a}", stream, 0);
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

    /// Queues bytes for a request stream; `drained` response-data bytes
    /// return to the task's queue budget once they are in QUIC.
    fn queue(&mut self, stream: u64, data: Vec<u8>, drained: usize, fin: bool) {
        let Some(request) = self.requests.get_mut(&stream) else {
            return;
        };
        if request.finished || request.shared.is_reset().is_some() {
            request.shared.queued.fetch_sub(drained, Ordering::AcqRel);
            return;
        }
        request.finished |= fin;
        let out = self.outgoing.entry(stream).or_default();
        out.chunks.push_back((data, drained));
        out.fin |= fin;
    }

    /// Moves queued bytes into QUIC stream buffers while they have room.
    fn flush_outgoing(&mut self) {
        let mut done = Vec::new();
        for (&id, out) in &mut self.outgoing {
            let streams = self.quic.streams();
            loop {
                let Some(room) = streams.send_room(id, SEND_BUFFER) else {
                    // The client stopped the stream (STOP_SENDING) and QUIC
                    // reset it: the handler must stop too.
                    if let Some(request) = self.requests.get(&id) {
                        request.shared.reset(code::REQUEST_CANCELLED);
                    }
                    done.push(id);
                    break;
                };
                let Some((chunk, drained)) = out.chunks.front_mut() else {
                    if out.fin {
                        streams.finish(id);
                    }
                    done.push(id);
                    break;
                };
                if room == 0 {
                    break;
                }
                let n = room.min(chunk.len());
                streams.write(id, &chunk[..n]);
                if n < chunk.len() {
                    chunk.drain(..n);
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
            }
        }
        for id in done {
            self.outgoing.remove(&id);
        }
    }

    /// Sends datagrams until QUIC has none or the socket is full. Ready(true)
    /// if any went out.
    fn send_datagrams(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        let mut sent = false;
        loop {
            if let Some(to) = self.unsent {
                match self.socket.poll_send_to(cx, &self.transmit, to) {
                    // A failed send is a lost datagram; QUIC recovers.
                    Poll::Ready(_) => {
                        self.unsent = None;
                        sent = true;
                    }
                    Poll::Pending => return Poll::Pending,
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
