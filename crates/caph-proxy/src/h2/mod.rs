//! HTTP/2 connections: the async driver around `caph_http::h2::Connection`.
//!
//! One task owns the socket and the protocol state and runs a hand-written
//! poll loop (no `select!`, per AGENTS.md): apply commands from stream
//! tasks, flush queued response data, dispatch protocol events, write
//! output, then read input, until nothing makes progress. Each request runs
//! as its own task over a [`MuxStream`], which implements `Downstream`, so
//! routing and every handler are the ones HTTP/1.1 uses.
//!
//! Reading pauses while our output backs up (`wants_read`), so a peer that
//! does not read cannot make us queue replies without bound. An idle
//! connection (no streams for `timeouts.idle`) is closed with GOAWAY; on
//! process shutdown the connection sends the two-step graceful GOAWAY and
//! finishes the streams it accepted.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_http::{
    h2::{Config, Connection, ErrorCode, Event},
    io::{poll_read_buf, shutdown},
};
use tokio::{
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    time::Sleep,
};

use crate::{
    conn::Stream,
    downstream::{ConnInfo, Protocol},
    mux::{Command, MuxStream, Shared},
    runtime::Shared as Server,
    server::{log_access, serve_request},
};

/// Our stream IDs are HTTP/2's 31-bit ones, widened for the shared type.
fn id(stream: u64) -> u32 {
    stream as u32
}

fn code(error: ErrorCode) -> u64 {
    u64::from(error.to_u32())
}

/// How long a graceful shutdown waits for the client to acknowledge the
/// first GOAWAY before naming the last stream anyway.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Serves HTTP/2 on an accepted connection (ALPN `h2`) until it closes.
pub async fn serve<S: Stream>(server: Arc<Server>, io: S, info: ConnInfo) {
    server.connections.fetch_add(1, Ordering::Relaxed);
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let idle = server.current().config.global.timeouts.idle;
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
        info: Arc::new(info),
        io,
        conn: Connection::new(Config::default()),
        input: Vec::with_capacity(32 * 1024),
        commands,
        commands_tx,
        streams: HashMap::new(),
        idle,
        idle_timer: Box::pin(tokio::time::sleep(idle)),
        write_timer: None,
        closing: false,
        shutdown_signal,
        grace_timer: None,
        eof: false,
    };
    std::future::poll_fn(|cx| driver.poll(cx)).await;
    if let Some((error, location)) = driver.conn.failure() {
        // Internal errors are ours; every other connection error answers
        // something the client sent.
        let blame = if error == ErrorCode::Internal {
            caph_obs::trace::Blame::Ours
        } else {
            caph_obs::trace::Blame::Peer
        };
        let file = location
            .file()
            .rsplit('/')
            .next()
            .unwrap_or(location.file());
        caph_obs::trace::anomaly(
            blame,
            &format!("h2: we sent GOAWAY {error} ({file}:{})", location.line()),
            &format!("connection from {}", driver.info.remote),
            Some(driver.conn.trace()),
        );
    }
    // Streams still running learn that the connection is gone.
    for shared in driver.streams.values() {
        shared.reset(code(ErrorCode::Cancel));
    }
    driver.streams.clear();
    let _ = tokio::time::timeout(Duration::from_secs(5), shutdown(&mut driver.io)).await;
    // `Drop` decrements `server.connections` (and resets streams on panic).
}

struct Driver<S> {
    server: Arc<Server>,
    info: Arc<ConnInfo>,
    io: S,
    conn: Connection,
    input: Vec<u8>,
    commands: UnboundedReceiver<Command>,
    commands_tx: UnboundedSender<Command>,
    streams: HashMap<u32, Arc<Shared>>,
    idle: Duration,
    idle_timer: Pin<Box<Sleep>>,
    /// Bounds how long pending output may stall on an unreadable peer.
    write_timer: Option<Pin<Box<Sleep>>>,
    /// True once `shutdown_now` was sent (idle timeout or shutdown grace).
    closing: bool,
    shutdown_signal: Pin<Box<dyn Future<Output = ()> + Send>>,
    grace_timer: Option<Pin<Box<Sleep>>>,
    eof: bool,
}

impl<S> Drop for Driver<S> {
    fn drop(&mut self) {
        for shared in self.streams.values() {
            shared.reset(code(ErrorCode::Cancel));
        }
        self.server.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<S: Stream> Driver<S> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            let mut progress = false;

            while let Poll::Ready(Some(command)) = self.commands.poll_recv(cx) {
                self.apply(command);
                progress = true;
            }
            self.conn.flush();
            while let Some(event) = self.conn.poll_event() {
                self.dispatch(event);
                progress = true;
            }

            // Write everything we can; a peer that stopped reading makes us
            // stop reading too (`wants_read`).
            let out = self.conn.output();
            let mut wrote = false;
            while !out.is_empty() {
                match Pin::new(&mut self.io).poll_write(cx, out) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(n)) => {
                        out.drain(..n);
                        wrote = true;
                    }
                    Poll::Pending => break,
                }
            }
            if wrote {
                self.write_timer = None;
                progress = true;
            }
            if out.is_empty() {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(())) => {
                        self.write_timer = None;
                        if self.conn.is_finished() || self.eof {
                            return Poll::Ready(());
                        }
                    }
                    Poll::Pending => {
                        let limit = if self.closing {
                            self.idle.min(SHUTDOWN_GRACE)
                        } else {
                            self.idle
                        };
                        let timer = self
                            .write_timer
                            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(());
                        }
                    }
                }
            } else {
                let limit = if self.closing {
                    self.idle.min(SHUTDOWN_GRACE)
                } else {
                    self.idle
                };
                let timer = self
                    .write_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }

            if self.conn.wants_read() && !self.eof {
                match poll_read_buf(Pin::new(&mut self.io), cx, &mut self.input) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                        // The client is gone: nothing we write will arrive.
                        self.eof = true;
                        return Poll::Ready(());
                    }
                    Poll::Ready(Ok(_)) => {
                        let used = self.conn.recv(&self.input, Instant::now());
                        self.input.drain(..used);
                        if self.input.capacity() - self.input.len() < 16 * 1024 {
                            self.input.reserve(32 * 1024);
                        }
                        progress = true;
                    }
                    Poll::Pending => {}
                }
            }

            progress |= self.poll_timers(cx);
            if !progress {
                return Poll::Pending;
            }
        }
    }

    /// Idle timeout, process shutdown, and the graceful-shutdown grace.
    /// Returns whether anything happened.
    fn poll_timers(&mut self, cx: &mut Context<'_>) -> bool {
        let mut fired = false;
        if self.conn.active_streams() > 0 {
            self.idle_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + self.idle);
        } else if self.idle_timer.as_mut().poll(cx).is_ready() {
            if !self.closing {
                self.closing = true;
                self.write_timer = None;
                self.conn.shutdown_now();
                fired = true;
            }
            self.idle_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + self.idle);
        }
        if self.grace_timer.is_none() && self.shutdown_signal.as_mut().poll(cx).is_ready() {
            self.conn.shutdown();
            self.grace_timer = Some(Box::pin(tokio::time::sleep(SHUTDOWN_GRACE)));
            fired = true;
        }
        if let Some(timer) = self.grace_timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            if !self.closing {
                self.closing = true;
                self.write_timer = None;
                self.conn.shutdown_now();
                fired = true;
            }
            // Far in the future: it has done its job.
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(86_400));
        }
        fired
    }

    fn apply(&mut self, command: Command) {
        let (stream, accepted) = match command {
            Command::Response {
                stream,
                status,
                fields,
                end,
            } => {
                let fields = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
                (
                    stream,
                    self.conn.send_response(id(stream), status, fields, end),
                )
            }
            Command::Interim {
                stream,
                status,
                fields,
            } => {
                let fields = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
                (
                    stream,
                    self.conn.send_response(id(stream), status, fields, false),
                )
            }
            Command::Data { stream, data } => {
                let len = data.len();
                let accepted = self.conn.queue_data(id(stream), data);
                if !accepted && let Some(shared) = self.streams.get(&id(stream)) {
                    shared.queued.fetch_sub(len, Ordering::AcqRel);
                }
                (stream, accepted)
            }
            Command::End { stream, trailers } => {
                let fields = trailers.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
                (stream, self.conn.queue_end(id(stream), fields))
            }
            Command::Release { stream, bytes } => {
                self.conn.release(id(stream), bytes);
                (stream, true)
            }
            Command::Done { stream } => {
                self.conn.app_done(id(stream));
                self.streams.remove(&id(stream));
                (stream, true)
            }
        };
        // The connection no longer takes output for this stream (reset, or
        // the connection failed): let the handler know instead of hanging.
        if !accepted && let Some(shared) = self.streams.get(&id(stream)) {
            shared.reset(code(ErrorCode::Cancel));
        }
    }

    fn dispatch(&mut self, event: Event) {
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
                self.streams.insert(stream, Arc::clone(&shared));
                let h2_stream = MuxStream::new(
                    Protocol::Http2,
                    u64::from(stream),
                    request.head,
                    Arc::clone(&self.info),
                    shared,
                    self.commands_tx.clone(),
                );
                tokio::spawn(run_stream(Arc::clone(&self.server), h2_stream));
            }
            Event::Data { stream, data } => {
                if let Some(shared) = self.streams.get(&stream) {
                    shared
                        .inbound
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .chunks
                        .push_back(data);
                    shared.inbound_ready.notify_one();
                }
            }
            Event::End { stream, trailers } => {
                if let Some(shared) = self.streams.get(&stream) {
                    let mut inbound = shared.inbound.lock().unwrap_or_else(|p| p.into_inner());
                    inbound.ended = true;
                    inbound.trailers = trailers;
                    drop(inbound);
                    shared.inbound_ready.notify_one();
                }
            }
            Event::Reset {
                stream,
                code: error,
            } => {
                if let Some(shared) = self.streams.get(&stream) {
                    shared.reset(code(error));
                }
            }
            Event::Drained { stream, bytes } => {
                if let Some(shared) = self.streams.get(&stream) {
                    shared.queued.fetch_sub(bytes, Ordering::AcqRel);
                    shared.drained.notify_one();
                }
            }
            Event::GoAway { code } => {
                caph_obs::debug!("{} sent GOAWAY ({code})", self.info.remote);
                // A client only sends an error in GOAWAY when it thinks we
                // broke HTTP/2 (RFC 9113 section 5.4.1).
                if !matches!(code, ErrorCode::NoError | ErrorCode::Cancel) {
                    caph_obs::trace::anomaly(
                        caph_obs::trace::Blame::Ours,
                        &format!("h2: peer sent GOAWAY {code}"),
                        &format!("connection from {}", self.info.remote),
                        Some(self.conn.trace()),
                    );
                }
            }
        }
    }
}

/// One request: route, handle, log. Dropping the stream tells the driver
/// the handler is done, which also frees its slot in the stream limit.
pub(crate) async fn run_stream(server: Arc<Server>, mut stream: MuxStream) {
    let runtime = server.current();
    let started = std::time::Instant::now();
    if let Ok(outcome) = serve_request(&server, &runtime, &mut stream).await {
        log_access(&stream, &runtime, &outcome, started);
    }
}
