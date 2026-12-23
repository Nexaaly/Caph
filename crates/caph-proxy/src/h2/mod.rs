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
    io::IoSlice,
    panic::Location,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_config::{HeaderAction, HeaderOp};
use caph_http::{
    h2::{Config, Connection, ErrorCode, Event, server::FastH2Responder},
    io::{Either, poll_read_buf, race, shutdown},
};
use caph_obs::trace::Trace;
use tokio::{
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    time::Sleep,
};

use crate::{
    conn::Stream,
    downstream::{ConnInfo, Downstream, Protocol},
    headers,
    module::{self, ModuleHeaders, ModuleRequest, PooledModuleScratch},
    mux::{Command, H2Payload, MuxStream, Shared},
    runtime::{Runtime, Shared as Server},
    server::{ConnGuard, log_access, serve_request, try_fast_module, try_fast_static},
    slow::RateWatch,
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
/// Maximum time a slow-aborted connection attempts to flush `GOAWAY(ENHANCE_YOUR_CALM)`
/// before forcing an immediate TCP RST (`SO_LINGER(1, 0)`).
const ABORT_FLUSH: Duration = Duration::from_millis(100);

/// Serves HTTP/2 on an accepted connection (ALPN `h2`) until it closes.
pub(crate) async fn serve<S: Stream>(
    server: Arc<Server>,
    io: S,
    info: ConnInfo,
    conn_guard: ConnGuard,
) {
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let runtime = server.current();
    let seen_gen = runtime.generation;
    let timeouts = runtime.config.global.timeouts;
    let idle = timeouts.idle;
    let read_header = timeouts.read_header;
    let write_watch = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
    let alt_svc_hpack: Box<[u8]> = info
        .alt_svc
        .as_deref()
        .map(|value| {
            let mut out = Vec::with_capacity(value.len() + 16);
            caph_http::hpack::encode_stateless_field(
                b"alt-svc",
                headers::trim_ows(value.as_bytes()),
                false,
                &mut out,
            );
            out.into_boxed_slice()
        })
        .unwrap_or_default();
    let mut shutdown_rx = server.shutdown_signal();
    let shutting_down = *shutdown_rx.borrow_and_update();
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
        runtime,
        seen_gen,
        alt_svc_hpack,
        shutdown_rx,
        shutting_down,
        _conn_guard: conn_guard,
        info: Arc::new(info),
        io,
        conn: Connection::new(Config::default()),
        input: Vec::with_capacity(32 * 1024),
        buffered_input_ready: false,
        commands,
        commands_tx,
        streams: HashMap::new(),
        idle,
        read_header,
        preface_deadline: Instant::now().checked_add(read_header),
        partial_frame_started: None,
        header_timer: None,
        header_deadline: None,
        idle_timer: Box::pin(tokio::time::sleep(idle)),
        last_fast_activity: None,
        write_watch,
        write_stall_at: None,
        write_timer: None,
        abort_timer: None,
        aborted_slow: false,
        force_linger_abort: false,
        eof_timer: None,
        closing: false,
        shutdown_signal,
        grace_timer: None,
        eof: false,
    };
    std::future::poll_fn(|cx| driver.poll(cx)).await;
    if let Some((error, location)) = driver.conn.failure() {
        report_connection_failure(error, location, &driver.info.remote, driver.conn.trace());
    }
    // Streams still running learn that the connection is gone.
    for shared in driver.streams.values() {
        shared.reset(code(ErrorCode::Cancel));
    }
    driver.streams.clear();
    if driver.force_linger_abort {
        if let Some(fd) = driver.io.raw_fd() {
            let _ = caph_sys::set_linger_abort(fd);
        }
    } else {
        let shutdown_limit = if driver.aborted_slow {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(5)
        };
        if tokio::time::timeout(shutdown_limit, shutdown(&mut driver.io))
            .await
            .is_err()
            && driver.aborted_slow
            && let Some(fd) = driver.io.raw_fd()
        {
            let _ = caph_sys::set_linger_abort(fd);
        }
    }
    // `Drop` resets streams on panic and drops `_conn_guard` to decrement `server.connections`.
}

struct Driver<S> {
    server: Arc<Server>,
    /// Connection-cached config snapshot, refreshed only when `server.generation()` changes.
    runtime: Arc<Runtime>,
    seen_gen: u64,
    /// Per-connection pre-encoded stateless HPACK `alt-svc` field (empty when none).
    alt_svc_hpack: Box<[u8]>,
    /// Lock-free shutdown observer checked via `has_changed()` on `poll_read`.
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    shutting_down: bool,
    _conn_guard: ConnGuard,
    info: Arc<ConnInfo>,
    io: S,
    conn: Connection,
    input: Vec<u8>,
    /// True when `recv_with_fast_path`/`recv` paused mid-batch for output
    /// backpressure with complete frames still sitting in `self.input`.
    buffered_input_ready: bool,
    commands: UnboundedReceiver<Command>,
    commands_tx: UnboundedSender<Command>,
    streams: HashMap<u32, Arc<Shared>>,
    idle: Duration,
    read_header: Duration,
    /// Hard deadline for the HTTP/2 client preface + initial `SETTINGS` frame
    /// (RFC 9113 section 3.4); never reset on partial bytes.
    preface_deadline: Option<Instant>,
    /// Start time of an incomplete buffered HTTP/2 frame in `self.input`;
    /// cleared once the buffer drains to a frame boundary.
    partial_frame_started: Option<Instant>,
    /// Bounds preface, partial-frame, and `CONTINUATION` completion by `read_header`.
    header_timer: Option<Pin<Box<Sleep>>>,
    header_deadline: Option<Instant>,
    idle_timer: Pin<Box<Sleep>>,
    /// Timestamp of the last inline fast-path response so an active connection
    /// serving only zero-stream fast hits never triggers `idle_timer` prematurely.
    last_fast_activity: Option<Instant>,
    /// Sustained throughput meter for socket/flow-control write stalls.
    write_watch: RateWatch,
    /// When the current write or flow-control stall began.
    write_stall_at: Option<Instant>,
    /// Bounds how long pending output may stall on an unreadable peer.
    write_timer: Option<Pin<Box<Sleep>>>,
    /// Short bounded flush window for `GOAWAY(ENHANCE_YOUR_CALM)` after a slow abort.
    abort_timer: Option<Pin<Box<Sleep>>>,
    aborted_slow: bool,
    force_linger_abort: bool,
    /// Bounds how long active streams and queued output may drain after clean peer EOF.
    eof_timer: Option<Pin<Box<Sleep>>>,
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
    }
}

#[cold]
#[inline(never)]
fn report_connection_failure(
    error: ErrorCode,
    location: &'static Location<'static>,
    remote: &str,
    trace: &Trace,
) {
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
        &format!("connection from {remote}"),
        Some(trace),
    );
}

#[inline]
fn format_decimal(mut value: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &buf[i..];
        }
    }
}

/// Computes effective `content-type` and `Default` (`?Name`) presence bitmask
/// across `Date`, `Content-Type`, and validated module `extra_headers` against
/// static `site_headers` (matching `module::prepare_static_module_headers`).
#[inline]
fn prepare_static_module_headers(
    resp: &module::ModuleResponse,
    site_headers: &[HeaderOp],
) -> (Option<&'static [u8]>, u64) {
    let ct = module::valid_content_type(resp.content_type);
    if site_headers.is_empty() {
        return (ct, 0);
    }
    let pass_ct = if ct.is_some() && headers::site_overrides(site_headers, b"content-type") {
        None
    } else {
        ct
    };
    let mut present: u64 = 0;
    headers::mark_default_present(site_headers, b"date", &mut present);
    if pass_ct.is_some() {
        headers::mark_default_present(site_headers, b"content-type", &mut present);
    }
    for (name, value) in &resp.extra_headers {
        if module::is_valid_module_header(name, value)
            && !headers::site_overrides(site_headers, name)
        {
            headers::mark_default_present(site_headers, name, &mut present);
        }
    }
    (pass_ct, present)
}

/// Zero-allocation cloneable iterator over inline module response headers for
/// dynamic HPACK encoding (`content-type`, `content-length`, validated
/// `extra_headers`, static `site_headers`, and optional `alt-svc`).
#[derive(Clone)]
struct ModuleDynamicFields<'a> {
    content_type: Option<&'a [u8]>,
    content_length: Option<&'a [u8]>,
    extra: &'a [(Vec<u8>, Vec<u8>)],
    extra_idx: usize,
    site_headers: &'a [HeaderOp],
    site_idx: usize,
    present: u64,
    alt_svc: Option<&'a [u8]>,
}

impl<'a> Iterator for ModuleDynamicFields<'a> {
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(ct) = self.content_type.take() {
            return Some((b"content-type", ct));
        }
        if let Some(cl) = self.content_length.take() {
            return Some((b"content-length", cl));
        }
        while let Some((name, value)) = self.extra.get(self.extra_idx) {
            self.extra_idx += 1;
            if module::is_valid_module_header(name, value)
                && (self.site_headers.is_empty()
                    || !headers::site_overrides(self.site_headers, name))
            {
                return Some((name.as_slice(), value.as_slice()));
            }
        }
        while let Some(op) = self.site_headers.get(self.site_idx) {
            let i = self.site_idx;
            self.site_idx += 1;
            let same = |other: &HeaderOp| other.name.eq_ignore_ascii_case(&op.name);
            let skip = match op.action {
                HeaderAction::Remove => true,
                HeaderAction::Set => self.site_headers[i + 1..]
                    .iter()
                    .filter(|o| same(o))
                    .any(|later| matches!(later.action, HeaderAction::Set | HeaderAction::Remove)),
                HeaderAction::Add => false,
                HeaderAction::Default => {
                    i >= 64
                        || (self.present & (1 << i)) != 0
                        || self
                            .site_headers
                            .iter()
                            .filter(|o| same(o))
                            .any(|other| other.action != HeaderAction::Default)
                        || self.site_headers[i + 1..].iter().any(same)
                }
            };
            if !skip && let Some(literal) = op.value.as_literal() {
                return Some((op.name.as_bytes(), literal.as_bytes()));
            }
        }
        if let Some(alt_svc) = self.alt_svc.take() {
            return Some((b"alt-svc", alt_svc));
        }
        None
    }
}

#[cold]
#[inline(never)]
fn send_fast_module_panic_500(
    resp: &mut FastH2Responder<'_>,
    head_only: bool,
    site_headers: &[HeaderOp],
    alt_svc_hpack: &[u8],
) {
    let err_body = b"500 Internal Server Error\n";
    let err_resp = module::ModuleResponse {
        status: 500,
        content_type: Some(b"text/plain; charset=utf-8"),
        extra_headers: Vec::new(),
        body: Vec::new(),
    };
    let mut err_hdr = Vec::with_capacity(64);
    module::encode_h2_module_headers(
        500,
        &err_resp,
        Some(err_body.len()),
        site_headers,
        &mut err_hdr,
    );
    let sent = if alt_svc_hpack.is_empty() {
        resp.send_preencoded_inline(&[&err_hdr], err_body)
    } else {
        resp.send_preencoded_inline(&[&err_hdr, alt_svc_hpack], err_body)
    };
    if !sent {
        let body_arc = (!head_only).then(|| Arc::<[u8]>::from(&err_body[..]));
        if alt_svc_hpack.is_empty() {
            resp.queue_preencoded(&[&err_hdr], body_arc);
        } else {
            resp.queue_preencoded(&[&err_hdr, alt_svc_hpack], body_arc);
        }
    }
}

#[cold]
#[inline(never)]
fn queue_fast_module_fallback<'f>(
    resp: &mut FastH2Responder<'_>,
    head_only: bool,
    status: u16,
    fields: ModuleDynamicFields<'f>,
    date_epoch: i64,
    body: &[u8],
) {
    // Never decline back to `Event::Request` after `Module::handle`
    // ran: queue the already-produced response directly (allocating
    // `Arc` only on this fallback) so `handle` executes at most once.
    let shared_body = (!head_only && !body.is_empty()).then(|| Arc::<[u8]>::from(body));
    resp.queue_dynamic_with_date(status, fields, Some(date_epoch), shared_body);
}

enum FlushOutcome {
    Done,
    Running {
        wrote_bytes: usize,
        out_empty: bool,
        flush_pending: bool,
    },
}

enum StallPoll {
    Continue,
    Aborted,
    Close,
}

impl<S: Stream> Driver<S> {
    #[cold]
    #[inline(never)]
    fn abort_slow_connection(&mut self, already_failed: bool) {
        self.aborted_slow = true;
        self.write_stall_at = None;
        self.write_timer = None;
        self.header_timer = None;
        self.header_deadline = None;
        if !already_failed {
            self.conn.fail_connection(ErrorCode::EnhanceYourCalm);
        }
        self.abort_timer = Some(Box::pin(tokio::time::sleep(ABORT_FLUSH)));
    }

    #[cold]
    #[inline(never)]
    fn refresh_runtime(&mut self) {
        self.runtime = self.server.current();
        self.seen_gen = self.runtime.generation;
    }

    #[cold]
    #[inline(never)]
    fn poll_abort_timer(&mut self, cx: &mut Context<'_>) -> bool {
        if let Some(timer) = self.abort_timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            self.force_linger_abort = true;
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn poll_write_stall(
        &mut self,
        cx: &mut Context<'_>,
        out_empty: bool,
        flush_pending: bool,
        progress_bytes: usize,
    ) -> StallPoll {
        // RFC 9113 section 6.9 / 10.5: bound stalls and 1-byte
        // WINDOW_UPDATE drips with sustained throughput metering
        // (`RateWatch`), capped by `idle` / `SHUTDOWN_GRACE`.
        let limit = if self.closing {
            self.idle.min(SHUTDOWN_GRACE)
        } else {
            self.idle
        };
        if progress_bytes > 0 {
            if let Some(started) = self.write_stall_at.take()
                && !self.write_watch.charge(started.elapsed())
            {
                self.abort_slow_connection(false);
                return StallPoll::Aborted;
            }
            self.write_watch.credit_bytes(progress_bytes);
            let wait = self.write_watch.next_wait(limit);
            self.write_stall_at = Some(Instant::now());
            let next = tokio::time::Instant::now() + wait;
            match self.write_timer.as_mut() {
                Some(timer) => timer.as_mut().reset(next),
                None => self.write_timer = Some(Box::pin(tokio::time::sleep_until(next))),
            }
        } else if self.write_stall_at.is_none() {
            let wait = self.write_watch.next_wait(limit);
            self.write_stall_at = Some(Instant::now());
            self.write_timer = Some(Box::pin(tokio::time::sleep(wait)));
        }
        if let Some(timer) = self.write_timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            if let Some(started) = self.write_stall_at.take() {
                let _ = self.write_watch.charge(started.elapsed());
            }
            if self.closing {
                if !out_empty || flush_pending {
                    self.force_linger_abort = true;
                }
                return StallPoll::Close;
            }
            self.abort_slow_connection(false);
            return StallPoll::Aborted;
        }
        StallPoll::Continue
    }

    #[cold]
    #[inline(never)]
    fn handle_peer_eof(&mut self) {
        // RFC 8446 section 6.1 / RFC 9113 section 6.8: clean
        // peer EOF (close_notify or TCP FIN) stops reading;
        // cancel streams with incomplete request bodies, send
        // GOAWAY, and keep driving completed requests and
        // queued output until `is_finished()` or `eof_timer`.
        self.eof = true;
        self.closing = true;
        self.write_stall_at = None;
        self.write_timer = None;
        self.partial_frame_started = None;
        self.header_timer = None;
        self.header_deadline = None;
        self.eof_timer = Some(Box::pin(tokio::time::sleep(self.idle.min(SHUTDOWN_GRACE))));
        let incomplete: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, shared)| {
                let ended = shared
                    .inbound
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .ended;
                (!ended).then_some(id)
            })
            .collect();
        for id in incomplete {
            if let Some(shared) = self.streams.get(&id) {
                shared.reset(code(ErrorCode::Cancel));
            }
            self.conn.reset(id, ErrorCode::Cancel);
        }
        self.conn.shutdown_now();
    }

    #[cold]
    #[inline(never)]
    fn expire_header_deadline(&mut self, now: Instant) {
        let already_failed = self.conn.expire_continuation(now, self.read_header);
        self.abort_slow_connection(already_failed);
    }

    #[cold]
    #[inline(never)]
    fn on_idle_timeout(&mut self) -> bool {
        let mut fired = false;
        if !self.closing && !self.aborted_slow {
            self.closing = true;
            self.write_stall_at = None;
            self.write_timer = None;
            self.conn.shutdown_now();
            fired = true;
        }
        self.idle_timer
            .as_mut()
            .reset(tokio::time::Instant::now() + self.idle);
        fired
    }

    #[cold]
    #[inline(never)]
    fn on_grace_timeout(&mut self) -> bool {
        let mut fired = false;
        if !self.closing && !self.aborted_slow {
            self.closing = true;
            self.write_stall_at = None;
            self.write_timer = None;
            self.conn.shutdown_now();
            fired = true;
        }
        // Far in the future: it has done its job.
        if let Some(timer) = self.grace_timer.as_mut() {
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(86_400));
        }
        fired
    }

    #[cold]
    #[inline(never)]
    fn dispatch_goaway(&self, code: ErrorCode) {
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

    /// Writes pending HTTP/2 output segments via vectored transport writes
    /// (flushing multiple 16 KiB TLS records per syscall without copying shared
    /// `Arc<[u8]>` bodies) and flushes buffered transport state when empty.
    #[inline]
    fn flush_output(&mut self, cx: &mut Context<'_>) -> FlushOutcome {
        let mut wrote_bytes = 0usize;
        while self.conn.has_buffered_output() {
            let mut slices = [IoSlice::new(&[]); 32];
            let count = self.conn.fill_output_slices(&mut slices);
            if count == 0 {
                break;
            }
            match Pin::new(&mut self.io).poll_write_vectored(cx, &slices[..count]) {
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                    if self.aborted_slow {
                        self.force_linger_abort = true;
                    }
                    return FlushOutcome::Done;
                }
                Poll::Ready(Ok(n)) => {
                    self.conn.advance_output(n);
                    wrote_bytes += n;
                }
                Poll::Pending => break,
            }
        }
        let out_empty = !self.conn.has_buffered_output();
        let mut flush_pending = false;
        if out_empty {
            if S::NEEDS_FLUSH {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Err(_)) => {
                        if self.aborted_slow {
                            self.force_linger_abort = true;
                        }
                        return FlushOutcome::Done;
                    }
                    Poll::Ready(Ok(())) => {
                        if self.conn.is_finished() {
                            return FlushOutcome::Done;
                        }
                    }
                    Poll::Pending => flush_pending = true,
                }
            } else if self.conn.is_finished() {
                return FlushOutcome::Done;
            }
        }
        FlushOutcome::Running {
            wrote_bytes,
            out_empty,
            flush_pending,
        }
    }

    fn next_header_deadline(&self) -> Option<Instant> {
        if self.aborted_slow || self.conn.is_finished() || self.eof {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };
        if self.conn.is_awaiting_preface()
            && let Some(d) = self.preface_deadline
        {
            consider(d);
        }
        if let Some(d) = self.conn.next_header_deadline(self.read_header) {
            consider(d);
        }
        if self.conn.wants_read()
            && !self.input.is_empty()
            && let Some(started) = self.partial_frame_started
            && let Some(d) = started.checked_add(self.read_header)
        {
            consider(d);
        }
        earliest
    }

    fn process_input(&mut self, now: Instant) {
        if self.server.generation() != self.seen_gen {
            self.refresh_runtime();
        }
        if !self.shutting_down && self.shutdown_rx.has_changed().unwrap_or(true) {
            self.shutting_down = *self.shutdown_rx.borrow_and_update();
        }
        let fast_allowed = !self.closing
            && !self.aborted_slow
            && self.grace_timer.is_none()
            && !self.shutting_down
            && !self.runtime.config.global.access_log;
        let mut fast_handled = false;
        let used = if fast_allowed {
            let runtime = &self.runtime;
            let info = &self.info;
            let alt_svc_hpack = &self.alt_svc_hpack;
            let alt_svc_val = info
                .alt_svc
                .as_deref()
                .map(|value| headers::trim_ows(value.as_bytes()));
            let mut batch_date_epoch: Option<i64> = None;
            let mut batch_static_date: Option<([u8; 40], usize)> = None;
            let mut batch_scratch: Option<PooledModuleScratch> = None;
            self.conn
                .recv_with_fast_path(&self.input, now, |req, resp| {
                    if !req.has_query()
                        && let Some(mut hit) = try_fast_static(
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
                        let (date_buf, date_len) = *batch_static_date
                            .get_or_insert_with(caph_http::hpack::http_date_hpack_field);
                        let body = (!req.method.is_head()).then(|| hit.body.take()).flatten();
                        let sent = if alt_svc_hpack.is_empty() {
                            let blocks: [&[u8]; 2] = [hit.h2_head(), &date_buf[..date_len]];
                            resp.send_preencoded(&blocks, body)
                        } else {
                            let blocks: [&[u8]; 3] =
                                [hit.h2_head(), &date_buf[..date_len], alt_svc_hpack];
                            resp.send_preencoded(&blocks, body)
                        };
                        if sent {
                            fast_handled = true;
                        }
                        return;
                    }
                    let Some(matched) = try_fast_module(runtime, info, req.path, req.authority)
                    else {
                        return;
                    };
                    if (matched.module.needs_headers() && req.has_multi_cookie)
                        || !resp.can_try_inline()
                    {
                        return;
                    }
                    let mod_req = ModuleRequest {
                        method: req.method_bytes(),
                        path: req.path,
                        query: req.query,
                        headers: ModuleHeaders::Fields {
                            fields: req.fields,
                            authority: req.authority,
                        },
                        body: &[],
                        scheme: info.scheme(),
                        port: info.port,
                        remote: info.peer,
                    };
                    let ok = {
                        let scratch_guard =
                            batch_scratch.get_or_insert_with(PooledModuleScratch::take);
                        scratch_guard.resp.reset();
                        module::invoke_module(
                            matched.module.as_ref(),
                            &mod_req,
                            &mut scratch_guard.resp,
                            format_args!("h2 stream {} from {}", req.stream_id, info.remote),
                            None,
                        )
                        .is_ok()
                    };
                    if !ok {
                        if let Some(tainted) = batch_scratch.take() {
                            tainted.discard();
                        }
                        send_fast_module_panic_500(
                            resp,
                            req.method.is_head(),
                            matched.site_headers,
                            alt_svc_hpack,
                        );
                        fast_handled = true;
                        return;
                    }
                    let date_epoch =
                        *batch_date_epoch.get_or_insert_with(caph_http::hpack::unix_seconds_now);
                    let mod_resp = &batch_scratch
                        .as_ref()
                        .expect("batch scratch initialized")
                        .resp;
                    let status = module::sanitize_status(mod_resp.status);
                    // RFC 9110 section 8.6 (204/304) and section 15.3.6 (205).
                    let no_content_status = matches!(status, 204 | 304);
                    let suppress_body = no_content_status || status == 205;
                    let body: &[u8] = if suppress_body { &[] } else { &mod_resp.body };
                    let mut cl_buf = [0u8; 20];
                    let content_length =
                        (!no_content_status).then(|| format_decimal(body.len(), &mut cl_buf));
                    let (pass_ct, present) =
                        prepare_static_module_headers(mod_resp, matched.site_headers);
                    let fields = ModuleDynamicFields {
                        content_type: pass_ct,
                        content_length,
                        extra: &mod_resp.extra_headers,
                        extra_idx: 0,
                        site_headers: matched.site_headers,
                        site_idx: 0,
                        present,
                        alt_svc: alt_svc_val,
                    };
                    let body_opt = (!body.is_empty()).then_some(body);
                    if !resp.send_dynamic_headers_with_date(
                        status,
                        fields.clone(),
                        Some(date_epoch),
                        body_opt,
                    ) {
                        queue_fast_module_fallback(
                            resp,
                            req.method.is_head(),
                            status,
                            fields,
                            date_epoch,
                            body,
                        );
                    }
                    fast_handled = true;
                })
        } else {
            self.conn.recv(&self.input, now)
        };
        if fast_handled {
            self.last_fast_activity = Some(now);
        }
        self.input.drain(..used);
        if !self.conn.is_awaiting_preface() {
            self.preface_deadline = None;
        }
        if !self.conn.wants_read() && !self.input.is_empty() {
            // Output hit OUTPUT_HIGH_WATER mid-batch: keep buffered frames ready
            // to resume once output drains without needing another socket read
            // or falsely starting a partial-frame header deadline.
            self.buffered_input_ready = true;
            self.partial_frame_started = None;
        } else {
            self.buffered_input_ready = false;
            if self.input.capacity() - self.input.len() < 16 * 1024 {
                self.input.reserve(32 * 1024);
            }
            if self.input.is_empty() || self.conn.is_awaiting_preface() {
                self.partial_frame_started = None;
            } else if used > 0 {
                self.partial_frame_started = Some(now);
            } else {
                self.partial_frame_started.get_or_insert(now);
            }
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            let mut progress = false;

            while let Poll::Ready(Some(command)) = self.commands.poll_recv(cx) {
                self.apply(command);
                progress = true;
            }
            self.conn.flush_batched();
            let direct_drained = self.conn.take_direct_drained();
            if direct_drained > 0 {
                progress = true;
            }
            let mut drained_bytes = direct_drained;
            while let Some(event) = self.conn.poll_event() {
                if let Event::Drained { bytes, .. } = event {
                    drained_bytes += bytes;
                }
                self.dispatch(event);
                progress = true;
            }

            // Write everything we can; a peer that stopped reading makes us
            // stop reading too (`wants_read`). Capture `read_paused` before
            // advancing output so the drain that releases `output_paused` still
            // credits `wrote_bytes` to `write_watch`.
            let read_paused = !self.conn.wants_read();
            let (wrote_bytes, out_empty, flush_pending) = match self.flush_output(cx) {
                FlushOutcome::Done => return Poll::Ready(()),
                FlushOutcome::Running {
                    wrote_bytes,
                    out_empty,
                    flush_pending,
                } => (wrote_bytes, out_empty, flush_pending),
            };
            if wrote_bytes > 0 {
                progress = true;
            }
            if self.aborted_slow {
                if self.poll_abort_timer(cx) {
                    return Poll::Ready(());
                }
            } else {
                let pending_flow = self.conn.has_pending_output();
                let stalled = !out_empty || flush_pending || pending_flow;
                // Credit real stream flow-control drains when flow-controlled so
                // PING ACKs cannot reset or top up the slow-read meter; when
                // socket-backpressured (or paused under `OUTPUT_HIGH_WATER`
                // hysteresis, where no new frames or PINGs are read and a
                // peer's `WINDOW_UPDATE` waits behind the pause), credit bytes
                // written to the transport.
                let progress_bytes = if pending_flow && !read_paused {
                    drained_bytes
                } else {
                    wrote_bytes
                };
                if !stalled {
                    if let Some(started) = self.write_stall_at.take()
                        && !self.write_watch.charge(started.elapsed())
                    {
                        self.abort_slow_connection(false);
                        continue;
                    }
                    if progress_bytes > 0 {
                        self.write_watch.credit_bytes(progress_bytes);
                    }
                    self.write_timer = None;
                    if self.conn.active_streams() == 0 {
                        self.write_watch.reset();
                    }
                } else {
                    match self.poll_write_stall(cx, out_empty, flush_pending, progress_bytes) {
                        StallPoll::Continue => {}
                        StallPoll::Aborted => continue,
                        StallPoll::Close => return Poll::Ready(()),
                    }
                }
            }
            if let Some(timer) = self.eof_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(());
            }

            if self.conn.wants_read() {
                if self.buffered_input_ready {
                    self.buffered_input_ready = false;
                    self.process_input(Instant::now());
                    progress = true;
                } else if !self.eof {
                    match poll_read_buf(Pin::new(&mut self.io), cx, &mut self.input) {
                        Poll::Ready(Ok(0)) => {
                            self.handle_peer_eof();
                            progress = true;
                        }
                        Poll::Ready(Err(_)) => {
                            // Transport error: nothing we write will arrive.
                            self.eof = true;
                            return Poll::Ready(());
                        }
                        Poll::Ready(Ok(_)) => {
                            self.process_input(Instant::now());
                            progress = true;
                        }
                        Poll::Pending => {}
                    }
                }
            }

            progress |= self.poll_timers(cx);
            if !progress {
                return Poll::Pending;
            }
        }
    }

    /// Header deadline, idle timeout, process shutdown, and the graceful-shutdown grace.
    /// Returns whether anything happened.
    fn poll_timers(&mut self, cx: &mut Context<'_>) -> bool {
        let mut fired = false;
        if let Some(deadline) = self.next_header_deadline() {
            let now = Instant::now();
            if now >= deadline {
                self.expire_header_deadline(now);
                return true;
            }
            if self.header_deadline != Some(deadline) {
                let target = tokio::time::Instant::from_std(deadline);
                match self.header_timer.as_mut() {
                    Some(timer) => timer.as_mut().reset(target),
                    None => self.header_timer = Some(Box::pin(tokio::time::sleep_until(target))),
                }
                self.header_deadline = Some(deadline);
            }
            if let Some(timer) = self.header_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                let fire_now = Instant::now().max(deadline);
                self.expire_header_deadline(fire_now);
                return true;
            }
        } else {
            self.header_timer = None;
            self.header_deadline = None;
        }
        if self.conn.active_streams() > 0 {
            self.last_fast_activity = None;
            self.idle_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + self.idle);
        } else if self.idle_timer.as_mut().poll(cx).is_ready() {
            if let Some(last) = self.last_fast_activity
                && let Some(deadline) = last.checked_add(self.idle)
                && deadline > Instant::now()
            {
                self.idle_timer
                    .as_mut()
                    .reset(tokio::time::Instant::from_std(deadline));
                if self.idle_timer.as_mut().poll(cx).is_ready() {
                    fired = true;
                }
            } else {
                fired |= self.on_idle_timeout();
            }
        }
        if self.grace_timer.is_none() && self.shutdown_signal.as_mut().poll(cx).is_ready() {
            self.conn.shutdown();
            self.grace_timer = Some(Box::pin(tokio::time::sleep(SHUTDOWN_GRACE)));
            fired = true;
        }
        if let Some(timer) = self.grace_timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            fired |= self.on_grace_timeout();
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
            } => (
                stream,
                self.conn
                    .send_response(id(stream), status, fields.iter(), end),
            ),
            Command::Interim {
                stream,
                status,
                fields,
            } => (
                stream,
                self.conn
                    .send_response(id(stream), status, fields.iter(), false),
            ),
            Command::Data { stream, data } => {
                let len = data.len();
                let accepted = match data.into_h2() {
                    H2Payload::Owned(buf, start) => self.conn.queue_data_at(id(stream), buf, start),
                    H2Payload::Shared(bytes, start) => {
                        self.conn.queue_data_shared(id(stream), bytes, start)
                    }
                };
                if !accepted && let Some(shared) = self.streams.get(&id(stream)) {
                    shared.queued.fetch_sub(len, Ordering::AcqRel);
                }
                (stream, accepted)
            }
            Command::End { stream, trailers } => {
                (stream, self.conn.queue_end(id(stream), trailers.iter()))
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
                    request.websocket,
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
            Event::GoAway { code } => self.dispatch_goaway(code),
        }
    }
}

/// One request: route, handle, log. Dropping the stream tells the driver
/// the handler is done, which also frees its slot in the stream limit.
pub(crate) async fn run_stream(server: Arc<Server>, stream: MuxStream) {
    run_stream_with(stream, |mut stream| async move {
        let runtime = server.current();
        let started = std::time::Instant::now();
        if let Ok(outcome) = serve_request(&server, &runtime, &mut stream).await {
            log_access(&stream, &runtime, &outcome, started);
        }
    })
    .await;
}

async fn run_stream_with<F, Fut>(stream: MuxStream, handle: F)
where
    F: FnOnce(MuxStream) -> Fut,
    Fut: Future<Output = ()>,
{
    // Skip routing and handler setup when the stream was already reset
    // (for example, HEADERS + RST_STREAM arriving in the same packet).
    if matches!(
        race(stream.cancellation().wait(), std::future::ready(())).await,
        Either::Left(())
    ) {
        return;
    }
    handle(stream).await;
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, io, net::SocketAddr, sync::Mutex, task::Waker};

    use caph_http::{
        h2::{PREFACE, frame, setting},
        hpack::Encoder,
        io::ReadReady,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct MockState {
        inbound: VecDeque<u8>,
        inbound_eof: bool,
        read_waker: Option<Waker>,
        written: Vec<u8>,
        max_write_slice: usize,
        max_iovecs: usize,
        /// How many bytes `poll_write` may accept before returning `Pending`.
        write_budget: Option<usize>,
        write_waker: Option<Waker>,
    }

    #[derive(Clone)]
    struct MockHandle(Arc<Mutex<MockState>>);

    impl MockHandle {
        fn push_input(&self, bytes: &[u8]) {
            let mut state = self.0.lock().unwrap();
            state.inbound.extend(bytes);
            if let Some(waker) = state.read_waker.take() {
                waker.wake();
            }
        }

        fn close_input(&self) {
            let mut state = self.0.lock().unwrap();
            state.inbound_eof = true;
            if let Some(waker) = state.read_waker.take() {
                waker.wake();
            }
        }

        fn set_write_budget(&self, budget: Option<usize>) {
            let mut state = self.0.lock().unwrap();
            state.write_budget = budget;
            if let Some(waker) = state.write_waker.take() {
                waker.wake();
            }
        }

        fn written(&self) -> Vec<u8> {
            self.0.lock().unwrap().written.clone()
        }

        fn max_write_slice(&self) -> usize {
            self.0.lock().unwrap().max_write_slice
        }

        fn max_iovecs(&self) -> usize {
            self.0.lock().unwrap().max_iovecs
        }
    }

    struct MockStream(Arc<Mutex<MockState>>);

    fn mock_stream(write_budget: Option<usize>) -> (MockStream, MockHandle) {
        let state = Arc::new(Mutex::new(MockState {
            inbound: VecDeque::new(),
            inbound_eof: false,
            read_waker: None,
            written: Vec::new(),
            max_write_slice: 0,
            max_iovecs: 0,
            write_budget,
            write_waker: None,
        }));
        (MockStream(Arc::clone(&state)), MockHandle(state))
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut state = self.0.lock().unwrap();
            if !state.inbound.is_empty() {
                let n = buf.remaining().min(state.inbound.len());
                let chunk: Vec<u8> = state.inbound.drain(..n).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if state.inbound_eof {
                return Poll::Ready(Ok(()));
            }
            state.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            state.max_write_slice = state.max_write_slice.max(buf.len());
            let allowed = match state.write_budget {
                None => buf.len(),
                Some(0) => {
                    state.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ref mut left) => {
                    let n = (*left).min(buf.len());
                    *left -= n;
                    n
                }
            };
            state.written.extend_from_slice(&buf[..allowed]);
            Poll::Ready(Ok(allowed))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            let total: usize = bufs.iter().map(|b| b.len()).sum();
            state.max_write_slice = state.max_write_slice.max(total);
            state.max_iovecs = state.max_iovecs.max(bufs.len());
            let allowed = match state.write_budget {
                None => total,
                Some(0) => {
                    state.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ref mut left) => {
                    let n = (*left).min(total);
                    *left -= n;
                    n
                }
            };
            let mut rem = allowed;
            for buf in bufs {
                if rem == 0 {
                    break;
                }
                let take = rem.min(buf.len());
                state.written.extend_from_slice(&buf[..take]);
                rem -= take;
            }
            Poll::Ready(Ok(allowed))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl ReadReady for MockStream {
        fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut state = self.0.lock().unwrap();
            if !state.inbound.is_empty() || state.inbound_eof {
                return Poll::Ready(Ok(()));
            }
            state.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl Stream for MockStream {}

    fn get_request_frame(stream: u32, path: &str) -> Vec<u8> {
        let mut encoder = Encoder::new();
        let mut block = Vec::new();
        encoder.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"http"),
                (b":authority", b"app.test"),
                (b":path", path.as_bytes()),
            ]
            .into_iter(),
            &mut block,
        );
        let mut out = Vec::new();
        frame::headers(&mut out, stream, &block, true, 16_384);
        out
    }

    fn test_server(idle_ms: u64, body_len: usize) -> Arc<Server> {
        let body = "x".repeat(body_len);
        let caphfile = format!(
            "{{\n  access_log off\n  timeouts {{\n    idle {idle_ms}ms\n  }}\n}}\nhttp://app.test:8080 {{\n  respond \"{body}\"\n}}\n"
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        Server::new(config).unwrap()
    }

    fn parse_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while bytes.len() >= frame::HEADER_LEN {
            let header = frame::FrameHeader::parse(bytes[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + header.length as usize;
            if end > bytes.len() {
                break;
            }
            frames.push((
                header.kind,
                header.flags,
                header.stream,
                bytes[frame::HEADER_LEN..end].to_vec(),
            ));
            bytes = &bytes[end..];
        }
        frames
    }

    #[test]
    fn zero_window_client_times_out_despite_pings() {
        block_on(async {
            let server = test_server(200, 16 * 1024);
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            // Zero initial stream window: the 16 KiB response fits in the
            // handler's queue (so `app_done` runs) but stays blocked in
            // `stream.pending` with `self.conn.output()` empty.
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 0)]);
            init.extend_from_slice(&get_request_frame(1, "/"));
            peer.push_input(&init);

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));
            // Keep sending PING frames indefinitely throughout the timeout
            // window so a timer that resets on PING would never expire.
            let ping_peer = peer.clone();
            let pinger = tokio::spawn(async move {
                let mut ping = Vec::new();
                frame::ping(&mut ping, *b"keepaliv", false);
                loop {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    ping_peer.push_input(&ping);
                }
            });

            tokio::time::timeout(Duration::from_millis(800), driver)
                .await
                .expect("zero-window client must time out despite continuous PINGs")
                .unwrap();
            pinger.abort();
            let frames = parse_frames(&peer.written());
            let ping_acks = frames
                .iter()
                .filter(|(kind, flags, _, _)| *kind == frame::PING && (*flags & frame::ACK) != 0)
                .count();
            assert!(
                ping_acks >= 2,
                "expected PING ACKs to be served during zero-window stall, got {ping_acks}"
            );
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn peer_eof_flushes_queued_output_before_closing() {
        block_on(async {
            // 40 KiB exceeds two 16 KiB H2 flush quantums while fitting inside
            // the client's default 65,535-byte flow-control window.
            let body_len = 40 * 1024;
            let server = test_server(2000, body_len);
            // Allow only 9 bytes initially so response + GOAWAY stay queued
            // when the peer half-closes with clean EOF (Ok(0)).
            let (io, peer) = mock_stream(Some(9));
            let info = ConnInfo::new(
                "127.0.0.1:12346".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&get_request_frame(1, "/"));
            peer.push_input(&init);
            // Half-close immediately after sending the complete GET request so
            // clean EOF arrives before the handler finishes and before >16 KiB
            // of DATA has drained.
            peer.close_input();

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));
            tokio::time::sleep(Duration::from_millis(40)).await;
            peer.set_write_budget(None);

            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly after draining full response and GOAWAY")
                .unwrap();
            let frames = parse_frames(&peer.written());
            assert!(
                frames.iter().any(|(kind, _, _, _)| *kind == frame::GOAWAY),
                "expected queued GOAWAY to flush before close"
            );
            assert!(
                frames
                    .iter()
                    .any(|(kind, _, stream, _)| *kind == frame::HEADERS && *stream == 1),
                "expected response HEADERS on stream 1"
            );
            let mut body = Vec::new();
            let mut saw_end_stream = false;
            for (kind, flags, stream, payload) in &frames {
                if *kind == frame::DATA && *stream == 1 {
                    body.extend_from_slice(payload);
                    if (*flags & frame::END_STREAM) != 0 {
                        saw_end_stream = true;
                    }
                }
            }
            assert_eq!(
                body.len(),
                body_len,
                "clean peer EOF must not truncate multi-quantum responses"
            );
            assert!(
                body.iter().all(|&b| b == b'x'),
                "response body bytes must arrive intact"
            );
            assert!(
                saw_end_stream,
                "expected final DATA frame with END_STREAM before close"
            );
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn run_stream_skips_pre_reset_stream() {
        use std::sync::atomic::AtomicBool;

        block_on(async {
            let shared = Arc::new(Shared::default());
            shared.reset(code(ErrorCode::Cancel));
            let (tx, mut rx) = mpsc::unbounded_channel();
            let mut head = caph_http::h1::RequestHead::new();
            head.parse(
                b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n",
                &caph_http::h1::Limits::default(),
            )
            .unwrap();
            let info = Arc::new(ConnInfo::new(
                "127.0.0.1:12347".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            ));
            let stream = MuxStream::new(Protocol::Http2, 1, head, false, info, shared, tx);
            let ran = Arc::new(AtomicBool::new(false));
            let ran_flag = Arc::clone(&ran);
            run_stream_with(stream, |_| async move {
                ran_flag.store(true, Ordering::SeqCst);
            })
            .await;
            let mut saw_done = false;
            while let Ok(cmd) = rx.try_recv() {
                if matches!(cmd, Command::Done { stream: 1 }) {
                    saw_done = true;
                }
            }
            assert!(
                !ran.load(Ordering::SeqCst),
                "pre-reset stream must skip handler execution altogether"
            );
            assert!(saw_done, "dropping MuxStream must still release its slot");
        });
    }

    #[test]
    fn partial_socket_writes_deliver_headroom_payloads_intact() {
        block_on(async {
            // 50 KiB fits inside the default 65,535-byte H2 window while
            // spanning multiple DATA frames and dozens of partial socket writes.
            let body_len = 50 * 1024;
            let server = test_server(2000, body_len);
            let (io, peer) = mock_stream(Some(512));
            let info = ConnInfo::new(
                "127.0.0.1:12348".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&get_request_frame(1, "/"));
            peer.push_input(&init);
            peer.close_input();

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));
            let feeder = peer.clone();
            let trickle = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    feeder.set_write_budget(Some(512));
                }
            });

            tokio::time::timeout(Duration::from_secs(5), driver)
                .await
                .expect("driver completes under small partial socket writes")
                .unwrap();
            trickle.abort();

            let frames = parse_frames(&peer.written());
            let mut body = Vec::new();
            let mut saw_end = false;
            for (kind, flags, stream, payload) in &frames {
                if *kind == frame::DATA && *stream == 1 {
                    body.extend_from_slice(payload);
                    if (*flags & frame::END_STREAM) != 0 {
                        saw_end = true;
                    }
                }
            }
            assert_eq!(body.len(), body_len);
            assert!(body.iter().all(|&b| b == b'x'));
            assert!(saw_end);
        });
    }

    #[test]
    fn extended_connect_idle_timeout_closes_with_end_stream_and_no_error() {
        block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let up_task = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    if caph_http::io::read_buf(&mut sock, &mut head).await.unwrap() == 0 {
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
                caph_http::io::write_all(&mut sock, reply.as_bytes())
                    .await
                    .unwrap();
                // Echo one small payload, then stay quiet past the route idle timeout.
                let mut payload = Vec::new();
                while payload.len() < 4 {
                    if caph_http::io::read_buf(&mut sock, &mut payload)
                        .await
                        .unwrap()
                        == 0
                    {
                        return;
                    }
                }
                caph_http::io::write_all(&mut sock, &payload).await.unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
            });

            let caphfile = format!(
                "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  proxy {upstream} {{\n    timeout {{\n      idle 80ms\n    }}\n  }}\n}}\n"
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12349".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut encoder = Encoder::new();
            let mut block = Vec::new();
            encoder.encode(
                [
                    (&b":method"[..], &b"CONNECT"[..]),
                    (b":protocol", b"websocket"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", b"/ws"),
                    (b"sec-websocket-version", b"13"),
                ]
                .into_iter(),
                &mut block,
            );
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[]);
            frame::headers(&mut init, 1, &block, false, 16_384);
            frame::data(&mut init, 1, b"ping", false);
            peer.push_input(&init);

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            // Wait for echoed DATA + END_STREAM after the 80 ms idle timeout.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let frames = parse_frames(&peer.written());
                let saw_end = frames.iter().any(|(kind, flags, stream, _)| {
                    *stream == 1 && *kind == frame::DATA && (*flags & frame::END_STREAM) != 0
                });
                let saw_reset = frames
                    .iter()
                    .any(|(kind, _, stream, _)| *stream == 1 && *kind == frame::RST_STREAM);
                if saw_end && saw_reset {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "H2 extended CONNECT idle timeout must close with END_STREAM + NO_ERROR: {frames:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            peer.close_input();
            let _ = tokio::time::timeout(Duration::from_secs(2), driver).await;
            up_task.abort();

            let frames = parse_frames(&peer.written());
            let mut data = Vec::new();
            let mut resets = Vec::new();
            let mut saw_end = false;
            for (kind, flags, stream, payload) in &frames {
                if *stream != 1 {
                    continue;
                }
                match *kind {
                    frame::DATA => {
                        data.extend_from_slice(payload);
                        if (*flags & frame::END_STREAM) != 0 {
                            saw_end = true;
                        }
                    }
                    frame::RST_STREAM if payload.len() == 4 => {
                        resets.push(u32::from_be_bytes(payload.as_slice().try_into().unwrap()));
                    }
                    _ => {}
                }
            }
            assert_eq!(data, b"ping");
            assert!(saw_end, "idle timeout must emit END_STREAM on stream 1");
            assert_eq!(
                resets,
                vec![0],
                "idle timeout must reset unread request half with NO_ERROR, never INTERNAL_ERROR"
            );
        });
    }

    #[test]
    fn continuation_held_past_read_header_fails_with_enhance_your_calm() {
        block_on(async {
            let caphfile = "{\n  access_log off\n  timeouts {\n    readHeader 120ms\n    idle 10s\n  }\n}\nhttp://app.test:8080 {\n  respond \"ok\"\n}\n";
            let config = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12350".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[]);
            // Open a HEADERS frame on stream 1 WITHOUT END_HEADERS so the
            // connection enters CONTINUATION state, then stall forever.
            let mut block = Vec::new();
            Encoder::new().encode([(&b":method"[..], &b"GET"[..])].into_iter(), &mut block);
            frame::write_header(
                &mut init,
                block.len(),
                frame::HEADERS,
                0, // neither END_HEADERS nor END_STREAM
                1,
            );
            init.extend_from_slice(&block);
            peer.push_input(&init);

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));
            tokio::time::timeout(Duration::from_millis(800), driver)
                .await
                .expect("stalled CONTINUATION must time out at readHeader")
                .unwrap();

            let frames = parse_frames(&peer.written());
            let goaway_code = frames.iter().find_map(|(kind, _, _, payload)| {
                (*kind == frame::GOAWAY && payload.len() >= 8)
                    .then(|| u32::from_be_bytes(payload[4..8].try_into().unwrap()))
            });
            assert_eq!(
                goaway_code,
                Some(ErrorCode::EnhanceYourCalm.to_u32()),
                "expected GOAWAY(ENHANCE_YOUR_CALM), got frames={frames:?}"
            );
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn one_byte_window_update_drip_aborts_with_enhance_your_calm() {
        block_on(async {
            let body = "y".repeat(32 * 1024);
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 10s\n    bodyIdle 400ms\n    minBodyRate 4KiB/s\n  }}\n}}\nhttp://app.test:8080 {{\n  respond \"{body}\"\n}}\n"
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12351".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 0)]);
            init.extend_from_slice(&get_request_frame(1, "/"));
            peer.push_input(&init);

            let guard = ConnGuard::new(Arc::clone(&server));
            let started = Instant::now();
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));
            let dripper = tokio::spawn({
                let peer = peer.clone();
                async move {
                    let mut upd = Vec::new();
                    frame::window_update(&mut upd, 1, 1);
                    loop {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        peer.push_input(&upd);
                    }
                }
            });

            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("1-byte WINDOW_UPDATE drip must abort via RateWatch")
                .unwrap();
            dripper.abort();
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "expected abort near grace (200ms), took {:?}",
                started.elapsed()
            );
            let frames = parse_frames(&peer.written());
            let goaway_code = frames.iter().find_map(|(kind, _, _, payload)| {
                (*kind == frame::GOAWAY && payload.len() >= 8)
                    .then(|| u32::from_be_bytes(payload[4..8].try_into().unwrap()))
            });
            assert_eq!(
                goaway_code,
                Some(ErrorCode::EnhanceYourCalm.to_u32()),
                "expected GOAWAY(ENHANCE_YOUR_CALM) on slow-read drip, got {frames:?}"
            );
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn inline_h2_fast_path_parity_table_updates_flow_control_idle_and_reload() {
        use caph_http::hpack::{Decoder, FieldList};
        use std::collections::BTreeMap;

        fn encode_req(
            enc: &mut Encoder,
            stream: u32,
            method: &[u8],
            path: &[u8],
            extra: &[(&[u8], &[u8])],
        ) -> Vec<u8> {
            let mut fields: Vec<(&[u8], &[u8])> = vec![
                (b":method", method),
                (b":scheme", b"https"),
                (b":authority", b"app.test"),
                (b":path", path),
            ];
            fields.extend_from_slice(extra);
            let mut block = Vec::new();
            enc.encode(fields.into_iter(), &mut block);
            let mut out = Vec::new();
            frame::headers(&mut out, stream, &block, true, 16_384);
            out
        }

        type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;
        type StreamResponses = BTreeMap<u32, (HeaderPairs, Vec<u8>, bool)>;

        fn collect_responses(
            raw: &[u8],
            cursor: &mut usize,
            dec: &mut Decoder,
            responses: &mut StreamResponses,
            saw_goaway: &mut bool,
        ) {
            let mut bytes = &raw[*cursor..];
            while bytes.len() >= frame::HEADER_LEN {
                let hdr = frame::FrameHeader::parse(bytes[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                if end > bytes.len() {
                    break;
                }
                let payload = &bytes[frame::HEADER_LEN..end];
                *cursor += end;
                bytes = &bytes[end..];
                match hdr.kind {
                    frame::HEADERS => {
                        let mut list = FieldList::default();
                        dec.decode(payload, 64 * 1024, &mut list)
                            .expect("client HPACK decode must stay in sync");
                        let entry = responses.entry(hdr.stream).or_default();
                        entry.0 = list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                        if hdr.has(frame::END_STREAM) {
                            entry.2 = true;
                        }
                    }
                    frame::DATA => {
                        let entry = responses.entry(hdr.stream).or_default();
                        entry.1.extend_from_slice(payload);
                        if hdr.has(frame::END_STREAM) {
                            entry.2 = true;
                        }
                    }
                    frame::GOAWAY => *saw_goaway = true,
                    _ => {}
                }
            }
        }

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-fast-unit-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let plain = b"console.log('inline h2 fast path');".repeat(12);
            let br = b"PRECOMPRESSED_H2_BR_PAYLOAD";
            let big_cached: Vec<u8> = (0..100_000usize).map(|i| (i * 19 % 251) as u8).collect();
            std::fs::write(dir.join("app.js"), &plain).unwrap();
            std::fs::write(dir.join("app.js.br"), br).unwrap();
            std::fs::write(dir.join("big.bin"), &big_cached).unwrap();

            let make_cfg = |extra_hdr: &str| {
                let caphfile = format!(
                    "{{\n  access_log off\n  timeouts {{\n    idle 220ms\n  }}\n}}\n\
                     http://app.test:8080 {{\n  \
                       header X-Build {extra_hdr}\n  \
                       files {}\n\
                     }}\n",
                    dir.display()
                );
                caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap()
            };

            let server = Server::new(make_cfg("v1")).unwrap();
            let (io, peer) = mock_stream(None);
            let mut info = ConnInfo::new(
                "127.0.0.1:12352".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            info.alt_svc = Some(Arc::from("h3=\":8443\"; ma=86400"));

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            let mut responses: StreamResponses = BTreeMap::new();
            let mut saw_goaway = false;

            async fn wait_stream(
                stream: u32,
                peer: &MockHandle,
                cursor: &mut usize,
                dec: &mut Decoder,
                responses: &mut StreamResponses,
                saw_goaway: &mut bool,
            ) {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    let written = peer.written();
                    collect_responses(&written, cursor, dec, responses, saw_goaway);
                    if responses.get(&stream).is_some_and(|r| r.2) {
                        return;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for stream {stream}"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }

            // Send preface + SETTINGS + stream 1 (cold GET /app.js with br).
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_req(
                &mut enc,
                1,
                b"GET",
                b"/app.js",
                &[(b"accept-encoding", b"br")],
            ));
            peer.push_input(&init);
            wait_stream(
                1,
                &peer,
                &mut cursor,
                &mut dec,
                &mut responses,
                &mut saw_goaway,
            )
            .await;

            // Stream 3 (warm inline fast-path GET) + Stream 5 (warm inline fast-path HEAD)
            // + SETTINGS_HEADER_TABLE_SIZE shrink + slow 404 + table size 0 + slow 304
            // + table size restore + slow Range 206 + warm fast-path GET!
            let etag = responses[&1]
                .0
                .iter()
                .find(|(n, _)| n == b"etag")
                .expect("etag")
                .1
                .clone();
            let mut batch = Vec::new();
            batch.extend_from_slice(&encode_req(
                &mut enc,
                3,
                b"GET",
                b"/app.js",
                &[(b"accept-encoding", b"br")],
            ));
            batch.extend_from_slice(&encode_req(
                &mut enc,
                5,
                b"HEAD",
                b"/app.js",
                &[(b"accept-encoding", b"br")],
            ));
            frame::settings(&mut batch, &[(setting::HEADER_TABLE_SIZE, 256)]);
            batch.extend_from_slice(&encode_req(&mut enc, 7, b"GET", b"/missing", &[]));
            batch.extend_from_slice(&encode_req(
                &mut enc,
                9,
                b"GET",
                b"/app.js",
                &[(b"accept-encoding", b"br")],
            ));
            frame::settings(&mut batch, &[(setting::HEADER_TABLE_SIZE, 0)]);
            batch.extend_from_slice(&encode_req(
                &mut enc,
                11,
                b"GET",
                b"/app.js",
                &[(b"accept-encoding", b"br"), (b"if-none-match", &etag)],
            ));
            frame::settings(&mut batch, &[(setting::HEADER_TABLE_SIZE, 4096)]);
            batch.extend_from_slice(&encode_req(
                &mut enc,
                13,
                b"GET",
                b"/app.js",
                &[(b"range", b"bytes=0-6")],
            ));
            batch.extend_from_slice(&encode_req(
                &mut enc,
                15,
                b"GET",
                b"/app.js",
                &[(b"accept-encoding", b"br")],
            ));
            peer.push_input(&batch);
            for s in [3, 5, 7, 9, 11, 13, 15] {
                wait_stream(
                    s,
                    &peer,
                    &mut cursor,
                    &mut dec,
                    &mut responses,
                    &mut saw_goaway,
                )
                .await;
            }

            // Header-for-header parity between cold slow stream 1 and warm fast streams 3, 9, 15!
            let to_map = |headers: &[(Vec<u8>, Vec<u8>)]| -> BTreeMap<Vec<u8>, Vec<u8>> {
                headers
                    .iter()
                    .filter(|(n, _)| n != b"date")
                    .cloned()
                    .collect()
            };
            let cold_map = to_map(&responses[&1].0);
            assert_eq!(
                cold_map.get(&b"alt-svc"[..]).map(Vec::as_slice),
                Some(&b"h3=\":8443\"; ma=86400"[..])
            );
            for s in [3u32, 9, 15] {
                assert_eq!(
                    to_map(&responses[&s].0),
                    cold_map,
                    "stream {s} header parity"
                );
                assert!(responses[&s].0.iter().any(|(n, _)| n == b"date"));
                assert_eq!(responses[&s].1, br);
            }
            // HEAD stream 5: identical headers + empty body!
            assert_eq!(to_map(&responses[&5].0), cold_map);
            assert!(responses[&5].1.is_empty());
            // Slow interleaved streams: 404, 304, 206!
            assert_eq!(
                responses[&7]
                    .0
                    .iter()
                    .find(|(n, _)| n == b":status")
                    .unwrap()
                    .1,
                b"404"
            );
            assert_eq!(
                responses[&11]
                    .0
                    .iter()
                    .find(|(n, _)| n == b":status")
                    .unwrap()
                    .1,
                b"304"
            );
            assert!(responses[&11].1.is_empty());
            assert_eq!(
                responses[&13]
                    .0
                    .iter()
                    .find(|(n, _)| n == b":status")
                    .unwrap()
                    .1,
                b"206"
            );
            assert_eq!(responses[&13].1, b"console");

            // Flow-controlled inline fast path: warm 100 KiB file on stream 17, then hit fast
            // path on stream 19 (exceeds 65,535 B window; drains via WINDOW_UPDATE!).
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 0, 512 * 1024);
            frame::settings(&mut wu, &[(setting::INITIAL_WINDOW_SIZE, 32 * 1024)]);
            wu.extend_from_slice(&encode_req(&mut enc, 17, b"GET", b"/big.bin", &[]));
            peer.push_input(&wu);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut wu17 = Vec::new();
            frame::window_update(&mut wu17, 17, 128 * 1024);
            peer.push_input(&wu17);
            wait_stream(
                17,
                &peer,
                &mut cursor,
                &mut dec,
                &mut responses,
                &mut saw_goaway,
            )
            .await;
            assert_eq!(responses[&17].1, big_cached);

            // Stream 19 hits inline fast path and queues zero-copy behind the 32 KiB window.
            peer.push_input(&encode_req(&mut enc, 19, b"GET", b"/big.bin", &[]));
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut wu19 = Vec::new();
            frame::window_update(&mut wu19, 19, 128 * 1024);
            peer.push_input(&wu19);
            wait_stream(
                19,
                &peer,
                &mut cursor,
                &mut dec,
                &mut responses,
                &mut saw_goaway,
            )
            .await;
            assert_eq!(responses[&19].1, big_cached);

            // Idle timer survival: send fast-path requests every 60ms for 300ms (> 220ms idle).
            for step in 0..5u32 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let sid = 21 + step * 2;
                peer.push_input(&encode_req(
                    &mut enc,
                    sid,
                    b"GET",
                    b"/app.js",
                    &[(b"accept-encoding", b"br")],
                ));
                wait_stream(
                    sid,
                    &peer,
                    &mut cursor,
                    &mut dec,
                    &mut responses,
                    &mut saw_goaway,
                )
                .await;
                assert!(
                    !saw_goaway,
                    "active fast-path connection must not idle-close"
                );
            }

            // Config reload refreshes Driver.runtime and serves updated `X-Build: v2`.
            server.reload(make_cfg("v2")).unwrap();
            peer.push_input(&encode_req(
                &mut enc,
                31,
                b"GET",
                b"/app.js",
                &[(b"accept-encoding", b"br")],
            ));
            wait_stream(
                31,
                &peer,
                &mut cursor,
                &mut dec,
                &mut responses,
                &mut saw_goaway,
            )
            .await;
            assert_eq!(
                to_map(&responses[&31].0)
                    .get(&b"x-build"[..])
                    .map(Vec::as_slice),
                Some(&b"v2"[..])
            );

            // Now stay genuinely idle past 220ms -> Driver closes cleanly with GOAWAY.
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("idle connection must close cleanly")
                .unwrap();
            let written = peer.written();
            collect_responses(
                &written,
                &mut cursor,
                &mut dec,
                &mut responses,
                &mut saw_goaway,
            );
            assert!(saw_goaway, "idle close must emit GOAWAY");
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn inline_h2_pipelined_2500_head_burst_stays_within_output_budget_and_completes_without_extra_read()
     {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        fn encode_req(enc: &mut Encoder, stream: u32, method: &[u8], path: &[u8]) -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], method),
                    (b":scheme", b"http"),
                    (b":authority", b"app.test"),
                    (b":path", path),
                ]
                .into_iter(),
                &mut block,
            );
            let mut out = Vec::new();
            frame::headers(&mut out, stream, &block, true, 16_384);
            out
        }

        block_on(async {
            let dir = std::env::temp_dir()
                .join(format!("caph-h2-fast-2500-burst-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("empty.txt"), b"").unwrap();

            let big_csp = "default-src 'self'; ".repeat(64);
            let big_csp = big_csp.trim();
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 5s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  \
                   header Content-Security-Policy \"{big_csp}\"\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12353".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);

            // Warm `/empty.txt` so PrebuiltHeads is resident before the burst.
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_req(&mut enc, 1, b"GET", b"/empty.txt"));
            peer.push_input(&init);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut cursor = 0usize;
            let mut responses: BTreeMap<u32, bool> = BTreeMap::new();
            let mut saw_error = false;
            loop {
                let written = peer.written();
                let mut rest = &written[cursor..];
                while rest.len() >= frame::HEADER_LEN {
                    let hdr =
                        frame::FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                    let end = frame::HEADER_LEN + hdr.length as usize;
                    if end > rest.len() {
                        break;
                    }
                    let payload = &rest[frame::HEADER_LEN..end];
                    cursor += end;
                    rest = &rest[end..];
                    if hdr.kind == frame::HEADERS {
                        let mut list = FieldList::default();
                        dec.decode(payload, 64 * 1024, &mut list).unwrap();
                        assert_eq!(list.iter().next(), Some((&b":status"[..], &b"200"[..])));
                        responses.insert(hdr.stream, hdr.has(frame::END_STREAM));
                    } else if hdr.kind == frame::DATA {
                        assert!(payload.is_empty(), "empty.txt body must be 0 bytes");
                        if hdr.has(frame::END_STREAM) {
                            responses.insert(hdr.stream, true);
                        }
                    } else if matches!(hdr.kind, frame::RST_STREAM | frame::GOAWAY) {
                        saw_error = true;
                    }
                }
                if responses.get(&1) == Some(&true) {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!saw_error);

            // Freeze writes, then deliver ALL 2,500 pipelined HEAD + empty GET requests
            // in ONE single <= 32 KiB socket read (never pushing any further input bytes!).
            peer.set_write_budget(Some(0));
            const BURST: u32 = 2500;
            let mut burst = Vec::with_capacity(BURST as usize * 16);
            for i in 0..BURST {
                let sid = 3 + i * 2;
                let method: &[u8] = if i % 2 == 0 { b"HEAD" } else { b"GET" };
                burst.extend_from_slice(&encode_req(&mut enc, sid, method, b"/empty.txt"));
            }
            assert!(
                burst.len() <= 32 * 1024,
                "expected 2,500 indexed requests to fit in one 32 KiB read, got {}",
                burst.len()
            );
            peer.push_input(&burst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Prove the entire 2,500-request burst was drained in ONE socket read.
            assert!(
                peer.0.lock().unwrap().inbound.is_empty(),
                "all 2,500 requests must be read in one 32 KiB socket read"
            );

            // Unblock writes in 64 KiB steps so Driver must repeatedly resume
            // `buffered_input_ready` without any further socket reads while keeping
            // `conn.output_slice().len()` strictly bounded near OUTPUT_HIGH_WATER!
            let total_expected = 1 + BURST as usize;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while responses.values().filter(|&&done| done).count() < total_expected {
                peer.set_write_budget(Some(64 * 1024));
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
                let written = peer.written();
                let mut rest = &written[cursor..];
                while rest.len() >= frame::HEADER_LEN {
                    let hdr =
                        frame::FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                    let end = frame::HEADER_LEN + hdr.length as usize;
                    if end > rest.len() {
                        break;
                    }
                    let payload = &rest[frame::HEADER_LEN..end];
                    cursor += end;
                    rest = &rest[end..];
                    if hdr.kind == frame::HEADERS {
                        let mut list = FieldList::default();
                        dec.decode(payload, 64 * 1024, &mut list).unwrap();
                        assert_eq!(list.iter().next(), Some((&b":status"[..], &b"200"[..])));
                        responses.insert(hdr.stream, hdr.has(frame::END_STREAM));
                    } else if hdr.kind == frame::DATA {
                        assert!(payload.is_empty(), "empty.txt body must be 0 bytes");
                        if hdr.has(frame::END_STREAM) {
                            responses.insert(hdr.stream, true);
                        }
                    } else if matches!(hdr.kind, frame::RST_STREAM | frame::GOAWAY) {
                        saw_error = true;
                    }
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for 2,500 pipelined responses: completed {}",
                    responses.values().filter(|&&done| done).count()
                );
            }
            assert!(!saw_error, "no RST_STREAM or GOAWAY allowed during burst");
            assert_eq!(responses.len(), total_expected);
            let total_wire = peer.written().len();
            assert!(
                total_wire > 2 * 1024 * 1024,
                "expected >2 MiB total wire bytes across 2,500 large-header responses, got {total_wire}"
            );
            let peak_out = peer.max_write_slice();
            assert!(
                peak_out <= 256 * 1024 + 4096,
                "Driver output buffer must stay bounded near OUTPUT_HIGH_WATER (256 KiB), peaked at {peak_out} B"
            );

            peer.set_write_budget(None);
            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly on EOF")
                .unwrap();
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn inline_h2_direct_data_credits_rate_watch_while_another_stream_is_window_blocked() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        fn encode_req(enc: &mut Encoder, stream: u32, path: &[u8]) -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"http"),
                    (b":authority", b"app.test"),
                    (b":path", path),
                ]
                .into_iter(),
                &mut block,
            );
            let mut out = Vec::new();
            frame::headers(&mut out, stream, &block, true, 16_384);
            out
        }

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-fast-ratewatch-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let fast_body = vec![b'F'; 16 * 1024];
            let slow_body = vec![b'S'; 128 * 1024];
            std::fs::write(dir.join("fast.bin"), &fast_body).unwrap();
            std::fs::write(dir.join("slow.bin"), &slow_body).unwrap();

            // Short 220ms idle/grace with `minBodyRate 4KiB/s`: without progress
            // credit from inline direct DATA responses, a blocked stream cuts
            // the connection with GOAWAY(ENHANCE_YOUR_CALM) around ~220ms.
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 220ms\n    minBodyRate 4KiB/s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12354".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            let mut bodies: BTreeMap<u32, (Vec<u8>, bool)> = BTreeMap::new();
            let mut saw_goaway = false;

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         bodies: &mut BTreeMap<u32, (Vec<u8>, bool)>,
                         saw_goaway: &mut bool| {
                let written = peer.written();
                let mut rest = &written[*cursor..];
                while rest.len() >= frame::HEADER_LEN {
                    let hdr =
                        frame::FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                    let end = frame::HEADER_LEN + hdr.length as usize;
                    if end > rest.len() {
                        break;
                    }
                    let payload = &rest[frame::HEADER_LEN..end];
                    *cursor += end;
                    rest = &rest[end..];
                    match hdr.kind {
                        frame::HEADERS => {
                            let mut list = FieldList::default();
                            dec.decode(payload, 64 * 1024, &mut list).unwrap();
                            let entry = bodies.entry(hdr.stream).or_default();
                            if hdr.has(frame::END_STREAM) {
                                entry.1 = true;
                            }
                        }
                        frame::DATA => {
                            let entry = bodies.entry(hdr.stream).or_default();
                            entry.0.extend_from_slice(payload);
                            if hdr.has(frame::END_STREAM) {
                                entry.1 = true;
                            }
                        }
                        frame::GOAWAY => *saw_goaway = true,
                        _ => {}
                    }
                }
            };

            // Warm `/fast.bin` on stream 1 and raise connection window so inline
            // 16 KiB responses take the direct DATA path cleanly.
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 16 * 1024)]);
            frame::window_update(&mut init, 0, 2 * 1024 * 1024);
            init.extend_from_slice(&encode_req(&mut enc, 1, b"/fast.bin"));
            peer.push_input(&init);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                if bodies.get(&1).is_some_and(|e| e.1) {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(bodies[&1].0, fast_body);

            // Stream 3 requests `/slow.bin` (128 KiB): sends 16 KiB and then stays
            // blocked at 0 stream flow-control window (`pending_flow == true`).
            peer.push_input(&encode_req(&mut enc, 3, b"/slow.bin"));
            tokio::time::sleep(Duration::from_millis(20)).await;
            drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
            assert_eq!(bodies.get(&3).map_or(0, |e| e.0.len()), 16 * 1024);
            assert!(!bodies[&3].1);

            // Keep fetching cached `/fast.bin` (direct inline DATA) past the 220ms
            // slow-read grace window (~480ms total = >2x the timeout!).
            for step in 0..12u32 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                let sid = 5 + step * 2;
                peer.push_input(&encode_req(&mut enc, sid, b"/fast.bin"));
                let wait_dl = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                    if bodies.get(&sid).is_some_and(|e| e.1) {
                        break;
                    }
                    assert!(
                        !saw_goaway,
                        "inline direct DATA progress must keep connection alive (step {step})"
                    );
                    assert!(tokio::time::Instant::now() < wait_dl);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(bodies[&sid].0, fast_body);
            }
            assert!(!saw_goaway);

            // Now unblock stream 3 with WINDOW_UPDATE and verify it finishes intact!
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 3, 256 * 1024);
            peer.push_input(&wu);
            let wait_s3 = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                if bodies.get(&3).is_some_and(|e| e.1) {
                    break;
                }
                assert!(tokio::time::Instant::now() < wait_s3);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!saw_goaway);
            assert_eq!(bodies[&3].0, slow_body);

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly on EOF")
                .unwrap();
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn inline_h2_slow_honest_client_survives_output_pause_with_window_blocked_stream() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        fn encode_req(enc: &mut Encoder, stream: u32, method: &[u8], path: &[u8]) -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], method),
                    (b":scheme", b"http"),
                    (b":authority", b"app.test"),
                    (b":path", path),
                ]
                .into_iter(),
                &mut block,
            );
            let mut out = Vec::new();
            frame::headers(&mut out, stream, &block, true, 16_384);
            out
        }

        block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "caph-h2-fast-pause-slow-honest-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let slow_body = vec![b'S'; 64 * 1024];
            std::fs::write(dir.join("empty.txt"), b"").unwrap();
            std::fs::write(dir.join("slow.bin"), &slow_body).unwrap();

            let big_csp = "default-src 'self'; ".repeat(64);
            let big_csp = big_csp.trim();
            // 200ms grace/idle with `minBodyRate 8KiB/s`: draining 256 KiB -> 128 KiB
            // at ~300 KiB/s (12 KiB every 40ms) takes ~440ms (>2x grace). Crediting
            // `wrote_bytes` while `read_paused` keeps this honest client alive until
            // `WINDOW_UPDATE` behind the pause is read.
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 200ms\n    minBodyRate 8KiB/s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  \
                   header Content-Security-Policy \"{big_csp}\"\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12355".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            let mut bodies: BTreeMap<u32, (Vec<u8>, bool)> = BTreeMap::new();
            let mut saw_goaway = false;

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         bodies: &mut BTreeMap<u32, (Vec<u8>, bool)>,
                         saw_goaway: &mut bool| {
                let written = peer.written();
                let mut rest = &written[*cursor..];
                while rest.len() >= frame::HEADER_LEN {
                    let hdr =
                        frame::FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                    let end = frame::HEADER_LEN + hdr.length as usize;
                    if end > rest.len() {
                        break;
                    }
                    let payload = &rest[frame::HEADER_LEN..end];
                    *cursor += end;
                    rest = &rest[end..];
                    match hdr.kind {
                        frame::HEADERS => {
                            let mut list = FieldList::default();
                            dec.decode(payload, 64 * 1024, &mut list).unwrap();
                            let entry = bodies.entry(hdr.stream).or_default();
                            if hdr.has(frame::END_STREAM) {
                                entry.1 = true;
                            }
                        }
                        frame::DATA => {
                            let entry = bodies.entry(hdr.stream).or_default();
                            entry.0.extend_from_slice(payload);
                            if hdr.has(frame::END_STREAM) {
                                entry.1 = true;
                            }
                        }
                        frame::GOAWAY => *saw_goaway = true,
                        _ => {}
                    }
                }
            };

            // 1. Warm `/empty.txt` on stream 1 and set 16 KiB initial stream window.
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 16 * 1024)]);
            frame::window_update(&mut init, 0, 2 * 1024 * 1024);
            init.extend_from_slice(&encode_req(&mut enc, 1, b"GET", b"/empty.txt"));
            peer.push_input(&init);
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                if bodies.get(&1).is_some_and(|e| e.1) {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // 2. Open stream 3 for `/slow.bin` (64 KiB): drains 16 KiB then blocks
            // at 0 stream window (`pending_flow == true`).
            peer.push_input(&encode_req(&mut enc, 3, b"GET", b"/slow.bin"));
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                if bodies.get(&3).is_some_and(|e| e.0.len() == 16 * 1024) {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!bodies[&3].1);

            // 3. Freeze writes, push 300 pipelined HEADs (~400 KiB output -> trips
            // `output_paused`) followed by `WINDOW_UPDATE(3)` sitting behind the pause.
            peer.set_write_budget(Some(0));
            const HEADS: u32 = 300;
            let mut burst = Vec::with_capacity(HEADS as usize * 16 + 16);
            for i in 0..HEADS {
                burst.extend_from_slice(&encode_req(&mut enc, 5 + i * 2, b"HEAD", b"/empty.txt"));
            }
            frame::window_update(&mut burst, 3, 256 * 1024);
            peer.push_input(&burst);
            tokio::time::sleep(Duration::from_millis(20)).await;

            // 4. Drain slowly at 12 KiB per 40ms (~300 KiB/s >> 8 KiB/s minBodyRate)
            // for 12 steps (480ms > 2.4x the 200ms stall grace) so output crosses
            // 256 KiB -> 128 KiB hysteresis slowly while stream 3 stays blocked.
            for step in 0..12 {
                peer.set_write_budget(Some(12 * 1024));
                tokio::time::sleep(Duration::from_millis(40)).await;
                drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                assert!(
                    !saw_goaway,
                    "slow honest client draining paused output must not get GOAWAY (step {step})"
                );
            }

            // 5. Release full write speed and verify stream 3 + all 300 HEADs finish cleanly!
            peer.set_write_budget(None);
            let dl = tokio::time::Instant::now() + Duration::from_secs(3);
            let expected_done = 2 + HEADS as usize;
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut bodies, &mut saw_goaway);
                if bodies.values().filter(|e| e.1).count() >= expected_done {
                    break;
                }
                assert!(!saw_goaway, "must finish without GOAWAY");
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!saw_goaway);
            assert_eq!(bodies[&3].0, slow_body);

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly on EOF")
                .unwrap();
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn inline_h2_dynamic_hpack_vectored_shared_and_batch_scratch_panic_recovery() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        use crate::module::{Module, ModuleRegistry, ModuleResponse};

        struct OkMod;
        impl Module for OkMod {
            fn needs_headers(&self) -> bool {
                false
            }

            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.push_header(b"X-Good", b"yes");
                resp.set_body(b"ok");
            }
        }

        struct PanicMod;
        impl Module for PanicMod {
            fn needs_headers(&self) -> bool {
                false
            }

            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.push_header(b"X-Tainted", b"leak");
                resp.set_body(b"tainted-body");
                panic!("simulated mid-batch module panic");
            }
        }

        fn encode_req(enc: &mut Encoder, stream: u32, path: &[u8]) -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"http"),
                    (b":authority", b"app.test"),
                    (b":path", path),
                ]
                .into_iter(),
                &mut block,
            );
            let mut out = Vec::new();
            frame::headers(&mut out, stream, &block, true, 16_384);
            out
        }

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-vec-dyn-unit-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let asset: Vec<u8> = (0..24 * 1024usize).map(|i| (i * 31 % 251) as u8).collect();
            std::fs::write(dir.join("asset.bin"), &asset).unwrap();

            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 2s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  \
                   header X-Site s1\n  \
                   module /ok ok_mod\n  \
                   module /panic panic_mod\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let mut reg = ModuleRegistry::new();
            reg.register("ok_mod", Arc::new(OkMod));
            reg.register("panic_mod", Arc::new(PanicMod));
            let server = Server::new_with_modules(
                caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap(),
                reg,
            )
            .unwrap();

            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12356".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            type StreamMap = BTreeMap<u32, (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, usize, bool)>;
            let mut responses: StreamMap = BTreeMap::new();

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         responses: &mut StreamMap| {
                let written = peer.written();
                let mut rest = &written[*cursor..];
                while rest.len() >= frame::HEADER_LEN {
                    let hdr =
                        frame::FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                    let end = frame::HEADER_LEN + hdr.length as usize;
                    if end > rest.len() {
                        break;
                    }
                    let payload = &rest[frame::HEADER_LEN..end];
                    *cursor += end;
                    rest = &rest[end..];
                    match hdr.kind {
                        frame::HEADERS => {
                            let mut list = FieldList::default();
                            dec.decode(payload, 64 * 1024, &mut list).unwrap();
                            let entry = responses.entry(hdr.stream).or_default();
                            entry.0 = list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                            entry.2 += end;
                            if hdr.has(frame::END_STREAM) {
                                entry.3 = true;
                            }
                        }
                        frame::DATA => {
                            let entry = responses.entry(hdr.stream).or_default();
                            entry.1.extend_from_slice(payload);
                            entry.2 += end;
                            if hdr.has(frame::END_STREAM) {
                                entry.3 = true;
                            }
                        }
                        _ => {}
                    }
                }
            };

            // Deliver ok + panic + 5 more ok streams in ONE single batch so
            // batch-hoisted PooledModuleScratch must discard tainted state on
            // stream 3 and re-take a clean scratch for streams 5..=13.
            let mut batch = PREFACE.to_vec();
            frame::settings(&mut batch, &[(setting::INITIAL_WINDOW_SIZE, 256 * 1024)]);
            frame::window_update(&mut batch, 0, 1024 * 1024);
            batch.extend_from_slice(&encode_req(&mut enc, 1, b"/ok"));
            batch.extend_from_slice(&encode_req(&mut enc, 3, b"/panic"));
            for sid in [5u32, 7, 9, 11, 13] {
                batch.extend_from_slice(&encode_req(&mut enc, sid, b"/ok"));
            }
            peer.push_input(&batch);

            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if [1u32, 3, 5, 7, 9, 11, 13]
                    .iter()
                    .all(|s| responses.get(s).is_some_and(|e| e.3))
                {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Stream 3 panicked: isolated 500 with site header and zero tainted fields.
            let s3_hdrs = &responses[&3].0;
            assert!(s3_hdrs.iter().any(|(n, v)| n == b":status" && v == b"500"));
            assert!(s3_hdrs.iter().any(|(n, v)| n == b"x-site" && v == b"s1"));
            assert!(!s3_hdrs.iter().any(|(n, _)| n == b"x-tainted"));
            assert_eq!(responses[&3].1, b"500 Internal Server Error\n");

            // Streams 1 and 5..=13 succeeded cleanly with zero taint and dynamic HPACK compression.
            for sid in [1u32, 5, 7, 9, 11, 13] {
                let (hdrs, body, _, _) = &responses[&sid];
                assert!(hdrs.iter().any(|(n, v)| n == b":status" && v == b"200"));
                assert!(
                    hdrs.iter()
                        .any(|(n, v)| n == b"content-type" && v == b"text/plain")
                );
                assert!(hdrs.iter().any(|(n, v)| n == b"x-good" && v == b"yes"));
                assert!(hdrs.iter().any(|(n, v)| n == b"x-site" && v == b"s1"));
                assert!(hdrs.iter().any(|(n, _)| n == b"date"));
                assert!(!hdrs.iter().any(|(n, _)| n == b"x-tainted"));
                assert_eq!(body.as_slice(), b"ok");
            }
            let first_wire = responses[&1].2;
            let steady_wire = responses[&13].2;
            assert!(
                steady_wire < first_wire / 2,
                "dynamic HPACK must shrink steady module wire bytes: first={first_wire} steady={steady_wire}"
            );
            // 9 B HEADERS hdr + 6 B indexed fields (:status, content-type, content-length, x-good, x-site, date) + 9 B DATA hdr + 2 B "ok" = 26 B.
            assert_eq!(
                steady_wire, 26,
                "expected 26 B steady wire bytes, got {steady_wire}"
            );

            // Warm 24 KiB static asset (stream 15) then hit inline zero-copy shared path (stream 17)
            // and confirm Driver::flush_output uses multi-slice poll_write_vectored bounded to 16 KiB.
            peer.push_input(&encode_req(&mut enc, 15, b"/asset.bin"));
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if responses.get(&15).is_some_and(|e| e.3) {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&15].1, asset);

            peer.push_input(&encode_req(&mut enc, 17, b"/asset.bin"));
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if responses.get(&17).is_some_and(|e| e.3) {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&17].1, asset);
            assert!(
                peer.max_iovecs() >= 4,
                "expected vectored multi slice write across HEADERS and multi record static body, got max_iovecs={}",
                peer.max_iovecs()
            );
            assert!(
                peer.max_write_slice() > caph_http::h2::server::TLS_RECORD_CHUNK,
                "expected multi record vectored write > 16 KiB in one syscall, got {}",
                peer.max_write_slice()
            );
            assert!(
                peer.max_write_slice() <= 256 * 1024,
                "expected vectored write bounded at OUTPUT_HIGH_WATER (256 KiB), got {}",
                peer.max_write_slice()
            );

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly on EOF")
                .unwrap();
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
