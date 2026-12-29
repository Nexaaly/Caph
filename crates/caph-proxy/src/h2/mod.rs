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

mod drive;
pub(crate) mod reactor;

use std::{
    any::Any,
    collections::HashMap,
    future::Future,
    io::IoSlice,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_config::{Http2AltSvc, Http2ContentLength};
use caph_http::{
    h2::{Connection, ErrorCode, Event},
    io::{Either, poll_read_buf, race, shutdown},
};
use tokio::{
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    time::Sleep,
};

use self::drive::*;
use crate::{
    admission::Admitted,
    conn::Stream,
    downstream::{ConnInfo, Downstream, Protocol},
    headers,
    mux::{Command, H2Payload, MuxStream, Shared},
    runtime::Shared as Server,
    server::{ConnGuard, log_access, serve_request},
};

/// Bounded cooperative service passes per Tokio [`Driver::poll`] wake so
/// escalated/fallback connections yield fairly while still completing read +
/// flush cycles cleanly (reactor slots use `H2_SERVICE_BUDGET = 1`).
const DRIVER_SERVICE_BUDGET: usize = 8;

/// Our stream IDs are HTTP/2's 31-bit ones, widened for the shared type.
fn id(stream: u64) -> u32 {
    stream as u32
}

fn code(error: ErrorCode) -> u64 {
    u64::from(error.to_u32())
}

fn make_shutdown_signal(server: &Server) -> Pin<Box<dyn Future<Output = ()> + Send>> {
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
}

async fn run_driver<S: Stream + 'static>(mut driver: Driver<S>) {
    std::future::poll_fn(|cx| driver.poll(cx)).await;
    if let Some((error, location)) = driver.conn.failure() {
        report_connection_failure(error, location, &driver.info.remote, driver.conn.trace());
    }
    // Streams still running learn that the connection is gone.
    for state in driver.streams.values() {
        state.shared.reset(code(ErrorCode::Cancel));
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
    // `Drop` resets streams on panic and drops `_admitted` + `_conn_guard` to
    // release admission and connection accounting cleanly.
}

/// Serves HTTP/2 on an accepted connection (ALPN `h2`) until it closes.
pub(crate) async fn serve<S: Stream + 'static>(
    server: Arc<Server>,
    mut io: S,
    info: ConnInfo,
    conn_guard: ConnGuard,
) {
    let mut is_ktls = false;
    if let Some(tls) = (&mut io as &mut dyn Any).downcast_mut::<caph_tls::ServerTcpTls>() {
        is_ktls = tls.is_ktls();
        tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
        // Discard handshake bytes once here so subsequent `take_written_bytes()`
        // calls preserve encrypted bytes flushed during `poll_read`.
        let _ = tls.take_written_bytes();
    } else if let Some(tls) =
        (&mut io as &mut dyn Any).downcast_mut::<caph_tls::ServerTls<tokio::net::TcpStream>>()
    {
        tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
        // Discard handshake bytes once here so subsequent `take_written_bytes()`
        // calls preserve encrypted bytes flushed during `TlsStream::poll_read`.
        let _ = tls.take_written_bytes();
    }
    if let Some(fd) = io.raw_fd() {
        let lowat = if is_ktls {
            H2_KTLS_TCP_NOTSENT_LOWAT
        } else {
            H2_TCP_NOTSENT_LOWAT
        };
        let _ = caph_sys::set_tcp_notsent_lowat(fd, lowat);
    }
    let now = Instant::now();
    let core = H2ConnCore::new(Arc::clone(&server), info, now);
    let idle = core.idle;
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let mut shutdown_rx = server.shutdown_signal();
    let shutting_down = *shutdown_rx.borrow_and_update();
    let shutdown_signal = make_shutdown_signal(&server);
    let mut core = core;
    core.shutting_down = shutting_down;
    let driver = Driver {
        core,
        shutdown_rx,
        _admitted: None,
        _conn_guard: conn_guard,
        io,
        commands,
        commands_tx,
        streams: HashMap::new(),
        header_timer: None,
        header_deadline: None,
        idle_timer: Box::pin(tokio::time::sleep(idle)),
        write_timer: None,
        write_timer_armed: false,
        abort_timer: None,
        eof_timer: None,
        shutdown_signal,
        grace_timer: None,
    };
    run_driver(driver).await;
}

/// Continues serving an established HTTP/2 connection escalated from
/// [`reactor::H2Reactor`] onto Tokio without losing buffered input, queued
/// output, HPACK state, pending events, active deadlines, or admission guards.
async fn serve_escalated<S: Stream + 'static>(
    mut core: H2ConnCore,
    io: S,
    admitted: Admitted,
    conn_guard: ConnGuard,
    deadlines: EscalatedDeadlines,
    initial_events: Vec<Event>,
) {
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let mut shutdown_rx = core.server.shutdown_signal();
    core.shutting_down |= *shutdown_rx.borrow_and_update();
    let shutdown_signal = make_shutdown_signal(&core.server);
    let idle_target = core
        .last_fast_activity
        .and_then(|last| last.checked_add(core.idle))
        .unwrap_or_else(|| Instant::now() + core.idle);
    let idle_timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
        idle_target,
    )));
    let write_timer_armed = deadlines.write_deadline.is_some();
    let write_timer = deadlines
        .write_deadline
        .map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d))));
    let grace_timer = deadlines
        .grace_deadline
        .map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d))));
    let eof_timer = deadlines
        .eof_deadline
        .map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d))));
    let abort_timer = deadlines
        .abort_deadline
        .map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d))));
    let mut driver = Driver {
        core,
        shutdown_rx,
        _admitted: Some(admitted),
        _conn_guard: conn_guard,
        io,
        commands,
        commands_tx,
        streams: HashMap::new(),
        header_timer: None,
        header_deadline: None,
        idle_timer,
        write_timer,
        write_timer_armed,
        abort_timer,
        eof_timer,
        shutdown_signal,
        grace_timer,
    };
    for event in initial_events {
        driver.dispatch(event);
    }
    while let Some(event) = driver.core.conn.poll_event() {
        driver.dispatch(event);
    }
    if driver.core.eof {
        // Peer clean EOF was already observed before escalation (for example,
        // a non fast request with an incomplete body followed by CleanEof in
        // the same reactor RX pass): guarantee a bounded EOF drain timer and
        // cancel every incomplete request stream, matching `handle_peer_eof()`.
        if driver.eof_timer.is_none() {
            let dur = driver.core.idle.min(SHUTDOWN_GRACE);
            driver.eof_timer = Some(Box::pin(tokio::time::sleep(dur)));
        }
        driver.cancel_incomplete_streams_on_eof();
    }
    run_driver(driver).await;
}

struct StreamState {
    shared: Arc<Shared>,
    is_head: bool,
    authority: Box<[u8]>,
}

struct Driver<S> {
    core: H2ConnCore,
    /// Lock free shutdown observer checked via `has_changed()` on `poll_read`.
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    _admitted: Option<Admitted>,
    _conn_guard: ConnGuard,
    io: S,
    commands: UnboundedReceiver<Command>,
    commands_tx: UnboundedSender<Command>,
    streams: HashMap<u32, StreamState>,
    /// Bounds preface, partial frame, and `CONTINUATION` completion by `read_header`.
    header_timer: Option<Pin<Box<Sleep>>>,
    header_deadline: Option<Instant>,
    idle_timer: Pin<Box<Sleep>>,
    /// Lazily allocated reusable timer bounding genuine write/flow stalls;
    /// logically disarmed via `write_timer_armed` instead of dropping per burst.
    write_timer: Option<Pin<Box<Sleep>>>,
    write_timer_armed: bool,
    /// Short bounded flush window for `GOAWAY(ENHANCE_YOUR_CALM)` after a slow abort.
    abort_timer: Option<Pin<Box<Sleep>>>,
    /// Bounds how long active streams and queued output may drain after clean peer EOF.
    eof_timer: Option<Pin<Box<Sleep>>>,
    shutdown_signal: Pin<Box<dyn Future<Output = ()> + Send>>,
    grace_timer: Option<Pin<Box<Sleep>>>,
}

impl<S> Deref for Driver<S> {
    type Target = H2ConnCore;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl<S> DerefMut for Driver<S> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.core
    }
}

impl<S> Drop for Driver<S> {
    fn drop(&mut self) {
        for state in self.streams.values() {
            state.shared.reset(code(ErrorCode::Cancel));
        }
    }
}

/// Shared staging interface for userspace TLS streams (`ServerTls<TcpStream>`
/// and `ServerTcpTls` non kTLS variants).
trait StagedTlsWrite {
    fn take_written_bytes(&mut self) -> usize;
    fn wants_write(&self) -> bool;
    fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize>;
    fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>>;
}

impl StagedTlsWrite for caph_tls::ServerTls<tokio::net::TcpStream> {
    #[inline]
    fn take_written_bytes(&mut self) -> usize {
        caph_tls::ServerTls::take_written_bytes(self)
    }

    #[inline]
    fn wants_write(&self) -> bool {
        caph_tls::ServerTls::wants_write(self)
    }

    #[inline]
    fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
        caph_tls::ServerTls::stage_write_vectored(self, bufs)
    }

    #[inline]
    fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        caph_tls::ServerTls::poll_flush_tls_records(self, cx)
    }
}

impl StagedTlsWrite for caph_tls::ServerTcpTls {
    #[inline]
    fn take_written_bytes(&mut self) -> usize {
        caph_tls::ServerTcpTls::take_written_bytes(self)
    }

    #[inline]
    fn wants_write(&self) -> bool {
        caph_tls::ServerTcpTls::wants_write(self)
    }

    #[inline]
    fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
        caph_tls::ServerTcpTls::stage_write_vectored(self, bufs)
    }

    #[inline]
    fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        caph_tls::ServerTcpTls::poll_flush_tls_records(self, cx)
    }
}

#[inline]
fn stage_tls_batch<T: StagedTlsWrite>(
    tls: &mut T,
    slices: &[IoSlice<'_>],
    offered: usize,
) -> std::io::Result<usize> {
    if slices.len() > 1 && offered <= H2_TLS_COALESCE_LIMIT {
        stage_tls_coalesced_small(tls, slices)
    } else {
        tls.stage_write_vectored(slices)
    }
}

#[inline(never)]
fn stage_tls_coalesced_small<T: StagedTlsWrite>(
    tls: &mut T,
    slices: &[IoSlice<'_>],
) -> std::io::Result<usize> {
    let mut scratch = [0u8; H2_TLS_COALESCE_LIMIT];
    let mut pos = 0usize;
    for s in slices {
        let next = pos + s.len();
        scratch[pos..next].copy_from_slice(s);
        pos = next;
    }
    tls.stage_write_vectored(&[IoSlice::new(&scratch[..pos])])
}

/// Resets `timer` to `deadline` and immediately re-polls it with `cx` so the
/// task waker stays registered and any already-elapsed deadline fires in the
/// same poll cycle without stranding the connection.
#[inline]
fn reset_and_poll_sleep(
    timer: &mut Pin<Box<Sleep>>,
    deadline: Instant,
    cx: &mut Context<'_>,
) -> bool {
    timer
        .as_mut()
        .reset(tokio::time::Instant::from_std(deadline));
    timer.as_mut().poll(cx).is_ready()
}

/// Direct vectored kTLS TX interface implemented by [`caph_tls::ServerTcpTls`]
/// (and test recorders verifying gather width and 16 KiB non final prefix trim).
trait KtlsVectoredWrite {
    fn take_written_bytes(&mut self) -> usize;
    fn wants_write(&self) -> bool;
    fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>>;
    fn poll_write_vectored_ktls(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>>;
}

impl KtlsVectoredWrite for caph_tls::ServerTcpTls {
    #[inline]
    fn take_written_bytes(&mut self) -> usize {
        caph_tls::ServerTcpTls::take_written_bytes(self)
    }

    #[inline]
    fn wants_write(&self) -> bool {
        caph_tls::ServerTcpTls::wants_write(self)
    }

    #[inline]
    fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        caph_tls::ServerTcpTls::poll_flush_tls_records(self, cx)
    }

    #[inline]
    fn poll_write_vectored_ktls(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        caph_tls::ServerTcpTls::poll_write_vectored_ktls(self, cx, bufs)
    }
}

/// Segmented vectored kTLS TX helper kept `#[inline(never)]` so the pure inline
/// single slice fast path never reserves a 1 KiB `[IoSlice; 64]` stack frame.
#[inline(never)]
fn write_segmented_ktls_once<T: KtlsVectoredWrite>(
    cx: &mut Context<'_>,
    conn: &mut Connection,
    tls: &mut T,
) -> Poll<std::io::Result<usize>> {
    let pending = conn.pending_output_len();
    let last_holder;
    let mut slices = [IoSlice::new(&[]); KTLS_OUTPUT_IOV_LIMIT];
    let (mut count, offered) = conn.fill_output_slices_capped(&mut slices, H2_KTLS_PLAINTEXT_BATCH);
    if count == 0 {
        return Poll::Ready(Ok(0));
    }
    if offered >= H2_TLS_RECORD_LEN && pending > offered {
        let rem = offered % H2_TLS_RECORD_LEN;
        if rem != 0 {
            let aligned = offered - rem;
            let (trimmed_count, last_keep) = plan_backward_trim(&slices, count, offered, aligned);
            count = trimmed_count;
            if count > 0 && last_keep < slices[count - 1].len() {
                last_holder = slices[count - 1];
                slices[count - 1] = IoSlice::new(&last_holder[..last_keep]);
            }
        }
    }
    tls.poll_write_vectored_ktls(cx, &slices[..count])
}

/// Zero copy Linux kTLS TX path: uses direct single slice `send(2)` without
/// `[IoSlice; 64]` stack setup when `OutputQueue` is pure inline, writes up to
/// 64 vectored slices / 256 KiB otherwise, trims non final prefixes to `16 KiB`
/// record multiples, and never holds a `< 16 KiB` tail across passes.
fn flush_output_ktls<T: KtlsVectoredWrite>(
    cx: &mut Context<'_>,
    conn: &mut Connection,
    tls: &mut T,
    aborted_slow: bool,
    force_linger_abort: &mut bool,
) -> FlushOutcome {
    conn.seal_terminal();
    // Capture any control plane bytes (e.g. KeyUpdate) flushed during `poll_read`.
    let mut wrote_bytes = tls.take_written_bytes();

    if tls.wants_write() {
        match tls.poll_flush_tls_records(cx) {
            Poll::Ready(Ok(())) => {
                wrote_bytes += tls.take_written_bytes();
            }
            Poll::Ready(Err(_)) => {
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return FlushOutcome::Done;
            }
            Poll::Pending => {
                wrote_bytes += tls.take_written_bytes();
                return FlushOutcome::Running {
                    wrote_bytes,
                    out_empty: !conn.has_buffered_output(),
                    flush_pending: true,
                };
            }
        }
    }

    let mut flush_pending = false;
    while conn.has_buffered_output() {
        let poll_res = if let Some(inline) = conn.inline_output_slice() {
            let mut send_len = inline.len().min(H2_KTLS_PLAINTEXT_BATCH);
            if inline.len() > send_len && send_len >= H2_TLS_RECORD_LEN {
                send_len -= send_len % H2_TLS_RECORD_LEN;
            }
            let single = [IoSlice::new(&inline[..send_len])];
            tls.poll_write_vectored_ktls(cx, &single)
        } else {
            write_segmented_ktls_once(cx, conn, tls)
        };
        match poll_res {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                let _ = tls.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return FlushOutcome::Done;
            }
            Poll::Ready(Ok(n)) => {
                conn.advance_output(n);
                // Drain `written_to_io` (which already includes `n` plus any
                // proactive TLS 1.3 KeyUpdate bytes) so the next pass never
                // double counts `n`.
                let io_bytes = tls.take_written_bytes();
                wrote_bytes += io_bytes.max(n);
            }
            Poll::Pending => {
                wrote_bytes += tls.take_written_bytes();
                flush_pending = true;
                break;
            }
        }
    }

    let out_empty = !conn.has_buffered_output();
    if out_empty && !flush_pending && conn.is_finished() {
        return FlushOutcome::Done;
    }
    FlushOutcome::Running {
        wrote_bytes,
        out_empty,
        flush_pending,
    }
}

/// Userspace `rustls` / `UnbufferedServerTls` write path with bounded `64 KiB`
/// staging: trims non final multi batch prefixes (`pending > offered`) to exact
/// `16 KiB` TLS record multiples without ever holding a `< 16 KiB` tail.
fn flush_output_tls<T: StagedTlsWrite>(
    cx: &mut Context<'_>,
    conn: &mut Connection,
    tls: &mut T,
    aborted_slow: bool,
    force_linger_abort: &mut bool,
) -> FlushOutcome {
    conn.seal_terminal();
    // Preserve encrypted bytes flushed to the socket inside `poll_read`
    // since the previous pass (handshake bytes were discarded once in `serve`).
    let mut wrote_bytes = tls.take_written_bytes();

    // Drain any pending encrypted TLS records FIRST before staging new
    // plaintext so we never allocate `Vec<&[u8]>` or bloat live ciphertext
    // while `rustls` already has unsent records waiting on the socket.
    if tls.wants_write() {
        match tls.poll_flush_tls_records(cx) {
            Poll::Ready(Ok(())) => {
                wrote_bytes += tls.take_written_bytes();
            }
            Poll::Ready(Err(_)) => {
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return FlushOutcome::Done;
            }
            Poll::Pending => {
                wrote_bytes += tls.take_written_bytes();
                return FlushOutcome::Running {
                    wrote_bytes,
                    out_empty: !conn.has_buffered_output(),
                    flush_pending: true,
                };
            }
        }
    }

    let mut flush_pending = false;
    while conn.has_buffered_output() {
        let pending = conn.pending_output_len();
        let last_holder;
        let mut slices = [IoSlice::new(&[]); OUTPUT_IOV_LIMIT];
        let (mut count, mut offered) =
            conn.fill_output_slices_capped(&mut slices, H2_TLS_PLAINTEXT_BATCH);
        if count == 0 {
            break;
        }
        if offered >= H2_TLS_RECORD_LEN && pending > offered {
            let rem = offered % H2_TLS_RECORD_LEN;
            if rem != 0 {
                // `OUTPUT_IOV_LIMIT` truncated a multi batch gather mid record;
                // trim backward in one pass to the exact 16 KiB multiple.
                let aligned = offered - rem;
                let (trimmed_count, last_keep) =
                    plan_backward_trim(&slices, count, offered, aligned);
                count = trimmed_count;
                if count > 0 && last_keep < slices[count - 1].len() {
                    last_holder = slices[count - 1];
                    slices[count - 1] = IoSlice::new(&last_holder[..last_keep]);
                }
                offered = aligned;
            }
        }
        let accepted = match stage_tls_batch(tls, &slices[..count], offered) {
            Ok(n) => n,
            Err(_) => {
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return FlushOutcome::Done;
            }
        };
        if accepted > 0 {
            conn.advance_output(accepted);
        }
        if tls.wants_write() {
            match tls.poll_flush_tls_records(cx) {
                Poll::Ready(Ok(())) => {
                    let flushed = tls.take_written_bytes();
                    wrote_bytes += flushed;
                    if accepted == 0 && flushed == 0 {
                        break;
                    }
                }
                Poll::Ready(Err(_)) => {
                    if aborted_slow {
                        *force_linger_abort = true;
                    }
                    return FlushOutcome::Done;
                }
                Poll::Pending => {
                    wrote_bytes += tls.take_written_bytes();
                    flush_pending = true;
                    break;
                }
            }
        } else if accepted == 0 {
            break;
        }
    }

    let out_empty = !conn.has_buffered_output();
    if out_empty && !flush_pending && conn.is_finished() {
        return FlushOutcome::Done;
    }
    FlushOutcome::Running {
        wrote_bytes,
        out_empty,
        flush_pending,
    }
}

impl<S: Stream + 'static> Driver<S> {
    #[inline]
    fn arm_write_timer(&mut self, deadline: tokio::time::Instant) {
        match self.write_timer.as_mut() {
            Some(timer) => timer.as_mut().reset(deadline),
            None => self.write_timer = Some(Box::pin(tokio::time::sleep_until(deadline))),
        }
        self.write_timer_armed = true;
    }

    #[inline]
    fn disarm_write_timer(&mut self) {
        self.write_timer_armed = false;
    }

    #[cold]
    #[inline(never)]
    fn abort_slow_connection(&mut self, already_failed: bool) {
        self.core.mark_aborted_slow(already_failed);
        self.write_timer = None;
        self.write_timer_armed = false;
        self.header_timer = None;
        self.header_deadline = None;
        self.abort_timer = Some(Box::pin(tokio::time::sleep(ABORT_FLUSH)));
    }

    #[inline]
    fn query_notsent_bytes(&self) -> Option<u32> {
        self.io
            .raw_fd()
            .and_then(|fd| caph_sys::tcp_notsent_bytes(fd).ok())
    }

    #[inline]
    fn sample_stall_notsent(&self) -> StallNotsent {
        match self.query_notsent_bytes() {
            Some(n) => StallNotsent::Baseline(n),
            None => StallNotsent::Unavailable,
        }
    }

    #[inline]
    fn stall_timer_wait(&self, wait: Duration) -> Duration {
        self.core.stall_timer_wait(wait, self.io.raw_fd().is_some())
    }

    fn take_net_progress(
        &mut self,
        progress_bytes: usize,
        wrote_bytes: usize,
        keep_stalled: bool,
    ) -> usize {
        let fd = self.io.raw_fd();
        self.core
            .take_net_progress_with(progress_bytes, wrote_bytes, keep_stalled, || {
                fd.and_then(|fd| caph_sys::tcp_notsent_bytes(fd).ok())
            })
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
        socket_stalled: bool,
        wrote_bytes: usize,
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
            let net_progress = self.take_net_progress(progress_bytes, wrote_bytes, true);
            if let Some(started) = self.write_stall_at.take() {
                if !self
                    .write_watch
                    .account_progress(started.elapsed(), net_progress)
                {
                    self.abort_slow_connection(false);
                    return StallPoll::Aborted;
                }
            } else {
                self.write_watch.credit_bytes(net_progress);
            }
            let wait = self.write_watch.next_wait(limit);
            self.write_stall_at = Some(Instant::now());
            let arm_wait = self.stall_timer_wait(wait);
            let next = tokio::time::Instant::now() + arm_wait;
            self.arm_write_timer(next);
        } else if self.write_stall_at.is_none() {
            let wait = self.write_watch.next_wait(limit);
            self.write_stall_at = Some(Instant::now());
            self.stall_notsent = if !self.closing && self.write_watch.is_enabled() {
                self.sample_stall_notsent()
            } else {
                StallNotsent::Unavailable
            };
            let next = tokio::time::Instant::now() + wait;
            self.arm_write_timer(next);
        }
        let timer_ready = self.write_timer_armed
            && self
                .write_timer
                .as_mut()
                .is_some_and(|timer| timer.as_mut().poll(cx).is_ready());
        if timer_ready {
            let started = self.write_stall_at.take();
            if !self.closing
                && let Some(started) = started
            {
                match self.stall_notsent {
                    StallNotsent::Unsampled => {
                        if self.write_watch.charge(started.elapsed()) {
                            self.stall_notsent = self.sample_stall_notsent();
                            let wait = self.write_watch.next_wait(limit);
                            if !wait.is_zero() {
                                let next = tokio::time::Instant::now() + wait;
                                self.arm_write_timer(next);
                                if self
                                    .write_timer
                                    .as_mut()
                                    .is_some_and(|timer| timer.as_mut().poll(cx).is_pending())
                                {
                                    self.write_stall_at = Some(Instant::now());
                                    return StallPoll::Continue;
                                }
                            }
                        }
                        self.abort_slow_connection(false);
                        return StallPoll::Aborted;
                    }
                    StallNotsent::Baseline(baseline) => {
                        let now_notsent = self.query_notsent_bytes();
                        self.stall_notsent = match now_notsent {
                            Some(n) => StallNotsent::Baseline(n),
                            None => StallNotsent::Unavailable,
                        };
                        let kernel_drained =
                            now_notsent.map_or(0, |now| baseline.saturating_sub(now) as usize);
                        if kernel_drained > 0 {
                            self.notsent_credited_bytes =
                                self.notsent_credited_bytes.saturating_add(kernel_drained);
                            if self
                                .write_watch
                                .account_progress(started.elapsed(), kernel_drained)
                            {
                                let wait = self.write_watch.next_wait(limit);
                                if !wait.is_zero() {
                                    let next = tokio::time::Instant::now() + wait;
                                    self.arm_write_timer(next);
                                    if self
                                        .write_timer
                                        .as_mut()
                                        .is_some_and(|timer| timer.as_mut().poll(cx).is_pending())
                                    {
                                        self.write_stall_at = Some(Instant::now());
                                        return StallPoll::Continue;
                                    }
                                }
                            }
                            self.abort_slow_connection(false);
                            return StallPoll::Aborted;
                        }
                        let _ = self.write_watch.charge(started.elapsed());
                        self.abort_slow_connection(false);
                        return StallPoll::Aborted;
                    }
                    StallNotsent::Unavailable => {
                        let _ = self.write_watch.charge(started.elapsed());
                        self.abort_slow_connection(false);
                        return StallPoll::Aborted;
                    }
                }
            }
            if let Some(started) = started {
                let _ = self.write_watch.charge(started.elapsed());
            }
            if self.closing {
                self.disarm_write_timer();
                if socket_stalled {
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
        self.trim_idle_caches();
        self.write_stall_at = None;
        self.was_socket_stalled = false;
        self.stall_notsent = StallNotsent::Unavailable;
        self.notsent_credited_bytes = 0;
        self.write_timer = None;
        self.write_timer_armed = false;
        self.partial_frame_started = None;
        self.header_timer = None;
        self.header_deadline = None;
        self.eof_timer = Some(Box::pin(tokio::time::sleep(self.idle.min(SHUTDOWN_GRACE))));
        self.cancel_incomplete_streams_on_eof();
        self.conn.shutdown_now();
    }

    fn cancel_incomplete_streams_on_eof(&mut self) {
        let incomplete: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, state)| {
                let ended = state
                    .shared
                    .inbound
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .ended;
                (!ended).then_some(id)
            })
            .collect();
        for id in incomplete {
            if let Some(state) = self.streams.get(&id) {
                state.shared.reset(code(ErrorCode::Cancel));
            }
            self.conn.reset(id, ErrorCode::Cancel);
        }
    }

    #[cold]
    #[inline(never)]
    fn expire_header_deadline(&mut self, now: Instant) {
        let read_header = self.core.read_header;
        let already_failed = self.core.conn.expire_continuation(now, read_header);
        self.abort_slow_connection(already_failed);
    }

    #[cold]
    #[inline(never)]
    fn on_idle_timeout(&mut self) -> bool {
        let mut fired = false;
        if !self.closing && !self.aborted_slow {
            self.closing = true;
            self.write_stall_at = None;
            self.was_socket_stalled = false;
            self.stall_notsent = StallNotsent::Unavailable;
            self.notsent_credited_bytes = 0;
            self.write_timer = None;
            self.write_timer_armed = false;
            self.conn.shutdown_now();
            fired = true;
        }
        let idle = self.core.idle;
        self.idle_timer
            .as_mut()
            .reset(tokio::time::Instant::now() + idle);
        fired
    }

    #[cold]
    #[inline(never)]
    fn on_grace_timeout(&mut self) -> bool {
        let mut fired = false;
        if !self.closing && !self.aborted_slow {
            self.closing = true;
            self.write_stall_at = None;
            self.was_socket_stalled = false;
            self.stall_notsent = StallNotsent::Unavailable;
            self.notsent_credited_bytes = 0;
            self.write_timer = None;
            self.write_timer_armed = false;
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

    /// Writes pending HTTP/2 output segments via zero copy kTLS vectored sends
    /// (`flush_output_ktls`), bounded `64 KiB` TLS staging
    /// (`flush_output_tls`), or generic vectored transport writes without
    /// copying shared `Arc<[u8]>` bodies.
    #[inline]
    fn flush_output(&mut self, cx: &mut Context<'_>) -> FlushOutcome {
        if let Some(tls) = (&mut self.io as &mut dyn Any).downcast_mut::<caph_tls::ServerTcpTls>() {
            if tls.is_ktls() {
                return flush_output_ktls(
                    cx,
                    &mut self.core.conn,
                    tls,
                    self.core.aborted_slow,
                    &mut self.core.force_linger_abort,
                );
            }
            return flush_output_tls(
                cx,
                &mut self.core.conn,
                tls,
                self.core.aborted_slow,
                &mut self.core.force_linger_abort,
            );
        }
        if let Some(tls) = (&mut self.io as &mut dyn Any)
            .downcast_mut::<caph_tls::ServerTls<tokio::net::TcpStream>>()
        {
            return flush_output_tls(
                cx,
                &mut self.core.conn,
                tls,
                self.core.aborted_slow,
                &mut self.core.force_linger_abort,
            );
        }
        self.core.conn.seal_terminal();
        let mut wrote_bytes = 0usize;
        while self.core.conn.has_buffered_output() {
            let mut slices = [IoSlice::new(&[]); OUTPUT_IOV_LIMIT];
            let count = self.core.conn.fill_output_slices(&mut slices);
            if count == 0 {
                break;
            }
            match Pin::new(&mut self.io).poll_write_vectored(cx, &slices[..count]) {
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                    if self.core.aborted_slow {
                        self.core.force_linger_abort = true;
                    }
                    return FlushOutcome::Done;
                }
                Poll::Ready(Ok(n)) => {
                    self.core.conn.advance_output(n);
                    wrote_bytes += n;
                }
                Poll::Pending => break,
            }
        }
        let out_empty = !self.core.conn.has_buffered_output();
        let mut flush_pending = false;
        if out_empty {
            if S::NEEDS_FLUSH {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Err(_)) => {
                        if self.core.aborted_slow {
                            self.core.force_linger_abort = true;
                        }
                        return FlushOutcome::Done;
                    }
                    Poll::Ready(Ok(())) => {
                        if self.core.conn.is_finished() {
                            return FlushOutcome::Done;
                        }
                    }
                    Poll::Pending => flush_pending = true,
                }
            } else if self.core.conn.is_finished() {
                return FlushOutcome::Done;
            }
        }
        FlushOutcome::Running {
            wrote_bytes,
            out_empty,
            flush_pending,
        }
    }

    fn process_input(&mut self, now: Instant) -> usize {
        if !self.core.shutting_down && self.shutdown_rx.has_changed().unwrap_or(true) {
            self.core.shutting_down = *self.shutdown_rx.borrow_and_update();
        }
        let grace_active = self.grace_timer.is_some();
        self.core.process_input_with_grace(now, grace_active)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut service_iters = 0usize;
        let mut read_would_block = false;
        loop {
            let mut progress = false;

            if !self.streams.is_empty() {
                while let Poll::Ready(Some(command)) = self.commands.poll_recv(cx) {
                    self.apply(command);
                    progress = true;
                }
            }
            self.conn.flush_batched();
            self.core.flush_pending_altsvc();
            let direct_drained = self.conn.take_direct_drained();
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
            let socket_stalled = !out_empty || flush_pending;
            let runnable_output =
                !socket_stalled && wrote_bytes > 0 && self.conn.has_runnable_output();
            if runnable_output {
                progress = true;
            }
            if self.aborted_slow {
                if self.poll_abort_timer(cx) {
                    return Poll::Ready(());
                }
            } else {
                let pending_output = self.conn.has_pending_output();
                let genuinely_stalled = socket_stalled || (pending_output && !runnable_output);
                let was_socket_stalled = self.was_socket_stalled;
                self.was_socket_stalled = socket_stalled;
                let progress_bytes = if genuinely_stalled
                    && !socket_stalled
                    && !was_socket_stalled
                    && !read_paused
                {
                    drained_bytes
                } else {
                    wrote_bytes
                };
                if !genuinely_stalled {
                    let net_progress = self.take_net_progress(progress_bytes, wrote_bytes, false);
                    if let Some(started) = self.write_stall_at.take() {
                        if !self
                            .write_watch
                            .account_progress(started.elapsed(), net_progress)
                        {
                            self.abort_slow_connection(false);
                            continue;
                        }
                    } else if net_progress > 0 {
                        self.write_watch.credit_bytes(net_progress);
                    }
                    self.disarm_write_timer();
                    if self.conn.active_streams() == 0 {
                        self.write_watch.reset();
                        self.notsent_credited_bytes = 0;
                        self.stall_notsent = StallNotsent::Unavailable;
                    }
                } else {
                    match self.poll_write_stall(cx, socket_stalled, wrote_bytes, progress_bytes) {
                        StallPoll::Continue => {}
                        StallPoll::Aborted => {
                            continue;
                        }
                        StallPoll::Close => return Poll::Ready(()),
                    }
                }
            }
            if let Some(timer) = self.eof_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(());
            }

            service_iters += 1;
            if service_iters >= DRIVER_SERVICE_BUDGET {
                let timer_fired = self.poll_timers(cx);
                let can_process_buf = self.core.can_process_buffered_input();
                let may_read = self.conn.wants_read()
                    && (can_process_buf
                        || (!self.buffered_input_ready && !self.eof && !read_would_block));
                if progress || timer_fired || may_read || runnable_output {
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }

            // Skip wasted `recvmsg -> EAGAIN` on the first pass while runnable
            // output is actively draining, then allow bounded reads on
            // subsequent passes so control frames (RST_STREAM, PING, GOAWAY,
            // WINDOW_UPDATE, KeyUpdate) and peer EOF never starve.
            if runnable_output && service_iters == 1 {
                continue;
            }

            if self.conn.wants_read() {
                let can_process_buffered = self.core.can_process_buffered_input()
                    || (self.core.buffered_has_complete_frame()
                        && self.conn.pending_output_len()
                            < caph_http::h2::server::INTAKE_PAUSE_WATER);
                if can_process_buffered {
                    self.buffered_input_ready = false;
                    let used = self.process_input(Instant::now());
                    if used > 0 {
                        progress = true;
                    }
                } else if !self.buffered_input_ready && !self.eof && !read_would_block {
                    let desired = if self.core.input.capacity() < H2_INPUT_CAP
                        && !self.core.has_unconsumed_input()
                    {
                        H2_INPUT_CAP
                    } else {
                        H2_INPUT_DESIRED_SPARE
                    };
                    let max_add = self.core.prepare_input_for_read(desired);
                    if max_add > 0 {
                        let was_flushed = self.io.is_flushed();
                        let read_res = if let Some(tls) =
                            (&mut self.io as &mut dyn Any).downcast_mut::<caph_tls::ServerTcpTls>()
                            && tls.is_ktls()
                        {
                            debug_assert!(self.core.input.len() < self.core.input.capacity());
                            tls.poll_read_vec_ktls(cx, &mut self.core.input)
                        } else {
                            debug_assert!(self.core.input.len() < self.core.input.capacity());
                            poll_read_buf(Pin::new(&mut self.io), cx, &mut self.core.input)
                        };
                        match read_res {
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
                                let _ = self.process_input(Instant::now());
                                progress = true;
                            }
                            Poll::Pending => {
                                read_would_block = true;
                                if was_flushed && !self.io.is_flushed() {
                                    // A peer TLS control record (for example TLS 1.3
                                    // KeyUpdate(1)) queued an outbound control record
                                    // whose opportunistic send hit WouldBlock: loop
                                    // once more to call `flush_output` and register
                                    // WRITABLE before parking.
                                    progress = true;
                                }
                            }
                        }
                    }
                }
            }

            if !progress {
                if self.poll_timers(cx) {
                    continue;
                }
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
            self.idle_dirty = true;
        } else {
            let now_opt = if self.idle_dirty {
                self.idle_dirty = false;
                let now = Instant::now();
                self.last_fast_activity = Some(now);
                Some(now)
            } else {
                None
            };
            let output_idle = !self.conn.has_buffered_output() && !self.conn.has_pending_output();
            let trim_delay = self.idle_cache_trim_delay();
            if output_idle
                && self.has_trimmable_caches()
                && !self.idle_cache_armed
                && !trim_delay.is_zero()
            {
                let base = *self
                    .last_fast_activity
                    .get_or_insert_with(|| now_opt.unwrap_or_else(Instant::now));
                if let Some(trim_at) = base.checked_add(trim_delay) {
                    self.idle_timer
                        .as_mut()
                        .reset(tokio::time::Instant::from_std(trim_at));
                    self.idle_cache_armed = true;
                }
            }
            if self.idle_timer.as_mut().poll(cx).is_ready() {
                let now = Instant::now();
                let idle_deadline = self
                    .last_fast_activity
                    .and_then(|last| last.checked_add(self.idle));
                if let Some(deadline) = idle_deadline
                    && deadline > now
                {
                    let mut next_deadline = deadline;
                    if self.has_trimmable_caches() && !trim_delay.is_zero() {
                        let trim_deadline = self
                            .last_fast_activity
                            .and_then(|last| last.checked_add(trim_delay));
                        match trim_deadline {
                            Some(t) if t > now => {
                                next_deadline = next_deadline.min(t);
                                self.idle_cache_armed = true;
                            }
                            _ if output_idle => {
                                self.trim_idle_caches();
                            }
                            _ => {
                                if let Some(recheck) = now.checked_add(trim_delay) {
                                    next_deadline = next_deadline.min(recheck);
                                }
                                self.idle_cache_armed = true;
                            }
                        }
                    } else {
                        self.idle_cache_armed = false;
                    }
                    if reset_and_poll_sleep(&mut self.idle_timer, next_deadline, cx) {
                        fired = true;
                    }
                } else {
                    self.trim_idle_caches();
                    fired |= self.on_idle_timeout();
                }
            }
        }
        if self.grace_timer.is_none()
            && !self.closing
            && !self.aborted_slow
            && (self.shutdown_signal.as_mut().poll(cx).is_ready() || self.io.near_rekey_limit())
        {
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
            } => {
                if self.server.generation() != self.seen_gen {
                    self.refresh_runtime();
                }
                let http2_cfg = self.runtime.config.global.http2;
                let stream_id = id(stream);
                let is_head = self.streams.get(&stream_id).is_some_and(|s| s.is_head);
                let strip_content_length = http2_cfg.content_length == Http2ContentLength::Minimal
                    && !end
                    && !is_head
                    && status >= 200
                    && !matches!(status, 204 | 205 | 206 | 304)
                    && !fields
                        .iter()
                        .any(|(name, value)| name == b"content-length" && value == b"0");
                let accepted = if strip_content_length {
                    let filtered = fields.iter().filter(|&(name, _)| name != b"content-length");
                    self.conn.send_response(stream_id, status, filtered, end)
                } else {
                    self.conn
                        .send_response(stream_id, status, fields.iter(), end)
                };
                if accepted
                    && http2_cfg.alt_svc == Http2AltSvc::Frame
                    && status >= 200
                    && status != 400
                    && status != 421
                    && self.sent_altsvc_origins.len() + self.pending_altsvc_origins.len()
                        < MAX_ALTSVC_ORIGINS
                    && self
                        .info
                        .alt_svc
                        .as_deref()
                        .is_some_and(|v| !headers::trim_ows(v.as_bytes()).is_empty())
                    && let Some(state) = self.streams.get(&stream_id)
                    && !state.authority.is_empty()
                    && !self
                        .sent_altsvc_origins
                        .iter()
                        .chain(self.pending_altsvc_origins.iter())
                        .any(|o| matches_altsvc_origin(o, self.info.tls, &state.authority))
                    && let Some(origin) = format_altsvc_origin(self.info.tls, &state.authority)
                {
                    self.pending_altsvc_origins.push(origin);
                }
                (stream, accepted)
            }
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
                if !accepted && let Some(state) = self.streams.get(&id(stream)) {
                    state.shared.queued.fetch_sub(len, Ordering::AcqRel);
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
        if !accepted && let Some(state) = self.streams.get(&id(stream)) {
            state.shared.reset(code(ErrorCode::Cancel));
        }
    }

    fn dispatch(&mut self, event: Event) {
        match event {
            Event::Request {
                stream,
                request,
                end_stream,
            } => {
                if self.server.generation() != self.seen_gen {
                    self.refresh_runtime();
                }
                let http2_cfg = self.runtime.config.global.http2;
                let is_head = request.head.method() == b"HEAD";
                let authority: Box<[u8]> =
                    if http2_cfg.alt_svc == Http2AltSvc::Frame && self.info.alt_svc.is_some() {
                        request.head.host().unwrap_or(&[]).into()
                    } else {
                        Box::default()
                    };
                let shared = Arc::new(Shared::default());
                shared
                    .inbound
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .ended = end_stream;
                self.streams.insert(
                    stream,
                    StreamState {
                        shared: Arc::clone(&shared),
                        is_head,
                        authority,
                    },
                );
                let mut h2_stream = MuxStream::new(
                    Protocol::Http2,
                    u64::from(stream),
                    request.head,
                    request.websocket,
                    Arc::clone(&self.info),
                    shared,
                    self.commands_tx.clone(),
                );
                h2_stream.set_auto_alt_svc(http2_cfg.alt_svc == Http2AltSvc::Header);
                tokio::spawn(run_stream(Arc::clone(&self.server), h2_stream));
            }
            Event::Data { stream, data } => {
                if let Some(state) = self.streams.get(&stream) {
                    state
                        .shared
                        .inbound
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .chunks
                        .push_back(data);
                    state.shared.inbound_ready.notify_one();
                }
            }
            Event::End { stream, trailers } => {
                if let Some(state) = self.streams.get(&stream) {
                    let mut inbound = state
                        .shared
                        .inbound
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    inbound.ended = true;
                    inbound.trailers = trailers;
                    drop(inbound);
                    state.shared.inbound_ready.notify_one();
                }
            }
            Event::Reset {
                stream,
                code: error,
            } => {
                if let Some(state) = self.streams.get(&stream) {
                    state.shared.reset(code(error));
                }
            }
            Event::Drained { stream, bytes } => {
                if let Some(state) = self.streams.get(&stream) {
                    state.shared.queued.fetch_sub(bytes, Ordering::AcqRel);
                    state.shared.drained.notify_one();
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
        if stream.protocol() == Protocol::Http2 {
            stream.set_auto_alt_svc(runtime.config.global.http2.alt_svc == Http2AltSvc::Header);
        }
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
        h2::{
            Config, PREFACE, frame,
            server::{AdmissionHint, IndexedFieldPlan},
            setting,
        },
        hpack::Encoder,
        io::ReadReady,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;
    use crate::{Module, ModuleRegistry, ModuleRequest, ModuleResponse, files, slow::RateWatch};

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
        read_calls: usize,
        written: Vec<u8>,
        max_write_slice: usize,
        max_iovecs: usize,
        /// How many bytes `poll_write` may accept before returning `Pending`.
        write_budget: Option<usize>,
        write_waker: Option<Waker>,
        near_rekey_limit: bool,
        flip_rekey_after_written: Option<usize>,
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

        fn read_calls(&self) -> usize {
            self.0.lock().unwrap().read_calls
        }

        fn set_near_rekey_limit(&self, near: bool) {
            let mut state = self.0.lock().unwrap();
            state.near_rekey_limit = near;
            if let Some(waker) = state.read_waker.take() {
                waker.wake();
            }
            if let Some(waker) = state.write_waker.take() {
                waker.wake();
            }
        }

        /// Flips `near_rekey_limit = true` inside `poll_write` / `poll_write_vectored`
        /// once total written bytes reach `threshold`, with NO external waker call.
        fn flip_rekey_after_written(&self, threshold: usize) {
            self.0.lock().unwrap().flip_rekey_after_written = Some(threshold);
        }
    }

    struct MockStream(Arc<Mutex<MockState>>);

    fn mock_stream(write_budget: Option<usize>) -> (MockStream, MockHandle) {
        let state = Arc::new(Mutex::new(MockState {
            inbound: VecDeque::new(),
            inbound_eof: false,
            read_waker: None,
            read_calls: 0,
            written: Vec::new(),
            max_write_slice: 0,
            max_iovecs: 0,
            write_budget,
            write_waker: None,
            near_rekey_limit: false,
            flip_rekey_after_written: None,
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
            state.read_calls += 1;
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
            if let Some(threshold) = state.flip_rekey_after_written
                && state.written.len() >= threshold
            {
                state.near_rekey_limit = true;
            }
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
            if let Some(threshold) = state.flip_rekey_after_written
                && state.written.len() >= threshold
            {
                state.near_rekey_limit = true;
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

    impl Stream for MockStream {
        fn near_rekey_limit(&self) -> bool {
            self.0.lock().unwrap().near_rekey_limit
        }
    }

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

            // Exceed HPACK's 2 KiB dynamic-table single-entry cap so each response
            // stays > 2 KiB on the wire and genuinely exercises OUTPUT_HIGH_WATER
            // backpressure and buffered_input_ready resume under dynamic static HPACK.
            let big_csp = "default-src 'self'; ".repeat(110);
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

            // Exceed HPACK's 2 KiB dynamic-table single-entry cap so each response
            // stays > 2 KiB on the wire and genuinely exercises OUTPUT_HIGH_WATER
            // backpressure and buffered_input_ready resume under dynamic static HPACK.
            let big_csp = "default-src 'self'; ".repeat(110);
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

    #[test]
    fn route_memo_indexed_plan_and_altsvc_frame_minimal_cl_unit() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        use crate::module::{Module, ModuleRegistry, ModuleResponse};

        struct Baseline2Mod;
        impl Module for Baseline2Mod {
            fn needs_headers(&self) -> bool {
                false
            }

            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                if req.query == b"code=205" {
                    resp.set_status(205);
                    return;
                }
                if req.query == b"empty=1" {
                    resp.set_status(200);
                    resp.set_content_type(b"text/plain");
                    return;
                }
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"2");
            }
        }

        fn encode_req(enc: &mut Encoder, stream: u32, method: &[u8], path: &[u8]) -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], method),
                    (b":scheme", b"https"),
                    (b":authority", b"gold.test"),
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
            let caphfile = "{\n  access_log off\n  http2 {\n    altSvc frame\n    contentLength minimal\n  }\n  timeouts {\n    idle 2s\n  }\n}\n\
                 http://gold.test:8080 {\n  \
                   module /baseline2 b2\n  \
                   respond /slow \"hello-slow\"\n\
                 }\n";
            let mut reg = ModuleRegistry::new();
            reg.register("b2", Arc::new(Baseline2Mod));
            let server = Server::new_with_modules(
                caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap(),
                reg,
            )
            .unwrap();

            let (io, peer) = mock_stream(None);
            let mut info = ConnInfo::new(
                "127.0.0.1:12360".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            info.alt_svc = Some("h3=\":8080\"; ma=86400".into());
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            let mut ordered_events: Vec<(u8, u32)> = Vec::new();
            let mut altsvc_payloads: Vec<Vec<u8>> = Vec::new();
            type RespMap = BTreeMap<u32, (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, usize, bool)>;
            let mut responses: RespMap = BTreeMap::new();

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         ordered: &mut Vec<(u8, u32)>,
                         altsvcs: &mut Vec<Vec<u8>>,
                         responses: &mut RespMap| {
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
                    ordered.push((hdr.kind, hdr.stream));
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
                        frame::ALTSVC => {
                            assert_eq!(hdr.stream, 0);
                            altsvcs.push(payload.to_vec());
                        }
                        _ => {}
                    }
                }
            };

            let mut batch = PREFACE.to_vec();
            frame::settings(&mut batch, &[]);
            for i in 0..8u32 {
                batch.extend_from_slice(&encode_req(&mut enc, 1 + i * 2, b"GET", b"/baseline2"));
            }
            // HEAD, 205, empty GET, and slow-path `respond` in the same connection.
            batch.extend_from_slice(&encode_req(&mut enc, 17, b"HEAD", b"/baseline2"));
            batch.extend_from_slice(&encode_req(&mut enc, 19, b"GET", b"/baseline2?code=205"));
            batch.extend_from_slice(&encode_req(&mut enc, 21, b"GET", b"/baseline2?empty=1"));
            batch.extend_from_slice(&encode_req(&mut enc, 23, b"GET", b"/slow"));
            peer.push_input(&batch);

            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                drain(
                    &peer,
                    &mut cursor,
                    &mut dec,
                    &mut ordered_events,
                    &mut altsvc_payloads,
                    &mut responses,
                );
                if [1u32, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23]
                    .iter()
                    .all(|s| responses.get(s).is_some_and(|e| e.3))
                {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Stream 1 HEADERS + DATA arrive strictly BEFORE stream 0 ALTSVC, emitted ONCE.
            let pos_s1_hdr = ordered_events
                .iter()
                .position(|&(k, s)| k == frame::HEADERS && s == 1)
                .expect("stream 1 HEADERS");
            let pos_s1_data = ordered_events
                .iter()
                .position(|&(k, s)| k == frame::DATA && s == 1)
                .expect("stream 1 DATA");
            let pos_altsvc = ordered_events
                .iter()
                .position(|&(k, s)| k == frame::ALTSVC && s == 0)
                .expect("stream 0 ALTSVC");
            assert!(pos_s1_hdr < pos_s1_data);
            assert!(pos_s1_data < pos_altsvc);
            assert_eq!(altsvc_payloads.len(), 1, "ALTSVC emitted once per origin");
            let origin_len =
                u16::from_be_bytes([altsvc_payloads[0][0], altsvc_payloads[0][1]]) as usize;
            assert_eq!(&altsvc_payloads[0][2..2 + origin_len], b"http://gold.test");
            assert_eq!(
                &altsvc_payloads[0][2 + origin_len..],
                b"h3=\":8080\"; ma=86400"
            );

            // Steady-state baseline2 is 22 B/req (no content-length, no alt-svc header).
            assert_eq!(responses[&15].2, 22);
            assert!(!responses[&15].0.iter().any(|(n, _)| n == b"content-length"));
            assert!(!responses[&15].0.iter().any(|(n, _)| n == b"alt-svc"));
            assert_eq!(responses[&15].1, b"2");

            // HEAD, 205, and 0-byte GET MUST still carry content-length!
            assert!(
                responses[&17]
                    .0
                    .iter()
                    .any(|(n, v)| n == b"content-length" && v == b"1")
            );
            assert!(
                responses[&19]
                    .0
                    .iter()
                    .any(|(n, v)| n == b"content-length" && v == b"0")
            );
            assert!(
                responses[&21]
                    .0
                    .iter()
                    .any(|(n, v)| n == b"content-length" && v == b"0")
            );
            // Slow-path `respond` obeys minimal content-length + frame alt-svc too.
            assert_eq!(responses[&23].1, b"hello-slow");
            assert!(!responses[&23].0.iter().any(|(n, _)| n == b"content-length"));
            assert!(!responses[&23].0.iter().any(|(n, _)| n == b"alt-svc"));

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly on EOF")
                .unwrap();
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn blocked_write_socket_does_not_credit_fake_rate_watch_progress_on_window_updates() {
        block_on(async {
            // 200ms idle / 300ms bodyIdle (150ms grace) with 4 KiB/s minBodyRate.
            // A blocked write socket receiving 6 KiB WINDOW_UPDATEs every 40ms
            // drains `stream.pending` into `conn.out` while writing 0 bytes to
            // the socket. `RateWatch` MUST NOT credit `drained_bytes` while
            // `!out_empty || flush_pending`, so the driver aborts promptly!
            let body = "s".repeat(192 * 1024);
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 200ms\n    bodyIdle 300ms\n    minBodyRate 4KiB/s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  respond \"{body}\"\n}}\n"
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12361".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 16 * 1024)]);
            init.extend_from_slice(&get_request_frame(1, "/"));
            peer.push_input(&init);

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            // Wait until stream 1 flushes its initial 16 KiB and parks on flow control.
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                if peer.written().len() >= 16 * 1024 {
                    break;
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Now completely block the transport write socket (`wrote_bytes == 0`)
            // while feeding 6 KiB WINDOW_UPDATEs every 35ms (which would stretch
            // the stall past >1.2s if `drained_bytes` were falsely credited).
            peer.set_write_budget(Some(0));
            let wu_peer = peer.clone();
            let feeder = tokio::spawn(async move {
                let mut wu = Vec::new();
                frame::window_update(&mut wu, 0, 6 * 1024);
                frame::window_update(&mut wu, 1, 6 * 1024);
                loop {
                    wu_peer.push_input(&wu);
                    tokio::time::sleep(Duration::from_millis(35)).await;
                }
            });

            let started = Instant::now();
            tokio::time::timeout(Duration::from_millis(750), driver)
                .await
                .expect("blocked write socket must abort promptly despite peer WINDOW_UPDATEs")
                .unwrap();
            feeder.abort();
            assert!(
                started.elapsed() < Duration::from_millis(750),
                "abort took {:?}",
                started.elapsed()
            );
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn siocoutqnsd_credits_steady_slow_h2_download_and_aborts_zero_byte_slow_read() {
        async fn read_into(sock: &mut tokio::net::TcpStream, buf: &mut [u8]) -> io::Result<usize> {
            std::future::poll_fn(|cx| {
                let mut read_buf = ReadBuf::new(buf);
                match Pin::new(&mut *sock).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        }

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-siocoutqnsd-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let body: Vec<u8> = (0..512 * 1024usize)
                .map(|i| ((i.wrapping_mul(31) + 7) % 251) as u8)
                .collect();
            std::fs::write(dir.join("big.bin"), &body).unwrap();

            // `bodyIdle 800ms` -> `RateWatch` grace = `400ms`, `minBodyRate 4KiB/s`.
            // With `H2_TCP_NOTSENT_LOWAT = 32 KiB`, draining 16 KiB (to wake EPOLLOUT)
            // at ~22 KiB/s takes ~0.73s (>1.8x grace). Querying `SIOCOUTQNSD` before
            // aborting keeps this steady slow client alive while a 0 B/s peer
            // still aborts right after the 400ms grace.
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 3s\n    bodyIdle 800ms\n    minBodyRate 4KiB/s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // Connect with a 4 KiB SO_RCVBUF so the server fills
            // `TCP_NOTSENT_LOWAT = 32 KiB` immediately and every 4 KiB client
            // read drains `SIOCOUTQNSD` cleanly while `EPOLLOUT` stays quiet
            // until 16 KiB drains.
            let spawn_client = || {
                tokio::spawn(async move {
                    let sock = tokio::net::TcpSocket::new_v4().unwrap();
                    sock.set_recv_buffer_size(4 * 1024).unwrap();
                    sock.connect(addr).await.unwrap()
                })
            };

            let mut req_wire = PREFACE.to_vec();
            frame::settings(&mut req_wire, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut req_wire, 0, 4 << 20);
            req_wire.extend_from_slice(&get_request_frame(1, "/big.bin"));

            // 1. Steady slow client (~22 KiB/s > 4 KiB/s) survives past 3.5x grace
            //    (1.44s) under `TCP_NOTSENT_LOWAT = 32 KiB` and receives every byte.
            let client_task = spawn_client();
            let (server_slow, peer_addr) = listener.accept().await.unwrap();
            let mut client_slow = client_task.await.unwrap();
            let info_slow = ConnInfo::new(peer_addr, 8080, false, None);
            let guard_slow = ConnGuard::new(Arc::clone(&server));
            let driver_slow = tokio::spawn(serve(
                Arc::clone(&server),
                server_slow,
                info_slow,
                guard_slow,
            ));

            caph_http::io::write_all(&mut client_slow, &req_wire)
                .await
                .unwrap();
            // Let server fill client SO_RCVBUF + kernel TCP_NOTSENT_LOWAT queue.
            tokio::time::sleep(Duration::from_millis(60)).await;

            let mut received = Vec::with_capacity(body.len() + 8192);
            let mut chunk = vec![0u8; 4 * 1024];
            // Steadily read 4 KiB every 180ms (~22 KiB/s) for 1.44s (>3.5x 400ms grace).
            for _ in 0..8 {
                let n = tokio::time::timeout(
                    Duration::from_secs(2),
                    read_into(&mut client_slow, &mut chunk),
                )
                .await
                .expect("slow honest client read timed out")
                .expect("slow honest client must not be reset");
                assert!(
                    n > 0,
                    "slow honest client hit unexpected EOF before completion"
                );
                received.extend_from_slice(&chunk[..n]);
                tokio::time::sleep(Duration::from_millis(180)).await;
            }
            // Drain the remainder at full speed and confirm the entire 512 KiB file
            // arrived intact without GOAWAY.
            let mut rx_buf = vec![0u8; 32 * 1024];
            let dl = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut saw_end = false;
            let mut saw_goaway = false;
            let mut parsed_body = Vec::with_capacity(body.len());
            let mut parse_cursor = 0usize;
            while !saw_end {
                while received.len() - parse_cursor >= frame::HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        received[parse_cursor..parse_cursor + frame::HEADER_LEN]
                            .try_into()
                            .unwrap(),
                    );
                    let end = parse_cursor + frame::HEADER_LEN + hdr.length as usize;
                    if end > received.len() {
                        break;
                    }
                    let payload = &received[parse_cursor + frame::HEADER_LEN..end];
                    parse_cursor = end;
                    match hdr.kind {
                        frame::DATA if hdr.stream == 1 => {
                            parsed_body.extend_from_slice(payload);
                            if hdr.has(frame::END_STREAM) {
                                saw_end = true;
                            }
                        }
                        frame::GOAWAY => saw_goaway = true,
                        _ => {}
                    }
                }
                if saw_end {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < dl,
                    "timed out draining slow honest H2 download: got {} / {} bytes",
                    parsed_body.len(),
                    body.len()
                );
                let n = read_into(&mut client_slow, &mut rx_buf).await.unwrap();
                assert!(
                    n > 0,
                    "unexpected EOF with {} / {} bytes",
                    parsed_body.len(),
                    body.len()
                );
                received.extend_from_slice(&rx_buf[..n]);
            }
            assert!(!saw_goaway, "steady slow H2 client must not receive GOAWAY");
            assert_eq!(parsed_body, body);
            drop(client_slow);
            tokio::time::timeout(Duration::from_secs(2), driver_slow)
                .await
                .expect("slow honest driver exits cleanly")
                .unwrap();

            // 2. 0 B/s Slow Read attacker fills the queue and reads nothing:
            //    `SIOCOUTQNSD` reports 0 drained bytes and driver aborts promptly!
            let client_zero_task = spawn_client();
            let (server_zero, peer_addr2) = listener.accept().await.unwrap();
            let mut client_zero = client_zero_task.await.unwrap();
            let info_zero = ConnInfo::new(peer_addr2, 8080, false, None);
            let guard_zero = ConnGuard::new(Arc::clone(&server));
            let driver_zero = tokio::spawn(serve(
                Arc::clone(&server),
                server_zero,
                info_zero,
                guard_zero,
            ));

            caph_http::io::write_all(&mut client_zero, &req_wire)
                .await
                .unwrap();
            let started = Instant::now();
            tokio::time::timeout(Duration::from_millis(1800), driver_zero)
                .await
                .expect("0 B/s Slow Read attacker must abort on schedule")
                .unwrap();
            assert!(
                started.elapsed() < Duration::from_millis(1800),
                "0 B/s abort took {:?}",
                started.elapsed()
            );
            drop(client_zero);
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn flush_output_tls_preserves_encrypted_bytes_flushed_during_poll_read() {
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };

        block_on(async {
            let issued = caph_tls::selfsigned::generate(
                &["tls-read-flush.test"],
                Duration::from_secs(3600),
                &[],
            )
            .unwrap();
            let cert_chain = vec![CertificateDer::from(issued.cert_der.clone())];
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8));
            let mut server_cfg = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(cert_chain, key)
                .unwrap();
            server_cfg.alpn_protocols = vec![b"h2".to_vec()];
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let client_cfg = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn(async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                caph_tls::stream::connect(
                    tcp,
                    client_cfg,
                    ServerName::try_from("tls-read-flush.test".to_owned()).unwrap(),
                )
                .await
                .unwrap()
            });
            let (server_tcp, _) = listener.accept().await.unwrap();
            let mut server_tls = caph_tls::accept(server_tcp, Arc::new(server_cfg))
                .await
                .unwrap();
            let _client_tls = client_task.await.unwrap();

            // Discard handshake bytes once, matching `h2::serve`.
            server_tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
            let _ = server_tls.take_written_bytes();

            // Stage plaintext into rustls without flushing yet, then poll read
            // so `TlsStream::poll_read` flushes the encrypted records.
            let staged = server_tls
                .stage_write_vectored(&[IoSlice::new(&[b'T'; 1024])])
                .unwrap();
            assert_eq!(staged, 1024);
            assert!(server_tls.wants_write());

            let mut read_scratch = Vec::with_capacity(64);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = poll_read_buf(Pin::new(&mut server_tls), &mut cx, &mut read_scratch);
            assert!(
                !server_tls.wants_write(),
                "TlsStream::poll_read must have flushed staged TLS records"
            );

            // Next `flush_output_tls` pass must preserve those flushed bytes in
            // `wrote_bytes` for `RateWatch` accounting rather than discarding them.
            let mut conn = Connection::new(Config::default());
            let mut force_linger = false;
            match flush_output_tls(
                &mut cx,
                &mut conn,
                &mut server_tls,
                false,
                &mut force_linger,
            ) {
                FlushOutcome::Running {
                    wrote_bytes,
                    out_empty,
                    flush_pending,
                } => {
                    assert!(
                        wrote_bytes >= 1024,
                        "expected >= 1024 encrypted bytes preserved from poll_read flush, got {wrote_bytes}"
                    );
                    assert!(out_empty);
                    assert!(!flush_pending);
                }
                FlushOutcome::Done => panic!("expected FlushOutcome::Running"),
            }
        });
    }

    #[test]
    fn slow_path_multi_origin_batch_emits_distinct_altsvc_frames_once_each() {
        block_on(async {
            let caphfile = "{\n  access_log off\n  http2 {\n    altSvc frame\n    contentLength minimal\n  }\n  timeouts {\n    idle 2s\n  }\n}\n\
                 http://origin-a.test:8080 {\n  respond /a \"A\"\n}\n\
                 http://origin-b.test:8080 {\n  respond /b \"B\"\n}\n";
            let server =
                Server::new(caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let mut info = ConnInfo::new(
                "127.0.0.1:12362".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            info.alt_svc = Some("h3=\":8080\"; ma=86400".into());

            // Drive `Driver` directly so responses for two distinct origins + a
            // duplicate arrive in the EXACT same `commands.poll_recv` batch!
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let runtime = server.current();
            let seen_gen = runtime.generation;
            let shutdown_rx = server.shutdown_signal();
            let mut driver = Driver {
                core: H2ConnCore {
                    server: Arc::clone(&server),
                    runtime,
                    seen_gen,
                    alt_svc_hpack: Box::default(),
                    route_memo: RouteMemo::new(),
                    coding_memo: CodingKeyMemo::new(),
                    module_plan: None,
                    static_plans: None,
                    sent_altsvc_origins: Vec::new(),
                    pending_altsvc_origins: Vec::new(),
                    shutting_down: false,
                    info: Arc::new(info),
                    conn: Connection::new(Config::default()),
                    input: Vec::with_capacity(32 * 1024),
                    input_pos: 0,
                    buffered_input_ready: false,
                    idle: Duration::from_secs(2),
                    read_header: Duration::from_secs(5),
                    preface_deadline: None,
                    partial_frame_started: None,
                    idle_dirty: false,
                    idle_cache_armed: false,
                    last_fast_activity: None,
                    write_watch: RateWatch::disabled(),
                    write_stall_at: None,
                    was_socket_stalled: false,
                    stall_notsent: StallNotsent::Unavailable,
                    notsent_credited_bytes: 0,
                    aborted_slow: false,
                    force_linger_abort: false,
                    closing: false,
                    eof: false,
                },
                shutdown_rx,
                _admitted: None,
                _conn_guard: ConnGuard::new(Arc::clone(&server)),
                io,
                commands,
                commands_tx: commands_tx.clone(),
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(Duration::from_secs(2))),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal: Box::pin(std::future::pending()),
                grace_timer: None,
            };

            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            for &(sid, auth, path) in &[
                (1u32, &b"origin-a.test"[..], &b"/a"[..]),
                (3, b"origin-b.test", b"/b"),
                (5, b"origin-a.test", b"/a"),
            ] {
                let mut block = Vec::new();
                enc.encode(
                    [
                        (&b":method"[..], &b"GET"[..]),
                        (b":scheme", b"http"),
                        (b":authority", auth),
                        (b":path", path),
                    ]
                    .into_iter(),
                    &mut block,
                );
                frame::headers(&mut init, sid, &block, true, 16_384);
            }
            assert_eq!(driver.conn.recv(&init, Instant::now()), init.len());
            while let Some(ev) = driver.conn.poll_event() {
                if let Event::Request {
                    stream, request, ..
                } = ev
                {
                    driver.streams.insert(
                        stream,
                        StreamState {
                            shared: Arc::new(Shared::default()),
                            is_head: false,
                            authority: request.head.host().unwrap_or(&[]).into(),
                        },
                    );
                }
            }

            // Enqueue all three slow-path responses together BEFORE polling `driver`
            // so `poll_recv` processes them in one single batch.
            for sid in [1u64, 3, 5] {
                commands_tx
                    .send(Command::Response {
                        stream: sid,
                        status: 200,
                        fields: crate::mux::PackedFields::new(),
                        end: true,
                    })
                    .unwrap();
                commands_tx.send(Command::Done { stream: sid }).unwrap();
            }
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = driver.poll(&mut cx);

            let frames = parse_frames(&peer.written());
            let mut origins: Vec<String> = Vec::new();
            for (kind, _, stream, payload) in &frames {
                if *kind == frame::ALTSVC {
                    assert_eq!(*stream, 0);
                    let olen = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    origins.push(String::from_utf8_lossy(&payload[2..2 + olen]).into_owned());
                    assert_eq!(&payload[2 + olen..], b"h3=\":8080\"; ma=86400");
                }
            }
            assert_eq!(
                origins,
                vec!["http://origin-a.test", "http://origin-b.test"],
                "single command batch with multiple distinct origins must emit ALTSVC once per origin"
            );
        });
    }

    #[test]
    fn operator_alt_svc_header_matches_across_cold_miss_and_warm_fast_path_under_frame_and_off() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-altsvc-parity-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("item.txt"), b"ALT_SVC_PARITY").unwrap();

            for (mode, expect_altsvc_frame) in [("frame", true), ("off", false)] {
                let caphfile = format!(
                    "{{\n  access_log off\n  http2 {{\n    altSvc {mode}\n  }}\n  timeouts {{\n    idle 2s\n  }}\n}}\n\
                     http://custom.test:8080 {{\n  \
                       header Alt-Svc \"h3=\\\":9443\\\"; ma=60\"\n  \
                       files {}\n\
                     }}\n\
                     http://plain.test:8080 {{\n  \
                       files {}\n\
                     }}\n",
                    dir.display(),
                    dir.display(),
                );
                let server =
                    Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                        .unwrap();
                let (io, peer) = mock_stream(None);
                let mut info = ConnInfo::new(
                    "127.0.0.1:12363".parse::<SocketAddr>().unwrap(),
                    8080,
                    false,
                    None,
                );
                info.alt_svc = Some("h3=\":8080\"; ma=86400".into());
                let guard = ConnGuard::new(Arc::clone(&server));
                let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

                let mut enc = Encoder::new();
                let mut dec = Decoder::new(4096);
                let mut cursor = 0usize;
                let mut altsvc_count = 0usize;
                type Map = BTreeMap<u32, (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, bool)>;
                let mut responses: Map = BTreeMap::new();

                let make_req = |enc: &mut Encoder, sid: u32, auth: &[u8], path: &[u8]| {
                    let mut block = Vec::new();
                    enc.encode(
                        [
                            (&b":method"[..], &b"GET"[..]),
                            (b":scheme", b"http"),
                            (b":authority", auth),
                            (b":path", path),
                        ]
                        .into_iter(),
                        &mut block,
                    );
                    let mut wire = Vec::new();
                    frame::headers(&mut wire, sid, &block, true, 16_384);
                    wire
                };

                let drain = |peer: &MockHandle,
                             cursor: &mut usize,
                             dec: &mut Decoder,
                             altsvc_count: &mut usize,
                             responses: &mut Map| {
                    let written = peer.written();
                    let mut rest = &written[*cursor..];
                    while rest.len() >= frame::HEADER_LEN {
                        let hdr = frame::FrameHeader::parse(
                            rest[..frame::HEADER_LEN].try_into().unwrap(),
                        );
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
                                entry.0 =
                                    list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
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
                            frame::ALTSVC => *altsvc_count += 1,
                            _ => {}
                        }
                    }
                };

                // Send cold miss on stream 1 (`custom.test`) and wait for it to warm cache.
                let mut init = PREFACE.to_vec();
                frame::settings(&mut init, &[]);
                init.extend_from_slice(&make_req(&mut enc, 1, b"custom.test", b"/item.txt"));
                init.extend_from_slice(&make_req(&mut enc, 3, b"plain.test", b"/item.txt"));
                peer.push_input(&init);
                let dl = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    drain(
                        &peer,
                        &mut cursor,
                        &mut dec,
                        &mut altsvc_count,
                        &mut responses,
                    );
                    if responses.get(&1).is_some_and(|e| e.2)
                        && responses.get(&3).is_some_and(|e| e.2)
                    {
                        break;
                    }
                    assert!(tokio::time::Instant::now() < dl);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }

                // Now send warm fast-path hits on streams 5 (`custom.test`) and 7 (`plain.test`).
                let mut warm = make_req(&mut enc, 5, b"custom.test", b"/item.txt");
                warm.extend_from_slice(&make_req(&mut enc, 7, b"plain.test", b"/item.txt"));
                peer.push_input(&warm);
                let dl = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    drain(
                        &peer,
                        &mut cursor,
                        &mut dec,
                        &mut altsvc_count,
                        &mut responses,
                    );
                    if responses.get(&5).is_some_and(|e| e.2)
                        && responses.get(&7).is_some_and(|e| e.2)
                    {
                        break;
                    }
                    assert!(tokio::time::Instant::now() < dl);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }

                let alt_svcs = |sid: u32| -> Vec<Vec<u8>> {
                    responses[&sid]
                        .0
                        .iter()
                        .filter(|(n, _)| n == b"alt-svc")
                        .map(|(_, v)| v.clone())
                        .collect()
                };

                // Operator configured `Alt-Svc` MUST appear identically on cold miss (1)
                // and warm fast hit (5), with Caph's automatic `info.alt_svc` omitted.
                assert_eq!(
                    alt_svcs(1),
                    vec![b"h3=\":9443\"; ma=60".to_vec()],
                    "mode={mode}: cold miss must keep operator Alt-Svc"
                );
                assert_eq!(
                    alt_svcs(5),
                    vec![b"h3=\":9443\"; ma=60".to_vec()],
                    "mode={mode}: warm fast hit must match cold miss Alt-Svc"
                );

                // Site without operator `Alt-Svc` omits automatic `info.alt_svc` on
                // both cold miss (3) and warm fast hit (7).
                assert!(
                    alt_svcs(3).is_empty(),
                    "mode={mode}: cold miss must suppress automatic info.alt_svc"
                );
                assert!(
                    alt_svcs(7).is_empty(),
                    "mode={mode}: warm hit must suppress automatic info.alt_svc"
                );

                if expect_altsvc_frame {
                    assert_eq!(
                        altsvc_count, 2,
                        "expected 2 ALTSVC frames for 2 distinct origins"
                    );
                } else {
                    assert_eq!(altsvc_count, 0, "altSvc off must emit zero ALTSVC frames");
                }

                peer.close_input();
                tokio::time::timeout(Duration::from_secs(2), driver)
                    .await
                    .expect("driver exits cleanly on EOF")
                    .unwrap();
                assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            }
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn socket_drain_into_flow_control_stall_credits_wrote_bytes_while_pings_stay_uncredited() {
        block_on(async {
            // `bodyIdle 300ms` -> `RateWatch` grace = `150ms`, `minBodyRate 4KiB/s`.
            // 1. Socket-stalled connection flushes its buffered 32 KiB into
            //    an H2 flow-control stall (`out_empty == true`, `pending_flow == true`,
            //    `!read_paused`): `was_socket_stalled` MUST credit `wrote_bytes`
            //    and reset the grace window so the client survives past `220ms`
            //    and completes all 192 KiB.
            let body = "m".repeat(192 * 1024);
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 2s\n    bodyIdle 300ms\n    minBodyRate 4KiB/s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  respond \"{body}\"\n}}\n"
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12364".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            // Cap initial socket write budget at 32 KiB while the stream has a
            // 64 KiB H2 window so `conn.out` buffers ~32 KiB (`socket_stalled == true`,
            // `pending_flow == true`, `!read_paused` since 32 KiB < OUTPUT_HIGH_WATER).
            peer.set_write_budget(Some(32 * 1024));
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 64 * 1024)]);
            init.extend_from_slice(&get_request_frame(1, "/"));
            peer.push_input(&init);

            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            while peer.written().len() < 32 * 1024 {
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Wait 110ms (near the 150ms grace) while socket-stalled.
            tokio::time::sleep(Duration::from_millis(110)).await;
            assert!(!driver.is_finished());

            // Unblock socket write budget so the remaining ~32 KiB drains empty
            // (`out_empty == true`, `flush_pending == false`) directly into a
            // flow-control stall (`pending_flow == true`, `!read_paused`).
            peer.set_write_budget(None);
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            while peer.written().len() < 64 * 1024 {
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Wait another 100ms (total 210ms > 150ms initial grace!): ONLY if
            // the 32 KiB drain credited `wrote_bytes` does the connection stay
            // alive past 210ms.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !driver.is_finished(),
                "clearing socket backpressure into flow-control stall must credit wrote_bytes"
            );

            // Grant remaining window and verify the full 192 KiB arrives with no GOAWAY.
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 0, 256 * 1024);
            frame::window_update(&mut wu, 1, 256 * 1024);
            peer.push_input(&wu);

            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            let (data_len, saw_goaway) = loop {
                let mut data_len = 0usize;
                let mut saw_end = false;
                let mut saw_goaway = false;
                for (kind, flags, stream, payload) in parse_frames(&peer.written()) {
                    match kind {
                        frame::DATA if stream == 1 => {
                            data_len += payload.len();
                            if flags & frame::END_STREAM != 0 {
                                saw_end = true;
                            }
                        }
                        frame::GOAWAY => saw_goaway = true,
                        _ => {}
                    }
                }
                if saw_end {
                    break (data_len, saw_goaway);
                }
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            assert!(!saw_goaway);
            assert_eq!(data_len, 192 * 1024);
            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .unwrap()
                .unwrap();

            // 2. Pure flow-control stall (`was_socket_stalled == false`):
            //    flooding PING frames MUST still earn zero credit and abort.
            let (io2, peer2) = mock_stream(None);
            let info2 = ConnInfo::new(
                "127.0.0.1:12365".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            peer2.push_input(&init);
            let guard2 = ConnGuard::new(Arc::clone(&server));
            let driver2 = tokio::spawn(serve(Arc::clone(&server), io2, info2, guard2));
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            while peer2.written().len() < 64 * 1024 {
                assert!(tokio::time::Instant::now() < dl);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let ping_peer = peer2.clone();
            let pinger = tokio::spawn(async move {
                let mut ping = Vec::new();
                frame::ping(&mut ping, *b"12345678", false);
                loop {
                    ping_peer.push_input(&ping);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            let started = Instant::now();
            tokio::time::timeout(Duration::from_millis(600), driver2)
                .await
                .expect("PING flood during pure flow-control stall must still abort promptly")
                .unwrap();
            pinger.abort();
            assert!(started.elapsed() < Duration::from_millis(600));
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn late_epollout_progress_and_notsent_dedup_preserve_exact_rate_watch_floor() {
        block_on(async {
            let server = Server::new(
                caph_config::load_str(
                    "Caphfile",
                    "{\n  access_log off\n}\nhttp://app.test:8080 {\n  respond \"ok\"\n}\n",
                    &|_| None,
                )
                .unwrap(),
            )
            .unwrap();
            let (io, _peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12366".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let runtime = server.current();
            let seen_gen = runtime.generation;
            let shutdown_rx = server.shutdown_signal();
            let mut driver = Driver {
                core: H2ConnCore {
                    server: Arc::clone(&server),
                    runtime,
                    seen_gen,
                    alt_svc_hpack: Box::default(),
                    route_memo: RouteMemo::new(),
                    coding_memo: CodingKeyMemo::new(),
                    module_plan: None,
                    static_plans: None,
                    sent_altsvc_origins: Vec::new(),
                    pending_altsvc_origins: Vec::new(),
                    shutting_down: false,
                    info: Arc::new(info),
                    conn: Connection::new(Config::default()),
                    input: Vec::new(),
                    input_pos: 0,
                    buffered_input_ready: false,
                    idle: Duration::from_secs(60),
                    read_header: Duration::from_secs(10),
                    preface_deadline: None,
                    partial_frame_started: None,
                    idle_dirty: false,
                    idle_cache_armed: false,
                    last_fast_activity: None,
                    write_watch: RateWatch::new(Some(1024), Duration::from_secs(6)),
                    write_stall_at: Some(Instant::now() - Duration::from_millis(6_100)),
                    was_socket_stalled: true,
                    stall_notsent: StallNotsent::Unavailable,
                    notsent_credited_bytes: 0,
                    aborted_slow: false,
                    force_linger_abort: false,
                    closing: false,
                    eof: false,
                },
                shutdown_rx,
                _admitted: None,
                _conn_guard: ConnGuard::new(Arc::clone(&server)),
                io,
                commands,
                commands_tx,
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(Duration::from_secs(60))),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal: Box::pin(std::future::pending()),
                grace_timer: None,
            };

            // L3: Late EPOLLOUT wakeup past 6.0s grace (6.1s) writing 32 KiB
            // MUST be credited rather than falsely aborted.
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                driver.poll_write_stall(&mut cx, true, 32 * 1024, 32 * 1024),
                StallPoll::Continue
            ));
            assert!(!driver.aborted_slow);

            // L4: Previously credited SIOCOUTQNSD bytes (`18 KiB`) on a mock
            // stream (no raw fd) fall back to deducting `18 KiB` from `32 KiB`.
            driver.notsent_credited_bytes = 18 * 1024;
            let net = driver.take_net_progress(32 * 1024, 32 * 1024, true);
            assert_eq!(net, 14 * 1024);
            assert_eq!(driver.notsent_credited_bytes, 0);
            assert_eq!(driver.stall_notsent, StallNotsent::Unsampled);

            // M1 conservation law on a real loopback TCP socket: after draining
            // 32 KiB to confirmed `Baseline(0)` (`debt = 32 KiB`), repeated
            // small 4 KiB refills that transmit straight into the peer's
            // receive buffer (`q2 == 0`) earn full 4 KiB wire credit every time
            // instead of starving `RateWatch` across 10.7s of 3 KiB/s reads.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _peer_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (srv_tcp, _) = listener.accept().await.unwrap();
            let (commands_tx2, commands2) = mpsc::unbounded_channel();
            let runtime2 = server.current();
            let seen_gen2 = runtime2.generation;
            let mut tcp_driver = Driver {
                core: H2ConnCore {
                    server: Arc::clone(&server),
                    runtime: runtime2,
                    seen_gen: seen_gen2,
                    alt_svc_hpack: Box::default(),
                    route_memo: RouteMemo::new(),
                    coding_memo: CodingKeyMemo::new(),
                    module_plan: None,
                    static_plans: None,
                    sent_altsvc_origins: Vec::new(),
                    pending_altsvc_origins: Vec::new(),
                    shutting_down: false,
                    info: Arc::new(ConnInfo::new(addr, addr.port(), false, None)),
                    conn: Connection::new(Config::default()),
                    input: Vec::new(),
                    input_pos: 0,
                    buffered_input_ready: false,
                    idle: Duration::from_secs(60),
                    read_header: Duration::from_secs(10),
                    preface_deadline: None,
                    partial_frame_started: None,
                    idle_dirty: false,
                    idle_cache_armed: false,
                    last_fast_activity: None,
                    write_watch: RateWatch::new(Some(1024), Duration::from_secs(6)),
                    write_stall_at: None,
                    was_socket_stalled: false,
                    stall_notsent: StallNotsent::Baseline(0),
                    notsent_credited_bytes: 32 * 1024,
                    aborted_slow: false,
                    force_linger_abort: false,
                    closing: false,
                    eof: false,
                },
                shutdown_rx: server.shutdown_signal(),
                _admitted: None,
                _conn_guard: ConnGuard::new(Arc::clone(&server)),
                io: srv_tcp,
                commands: commands2,
                commands_tx: commands_tx2,
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(Duration::from_secs(60))),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal: Box::pin(std::future::pending()),
                grace_timer: None,
            };
            // On idle loopback TCP, SIOCOUTQNSD is 0: each 4 KiB refill earns
            // full 4 KiB wire credit and preserves `Baseline(0)` + `debt = 32 KiB`.
            for _ in 0..10 {
                let credit = tcp_driver.take_net_progress(4 * 1024, 4 * 1024, true);
                assert_eq!(credit, 4 * 1024);
                assert_eq!(tcp_driver.stall_notsent, StallNotsent::Baseline(0));
                assert_eq!(tcp_driver.notsent_credited_bytes, 32 * 1024);
                assert!(
                    tcp_driver
                        .write_watch
                        .account_progress(Duration::from_millis(1300), credit),
                    "steady 3 KiB/s refills after draining to Baseline(0) must never starve RateWatch"
                );
            }
        });
    }

    #[test]
    fn default_64k_h2_window_3kib_client_survives_past_10s_while_zero_byte_aborts_at_6s() {
        async fn read_into(sock: &mut tokio::net::TcpStream, buf: &mut [u8]) -> io::Result<usize> {
            std::future::poll_fn(|cx| {
                let mut read_buf = ReadBuf::new(buf);
                match Pin::new(&mut *sock).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        }

        block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-h2-64k-3kib-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let body: Vec<u8> = (0..128 * 1024usize)
                .map(|i| ((i.wrapping_mul(29) + 11) % 251) as u8)
                .collect();
            std::fs::write(dir.join("default.bin"), &body).unwrap();

            // Production defaults: `bodyIdle 60s` (`6s` grace), `minBodyRate 1KiB/s`,
            // and default `65,535 B` H2 initial stream & connection flow-control windows.
            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 60s\n    bodyIdle 60s\n    minBodyRate 1KiB/s\n  }}\n}}\n\
                 http://app.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let mut req_wire = PREFACE.to_vec();
            frame::settings(&mut req_wire, &[]);
            req_wire.extend_from_slice(&get_request_frame(1, "/default.bin"));

            // Connect both clients concurrently so the 11s honest 3 KiB/s client
            // and the 6s 0 B/s Slow Read attacker run in parallel.
            let connect_small_rcvbuf = || {
                tokio::spawn(async move {
                    let sock = tokio::net::TcpSocket::new_v4().unwrap();
                    sock.set_recv_buffer_size(4 * 1024).unwrap();
                    sock.connect(addr).await.unwrap()
                })
            };

            let c_slow_task = connect_small_rcvbuf();
            let (srv_slow, peer_slow) = listener.accept().await.unwrap();
            let mut client_slow = c_slow_task.await.unwrap();
            let driver_slow = tokio::spawn(serve(
                Arc::clone(&server),
                srv_slow,
                ConnInfo::new(peer_slow, 8080, false, None),
                ConnGuard::new(Arc::clone(&server)),
            ));

            let c_zero_task = connect_small_rcvbuf();
            let (srv_zero, peer_zero) = listener.accept().await.unwrap();
            let mut client_zero = c_zero_task.await.unwrap();
            let driver_zero = tokio::spawn(serve(
                Arc::clone(&server),
                srv_zero,
                ConnInfo::new(peer_zero, 8080, false, None),
                ConnGuard::new(Arc::clone(&server)),
            ));

            caph_http::io::write_all(&mut client_slow, &req_wire)
                .await
                .unwrap();
            caph_http::io::write_all(&mut client_zero, &req_wire)
                .await
                .unwrap();

            let zero_check = tokio::spawn(async move {
                let t0 = Instant::now();
                tokio::time::timeout(Duration::from_millis(8_500), driver_zero)
                    .await
                    .expect("0 B/s Slow Read attacker must abort promptly at ~6s")
                    .unwrap();
                let elapsed = t0.elapsed();
                drop(client_zero);
                elapsed
            });

            // Steady 3 KiB/s client on default 64 KiB H2 window: read 1536 B
            // every 500ms for 10.5s (21 ticks = 32,256 B > 10s, without sending
            // any WINDOW_UPDATE until past 10s!), proving `SIOCOUTQNSD` credits
            // `pending_flow` stalls cleanly while `out_empty == true`.
            let t_slow = Instant::now();
            let mut received = Vec::with_capacity(body.len() + 4096);
            let mut chunk = vec![0u8; 1536];
            for tick in 0..21 {
                let n = tokio::time::timeout(
                    Duration::from_secs(3),
                    read_into(&mut client_slow, &mut chunk),
                )
                .await
                .unwrap_or_else(|_| panic!("3 KiB/s client timed out on tick {tick}"))
                .unwrap_or_else(|e| panic!("3 KiB/s client reset on tick {tick}: {e}"));
                assert!(
                    n > 0,
                    "3 KiB/s client hit unexpected EOF on tick {tick} after {:?}",
                    t_slow.elapsed()
                );
                received.extend_from_slice(&chunk[..n]);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            assert!(
                t_slow.elapsed() >= Duration::from_secs(10),
                "expected 3 KiB/s slow phase to span > 10s, elapsed {:?}",
                t_slow.elapsed()
            );

            // Now send WINDOW_UPDATEs and drain the entire 128 KiB file intact.
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 0, 256 * 1024);
            frame::window_update(&mut wu, 1, 256 * 1024);
            caph_http::io::write_all(&mut client_slow, &wu)
                .await
                .unwrap();

            let mut rx_buf = vec![0u8; 32 * 1024];
            let dl = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut parsed_body = Vec::with_capacity(body.len());
            let mut parse_cursor = 0usize;
            let mut saw_end = false;
            let mut saw_goaway = false;
            while !saw_end {
                while received.len() - parse_cursor >= frame::HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        received[parse_cursor..parse_cursor + frame::HEADER_LEN]
                            .try_into()
                            .unwrap(),
                    );
                    let end = parse_cursor + frame::HEADER_LEN + hdr.length as usize;
                    if end > received.len() {
                        break;
                    }
                    let payload = &received[parse_cursor + frame::HEADER_LEN..end];
                    parse_cursor = end;
                    match hdr.kind {
                        frame::DATA if hdr.stream == 1 => {
                            parsed_body.extend_from_slice(payload);
                            if hdr.has(frame::END_STREAM) {
                                saw_end = true;
                            }
                        }
                        frame::GOAWAY => saw_goaway = true,
                        _ => {}
                    }
                }
                if saw_end {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < dl,
                    "timed out draining 128 KiB body: got {} / {} bytes",
                    parsed_body.len(),
                    body.len()
                );
                let n = read_into(&mut client_slow, &mut rx_buf).await.unwrap();
                assert!(n > 0, "unexpected EOF with {} bytes", parsed_body.len());
                received.extend_from_slice(&rx_buf[..n]);
            }
            assert!(
                !saw_goaway,
                "steady 3 KiB/s client on default 64 KiB H2 window must not receive GOAWAY"
            );
            assert_eq!(parsed_body, body);
            drop(client_slow);
            tokio::time::timeout(Duration::from_secs(2), driver_slow)
                .await
                .expect("honest 3 KiB/s driver exits cleanly")
                .unwrap();

            let zero_elapsed = zero_check.await.unwrap();
            assert!(
                zero_elapsed >= Duration::from_millis(5_500)
                    && zero_elapsed < Duration::from_millis(8_000),
                "0 B/s Slow Read attacker should abort right around 6s, took {zero_elapsed:?}"
            );
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn static_plan_cache_16x4_handles_colliding_head_ids_without_eviction() {
        let mut conn = Connection::new(Config::default());
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        conn.output().clear();

        let epoch1 = 1_760_000_001i64;
        let epoch2 = 1_760_000_002i64;
        let mut make_plan = |stream_start: u32, epoch: i64| -> IndexedFieldPlan {
            let mut captured = None;
            let fields = [
                (&b"content-type"[..], &b"text/plain"[..]),
                (b"cache-control", b"public, max-age=60"),
            ];
            for step in 0..4u32 {
                let sid = stream_start + step * 2;
                let wire = get_request_frame(sid, "/plan");
                conn.recv_with_fast_path(&wire, Instant::now(), |_req, resp| {
                    let mut p = None;
                    let ok = resp.send_dynamic_shared_with_date_hint(
                        200,
                        fields.iter().copied(),
                        Some(epoch),
                        AdmissionHint::StableRepresentation,
                        None,
                        &mut p,
                    );
                    assert!(ok);
                    if p.is_some() {
                        captured = p;
                    }
                });
                conn.output().clear();
                if captured.is_some() {
                    break;
                }
            }
            captured.expect("warm dynamic headers must produce an IndexedFieldPlan")
        };

        let plan_e1 = make_plan(1, epoch1);
        let plan_e2 = make_plan(9, epoch2);

        // 1. Nibble XOR folding mixes EVERY power of 2 worker stride
        //    (1, 16, 32, 64, 128) with exact 4/4/4/4 occupancy across all 16
        //    sets: all 64 distinct head_ids per stride experience zero
        //    evictions and 100% cache hits, plus in place epoch refresh with
        //    zero sibling evictions.
        for (stride, offset) in [(1u64, 1u64), (16, 7), (32, 7), (64, 13), (128, 7)] {
            let mut cache = StaticPlanCache::new_boxed();
            let ids: Vec<u64> = (0..64u64).map(|k| offset + k * stride).collect();
            for &hid in &ids {
                cache.insert(hid, true, false, plan_e1);
            }
            for &hid in &ids {
                let hit = cache.lookup(hid, true, false, epoch1, |_| true);
                assert_eq!(
                    hit.as_ref().map(CompactStaticPlan::as_bytes),
                    Some(plan_e1.as_bytes()),
                    "stride={stride} head_id={hid} must hit 16x4 cache with zero evictions"
                );
                // Mismatched include_cl, alt_svc, epoch, or validity callback must miss.
                assert!(cache.lookup(hid, false, false, epoch1, |_| true).is_none());
                assert!(cache.lookup(hid, true, true, epoch1, |_| true).is_none());
                assert!(cache.lookup(hid, true, false, epoch2, |_| true).is_none());
                assert!(cache.lookup(hid, true, false, epoch1, |_| false).is_none());
            }
            // Hoisted epoch refresh clears stale epoch1 entries cleanly and
            // refills all 64 slots at epoch2 with zero sibling evictions.
            for &hid in &ids {
                cache.insert(hid, true, false, plan_e2);
            }
            for &hid in &ids {
                assert_eq!(
                    cache
                        .lookup(hid, true, false, epoch2, |_| true)
                        .as_ref()
                        .map(CompactStaticPlan::as_bytes),
                    Some(plan_e2.as_bytes()),
                    "stride={stride} epoch refresh for head_id={hid} must not evict siblings"
                );
            }
            // In place same epoch overwrite preserves all 64 sibling slots.
            for &hid in &ids {
                cache.insert(hid, true, false, plan_e2);
            }
            for &hid in &ids {
                assert_eq!(
                    cache
                        .lookup(hid, true, false, epoch2, |_| true)
                        .as_ref()
                        .map(CompactStaticPlan::as_bytes),
                    Some(plan_e2.as_bytes()),
                    "stride={stride} same epoch overwrite for head_id={hid} must not evict siblings"
                );
            }
        }

        // 2. Exhaustively verify exact 4 per set distribution for all 64 IDs
        //    across every power of 2 stride from 1 to 1024 and every 1 based
        //    worker offset in 1..=stride, plus full 64 slot cache round trip
        //    at stride 1024 with alt_svc enabled.
        for shift in 0..=10u32 {
            let stride = 1u64 << shift;
            for offset in 1..=stride {
                let mut per_set = [0usize; STATIC_PLAN_SETS];
                for k in 0..64u64 {
                    per_set[StaticPlanCache::set_index(offset + k * stride)] += 1;
                }
                assert_eq!(
                    per_set, [STATIC_PLAN_WAYS; STATIC_PLAN_SETS],
                    "stride={stride} offset={offset} must place exactly 4 IDs in each of the 16 sets"
                );
            }
        }
        let full_64_1024: Vec<u64> = (0..64u64).map(|k| 13 + k * 1024).collect();
        let mut cache_full = StaticPlanCache::new_boxed();
        for &hid in &full_64_1024 {
            cache_full.insert(hid, false, true, plan_e1);
        }
        for &hid in &full_64_1024 {
            assert_eq!(
                cache_full
                    .lookup(hid, false, true, epoch1, |_| true)
                    .as_ref()
                    .map(CompactStaticPlan::as_bytes),
                Some(plan_e1.as_bytes()),
                "stride=1024 full 64 slot head_id={hid} must hit with zero evictions"
            );
        }
        for &hid in &full_64_1024 {
            cache_full.insert(hid, false, true, plan_e2);
        }
        for &hid in &full_64_1024 {
            assert_eq!(
                cache_full
                    .lookup(hid, false, true, epoch2, |_| true)
                    .as_ref()
                    .map(CompactStaticPlan::as_bytes),
                Some(plan_e2.as_bytes()),
                "stride=1024 full 64 slot epoch refresh head_id={hid} must not evict siblings"
            );
        }
    }

    #[test]
    fn route_memo_l0_plus_worker_l1_caches_rotating_static_uris_and_invalidates_on_gen_or_instance()
    {
        let dir = std::env::temp_dir().join(format!("caph-h2-route-l1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let caphfile = format!(
            "{{\n  access_log off\n}}\nhttp://static.test:8080 {{\n  files {}\n}}\n",
            dir.display()
        );
        let server_a =
            Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap()).unwrap();
        let server_b =
            Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap()).unwrap();
        let rt_a = server_a.current();
        let rt_b = server_b.current();
        assert_ne!(rt_a.instance, rt_b.instance);

        let info = ConnInfo::new(
            "127.0.0.1:12370".parse::<SocketAddr>().unwrap(),
            8080,
            false,
            None,
        );
        let ctx_a = WorkerRouteContext::from_conn(&rt_a, &info);
        let ctx_b = WorkerRouteContext::from_conn(&rt_b, &info);
        let mut worker_l1: Option<Box<WorkerRouteMemo>> = None;
        let mut memo = RouteMemo::new();

        // 1. Single URI repeated hits (like `baseline-h2`) stay strictly in L0
        //    and NEVER allocate `WorkerRouteMemo` (`worker_l1.is_none()`).
        for _ in 0..8 {
            let id = memo.resolve(
                &rt_a,
                &info,
                Some(&mut worker_l1),
                b"static.test",
                b"/file-00.js",
            );
            assert_eq!(id, Some(FastRouteId::Static { site: 0, route: 0 }));
            assert!(
                worker_l1.is_none(),
                "single URI connection must never allocate WorkerRouteMemo"
            );
            assert!(!memo.is_multi_route());
        }

        // 2. Warmup across 24 rotating static URIs populates ONE worker owned
        //    16x4 L1; a full rotation afterwards gets 100% L1 hits on BOTH the
        //    originating connection AND a second connection on the same worker!
        let uris: Vec<Vec<u8>> = (0..24)
            .map(|i| format!("/file-{i:02}.js").into_bytes())
            .collect();
        for uri in &uris {
            let id = memo.resolve(&rt_a, &info, Some(&mut worker_l1), b"static.test", uri);
            assert_eq!(id, Some(FastRouteId::Static { site: 0, route: 0 }));
        }
        assert!(
            worker_l1.is_some(),
            "rotating URIs must allocate WorkerRouteMemo lazily on the worker"
        );
        assert!(memo.is_multi_route());

        let mut second_conn_memo = RouteMemo::new();
        for uri in &uris {
            assert_eq!(
                worker_l1
                    .as_deref()
                    .and_then(|l1| l1.lookup(&ctx_a, b"static.test", uri))
                    .map(|(id, _)| id),
                Some(FastRouteId::Static { site: 0, route: 0 }),
                "rotating URI {:?} must hit WorkerRouteMemo with zero evictions after warmup",
                String::from_utf8_lossy(uri)
            );
            assert_eq!(
                memo.lookup_route_with_hash(&ctx_a, worker_l1.as_deref(), b"static.test", uri)
                    .map(|(id, _)| id),
                Some(FastRouteId::Static { site: 0, route: 0 })
            );
            // Second connection hits worker L1 immediately without slow routing.
            assert_eq!(
                second_conn_memo
                    .lookup_route_with_hash(&ctx_a, worker_l1.as_deref(), b"static.test", uri)
                    .map(|(id, _)| id),
                Some(FastRouteId::Static { site: 0, route: 0 })
            );
            assert_eq!(
                memo.lookup_route_l0(rt_a.instance, rt_a.generation, b"static.test", &uris[0]),
                Some(FastRouteId::Static { site: 0, route: 0 }),
                "worker L1 hit must leave inline L0 slot untouched"
            );
        }

        // 3. Changing `generation` immediately invalidates both L0 and worker L1.
        let mut ctx_next_gen = ctx_a;
        ctx_next_gen.generation = rt_a.generation.wrapping_add(1);
        for uri in &uris {
            assert!(
                memo.lookup_route_l0(rt_a.instance, ctx_next_gen.generation, b"static.test", uri)
                    .is_none()
            );
            assert!(
                worker_l1
                    .as_deref()
                    .and_then(|l1| l1.lookup(&ctx_next_gen, b"static.test", uri))
                    .is_none()
            );
            assert!(
                memo.lookup_route_with_hash(
                    &ctx_next_gen,
                    worker_l1.as_deref(),
                    b"static.test",
                    uri
                )
                .is_none()
            );
        }

        // 4. Changing `instance` (even with the same `generation`) immediately
        //    invalidates both L0 and worker L1.
        for uri in &uris {
            assert!(
                memo.lookup_route_l0(rt_b.instance, rt_a.generation, b"static.test", uri)
                    .is_none()
            );
            assert!(
                worker_l1
                    .as_deref()
                    .and_then(|l1| l1.lookup(&ctx_b, b"static.test", uri))
                    .is_none()
            );
            assert!(
                memo.lookup_route_with_hash(&ctx_b, worker_l1.as_deref(), b"static.test", uri)
                    .is_none()
            );
        }

        // 5. Re resolving against `rt_b` resets worker L1 in place and caches cleanly for `rt_b`.
        assert_eq!(
            memo.resolve(&rt_b, &info, Some(&mut worker_l1), b"static.test", &uris[0]),
            Some(FastRouteId::Static { site: 0, route: 0 })
        );
        assert!(
            worker_l1
                .as_deref()
                .and_then(|l1| l1.lookup(&ctx_b, b"static.test", &uris[1]))
                .is_none(),
            "stale entries from previous instance must be cleared on reset"
        );
        assert_eq!(
            worker_l1
                .as_deref()
                .and_then(|l1| l1.lookup(&ctx_b, b"static.test", &uris[0]))
                .map(|(id, _)| id),
            Some(FastRouteId::Static { site: 0, route: 0 })
        );

        memo.invalidate();
        assert!(!memo.is_multi_route());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_output_tls_drains_pending_before_staging_and_coalesces_small_bursts() {
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };

        block_on(async {
            let issued = caph_tls::selfsigned::generate(
                &["tls-drain-first.test"],
                Duration::from_secs(3600),
                &[],
            )
            .unwrap();
            let cert_chain = vec![CertificateDer::from(issued.cert_der.clone())];
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8));
            let mut server_cfg = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(cert_chain, key)
                .unwrap();
            server_cfg.alpn_protocols = vec![b"h2".to_vec()];
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let client_cfg = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn(async move {
                let sock = tokio::net::TcpSocket::new_v4().unwrap();
                sock.set_recv_buffer_size(4 * 1024).unwrap();
                let tcp = sock.connect(addr).await.unwrap();
                caph_tls::stream::connect(
                    tcp,
                    client_cfg,
                    ServerName::try_from("tls-drain-first.test".to_owned()).unwrap(),
                )
                .await
                .unwrap()
            });
            let (server_tcp, _) = listener.accept().await.unwrap();
            let _ = caph_sys::set_tcp_notsent_lowat(
                std::os::fd::AsRawFd::as_raw_fd(&server_tcp),
                H2_TCP_NOTSENT_LOWAT,
            );
            let mut server_tls = caph_tls::accept(server_tcp, Arc::new(server_cfg))
                .await
                .unwrap();
            let mut client_tls = client_task.await.unwrap();
            server_tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
            let _ = server_tls.take_written_bytes();

            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);

            // Part A: Fill socket send queue so `poll_flush_tls_records` hits
            // `Poll::Pending` with `server_tls.wants_write() == true`, then verify
            // `flush_output_tls` drains pending ciphertext FIRST and does NOT stage
            // or advance `conn` while `rustls` still has unsent ciphertext!
            let filler = vec![b'F'; 64 * 1024];
            let mut filled_pending = false;
            for _ in 0..32 {
                let staged = server_tls
                    .stage_write_vectored(&[IoSlice::new(&filler)])
                    .unwrap();
                assert!(staged > 0);
                if server_tls.poll_flush_tls_records(&mut cx).is_pending() {
                    filled_pending = true;
                    break;
                }
            }
            assert!(filled_pending, "socket must hit backpressure");
            assert!(server_tls.wants_write());
            let _ = server_tls.take_written_bytes();

            let mut conn = Connection::new(Config::default());
            let pending_before = conn.pending_output_len();
            assert!(pending_before > 0);
            let mut force_linger = false;
            match flush_output_tls(
                &mut cx,
                &mut conn,
                &mut server_tls,
                false,
                &mut force_linger,
            ) {
                FlushOutcome::Running {
                    out_empty,
                    flush_pending,
                    ..
                } => {
                    assert!(
                        flush_pending,
                        "must report flush_pending on pending TLS records"
                    );
                    assert!(!out_empty);
                    assert_eq!(
                        conn.pending_output_len(),
                        pending_before,
                        "flush_output_tls must NOT stage/advance conn output while tls.wants_write() is pending"
                    );
                }
                FlushOutcome::Done => panic!("expected Running"),
            }

            // Drain client side until the backlog clears cleanly, then exercise
            // both small multi slice coalescing (<= 512 B) and multi batch
            // (> 136 KiB) segmented shared output through `flush_output_tls`.
            let reader = tokio::spawn(async move {
                let mut total = Vec::new();
                let mut buf = Vec::with_capacity(64 * 1024);
                while let Ok(n) = caph_http::io::read_buf(&mut client_tls, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total.extend_from_slice(&buf);
                    buf.clear();
                }
                total
            });

            // Flush backlogged TLS records + conn preface + small segmented burst
            // + large 160 KiB segmented burst (> 1 x 136 KiB TLS buffer limit).
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut init, 0, 2 << 20);
            init.extend_from_slice(&get_request_frame(1, "/small"));
            init.extend_from_slice(&get_request_frame(3, "/large"));
            let small_body: Arc<[u8]> = Arc::from(vec![b's'; 300]);
            let large_body: Arc<[u8]> = Arc::from(vec![b'L'; 160 * 1024]);
            conn.recv_with_fast_path(&init, Instant::now(), |req, resp| {
                let body = if req.path == b"/small" {
                    Some(Arc::clone(&small_body))
                } else {
                    Some(Arc::clone(&large_body))
                };
                assert!(resp.send_dynamic_shared_with_date_hint(
                    200,
                    [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
                    Some(1_760_000_000),
                    AdmissionHint::StableRepresentation,
                    body,
                    &mut None,
                ));
            });

            let dl = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut total_wrote = 0usize;
            loop {
                let outcome = std::future::poll_fn(|task_cx| {
                    let res = flush_output_tls(
                        task_cx,
                        &mut conn,
                        &mut server_tls,
                        false,
                        &mut force_linger,
                    );
                    match res {
                        FlushOutcome::Running {
                            wrote_bytes,
                            out_empty: true,
                            flush_pending: false,
                            ..
                        } => Poll::Ready(wrote_bytes),
                        FlushOutcome::Running { wrote_bytes, .. } if wrote_bytes > 0 => {
                            Poll::Ready(wrote_bytes)
                        }
                        FlushOutcome::Running { .. } => Poll::Pending,
                        FlushOutcome::Done => Poll::Ready(0),
                    }
                });
                total_wrote += tokio::time::timeout_at(dl, outcome).await.unwrap();
                if !conn.has_buffered_output() && !server_tls.wants_write() {
                    break;
                }
            }
            assert!(total_wrote >= 96 * 1024);
            caph_http::io::shutdown(&mut server_tls).await.unwrap();
            drop(server_tls);

            let received = tokio::time::timeout(Duration::from_secs(3), reader)
                .await
                .unwrap()
                .unwrap();
            let h2_start = received.iter().position(|&b| b != b'F').unwrap();
            let frames = parse_frames(&received[h2_start..]);
            let mut s1_body = Vec::new();
            let mut s3_body = Vec::new();
            for (kind, _, stream, payload) in frames {
                if kind == frame::DATA {
                    if stream == 1 {
                        s1_body.extend_from_slice(&payload);
                    } else if stream == 3 {
                        s3_body.extend_from_slice(&payload);
                    }
                }
            }
            assert_eq!(s1_body.as_slice(), &*small_body);
            assert_eq!(s3_body.as_slice(), &*large_body);
        });
    }

    #[test]
    fn write_timer_skips_runnable_bursts_reuses_box_and_service_budget_yields() {
        use std::sync::atomic::AtomicUsize;
        use std::task::Wake;

        struct CountingWaker(AtomicUsize);
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        block_on(async {
            let server = test_server(2000, 16);
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12371".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let runtime = server.current();
            let seen_gen = runtime.generation;
            let mut driver = Driver {
                core: H2ConnCore {
                    server: Arc::clone(&server),
                    runtime,
                    seen_gen,
                    alt_svc_hpack: Box::default(),
                    route_memo: RouteMemo::new(),
                    coding_memo: CodingKeyMemo::new(),
                    module_plan: None,
                    static_plans: None,
                    sent_altsvc_origins: Vec::new(),
                    pending_altsvc_origins: Vec::new(),
                    shutting_down: false,
                    info: Arc::new(info),
                    conn: Connection::new(Config::default()),
                    input: Vec::with_capacity(32 * 1024),
                    input_pos: 0,
                    buffered_input_ready: false,
                    idle: Duration::from_secs(60),
                    read_header: Duration::from_secs(10),
                    preface_deadline: None,
                    partial_frame_started: None,
                    idle_dirty: false,
                    idle_cache_armed: false,
                    last_fast_activity: None,
                    write_watch: RateWatch::new(Some(1024), Duration::from_secs(6)),
                    write_stall_at: None,
                    was_socket_stalled: false,
                    stall_notsent: StallNotsent::Unavailable,
                    notsent_credited_bytes: 0,
                    aborted_slow: false,
                    force_linger_abort: false,
                    closing: false,
                    eof: false,
                },
                shutdown_rx: server.shutdown_signal(),
                _admitted: None,
                _conn_guard: ConnGuard::new(Arc::clone(&server)),
                io,
                commands,
                commands_tx: commands_tx.clone(),
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(Duration::from_secs(60))),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal: Box::pin(std::future::pending()),
                grace_timer: None,
            };

            let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);

            // Open 2 streams with 48 KiB each across large windows -> requires
            // multiple 16 KiB quanta (runnable bursts) without any socket stall.
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut init, 0, 4 << 20);
            for sid in [1u32, 3, 5, 7] {
                init.extend_from_slice(&get_request_frame(sid, "/"));
            }
            assert_eq!(driver.conn.recv(&init, Instant::now()), init.len());
            while let Some(ev) = driver.conn.poll_event() {
                if let Event::Request { stream, .. } = ev {
                    driver.streams.insert(
                        stream,
                        StreamState {
                            shared: Arc::new(Shared::default()),
                            is_head: false,
                            authority: Box::default(),
                        },
                    );
                }
            }

            // 1. Queue 2 runnable streams (48 KiB each -> 3 quanta total):
            //    runnable bursts must NOT allocate `write_timer` at all!
            for sid in [1u64, 3] {
                let payload = Arc::<[u8]>::from(vec![b'R'; 48 * 1024]);
                commands_tx
                    .send(Command::Response {
                        stream: sid,
                        status: 200,
                        fields: crate::mux::PackedFields::new(),
                        end: false,
                    })
                    .unwrap();
                commands_tx
                    .send(Command::Data {
                        stream: sid,
                        data: crate::mux::PayloadChunk::from_shared(payload),
                    })
                    .unwrap();
                commands_tx
                    .send(Command::End {
                        stream: sid,
                        trailers: crate::mux::PackedFields::new(),
                    })
                    .unwrap();
                commands_tx.send(Command::Done { stream: sid }).unwrap();
            }
            for _ in 0..4 {
                let _ = driver.poll(&mut cx);
                if !driver.conn.has_pending_output() && !driver.conn.has_buffered_output() {
                    break;
                }
            }
            assert!(!driver.conn.has_pending_output());
            assert!(
                driver.write_timer.is_none() && !driver.write_timer_armed,
                "runnable multi-quantum bursts must never allocate or arm write_timer"
            );

            // 2. Cooperative service budget: queue 2 streams with 1280 KiB each
            //    (2560 KiB > H2_SERVICE_BUDGET (8) * 256 KiB multi round flush
            //    watermark = 2048 KiB) and confirm a single `poll` yields and
            //    wakes the task instead of monopolizing the worker.
            for sid in [5u64, 7] {
                let payload = Arc::<[u8]>::from(vec![b'B'; 1280 * 1024]);
                commands_tx
                    .send(Command::Response {
                        stream: sid,
                        status: 200,
                        fields: crate::mux::PackedFields::new(),
                        end: false,
                    })
                    .unwrap();
                commands_tx
                    .send(Command::Data {
                        stream: sid,
                        data: crate::mux::PayloadChunk::from_shared(payload),
                    })
                    .unwrap();
                commands_tx
                    .send(Command::End {
                        stream: sid,
                        trailers: crate::mux::PackedFields::new(),
                    })
                    .unwrap();
                commands_tx.send(Command::Done { stream: sid }).unwrap();
            }
            wakes.0.store(0, Ordering::SeqCst);
            let res = driver.poll(&mut cx);
            assert!(res.is_pending());
            assert!(
                driver.conn.has_runnable_output(),
                "cooperative budget must yield before draining >8 runnable 256 KiB passes"
            );
            assert!(
                wakes.0.load(Ordering::SeqCst) >= 1,
                "cooperative budget yield must self-wake task"
            );
            assert!(
                driver.write_timer.is_none() && !driver.write_timer_armed,
                "cooperative yield while runnable must still not allocate write_timer"
            );

            // 3. Genuine socket stall allocates `write_timer` lazily ONCE,
            //    disarms logically on drain (keeping the same Box allocation),
            //    and reuses that EXACT Box on a subsequent genuine stall!
            peer.set_write_budget(Some(512));
            let _ = driver.poll(&mut cx);
            assert!(driver.write_timer_armed);
            let first_ptr = driver
                .write_timer
                .as_ref()
                .expect("genuine stall must allocate write_timer")
                .as_ref()
                .get_ref() as *const Sleep as usize;

            // Unblock socket and drain stream 5 & 7 completely.
            peer.set_write_budget(None);
            for _ in 0..16 {
                let _ = driver.poll(&mut cx);
                if !driver.conn.has_pending_output() && !driver.conn.has_buffered_output() {
                    break;
                }
            }
            assert!(!driver.conn.has_pending_output());
            assert!(
                !driver.write_timer_armed,
                "clearing stall must logically disarm write_timer"
            );
            assert_eq!(
                driver
                    .write_timer
                    .as_ref()
                    .expect("disarming must retain reusable Sleep box")
                    .as_ref()
                    .get_ref() as *const Sleep as usize,
                first_ptr,
                "disarming write_timer must not drop/reallocate Sleep"
            );

            // Trigger a second genuine stall on stream 9 -> reuses exact same Sleep!
            let req9 = get_request_frame(9, "/");
            assert_eq!(driver.conn.recv(&req9, Instant::now()), req9.len());
            while let Some(ev) = driver.conn.poll_event() {
                if let Event::Request { stream, .. } = ev {
                    driver.streams.insert(
                        stream,
                        StreamState {
                            shared: Arc::new(Shared::default()),
                            is_head: false,
                            authority: Box::default(),
                        },
                    );
                }
            }
            peer.set_write_budget(Some(128));
            commands_tx
                .send(Command::Response {
                    stream: 9,
                    status: 200,
                    fields: crate::mux::PackedFields::new(),
                    end: false,
                })
                .unwrap();
            commands_tx
                .send(Command::Data {
                    stream: 9,
                    data: crate::mux::PayloadChunk::from_shared(Arc::from(vec![b'S'; 16 * 1024])),
                })
                .unwrap();
            commands_tx
                .send(Command::End {
                    stream: 9,
                    trailers: crate::mux::PackedFields::new(),
                })
                .unwrap();
            commands_tx.send(Command::Done { stream: 9 }).unwrap();
            let _ = driver.poll(&mut cx);
            assert!(driver.write_timer_armed);
            assert_eq!(
                driver.write_timer.as_ref().unwrap().as_ref().get_ref() as *const Sleep as usize,
                first_ptr,
                "second genuine stall must reuse the exact same Sleep allocation"
            );
        });
    }

    #[test]
    fn idle_connection_trims_route_memo_l1_and_static_plans_while_active_bursts_retain_them() {
        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-idle-trim-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let paths = ["/a.txt", "/b.txt", "/c.txt", "/d.txt"];
            for p in paths {
                std::fs::write(dir.join(&p[1..]), format!("payload-for-{p}")).unwrap();
            }

            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 600ms\n  }}\n}}\nhttp://app.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12372".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let runtime = server.current();
            let seen_gen = runtime.generation;
            let idle = Duration::from_millis(600);
            let mut driver = Driver {
                core: H2ConnCore {
                    server: Arc::clone(&server),
                    runtime,
                    seen_gen,
                    alt_svc_hpack: Box::default(),
                    route_memo: RouteMemo::new(),
                    coding_memo: CodingKeyMemo::new(),
                    module_plan: None,
                    static_plans: None,
                    sent_altsvc_origins: Vec::new(),
                    pending_altsvc_origins: Vec::new(),
                    shutting_down: false,
                    info: Arc::new(info),
                    conn: Connection::new(Config::default()),
                    input: Vec::with_capacity(32 * 1024),
                    input_pos: 0,
                    buffered_input_ready: false,
                    idle,
                    read_header: Duration::from_secs(5),
                    preface_deadline: None,
                    partial_frame_started: None,
                    idle_dirty: false,
                    idle_cache_armed: false,
                    last_fast_activity: None,
                    write_watch: RateWatch::disabled(),
                    write_stall_at: None,
                    was_socket_stalled: false,
                    stall_notsent: StallNotsent::Unavailable,
                    notsent_credited_bytes: 0,
                    aborted_slow: false,
                    force_linger_abort: false,
                    closing: false,
                    eof: false,
                },
                shutdown_rx: server.shutdown_signal(),
                _admitted: None,
                _conn_guard: ConnGuard::new(Arc::clone(&server)),
                io,
                commands,
                commands_tx,
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(idle)),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal: Box::pin(std::future::pending()),
                grace_timer: None,
            };

            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);

            let mut preface = PREFACE.to_vec();
            frame::settings(&mut preface, &[]);
            peer.push_input(&preface);
            assert!(driver.poll(&mut cx).is_pending());

            // Phase 1: Warm static file cache and H2 fast path caches
            // (`static_plans` and worker owned `WorkerRouteMemo`) with rotating static URIs.
            let mut next_sid = 1u32;
            for _ in 0..4 {
                let mut batch = Vec::new();
                for p in paths {
                    batch.extend_from_slice(&get_request_frame(next_sid, p));
                    next_sid += 2;
                }
                peer.push_input(&batch);
                for _ in 0..8 {
                    assert!(driver.poll(&mut cx).is_pending());
                    if driver.conn.active_streams() == 0 && !driver.conn.has_buffered_output() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            assert!(
                driver.route_memo.is_multi_route(),
                "rotating static URIs must mark multi route and use worker owned L1"
            );
            assert!(
                driver.static_plans.is_some(),
                "warm rotating static URIs must populate StaticPlanCache"
            );

            // Phase 2: Keep sending active rotating bursts every 80ms across
            // 400ms (> 300ms trim delay): warm StaticPlanCache MUST stay
            // intact throughout active traffic.
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(80)).await;
                let mut batch = Vec::new();
                for p in paths {
                    batch.extend_from_slice(&get_request_frame(next_sid, p));
                    next_sid += 2;
                }
                peer.push_input(&batch);
                assert!(driver.poll(&mut cx).is_pending());
                assert!(
                    driver.static_plans.is_some(),
                    "active rotating bursts must retain StaticPlanCache"
                );
                assert!(!driver.closing);
            }

            // Phase 3: Sit idle past the 300ms trim delay (still well before
            // the 600ms idle connection timeout): StaticPlanCache and empty
            // receive buffer must be freed while the connection stays open and
            // inline L0 stays warm.
            tokio::time::sleep(Duration::from_millis(360)).await;
            assert!(
                driver.poll(&mut cx).is_pending(),
                "trimming idle caches must not close the connection before idle timeout"
            );
            assert!(!driver.closing);
            assert!(
                driver.static_plans.is_none(),
                "idle connection must free StaticPlanCache"
            );
            assert_eq!(
                driver.input.capacity(),
                0,
                "idle connection must release empty receive buffer capacity"
            );
            assert_eq!(
                driver.route_memo.lookup_route_l0(
                    driver.runtime.instance,
                    driver.runtime.generation,
                    b"app.test",
                    b"/a.txt"
                ),
                Some(FastRouteId::Static { site: 0, route: 0 }),
                "idle trim must preserve inline L0 slot"
            );

            // Phase 4: Subsequent rotating traffic transparently rewarms StaticPlanCache.
            for _ in 0..2 {
                let mut batch = Vec::new();
                for p in paths {
                    batch.extend_from_slice(&get_request_frame(next_sid, p));
                    next_sid += 2;
                }
                peer.push_input(&batch);
                assert!(driver.poll(&mut cx).is_pending());
            }
            assert!(driver.static_plans.is_some());

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn idle_cache_trim_preserves_subsequent_idle_timeout_wakeup_across_durations() {
        use std::sync::atomic::AtomicBool;

        struct IdleObservation {
            trim_delay: Duration,
            idle_base: Option<Instant>,
            armed_before_trim: bool,
            trimmed_at: Option<Instant>,
            closing_at_trim: bool,
            l0_survived_trim: bool,
            finished_at: Instant,
            idle_wakes: usize,
            input_cap_at_exit: usize,
            static_plans_at_exit: bool,
        }

        struct ObservedDriver {
            driver: Driver<MockStream>,
            warmed: Arc<AtomicBool>,
            armed: Arc<AtomicBool>,
            watching_idle: Arc<AtomicBool>,
            idle_base: Option<Instant>,
            armed_before_trim: bool,
            trimmed_at: Option<Instant>,
            closing_at_trim: bool,
            l0_survived_trim: bool,
            idle_wakes: usize,
        }

        impl Future for ObservedDriver {
            type Output = IdleObservation;

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let this = self.get_mut();
                let res = this.driver.poll(cx);
                if this.driver.route_memo.is_multi_route() && this.driver.static_plans.is_some() {
                    this.warmed.store(true, Ordering::Release);
                }
                if this.driver.idle_cache_armed {
                    this.armed_before_trim = true;
                    this.armed.store(true, Ordering::Release);
                }
                if let Some(ts) = this.driver.last_fast_activity {
                    this.idle_base = Some(ts);
                }
                if this.watching_idle.load(Ordering::Acquire) {
                    this.idle_wakes += 1;
                    if this.trimmed_at.is_none()
                        && this.driver.input.capacity() == 0
                        && this.driver.static_plans.is_none()
                    {
                        this.trimmed_at = Some(Instant::now());
                        this.closing_at_trim = this.driver.closing;
                        this.l0_survived_trim = this
                            .driver
                            .route_memo
                            .lookup_route_l0(
                                this.driver.runtime.instance,
                                this.driver.runtime.generation,
                                b"app.test",
                                b"/a.txt",
                            )
                            .is_some();
                    }
                }
                match res {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(()) => Poll::Ready(IdleObservation {
                        trim_delay: this.driver.idle_cache_trim_delay(),
                        idle_base: this.idle_base,
                        armed_before_trim: this.armed_before_trim,
                        trimmed_at: this.trimmed_at,
                        closing_at_trim: this.closing_at_trim,
                        l0_survived_trim: this.l0_survived_trim,
                        finished_at: Instant::now(),
                        idle_wakes: this.idle_wakes,
                        input_cap_at_exit: this.driver.input.capacity(),
                        static_plans_at_exit: this.driver.static_plans.is_some(),
                    }),
                }
            }
        }

        fn parse_written_stats(written: &[u8]) -> (usize, Option<u32>) {
            let mut rest = written;
            let mut ended_streams = 0usize;
            let mut goaway_code = None;
            while rest.len() >= frame::HEADER_LEN {
                let hdr = frame::FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                if end > rest.len() {
                    break;
                }
                let payload = &rest[frame::HEADER_LEN..end];
                rest = &rest[end..];
                if (hdr.kind == frame::DATA || hdr.kind == frame::HEADERS)
                    && hdr.has(frame::END_STREAM)
                {
                    ended_streams += 1;
                } else if hdr.kind == frame::GOAWAY && payload.len() >= 8 {
                    goaway_code = Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                }
            }
            (ended_streams, goaway_code)
        }

        fn make_driver(server: &Arc<Server>, idle: Duration) -> (Driver<MockStream>, MockHandle) {
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12373".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let runtime = server.current();
            let seen_gen = runtime.generation;
            let driver = Driver {
                core: H2ConnCore {
                    server: Arc::clone(server),
                    runtime,
                    seen_gen,
                    alt_svc_hpack: Box::default(),
                    route_memo: RouteMemo::new(),
                    coding_memo: CodingKeyMemo::new(),
                    module_plan: None,
                    static_plans: None,
                    sent_altsvc_origins: Vec::new(),
                    pending_altsvc_origins: Vec::new(),
                    shutting_down: false,
                    info: Arc::new(info),
                    conn: Connection::new(Config::default()),
                    input: Vec::with_capacity(32 * 1024),
                    input_pos: 0,
                    buffered_input_ready: false,
                    idle,
                    read_header: Duration::from_secs(5),
                    preface_deadline: None,
                    partial_frame_started: None,
                    idle_dirty: false,
                    idle_cache_armed: false,
                    last_fast_activity: None,
                    write_watch: RateWatch::disabled(),
                    write_stall_at: None,
                    was_socket_stalled: false,
                    stall_notsent: StallNotsent::Unavailable,
                    notsent_credited_bytes: 0,
                    aborted_slow: false,
                    force_linger_abort: false,
                    closing: false,
                    eof: false,
                },
                shutdown_rx: server.shutdown_signal(),
                _admitted: None,
                _conn_guard: ConnGuard::new(Arc::clone(server)),
                io,
                commands,
                commands_tx,
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(idle)),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal: Box::pin(std::future::pending()),
                grace_timer: None,
            };
            (driver, peer)
        }

        async fn run_positive_idle_case(
            server: Arc<Server>,
            idle: Duration,
            expected_trim: Duration,
        ) {
            let paths = ["/a.txt", "/b.txt", "/c.txt", "/d.txt"];
            let (driver, peer) = make_driver(&server, idle);
            assert_eq!(driver.idle_cache_trim_delay(), expected_trim);

            let warmed = Arc::new(AtomicBool::new(false));
            let armed = Arc::new(AtomicBool::new(false));
            let watching_idle = Arc::new(AtomicBool::new(false));
            let observed = ObservedDriver {
                driver,
                warmed: Arc::clone(&warmed),
                armed: Arc::clone(&armed),
                watching_idle: Arc::clone(&watching_idle),
                idle_base: None,
                armed_before_trim: false,
                trimmed_at: None,
                closing_at_trim: false,
                l0_survived_trim: false,
                idle_wakes: 0,
            };
            let handle = tokio::spawn(observed);

            let mut preface = PREFACE.to_vec();
            frame::settings(&mut preface, &[]);
            peer.push_input(&preface);

            let mut next_sid = 1u32;
            let mut expected_done = 0usize;
            for _ in 0..4 {
                let mut batch = Vec::new();
                for p in paths {
                    batch.extend_from_slice(&get_request_frame(next_sid, p));
                    next_sid += 2;
                    expected_done += 1;
                }
                peer.push_input(&batch);
                let dl = Instant::now() + Duration::from_secs(2);
                loop {
                    let (done, _) = parse_written_stats(&peer.written());
                    if done >= expected_done {
                        break;
                    }
                    assert!(Instant::now() < dl, "warming stalled for idle={idle:?}");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }

            let arm_dl = Instant::now() + Duration::from_secs(1);
            while !warmed.load(Ordering::Acquire) || !armed.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < arm_dl,
                    "caches did not warm and arm trim timer for idle={idle:?}"
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }

            // Stop all traffic and perform zero manual polling: the Tokio timer
            // wheel must wake the task for the cache trim AND wake it again for
            // the original idle connection deadline without further input.
            watching_idle.store(true, Ordering::Release);
            let obs = tokio::time::timeout(idle + Duration::from_secs(3), handle)
                .await
                .unwrap_or_else(|_| {
                    panic!("idle={idle:?}: connection failed to wake and close after cache trim")
                })
                .unwrap();

            assert_eq!(obs.trim_delay, expected_trim);
            assert!(
                obs.armed_before_trim,
                "idle={idle:?}: pre idle cache trim timer must arm"
            );
            let trim_at = obs
                .trimmed_at
                .unwrap_or_else(|| panic!("idle={idle:?}: expected cache trim before idle close"));
            assert!(
                !obs.closing_at_trim,
                "idle={idle:?}: cache trim must leave connection open until idle deadline"
            );
            assert!(
                obs.l0_survived_trim,
                "idle={idle:?}: cache trim must preserve inline L0 slot"
            );
            assert!(
                obs.idle_wakes >= 2,
                "idle={idle:?}: expected distinct trim and idle timeout wakeups, got {}",
                obs.idle_wakes
            );
            let base = obs.idle_base.expect("last_fast_activity recorded");
            let jitter = Duration::from_millis(25);
            assert!(
                trim_at >= base + expected_trim.saturating_sub(jitter),
                "idle={idle:?}: trim fired too early ({:?} < {:?})",
                trim_at.saturating_duration_since(base),
                expected_trim
            );
            assert!(
                obs.finished_at >= base + idle.saturating_sub(jitter),
                "idle={idle:?}: connection closed before original idle deadline ({:?} < {:?})",
                obs.finished_at.saturating_duration_since(base),
                idle
            );
            assert!(
                obs.finished_at > trim_at,
                "idle={idle:?}: idle close must occur strictly after cache trim"
            );
            let (_, goaway) = parse_written_stats(&peer.written());
            assert_eq!(
                goaway,
                Some(ErrorCode::NoError.to_u32()),
                "idle={idle:?}: idle close must send GOAWAY(NO_ERROR)"
            );
        }

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-idle-wakeup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for p in ["/a.txt", "/b.txt", "/c.txt", "/d.txt"] {
                std::fs::write(dir.join(&p[1..]), format!("payload-for-{p}")).unwrap();
            }

            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 600ms\n  }}\n}}\nhttp://app.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();

            // Run < 2s (600ms -> 300ms trim), == 2s (2s -> 1s trim),
            // > 2s below cap (3s -> 1.5s trim), and > 2s above cap (4.4s -> 2s
            // capped trim) concurrently so total wall time stays ~4.5s.
            let cases = [
                (Duration::from_millis(600), Duration::from_millis(300)),
                (Duration::from_secs(2), Duration::from_secs(1)),
                (Duration::from_secs(3), Duration::from_millis(1500)),
                (Duration::from_millis(4400), IDLE_CACHE_TRIM),
            ];
            let handles: Vec<_> = cases
                .into_iter()
                .map(|(idle, expected_trim)| {
                    let srv = Arc::clone(&server);
                    tokio::spawn(run_positive_idle_case(srv, idle, expected_trim))
                })
                .collect();
            for handle in handles {
                handle.await.unwrap();
            }

            // Deterministic unit check for `reset_and_poll_sleep`: verifies
            // that resetting to an already-elapsed deadline returns `true`
            // immediately (mutation-kills removing the post-reset `poll(cx)`),
            // while resetting to a future deadline registers the waker and
            // returns `false` until the timer wakes it.
            let mut sleep = Box::pin(tokio::time::sleep(Duration::from_secs(60)));
            let noop = Waker::noop();
            let mut cx_noop = Context::from_waker(noop);
            assert!(
                reset_and_poll_sleep(
                    &mut sleep,
                    Instant::now() - Duration::from_millis(5),
                    &mut cx_noop,
                ),
                "reset_and_poll_sleep MUST return true immediately for an already-elapsed deadline"
            );
            struct LocalWakeCount(std::sync::atomic::AtomicUsize);
            impl std::task::Wake for LocalWakeCount {
                fn wake(self: Arc<Self>) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                fn wake_by_ref(self: &Arc<Self>) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            let wakes = Arc::new(LocalWakeCount(std::sync::atomic::AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx_count = Context::from_waker(&waker);
            assert!(
                !reset_and_poll_sleep(
                    &mut sleep,
                    Instant::now() + Duration::from_millis(20),
                    &mut cx_count,
                ),
                "reset_and_poll_sleep MUST return false for a future deadline"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(
                wakes.0.load(Ordering::SeqCst) >= 1,
                "post-reset poll MUST register the supplied waker for the new deadline"
            );

            // Document and verify Duration::ZERO semantics:
            // `idle_cache_trim_delay()` returns `Duration::ZERO`, so pre idle
            // cache trim arming is skipped (`idle_cache_armed` stays `false`).
            // Because `idle_timer` starts as `sleep(Duration::ZERO)`, zero idle
            // duration means immediate idle shutdown rather than disabled idle
            // timeout: on the first idle poll with zero active streams it trims
            // caches, sends GOAWAY(NO_ERROR), and exits cleanly.
            let (mut driver0, peer0) = make_driver(&server, Duration::ZERO);
            assert_eq!(driver0.idle_cache_trim_delay(), Duration::ZERO);
            // Seed a trimmable cache so `has_trimmable_caches()` is true and
            // `!trim_delay.is_zero()` is directly exercised as the guard that
            // skips pre idle trim arming while immediate idle close frees it.
            driver0.static_plans = Some(StaticPlanCache::new_boxed());
            assert!(driver0.has_trimmable_caches());
            let warmed0 = Arc::new(AtomicBool::new(false));
            let armed0 = Arc::new(AtomicBool::new(false));
            let watching0 = Arc::new(AtomicBool::new(true));
            let observed0 = ObservedDriver {
                driver: driver0,
                warmed: Arc::clone(&warmed0),
                armed: Arc::clone(&armed0),
                watching_idle: Arc::clone(&watching0),
                idle_base: None,
                armed_before_trim: false,
                trimmed_at: None,
                closing_at_trim: false,
                l0_survived_trim: false,
                idle_wakes: 0,
            };
            let mut init0 = PREFACE.to_vec();
            frame::settings(&mut init0, &[]);
            peer0.push_input(&init0);
            let obs0 = tokio::time::timeout(Duration::from_secs(1), tokio::spawn(observed0))
                .await
                .expect("Duration::ZERO idle connection must close immediately")
                .unwrap();
            assert_eq!(obs0.trim_delay, Duration::ZERO);
            assert!(
                !obs0.armed_before_trim,
                "Duration::ZERO must never arm separate pre idle cache trim"
            );
            assert_eq!(obs0.input_cap_at_exit, 0);
            assert!(!obs0.static_plans_at_exit);
            let (_, goaway0) = parse_written_stats(&peer0.written());
            assert_eq!(
                goaway0,
                Some(ErrorCode::NoError.to_u32()),
                "Duration::ZERO idle close must send GOAWAY(NO_ERROR)"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn fast_module_needs_headers_panic_returns_500_and_keeps_connection_alive() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        use crate::module::{Module, ModuleRegistry, ModuleResponse};

        struct PanicNeedsHeadersMod;
        impl Module for PanicNeedsHeadersMod {
            fn needs_headers(&self) -> bool {
                panic!("simulated h2 needs_headers panic");
            }

            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"handled-single-cookie");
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
                resp.set_body(b"healthy-h2");
            }
        }

        fn encode_req(
            enc: &mut Encoder,
            stream: u32,
            method: &[u8],
            path: &[u8],
            extra: &[(&[u8], &[u8])],
        ) -> Vec<u8> {
            let mut block = Vec::new();
            let base: [(&[u8], &[u8]); 4] = [
                (b":method", method),
                (b":scheme", b"https"),
                (b":authority", b"panic.test"),
                (b":path", path),
            ];
            enc.encode(base.into_iter().chain(extra.iter().copied()), &mut block);
            let mut out = Vec::new();
            frame::headers(&mut out, stream, &block, true, 16_384);
            out
        }

        block_on(async {
            let caphfile = "{\n  access_log off\n  http2 {\n    altSvc frame\n  }\n  timeouts {\n    idle 2s\n  }\n}\n\
                 http://panic.test:8080 {\n  \
                   header X-Site s2\n  \
                   module /panic-meta panic_meta\n  \
                   module /healthy healthy\n\
                 }\n";
            let mut reg = ModuleRegistry::new();
            reg.register("panic_meta", Arc::new(PanicNeedsHeadersMod));
            reg.register("healthy", Arc::new(HealthyMod));
            let server = Server::new_with_modules(
                caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap(),
                reg,
            )
            .unwrap();

            let (io, peer) = mock_stream(None);
            let mut info = ConnInfo::new(
                "127.0.0.1:12374".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            info.alt_svc = Some("h3=\":8080\"; ma=86400".into());
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            let mut altsvc_count = 0usize;
            type StreamMap = BTreeMap<u32, (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, bool)>;
            let mut responses: StreamMap = BTreeMap::new();

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         altsvc_count: &mut usize,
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
                            for (n, v) in list.iter() {
                                entry.0.push((n.to_vec(), v.to_vec()));
                            }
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
                        frame::ALTSVC => {
                            *altsvc_count += 1;
                        }
                        _ => {}
                    }
                }
            };

            let mut wire = PREFACE.to_vec();
            frame::settings(&mut wire, &[]);
            // Stream 1: send panic GET ALONE first and drain completely so
            // Alt-Svc header + ALTSVC frame emission are isolated to the panic
            // branch (not masked by later healthy streams).
            wire.extend_from_slice(&encode_req(
                &mut enc,
                1,
                b"GET",
                b"/panic-meta",
                &[(b"cookie", b"a=1"), (b"cookie", b"b=2")],
            ));
            peer.push_input(&wire);

            let dl1 = Instant::now() + Duration::from_secs(2);
            loop {
                drain(
                    &peer,
                    &mut cursor,
                    &mut dec,
                    &mut altsvc_count,
                    &mut responses,
                );
                if responses.get(&1).is_some_and(|e| e.2) {
                    break;
                }
                assert!(Instant::now() < dl1, "timed out waiting for panic stream 1");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let (hdrs1, body1, _) = &responses[&1];
            assert!(hdrs1.contains(&(b":status".to_vec(), b"500".to_vec())));
            assert!(hdrs1.contains(&(b"x-site".to_vec(), b"s2".to_vec())));
            assert!(
                hdrs1.contains(&(b"content-length".to_vec(), b"26".to_vec())),
                "default contentLength always must emit content-length on 500 GET"
            );
            assert_eq!(body1, b"500 Internal Server Error\n");
            assert_eq!(
                altsvc_count, 1,
                "needs_headers panic 500 branch must itself emit the ALTSVC frame before any healthy stream"
            );

            // Now submit Stream 3 (multi cookie HEAD -> panic 500 with empty body),
            // Stream 5 (single cookie GET -> skips needs_headers -> 200), and
            // Stream 7 (healthy route -> 200), verifying origin ALTSVC dedup too.
            let mut wire2 = Vec::new();
            wire2.extend_from_slice(&encode_req(
                &mut enc,
                3,
                b"HEAD",
                b"/panic-meta",
                &[(b"cookie", b"a=1"), (b"cookie", b"b=2")],
            ));
            wire2.extend_from_slice(&encode_req(&mut enc, 5, b"GET", b"/panic-meta", &[]));
            wire2.extend_from_slice(&encode_req(&mut enc, 7, b"GET", b"/healthy", &[]));
            peer.push_input(&wire2);

            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                drain(
                    &peer,
                    &mut cursor,
                    &mut dec,
                    &mut altsvc_count,
                    &mut responses,
                );
                if [3u32, 5, 7]
                    .iter()
                    .all(|sid| responses.get(sid).is_some_and(|e| e.2))
                {
                    break;
                }
                assert!(Instant::now() < dl, "timed out waiting for h2 responses");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            assert_eq!(
                altsvc_count, 1,
                "ALTSVC frame for the same origin must deduplicate across subsequent streams"
            );

            let (hdrs3, body3, _) = &responses[&3];
            assert!(hdrs3.contains(&(b":status".to_vec(), b"500".to_vec())));
            assert!(hdrs3.contains(&(b"content-length".to_vec(), b"26".to_vec())));
            assert!(body3.is_empty(), "HEAD 500 response must carry no body");

            let (hdrs5, body5, _) = &responses[&5];
            assert!(hdrs5.contains(&(b":status".to_vec(), b"200".to_vec())));
            assert_eq!(body5, b"handled-single-cookie");

            let (hdrs7, body7, _) = &responses[&7];
            assert!(hdrs7.contains(&(b":status".to_vec(), b"200".to_vec())));
            assert_eq!(body7, b"healthy-h2");

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly after needs_headers panic")
                .unwrap();
            assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn flush_output_tls_record_aligned_staging_holds_tail_mid_burst_and_flushes_at_end() {
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };

        block_on(async {
            let issued = caph_tls::selfsigned::generate(
                &["tls-record-align.test"],
                Duration::from_secs(3600),
                &[],
            )
            .unwrap();
            let cert_chain = vec![CertificateDer::from(issued.cert_der.clone())];
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8));
            let mut server_cfg = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(cert_chain, key)
                .unwrap();
            server_cfg.alpn_protocols = vec![b"h2".to_vec()];
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let client_cfg = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn(async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                caph_tls::stream::connect(
                    tcp,
                    client_cfg,
                    ServerName::try_from("tls-record-align.test".to_owned()).unwrap(),
                )
                .await
                .unwrap()
            });
            let (server_tcp, _) = listener.accept().await.unwrap();
            let mut server_tls = caph_tls::accept(server_tcp, Arc::new(server_cfg))
                .await
                .unwrap();
            let mut client_tls = client_task.await.unwrap();
            server_tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
            let _ = server_tls.take_written_bytes();

            let reader = tokio::spawn(async move {
                let mut total = Vec::new();
                let mut buf = Vec::with_capacity(64 * 1024);
                while let Ok(n) = caph_http::io::read_buf(&mut client_tls, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total.extend_from_slice(&buf);
                    buf.clear();
                }
                total
            });

            let mut conn = Connection::new(Config::default());
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut init, 0, 2 << 20);
            init.extend_from_slice(&get_request_frame(1, "/small"));
            let small_body: Arc<[u8]> = Arc::from(vec![b'A'; 4 * 1024]);
            conn.recv_with_fast_path(&init, Instant::now(), |_req, resp| {
                assert!(resp.send_dynamic_shared_with_date_hint(
                    200,
                    [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
                    Some(1_760_000_000),
                    AdmissionHint::StableRepresentation,
                    Some(Arc::clone(&small_body)),
                    &mut None,
                ));
            });

            // 1. Sub-record pending output (< 16 KiB) flushes immediately without
            //    holding any tail across passes.
            let pending_small = conn.pending_output_len();
            assert!(pending_small > 0 && pending_small < H2_TLS_RECORD_LEN);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let mut force_linger = false;
            match flush_output_tls(
                &mut cx,
                &mut conn,
                &mut server_tls,
                false,
                &mut force_linger,
            ) {
                FlushOutcome::Running {
                    wrote_bytes,
                    out_empty,
                    flush_pending,
                } => {
                    assert!(wrote_bytes >= pending_small);
                    assert!(out_empty);
                    assert!(!flush_pending);
                    assert_eq!(
                        conn.pending_output_len(),
                        0,
                        "sub-record output must flush immediately with zero tail hold"
                    );
                }
                FlushOutcome::Done => panic!("expected Running"),
            }

            // 2. Follow up with a 32 KiB response (> 2 full records + non-zero
            //    tail) and verify it drains completely in one pass.
            let req3 = get_request_frame(3, "/medium");
            let med_body: Arc<[u8]> = Arc::from(vec![b'B'; 32 * 1024]);
            conn.recv_with_fast_path(&req3, Instant::now(), |_req, resp| {
                assert!(resp.send_dynamic_shared_with_date_hint(
                    200,
                    [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
                    Some(1_760_000_000),
                    AdmissionHint::StableRepresentation,
                    Some(Arc::clone(&med_body)),
                    &mut None,
                ));
            });
            let pending_med = conn.pending_output_len();
            assert!(pending_med > 2 * H2_TLS_RECORD_LEN);

            match flush_output_tls(
                &mut cx,
                &mut conn,
                &mut server_tls,
                false,
                &mut force_linger,
            ) {
                FlushOutcome::Running {
                    wrote_bytes,
                    out_empty,
                    flush_pending,
                } => {
                    assert!(wrote_bytes >= pending_med);
                    assert!(out_empty);
                    assert!(!flush_pending);
                    assert_eq!(conn.pending_output_len(), 0);
                }
                FlushOutcome::Done => panic!("expected Running"),
            }

            caph_http::io::shutdown(&mut server_tls).await.unwrap();
            drop(server_tls);

            let received = tokio::time::timeout(Duration::from_secs(3), reader)
                .await
                .unwrap()
                .unwrap();
            let frames = parse_frames(&received);
            let mut s1_body = Vec::new();
            let mut s3_body = Vec::new();
            for (kind, _, stream, payload) in frames {
                if kind == frame::DATA {
                    if stream == 1 {
                        s1_body.extend_from_slice(&payload);
                    } else if stream == 3 {
                        s3_body.extend_from_slice(&payload);
                    }
                }
            }
            assert_eq!(s1_body.as_slice(), &*small_body);
            assert_eq!(s3_body.as_slice(), &*med_body);
        });
    }

    #[test]
    fn flush_output_tls_preserves_record_alignment_across_iov_limit_truncation() {
        #[derive(Default)]
        struct RecordingStagedTls {
            staged_batches: Vec<usize>,
            wire_bytes: Vec<u8>,
            pending_flush: usize,
            written_to_io: usize,
        }

        impl StagedTlsWrite for RecordingStagedTls {
            fn take_written_bytes(&mut self) -> usize {
                std::mem::take(&mut self.written_to_io)
            }

            fn wants_write(&self) -> bool {
                self.pending_flush > 0
            }

            fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
                let mut total = 0usize;
                for slice in bufs {
                    self.wire_bytes.extend_from_slice(slice);
                    total += slice.len();
                }
                self.staged_batches.push(total);
                self.pending_flush += total;
                Ok(total)
            }

            fn poll_flush_tls_records(
                &mut self,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.written_to_io += std::mem::take(&mut self.pending_flush);
                Poll::Ready(Ok(()))
            }
        }

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Part 1: 20 alternating [9 B DATA header inline + 4 KiB shared]
        // segments = 40 descriptors (> OUTPUT_IOV_LIMIT = 32), 82,100 B queued.
        // Without trimming after 32 descriptor truncation, the first gather
        // would offer 16 * 4,105 = 65,680 B (emitting a 144 B stub TLS record
        // mid burst). With trimming, every staged batch under `allow_tail_hold`
        // must be an exact multiple of 16,384 B (65,536 B, then 16,384 B) and
        // hold only the 180 B tail.
        let mut conn = Connection::new(Config::default());
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
        frame::window_update(&mut init, 0, 2 << 20);
        for i in 0..20u32 {
            let sid = 1 + i * 2;
            init.extend_from_slice(&get_request_frame(sid, "/seg4k"));
        }
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        while conn.poll_event().is_some() {}
        for i in 0..20u32 {
            let sid = 1 + i * 2;
            assert!(conn.send_response(sid, 200, std::iter::empty(), false));
        }
        // Drain SETTINGS + HEADERS so only the 20 DATA frames sit in output.
        let preface_and_headers = conn.pending_output_len();
        conn.advance_output(preface_and_headers);
        assert_eq!(conn.pending_output_len(), 0);

        let bodies_4k: Vec<Arc<[u8]>> =
            (0..20u8).map(|i| Arc::from(vec![b'a' + i; 4096])).collect();
        for (i, body) in bodies_4k.iter().enumerate() {
            let sid = 1 + (i as u32) * 2;
            assert!(conn.queue_data_shared(sid, Arc::clone(body), 0));
            assert!(conn.queue_end(sid, std::iter::empty()));
        }
        conn.flush();
        let total_wire = 20 * (frame::HEADER_LEN + 4096);
        assert_eq!(conn.pending_output_len(), total_wire);
        assert_eq!(total_wire, 82_100);

        // Confirm raw 32 descriptor gather actually truncates at 65,680 B.
        let mut probe = [IoSlice::new(&[]); OUTPUT_IOV_LIMIT];
        let (probe_count, probe_offered) =
            conn.fill_output_slices_capped(&mut probe, 5 * H2_TLS_RECORD_LEN);
        assert_eq!(probe_count, OUTPUT_IOV_LIMIT);
        assert_eq!(probe_offered, 16 * (frame::HEADER_LEN + 4096));
        assert_eq!(probe_offered, 65_680);

        let mut tls = RecordingStagedTls::default();
        let mut force_linger = false;
        match flush_output_tls(&mut cx, &mut conn, &mut tls, false, &mut force_linger) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty,
                flush_pending,
            } => {
                // First batch trims cleanly to 64 KiB (`65_536 B`) because more
                // bytes remain (`pending > offered`); second batch drains the
                // remaining `16_564 B` immediately with zero tail hold!
                assert_eq!(tls.staged_batches, vec![65_536, total_wire - 65_536]);
                assert_eq!(wrote_bytes, total_wire);
                assert!(out_empty);
                assert!(!flush_pending);
                assert_eq!(conn.pending_output_len(), 0);
            }
            FlushOutcome::Done => panic!("expected Running"),
        }

        // Verify byte for byte frame integrity across the mid segment split.
        assert_eq!(tls.wire_bytes.len(), total_wire);
        let parsed = parse_frames(&tls.wire_bytes);
        assert_eq!(parsed.len(), 20);
        for (i, ((kind, flags, sid, payload), expected_body)) in
            parsed.into_iter().zip(bodies_4k.iter()).enumerate()
        {
            assert_eq!(kind, frame::DATA);
            assert_eq!(flags, frame::END_STREAM);
            assert_eq!(sid, 1 + (i as u32) * 2);
            assert_eq!(payload.as_slice(), expected_body.as_ref());
        }

        // Part 2: Anti stall check when pending >= 16 KiB yet 32 tiny segments
        // gather < 16 KiB (40 x [9 B inline + 512 B shared] = 20,840 B total,
        // first 32 descriptors = 16 * 521 = 8,336 B < 16,384 B).
        let mut reqs_small = Vec::new();
        for i in 20..60u32 {
            let sid = 1 + i * 2;
            reqs_small.extend_from_slice(&get_request_frame(sid, "/seg512"));
        }
        assert_eq!(conn.recv(&reqs_small, Instant::now()), reqs_small.len());
        while conn.poll_event().is_some() {}
        for i in 20..60u32 {
            let sid = 1 + i * 2;
            assert!(conn.send_response(sid, 200, std::iter::empty(), false));
        }
        let hdrs_len = conn.pending_output_len();
        conn.advance_output(hdrs_len);
        let body_512: Arc<[u8]> = Arc::from(vec![b'Z'; 512]);
        for i in 20..60u32 {
            let sid = 1 + i * 2;
            assert!(conn.queue_data_shared(sid, Arc::clone(&body_512), 0));
            assert!(conn.queue_end(sid, std::iter::empty()));
        }
        conn.flush();
        let total_small_wire = 40 * (frame::HEADER_LEN + 512);
        assert_eq!(conn.pending_output_len(), total_small_wire);
        assert!(total_small_wire > H2_TLS_RECORD_LEN);

        let mut tls_small = RecordingStagedTls::default();
        match flush_output_tls(&mut cx, &mut conn, &mut tls_small, false, &mut force_linger) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty,
                flush_pending,
            } => {
                let first_32_bytes = 16 * (frame::HEADER_LEN + 512);
                assert_eq!(tls_small.staged_batches[0], first_32_bytes);
                assert_eq!(wrote_bytes, total_small_wire);
                assert!(out_empty);
                assert!(!flush_pending);
                assert_eq!(conn.pending_output_len(), 0);
                assert_eq!(tls_small.wire_bytes.len(), total_small_wire);
            }
            FlushOutcome::Done => panic!("expected Running"),
        }
    }

    #[test]
    fn server_tcp_tls_drives_h2_serve_and_flush_output_ktls_end_to_end() {
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, ServerName},
        };

        block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-h2-ktls-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let big_body: Vec<u8> = (0..180 * 1024usize)
                .map(|i| ((i.wrapping_mul(17) + 3) % 251) as u8)
                .collect();
            std::fs::write(dir.join("big.bin"), &big_body).unwrap();

            let issued =
                caph_tls::selfsigned::generate(&["ktls-h2.test"], Duration::from_secs(3600), &[])
                    .unwrap();
            let store = Arc::new(caph_tls::CertStore::default());
            let ck = caph_tls::store::certified_key(
                vec![CertificateDer::from(issued.cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(issued.key_pkcs8),
                ),
            )
            .unwrap();
            let mut certs = caph_tls::Certs::default();
            certs.insert("ktls-h2.test", ck);
            store.replace_files(certs);
            let server_cfg = caph_tls::config::server_config(store, &[b"h2"]).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let client_cfg = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();

            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 3s\n  }}\n}}\nhttp://ktls-h2.test:8443 {{\n  files {}\n}}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn({
                let client_cfg = Arc::clone(&client_cfg);
                async move {
                    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                    caph_tls::stream::connect(
                        tcp,
                        client_cfg,
                        ServerName::try_from("ktls-h2.test".to_owned()).unwrap(),
                    )
                    .await
                    .unwrap()
                }
            });
            let (server_tcp, peer_addr) = listener.accept().await.unwrap();
            let server_tls = caph_tls::accept_tcp_with_prefix(server_tcp, &[], server_cfg)
                .await
                .unwrap();
            assert_eq!(server_tls.alpn_protocol(), Some(&b"h2"[..]));
            let mut client_tls = client_task.await.unwrap();

            let info = ConnInfo::new(peer_addr, 8443, true, Some("ktls-h2.test".into()));
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), server_tls, info, guard));

            let mut req_wire = PREFACE.to_vec();
            frame::settings(&mut req_wire, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut req_wire, 0, 2 << 20);
            let mut enc = Encoder::new();
            let mut hdr_block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (&b":scheme"[..], &b"https"[..]),
                    (&b":authority"[..], &b"ktls-h2.test"[..]),
                    (&b":path"[..], &b"/big.bin"[..]),
                ]
                .into_iter(),
                &mut hdr_block,
            );
            frame::headers(&mut req_wire, 1, &hdr_block, true, 16_384);
            caph_http::io::write_all(&mut client_tls, &req_wire)
                .await
                .unwrap();

            let mut received = Vec::with_capacity(big_body.len() + 4096);
            let mut scratch = Vec::with_capacity(64 * 1024);
            let mut body_out = Vec::with_capacity(big_body.len());
            let mut cursor = 0usize;
            let mut saw_end = false;
            let dl = tokio::time::Instant::now() + Duration::from_secs(5);
            while !saw_end {
                let n = tokio::time::timeout_at(
                    dl,
                    caph_http::io::read_buf(&mut client_tls, &mut scratch),
                )
                .await
                .expect("timed out reading H2 over ServerTcpTls")
                .unwrap();
                assert!(n > 0, "unexpected EOF before stream 1 END_STREAM");
                received.extend_from_slice(&scratch);
                scratch.clear();
                while received.len() - cursor >= frame::HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        received[cursor..cursor + frame::HEADER_LEN]
                            .try_into()
                            .unwrap(),
                    );
                    let end = cursor + frame::HEADER_LEN + hdr.length as usize;
                    if end > received.len() {
                        break;
                    }
                    let payload = &received[cursor + frame::HEADER_LEN..end];
                    cursor = end;
                    if hdr.kind == frame::DATA && hdr.stream == 1 {
                        body_out.extend_from_slice(payload);
                        if hdr.has(frame::END_STREAM) {
                            saw_end = true;
                        }
                    }
                }
            }
            assert_eq!(body_out, big_body);

            caph_http::io::shutdown(&mut client_tls).await.unwrap();
            drop(client_tls);
            tokio::time::timeout(Duration::from_secs(3), driver)
                .await
                .expect("ServerTcpTls H2 driver must exit cleanly")
                .unwrap();

            // Also verify `flush_output_ktls` directly over `ServerTcpTls`
            // (draining > 128 KiB across multiple capped vectored writes with
            // zero double counting of `wrote_bytes`, and setting
            // `force_linger_abort` on write failure when `aborted_slow`).
            let store2 = Arc::new(caph_tls::CertStore::default());
            let issued2 =
                caph_tls::selfsigned::generate(&["ktls-h2.test"], Duration::from_secs(3600), &[])
                    .unwrap();
            let ck2 = caph_tls::store::certified_key(
                vec![CertificateDer::from(issued2.cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(issued2.key_pkcs8),
                ),
            )
            .unwrap();
            let mut certs2 = caph_tls::Certs::default();
            certs2.insert("ktls-h2.test", ck2);
            store2.replace_files(certs2);
            let server_cfg2 = caph_tls::config::server_config(store2, &[b"h2"]).unwrap();
            let mut roots2 = RootCertStore::empty();
            roots2.add(CertificateDer::from(issued2.cert_der)).unwrap();
            let client_cfg2 = caph_tls::config::client_config(roots2, &[b"h2"]).unwrap();

            let client_task2 = tokio::spawn(async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                caph_tls::stream::connect(
                    tcp,
                    client_cfg2,
                    ServerName::try_from("ktls-h2.test".to_owned()).unwrap(),
                )
                .await
                .unwrap()
            });
            let (server_tcp2, _) = listener.accept().await.unwrap();
            let mut server_tls2 = caph_tls::accept_tcp_with_prefix(server_tcp2, &[], server_cfg2)
                .await
                .unwrap();
            let mut client_tls2 = client_task2.await.unwrap();
            server_tls2.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
            let _ = server_tls2.take_written_bytes();

            let reader2 = tokio::spawn(async move {
                let mut total = Vec::new();
                let mut buf = Vec::with_capacity(64 * 1024);
                while let Ok(n) = caph_http::io::read_buf(&mut client_tls2, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total.extend_from_slice(&buf);
                    buf.clear();
                }
                total
            });

            let mut conn2 = Connection::new(Config::default());
            let mut init2 = PREFACE.to_vec();
            frame::settings(&mut init2, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut init2, 0, 2 << 20);
            init2.extend_from_slice(&get_request_frame(1, "/direct"));
            let direct_body: Arc<[u8]> = Arc::from(vec![b'K'; 160 * 1024]);
            conn2.recv_with_fast_path(&init2, Instant::now(), |_req, resp| {
                assert!(resp.send_dynamic_shared_with_date_hint(
                    200,
                    [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
                    Some(1_760_000_000),
                    AdmissionHint::StableRepresentation,
                    Some(Arc::clone(&direct_body)),
                    &mut None,
                ));
            });

            let mut force_linger = false;
            let mut total_wrote = 0usize;
            let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
            while conn2.has_buffered_output() || server_tls2.wants_write() {
                let wrote = tokio::time::timeout_at(
                    dl2,
                    std::future::poll_fn(|cx| {
                        match flush_output_ktls(
                            cx,
                            &mut conn2,
                            &mut server_tls2,
                            false,
                            &mut force_linger,
                        ) {
                            FlushOutcome::Running {
                                wrote_bytes,
                                out_empty: true,
                                flush_pending: false,
                            } => Poll::Ready(wrote_bytes),
                            FlushOutcome::Running { wrote_bytes, .. } if wrote_bytes > 0 => {
                                Poll::Ready(wrote_bytes)
                            }
                            FlushOutcome::Running { .. } => Poll::Pending,
                            FlushOutcome::Done => Poll::Ready(0),
                        }
                    }),
                )
                .await
                .unwrap();
                total_wrote += wrote;
            }
            assert!(total_wrote >= direct_body.len());
            assert_eq!(
                server_tls2.take_written_bytes(),
                0,
                "flush_output_ktls must drain written_to_io so subsequent passes never double count"
            );
            caph_http::io::shutdown(&mut server_tls2).await.unwrap();
            drop(server_tls2);
            let received2 = tokio::time::timeout(Duration::from_secs(3), reader2)
                .await
                .unwrap()
                .unwrap();
            let mut parsed2 = Vec::new();
            for (kind, _, stream, payload) in parse_frames(&received2) {
                if kind == frame::DATA && stream == 1 {
                    parsed2.extend_from_slice(&payload);
                }
            }
            assert_eq!(parsed2.as_slice(), &*direct_body);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn static_plan_cache_hit_skips_prebuilt_heads_arc_clone_and_matches_full_wire_output() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-plan-parity-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let body_v1 = vec![b'P'; 4096];
            std::fs::write(dir.join("app.js"), &body_v1).unwrap();
            std::fs::write(dir.join("empty.txt"), b"").unwrap();

            let caphfile = format!(
                "{{\n  access_log off\n  http2 {{\n    contentLength minimal\n  }}\n  timeouts {{\n    idle 3s\n  }}\n}}\n\
                 http://plan.test:8080 {{\n  header X-Static-Tag v1\n  files {}\n}}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let mut info = ConnInfo::new(
                "127.0.0.1:12375".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            info.alt_svc = Some("h3=\":8080\"; ma=86400".into());
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            type RespMap = BTreeMap<u32, (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, bool)>;
            let mut responses: RespMap = BTreeMap::new();

            let encode_req = |enc: &mut Encoder, sid: u32, method: &[u8], path: &[u8]| {
                let mut blk = Vec::new();
                enc.encode(
                    [
                        (&b":method"[..], method),
                        (&b":scheme"[..], &b"https"[..]),
                        (&b":authority"[..], &b"plan.test"[..]),
                        (&b":path"[..], path),
                    ]
                    .into_iter(),
                    &mut blk,
                );
                let mut out = Vec::new();
                frame::headers(&mut out, sid, &blk, true, 16_384);
                out
            };

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         responses: &mut RespMap| {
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
                            for (n, v) in list.iter() {
                                entry.0.push((n.to_vec(), v.to_vec()));
                            }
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
                        _ => {}
                    }
                }
            };

            let mut wire = PREFACE.to_vec();
            frame::settings(&mut wire, &[]);
            // Stream 1: cold miss populates FILE_CACHE; Streams 3, 5, 7 warm
            // FRONT_CACHE + StaticPlanCache then hit FastStaticPlanHit::Planned!
            wire.extend_from_slice(&encode_req(&mut enc, 1, b"GET", b"/app.js"));
            wire.extend_from_slice(&encode_req(&mut enc, 3, b"GET", b"/empty.txt"));
            peer.push_input(&wire);

            let dl = Instant::now() + Duration::from_secs(3);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if [1u32, 3]
                    .iter()
                    .all(|sid| responses.get(sid).is_some_and(|e| e.2))
                {
                    break;
                }
                assert!(Instant::now() < dl, "cold static requests timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Send repeated GET + HEAD requests for /app.js and /empty.txt to
            // exercise both Full plan-creation and Planned zero-clone replay.
            let mut wire2 = Vec::new();
            for (sid, method, path) in [
                (5u32, &b"GET"[..], &b"/app.js"[..]),
                (7, &b"GET"[..], &b"/app.js"[..]),
                (9, &b"HEAD"[..], &b"/app.js"[..]),
                (11, &b"HEAD"[..], &b"/app.js"[..]),
                (13, &b"GET"[..], &b"/empty.txt"[..]),
                (15, &b"GET"[..], &b"/empty.txt"[..]),
            ] {
                wire2.extend_from_slice(&encode_req(&mut enc, sid, method, path));
            }
            peer.push_input(&wire2);
            let dl2 = Instant::now() + Duration::from_secs(3);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if [5u32, 7, 9, 11, 13, 15]
                    .iter()
                    .all(|sid| responses.get(sid).is_some_and(|e| e.2))
                {
                    break;
                }
                assert!(Instant::now() < dl2, "warm static plan requests timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Exact header + body parity between cold/Full and warm/Planned!
            let strip_date = |hdrs: &[(Vec<u8>, Vec<u8>)]| -> Vec<(Vec<u8>, Vec<u8>)> {
                hdrs.iter().filter(|(n, _)| n != b"date").cloned().collect()
            };
            assert_eq!(strip_date(&responses[&5].0), strip_date(&responses[&7].0));
            assert_eq!(responses[&5].1, body_v1);
            assert_eq!(responses[&7].1, body_v1);
            assert!(
                !responses[&7].0.iter().any(|(n, _)| n == b"content-length"),
                "minimal content-length must omit content-length on non-empty GET replay"
            );
            assert_eq!(strip_date(&responses[&9].0), strip_date(&responses[&11].0));
            assert!(responses[&9].1.is_empty() && responses[&11].1.is_empty());
            assert!(
                responses[&11]
                    .0
                    .iter()
                    .any(|(n, v)| n == b"content-length" && v == b"4096"),
                "HEAD replay must preserve content-length even under minimal mode"
            );
            assert_eq!(strip_date(&responses[&13].0), strip_date(&responses[&15].0));
            assert!(responses[&15].1.is_empty());
            assert!(
                responses[&15]
                    .0
                    .iter()
                    .any(|(n, v)| n == b"content-length" && v == b"0"),
                "0-byte GET replay must preserve content-length: 0"
            );

            // Direct zero-clone verification on `files::try_fast_static_hit_or_plan`:
            // holding a `Full` hit increments `PrebuiltHeads` strong_count by 1,
            // while holding a `Planned` hit leaves `strong_count` untouched!
            let rt = server.current();
            let q = files::FastStaticQuery {
                key: files::FileCacheKey {
                    instance: rt.instance,
                    generation: rt.generation,
                    site: 0,
                    route: 0,
                },
                path: b"/app.js",
                head_only: false,
                can_stream: true,
                accept_encoding: None,
                encode: None,
                rules: &rt.config.sites[0].response_headers,
            };
            let now = Instant::now();
            let baseline = files::try_fast_static_hit(&q, now).expect("warm front hit");
            let base_count = baseline.heads_strong_count();
            let expected_head_id = baseline.head_id();
            let full_hit = files::try_fast_static_hit_or_plan(&q, now, |_, _| Option::<u32>::None)
                .expect("plan miss returns Full");
            match full_hit {
                files::FastStaticPlanHit::Full(h) => {
                    assert_eq!(
                        baseline.heads_strong_count(),
                        base_count + 1,
                        "Full hit must hold its own Arc<PrebuiltHeads> clone"
                    );
                    assert_eq!(h.head_id(), expected_head_id);
                }
                files::FastStaticPlanHit::Planned { .. } => panic!("expected Full on miss"),
            }
            assert_eq!(baseline.heads_strong_count(), base_count);

            let planned_hit = files::try_fast_static_hit_or_plan(&q, now, |hid, len| {
                assert_eq!(hid, expected_head_id);
                assert_eq!(len, body_v1.len() as u64);
                Some(42u32)
            })
            .expect("plan hit returns Planned");
            match planned_hit {
                files::FastStaticPlanHit::Planned {
                    plan,
                    body,
                    body_len,
                } => {
                    assert_eq!(plan, 42);
                    assert_eq!(body_len, body_v1.len() as u64);
                    assert_eq!(body.as_deref(), Some(body_v1.as_slice()));
                    assert_eq!(
                        baseline.heads_strong_count(),
                        base_count,
                        "Planned hit MUST NOT clone Arc<PrebuiltHeads>"
                    );
                }
                files::FastStaticPlanHit::Full(_) => panic!("expected Planned on hit"),
            }
            drop(baseline);

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly")
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn near_rekey_limit_triggers_graceful_goaway_and_drains_inflight_streams() {
        block_on(async {
            let server = test_server(5_000, 16);
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12399".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            // Establish HTTP/2 connection and open stream 1 with an initially
            // closed flow control window so stream 1 stays in flight when
            // `near_rekey_limit` flips true.
            let mut init = Vec::new();
            init.extend_from_slice(PREFACE);
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 0)]);
            init.extend_from_slice(&get_request_frame(1, "/first"));
            peer.push_input(&init);

            // Wait until stream 1 HEADERS arrives so we know it is accepted
            // and in flight while its DATA waits for WINDOW_UPDATE.
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let frames = parse_frames(&peer.written());
                let saw_s1_headers = frames
                    .iter()
                    .any(|(kind, _, sid, _)| *kind == frame::HEADERS && *sid == 1);
                if saw_s1_headers {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for stream 1 HEADERS"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Flip `near_rekey_limit` true (simulating a non rekey kTLS socket
            // crossing the 65,536 record headroom threshold).
            peer.set_near_rekey_limit(true);

            // Driver must emit step 1 GOAWAY(0x7fff_ffff, NoError) + PING("nxgshut\0").
            let ping_opaque = loop {
                let frames = parse_frames(&peer.written());
                let has_first_goaway = frames.iter().any(|(kind, _, sid, payload)| {
                    *kind == frame::GOAWAY
                        && *sid == 0
                        && payload.len() >= 8
                        && u32::from_be_bytes(payload[0..4].try_into().unwrap()) == 0x7fff_ffff
                        && u32::from_be_bytes(payload[4..8].try_into().unwrap()) == 0
                });
                let ping = frames.iter().find_map(|(kind, flags, sid, payload)| {
                    if *kind == frame::PING
                        && (*flags & 0x1) == 0
                        && *sid == 0
                        && payload.len() == 8
                    {
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(payload);
                        Some(opaque)
                    } else {
                        None
                    }
                });
                if has_first_goaway && let Some(opaque) = ping {
                    break opaque;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for graceful GOAWAY + PING on near_rekey_limit"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            };

            // Client ACKs the shutdown PING and opens stream 1's window so the
            // in flight response finishes cleanly.
            let mut reply = Vec::new();
            frame::ping(&mut reply, ping_opaque, true);
            frame::window_update(&mut reply, 1, 1024);
            peer.push_input(&reply);

            // Driver must emit final GOAWAY(1, NoError), deliver stream 1 DATA,
            // and exit cleanly without requiring peer EOF.
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly after PING ACK and stream 1 drain")
                .unwrap();

            let frames = parse_frames(&peer.written());
            let has_final_goaway = frames.iter().any(|(kind, _, sid, payload)| {
                *kind == frame::GOAWAY
                    && *sid == 0
                    && payload.len() >= 8
                    && u32::from_be_bytes(payload[0..4].try_into().unwrap()) == 1
                    && u32::from_be_bytes(payload[4..8].try_into().unwrap()) == 0
            });
            assert!(
                has_final_goaway,
                "expected final GOAWAY(last_stream=1, NoError)"
            );
            let mut s1_body = Vec::new();
            let mut s1_end = false;
            for (kind, flags, sid, payload) in &frames {
                if *kind == frame::DATA && *sid == 1 {
                    s1_body.extend_from_slice(payload);
                    if (*flags & 0x1) != 0 {
                        s1_end = true;
                    }
                }
            }
            assert!(s1_end, "stream 1 must complete cleanly with END_STREAM");
            assert_eq!(
                s1_body.as_slice(),
                &[b'x'; 16],
                "stream 1 body must be delivered intact"
            );

            // Part 2: Mid write onset WITHOUT any external waker notification.
            // `MockStream` flips `near_rekey_limit = true` inside `poll_write_vectored`
            // while flushing stream 1's response; `Driver::poll` must still detect it
            // autonomously via `poll_timers`, emit GOAWAY(0x7fff_ffff) + PING, and
            // exit cleanly once the client ACKs the PING.
            let (io2, peer2) = mock_stream(None);
            peer2.flip_rekey_after_written(1);
            let info2 = ConnInfo::new(
                "127.0.0.1:12400".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard2 = ConnGuard::new(Arc::clone(&server));
            let driver2 = tokio::spawn(serve(Arc::clone(&server), io2, info2, guard2));

            let mut init2 = Vec::new();
            init2.extend_from_slice(PREFACE);
            frame::settings(&mut init2, &[]);
            init2.extend_from_slice(&get_request_frame(1, "/mid-write"));
            peer2.push_input(&init2);

            let deadline2 = Instant::now() + Duration::from_secs(2);
            let ping2 = loop {
                let frames2 = parse_frames(&peer2.written());
                let has_goaway = frames2.iter().any(|(kind, _, sid, payload)| {
                    *kind == frame::GOAWAY
                        && *sid == 0
                        && payload.len() >= 8
                        && u32::from_be_bytes(payload[0..4].try_into().unwrap()) == 0x7fff_ffff
                        && u32::from_be_bytes(payload[4..8].try_into().unwrap()) == 0
                });
                let ping = frames2.iter().find_map(|(kind, flags, sid, payload)| {
                    if *kind == frame::PING
                        && (*flags & 0x1) == 0
                        && *sid == 0
                        && payload.len() == 8
                    {
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(payload);
                        Some(opaque)
                    } else {
                        None
                    }
                });
                if has_goaway && let Some(opaque) = ping {
                    break opaque;
                }
                assert!(
                    Instant::now() < deadline2,
                    "timed out waiting for autonomous GOAWAY + PING on mid write near_rekey_limit flip"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            let mut ack2 = Vec::new();
            frame::ping(&mut ack2, ping2, true);
            peer2.push_input(&ack2);
            tokio::time::timeout(Duration::from_secs(2), driver2)
                .await
                .expect("driver2 exits cleanly after mid write flip + PING ACK")
                .unwrap();
        });
    }

    #[test]
    fn flush_output_ktls_gathers_64_slices_trims_non_final_16k_prefix_and_never_holds_tail() {
        #[derive(Default)]
        struct RecordingKtlsWrite {
            batches: Vec<(usize, usize)>,
            wire_bytes: Vec<u8>,
            written_to_io: usize,
            max_accept: Option<usize>,
            pending_once: bool,
        }

        impl KtlsVectoredWrite for RecordingKtlsWrite {
            fn take_written_bytes(&mut self) -> usize {
                std::mem::take(&mut self.written_to_io)
            }

            fn wants_write(&self) -> bool {
                false
            }

            fn poll_flush_tls_records(
                &mut self,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_write_vectored_ktls(
                &mut self,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                if self.pending_once {
                    self.pending_once = false;
                    return Poll::Pending;
                }
                let offered: usize = bufs.iter().map(|s| s.len()).sum();
                self.batches.push((bufs.len(), offered));
                let accept = self.max_accept.map_or(offered, |cap| offered.min(cap));
                let mut rem = accept;
                for slice in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = rem.min(slice.len());
                    self.wire_bytes.extend_from_slice(&slice[..take]);
                    rem -= take;
                }
                self.written_to_io += accept;
                Poll::Ready(Ok(accept))
            }
        }

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Part 1: 40 alternating [9 B inline header + 4 KiB shared body] frames =
        // 80 descriptors (> KTLS_OUTPUT_IOV_LIMIT = 64), 164,200 B total.
        // First gather fills 64 slices = 32 * 4,105 = 131,360 B (< pending 164,200 B).
        // Non final prefix alignment trims to 131,072 B (8 * 16 KiB) in <= 64 slices;
        // next loop iteration sends the remaining 33,128 B final tail immediately
        // without ever holding a tail across polls.
        let mut conn = Connection::new(Config::default());
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
        frame::window_update(&mut init, 0, 2 << 20);
        for i in 0..40u32 {
            let sid = 1 + i * 2;
            init.extend_from_slice(&get_request_frame(sid, "/ktls4k"));
        }
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        while conn.poll_event().is_some() {}
        for i in 0..40u32 {
            let sid = 1 + i * 2;
            assert!(conn.send_response(sid, 200, std::iter::empty(), false));
        }
        let prefix_len = conn.pending_output_len();
        conn.advance_output(prefix_len);
        assert_eq!(conn.pending_output_len(), 0);

        let bodies_4k: Vec<Arc<[u8]>> = (0..40u8)
            .map(|i| Arc::from(vec![b'A' + (i % 26); 4096]))
            .collect();
        for (i, body) in bodies_4k.iter().enumerate() {
            let sid = 1 + (i as u32) * 2;
            assert!(conn.queue_data_shared(sid, Arc::clone(body), 0));
            assert!(conn.queue_end(sid, std::iter::empty()));
        }
        conn.flush();
        let total_wire = 40 * (frame::HEADER_LEN + 4096);
        assert_eq!(conn.pending_output_len(), total_wire);
        assert_eq!(total_wire, 164_200);

        // Confirm raw 64 slice gather hits KTLS_OUTPUT_IOV_LIMIT at 131,360 B.
        let mut probe = [IoSlice::new(&[]); KTLS_OUTPUT_IOV_LIMIT];
        let (probe_count, probe_offered) =
            conn.fill_output_slices_capped(&mut probe, H2_KTLS_PLAINTEXT_BATCH);
        assert_eq!(probe_count, KTLS_OUTPUT_IOV_LIMIT);
        assert_eq!(probe_offered, 32 * (frame::HEADER_LEN + 4096));
        assert_eq!(probe_offered, 131_360);

        let mut recorder = RecordingKtlsWrite::default();
        let mut force_linger = false;
        match flush_output_ktls(&mut cx, &mut conn, &mut recorder, false, &mut force_linger) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty,
                flush_pending,
            } => {
                assert_eq!(wrote_bytes, total_wire);
                assert!(out_empty);
                assert!(!flush_pending);
                assert_eq!(conn.pending_output_len(), 0);
            }
            FlushOutcome::Done => panic!("expected Running"),
        }
        assert_eq!(recorder.batches.len(), 2);
        assert!(recorder.batches[0].0 > OUTPUT_IOV_LIMIT);
        assert!(recorder.batches[0].0 <= KTLS_OUTPUT_IOV_LIMIT);
        assert_eq!(
            recorder.batches[0].1,
            8 * H2_TLS_RECORD_LEN,
            "non final kTLS gather must trim 131,360 B down to 131,072 B"
        );
        assert_eq!(
            recorder.batches[1].1,
            total_wire - 8 * H2_TLS_RECORD_LEN,
            "final tail must flush immediately in the same poll without holding"
        );
        let parsed = parse_frames(&recorder.wire_bytes);
        assert_eq!(parsed.len(), 40);
        for (i, ((kind, flags, sid, payload), expected)) in
            parsed.into_iter().zip(bodies_4k.iter()).enumerate()
        {
            assert_eq!(kind, frame::DATA);
            assert_eq!(sid, 1 + (i as u32) * 2);
            assert_ne!(flags & frame::END_STREAM, 0);
            assert_eq!(payload.as_slice(), expected.as_ref());
        }

        // Part 2: 36 tiny shared segments (72 descriptors > 64) totaling < 16 KiB
        // still make forward progress without trimming to 0.
        let mut conn_tiny = Connection::new(Config::default());
        let mut init_tiny = PREFACE.to_vec();
        frame::settings(&mut init_tiny, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
        frame::window_update(&mut init_tiny, 0, 2 << 20);
        for i in 0..36u32 {
            let sid = 1 + i * 2;
            init_tiny.extend_from_slice(&get_request_frame(sid, "/tiny"));
        }
        assert_eq!(conn_tiny.recv(&init_tiny, Instant::now()), init_tiny.len());
        while conn_tiny.poll_event().is_some() {}
        for i in 0..36u32 {
            let sid = 1 + i * 2;
            assert!(conn_tiny.send_response(sid, 200, std::iter::empty(), false));
        }
        conn_tiny.advance_output(conn_tiny.pending_output_len());
        let tiny_body: Arc<[u8]> = Arc::from(vec![b't'; 128]);
        for i in 0..36u32 {
            let sid = 1 + i * 2;
            assert!(conn_tiny.queue_data_shared(sid, Arc::clone(&tiny_body), 0));
            assert!(conn_tiny.queue_end(sid, std::iter::empty()));
        }
        conn_tiny.flush();
        let tiny_total = 36 * (frame::HEADER_LEN + 128);
        assert_eq!(conn_tiny.pending_output_len(), tiny_total);
        assert!(tiny_total < H2_TLS_RECORD_LEN);

        let mut tiny_rec = RecordingKtlsWrite::default();
        match flush_output_ktls(
            &mut cx,
            &mut conn_tiny,
            &mut tiny_rec,
            false,
            &mut force_linger,
        ) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty: true,
                flush_pending: false,
            } => {
                assert_eq!(wrote_bytes, tiny_total);
            }
            _ => panic!("expected full forward progress on < 16 KiB > 64 slice gather"),
        }
        assert_eq!(tiny_rec.batches.len(), 2);
        assert_eq!(tiny_rec.batches[0], (KTLS_OUTPUT_IOV_LIMIT, 32 * (9 + 128)));
        assert_eq!(tiny_rec.batches[1], (8, 4 * (9 + 128)));

        // Part 3: Final tail < 16 KiB (single small response) flushes immediately
        // with zero holding, and Poll::Pending sets flush_pending cleanly.
        let mut conn_small = Connection::new(Config::default());
        let mut init_small = PREFACE.to_vec();
        frame::settings(&mut init_small, &[]);
        init_small.extend_from_slice(&get_request_frame(1, "/one"));
        assert_eq!(
            conn_small.recv(&init_small, Instant::now()),
            init_small.len()
        );
        conn_small.advance_output(conn_small.pending_output_len());
        assert!(conn_small.send_response(1, 200, std::iter::empty(), false));
        assert!(conn_small.queue_data(1, vec![b'z'; 1024]));
        assert!(conn_small.queue_end(1, std::iter::empty()));
        conn_small.flush();
        let expected_small = conn_small.pending_output_len();
        let mut small_rec = RecordingKtlsWrite {
            pending_once: true,
            ..Default::default()
        };
        match flush_output_ktls(
            &mut cx,
            &mut conn_small,
            &mut small_rec,
            false,
            &mut force_linger,
        ) {
            FlushOutcome::Running {
                wrote_bytes: 0,
                out_empty: false,
                flush_pending: true,
            } => {}
            _ => panic!("expected Pending state on first call"),
        }
        match flush_output_ktls(
            &mut cx,
            &mut conn_small,
            &mut small_rec,
            false,
            &mut force_linger,
        ) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty: true,
                flush_pending: false,
            } => assert_eq!(wrote_bytes, expected_small),
            _ => panic!("expected complete drain on second call"),
        }
    }

    #[test]
    fn small_inline_static_hit_uses_single_iovec_zero_arc_clone_and_falls_back_on_tight_window() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-h2-small-inline-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let body_4k: Vec<u8> = (0..files::FastStaticQuery::H2_INLINE_BODY_MAX)
                .map(|i| ((i * 19 + 5) % 251) as u8)
                .collect();
            let body_5k: Vec<u8> = (0..(files::FastStaticQuery::H2_INLINE_BODY_MAX + 1024))
                .map(|i| ((i * 31 + 11) % 251) as u8)
                .collect();
            std::fs::write(dir.join("small.js"), &body_4k).unwrap();
            std::fs::write(dir.join("medium.js"), &body_5k).unwrap();

            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 3s\n  }}\n}}\n\
                 http://inline.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12410".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            type RespMap = BTreeMap<u32, (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, bool)>;
            let mut responses: RespMap = BTreeMap::new();

            let encode_req = |enc: &mut Encoder, sid: u32, path: &[u8]| {
                let mut blk = Vec::new();
                enc.encode(
                    [
                        (&b":method"[..], &b"GET"[..]),
                        (&b":scheme"[..], &b"https"[..]),
                        (&b":authority"[..], &b"inline.test"[..]),
                        (&b":path"[..], path),
                    ]
                    .into_iter(),
                    &mut blk,
                );
                let mut out = Vec::new();
                frame::headers(&mut out, sid, &blk, true, 16_384);
                out
            };

            let drain = |peer: &MockHandle,
                         cursor: &mut usize,
                         dec: &mut Decoder,
                         responses: &mut RespMap| {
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
                        _ => {}
                    }
                }
            };

            // Warm FILE_CACHE, FRONT_CACHE, and StaticPlanCache for both files.
            let mut wire = PREFACE.to_vec();
            frame::settings(&mut wire, &[]);
            wire.extend_from_slice(&encode_req(&mut enc, 1, b"/small.js"));
            wire.extend_from_slice(&encode_req(&mut enc, 3, b"/medium.js"));
            peer.push_input(&wire);
            let dl = Instant::now() + Duration::from_secs(3);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if responses.get(&1).is_some_and(|r| r.2) && responses.get(&3).is_some_and(|r| r.2)
                {
                    break;
                }
                assert!(Instant::now() < dl, "timed out warming caches");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&1].1, body_4k);
            assert_eq!(responses[&3].1, body_5k);

            // Second wave warms StaticPlanCache, third wave replays via inline (<= 4 KiB)
            // and shared (> 4 KiB).
            let mut wire2 = Vec::new();
            for (sid, path) in [
                (5u32, &b"/small.js"[..]),
                (7, &b"/small.js"[..]),
                (9, &b"/medium.js"[..]),
                (11, &b"/medium.js"[..]),
            ] {
                wire2.extend_from_slice(&encode_req(&mut enc, sid, path));
            }
            peer.push_input(&wire2);
            let dl2 = Instant::now() + Duration::from_secs(3);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if [5u32, 7, 9, 11]
                    .iter()
                    .all(|sid| responses.get(sid).is_some_and(|r| r.2))
                {
                    break;
                }
                assert!(Instant::now() < dl2, "timed out on warm inline/shared hits");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let strip_date = |hdrs: &[(Vec<u8>, Vec<u8>)]| -> Vec<(Vec<u8>, Vec<u8>)> {
                hdrs.iter().filter(|(n, _)| n != b"date").cloned().collect()
            };
            assert_eq!(strip_date(&responses[&1].0), strip_date(&responses[&7].0));
            assert_eq!(responses[&7].1, body_4k);
            assert_eq!(strip_date(&responses[&3].0), strip_date(&responses[&11].0));
            assert_eq!(responses[&11].1, body_5k);

            // Shrink peer initial stream window to 128 B (< 256 B == H2_INLINE_BODY_MAX)
            // so inline static write declines and falls back cleanly to shared
            // Arc<[u8]> queuing until WINDOW_UPDATE arrives!
            let mut wire3 = Vec::new();
            frame::settings(&mut wire3, &[(setting::INITIAL_WINDOW_SIZE, 128)]);
            wire3.extend_from_slice(&encode_req(&mut enc, 13, b"/small.js"));
            peer.push_input(&wire3);
            let dl3 = Instant::now() + Duration::from_secs(3);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if responses.get(&13).is_some_and(|r| r.1.len() == 128 && !r.2) {
                    break;
                }
                assert!(Instant::now() < dl3, "timed out waiting for first 128 B");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let mut wu = Vec::new();
            frame::window_update(&mut wu, 13, 128);
            peer.push_input(&wu);
            let dl4 = Instant::now() + Duration::from_secs(3);
            loop {
                drain(&peer, &mut cursor, &mut dec, &mut responses);
                if responses.get(&13).is_some_and(|r| r.2) {
                    break;
                }
                assert!(
                    Instant::now() < dl4,
                    "timed out waiting for fallback stream 13 completion"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(strip_date(&responses[&1].0), strip_date(&responses[&13].0));
            assert_eq!(responses[&13].1, body_4k);

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly")
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn commands_poll_gating_handles_fast_to_slow_to_fast_stream_transitions() {
        use std::collections::BTreeMap;

        use caph_http::hpack::{Decoder, FieldList};

        block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-h2-cmd-gate-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("ok.txt"), b"fast-body").unwrap();

            let caphfile = format!(
                "{{\n  access_log off\n  timeouts {{\n    idle 3s\n  }}\n}}\n\
                 http://gate.test:8080 {{\n  \
                   respond /slow \"slow-reply\"\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let server =
                Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
                    .unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12411".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut cursor = 0usize;
            type RespMap = BTreeMap<u32, (Vec<u8>, Vec<u8>, bool)>;
            let mut responses: RespMap = BTreeMap::new();

            let encode_req =
                |enc: &mut Encoder, sid: u32, method: &[u8], path: &[u8], end: bool| {
                    let mut blk = Vec::new();
                    enc.encode(
                        [
                            (&b":method"[..], method),
                            (&b":scheme"[..], &b"http"[..]),
                            (&b":authority"[..], &b"gate.test"[..]),
                            (&b":path"[..], path),
                        ]
                        .into_iter(),
                        &mut blk,
                    );
                    let mut out = Vec::new();
                    frame::headers(&mut out, sid, &blk, end, 16_384);
                    out
                };

            let wait_for = |sid: u32,
                            peer: &MockHandle,
                            cursor: &mut usize,
                            dec: &mut Decoder,
                            responses: &mut RespMap| {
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
                            let status = list
                                .iter()
                                .find(|(n, _)| *n == b":status")
                                .map(|(_, v)| v.to_vec())
                                .unwrap_or_default();
                            let entry = responses.entry(hdr.stream).or_default();
                            entry.0 = status;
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
                        _ => {}
                    }
                }
                responses.get(&sid).is_some_and(|r| r.2)
            };

            // 1. Preface + slow path warm miss on /ok.txt (streams: empty to 1 to empty).
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_req(&mut enc, 1, b"GET", b"/ok.txt", true));
            peer.push_input(&init);
            let dl1 = Instant::now() + Duration::from_secs(2);
            while !wait_for(1, &peer, &mut cursor, &mut dec, &mut responses) {
                assert!(Instant::now() < dl1, "stream 1 timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&1].0, b"200");
            assert_eq!(responses[&1].1, b"fast-body");

            // 2. Fast path inline hit while `streams` stays empty (no commands.poll_recv).
            peer.push_input(&encode_req(&mut enc, 3, b"GET", b"/ok.txt", true));
            let dl2 = Instant::now() + Duration::from_secs(2);
            while !wait_for(3, &peer, &mut cursor, &mut dec, &mut responses) {
                assert!(Instant::now() < dl2, "stream 3 fast hit timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&3].1, b"fast-body");

            // 3. Transition from empty `streams` to slow path `/slow` + missing 404
            //    + POST with request body, verifying `commands` wakes cleanly every time.
            let mut slow_batch = Vec::new();
            slow_batch.extend_from_slice(&encode_req(&mut enc, 5, b"GET", b"/slow", true));
            slow_batch.extend_from_slice(&encode_req(&mut enc, 7, b"GET", b"/missing", true));
            slow_batch.extend_from_slice(&encode_req(&mut enc, 9, b"POST", b"/slow", false));
            frame::data(&mut slow_batch, 9, b"req-payload", true);
            peer.push_input(&slow_batch);
            let dl3 = Instant::now() + Duration::from_secs(2);
            loop {
                let d5 = wait_for(5, &peer, &mut cursor, &mut dec, &mut responses);
                let d7 = wait_for(7, &peer, &mut cursor, &mut dec, &mut responses);
                let d9 = wait_for(9, &peer, &mut cursor, &mut dec, &mut responses);
                if d5 && d7 && d9 {
                    break;
                }
                assert!(Instant::now() < dl3, "slow batch streams timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&5].0, b"200");
            assert_eq!(responses[&5].1, b"slow-reply");
            assert_eq!(responses[&7].0, b"404");
            assert_eq!(responses[&9].0, b"200");
            assert_eq!(responses[&9].1, b"slow-reply");

            // 4. After all slow streams finish (`streams` empty again), open one
            //    more slow stream after a quiet pause to ensure zero stranded wakeups.
            tokio::time::sleep(Duration::from_millis(20)).await;
            peer.push_input(&encode_req(&mut enc, 11, b"GET", b"/slow", true));
            let dl4 = Instant::now() + Duration::from_secs(2);
            while !wait_for(11, &peer, &mut cursor, &mut dec, &mut responses) {
                assert!(
                    Instant::now() < dl4,
                    "stream 11 after empty transition timed out"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(responses[&11].1, b"slow-reply");

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly")
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn plan_backward_trim_single_pass_boundaries_and_byte_order() {
        let chunks: [&[u8]; 5] = [
            &[1u8; 4096],
            &[2u8; 5000],
            &[3u8; 7288], // cumulative = 16,384 (exact 16 KiB boundary!)
            &[4u8; 3000],
            &[5u8; 1000], // total = 20,384
        ];
        let full: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        let offered = full.len();
        assert_eq!(offered, 20_384);

        // Verify EVERY target across slice boundaries, mid slice splits, and exact match.
        for target in [1, 4096, 4097, 9096, 16_384, 16_385, 19_384, 20_383, 20_384] {
            let last_holder;
            let mut slices = [IoSlice::new(&[]); 8];
            for (i, c) in chunks.iter().enumerate() {
                slices[i] = IoSlice::new(c);
            }
            let (count, last_keep) = plan_backward_trim(&slices, chunks.len(), offered, target);
            assert!(count >= 1 && count <= chunks.len());
            assert!(last_keep >= 1 && last_keep <= slices[count - 1].len());
            if last_keep < slices[count - 1].len() {
                last_holder = slices[count - 1];
                slices[count - 1] = IoSlice::new(&last_holder[..last_keep]);
            }
            let mut gathered = Vec::new();
            for s in &slices[..count] {
                assert!(
                    !s.is_empty(),
                    "trimmed slices must never contain empty entries"
                );
                gathered.extend_from_slice(s);
            }
            assert_eq!(gathered.len(), target);
            assert_eq!(gathered, full[..target]);
        }
    }

    #[test]
    fn flush_output_ktls_single_slice_inline_and_allow_tail_hold_alignment() {
        #[derive(Default)]
        struct InlineRecorder {
            batches: Vec<(usize, usize)>,
            wire: Vec<u8>,
            written_to_io: usize,
        }

        impl KtlsVectoredWrite for InlineRecorder {
            fn take_written_bytes(&mut self) -> usize {
                std::mem::take(&mut self.written_to_io)
            }
            fn wants_write(&self) -> bool {
                false
            }
            fn poll_flush_tls_records(
                &mut self,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_write_vectored_ktls(
                &mut self,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                let offered: usize = bufs.iter().map(|s| s.len()).sum();
                self.batches.push((bufs.len(), offered));
                for s in bufs {
                    self.wire.extend_from_slice(s);
                }
                self.written_to_io += offered;
                Poll::Ready(Ok(offered))
            }
        }

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. Pure inline small response (< 16 KiB) flushes immediately via
        //    single slice (`bufs.len() == 1`) with zero tail hold.
        let mut conn = Connection::new(Config::default());
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
        frame::window_update(&mut init, 0, 1 << 20);
        init.extend_from_slice(&get_request_frame(1, "/tiny"));
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        while conn.poll_event().is_some() {}
        assert!(conn.send_response(1, 200, std::iter::empty(), false));
        assert!(conn.queue_data(1, b"hello-inline".to_vec()));
        assert!(conn.queue_end(1, std::iter::empty()));
        conn.flush();
        assert!(conn.inline_output_slice().is_some());
        let total_small = conn.pending_output_len();
        assert!(total_small < H2_TLS_RECORD_LEN);

        let mut rec = InlineRecorder::default();
        let mut linger = false;
        match flush_output_ktls(&mut cx, &mut conn, &mut rec, false, &mut linger) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty,
                flush_pending,
            } => {
                assert_eq!(wrote_bytes, total_small);
                assert!(out_empty);
                assert!(!flush_pending);
            }
            FlushOutcome::Done => panic!("unexpected Done"),
        }
        assert_eq!(rec.batches, vec![(1, total_small)]);

        // 2. Pure inline > 16 KiB non multiple (`20,000 B`) flushes completely
        //    in one single slice call with zero tail hold.
        let mut conn2 = Connection::new(Config::default());
        let mut init2 = PREFACE.to_vec();
        frame::settings(&mut init2, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
        frame::window_update(&mut init2, 0, 1 << 20);
        init2.extend_from_slice(&get_request_frame(1, "/20k"));
        assert_eq!(conn2.recv(&init2, Instant::now()), init2.len());
        while conn2.poll_event().is_some() {}
        assert!(conn2.send_response(1, 200, std::iter::empty(), false));
        assert!(conn2.queue_data(1, vec![b'Z'; 20_000]));
        assert!(conn2.queue_end(1, std::iter::empty()));
        conn2.flush();
        assert!(conn2.inline_output_slice().is_some());
        let total_20k = conn2.pending_output_len();
        assert!(total_20k > H2_TLS_RECORD_LEN && !total_20k.is_multiple_of(H2_TLS_RECORD_LEN));

        let mut rec2 = InlineRecorder::default();
        match flush_output_ktls(&mut cx, &mut conn2, &mut rec2, false, &mut linger) {
            FlushOutcome::Running {
                wrote_bytes,
                out_empty,
                flush_pending,
            } => {
                assert_eq!(wrote_bytes, total_20k);
                assert!(out_empty);
                assert!(!flush_pending);
            }
            FlushOutcome::Done => panic!("unexpected Done"),
        }
        assert_eq!(rec2.batches, vec![(1, total_20k)]);
        assert_eq!(rec2.wire.len(), total_20k);
    }

    #[test]
    fn driver_liveness_flushes_on_zero_byte_parse_and_skips_wasted_reads() {
        block_on(async {
            struct FastEcho;
            impl Module for FastEcho {
                fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                    resp.set_status(200);
                    resp.set_content_type(b"text/plain");
                    resp.set_body(b"ok-fast");
                }
            }
            let mut reg = ModuleRegistry::new();
            reg.register("echo", Arc::new(FastEcho));
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n access_log off\n}\nhttp://app.test:8080 {\n module echo\n}\n",
                &|_| None,
            )
            .unwrap();
            let server = Server::new_with_modules(cfg, reg).unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12444".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver = tokio::spawn(serve(Arc::clone(&server), io, info, guard));

            // Push preface + 10 pipelined requests + 4 bytes of an incomplete
            // frame in ONE single buffer: all 10 responses must flush cleanly
            // despite the 0-byte trailing parse, with minimal read polls!
            let mut batch = PREFACE.to_vec();
            frame::settings(&mut batch, &[]);
            for i in 0..10u32 {
                batch.extend_from_slice(&get_request_frame(1 + i * 2, "/p"));
            }
            batch.extend_from_slice(&[0x00, 0x00, 0x08, frame::PING]);
            peer.push_input(&batch);

            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                let ended = parse_frames(&peer.written())
                    .iter()
                    .filter(|(k, flags, _, _)| {
                        *k == frame::DATA && (*flags & frame::END_STREAM) != 0
                    })
                    .count();
                if ended == 10 {
                    break;
                }
                assert!(
                    Instant::now() < dl,
                    "liveness guard failed: only {ended}/10 ended"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // One read brought the whole 10 request burst, plus at most 1
            // final Pending read after draining (never 10 redundant reads!).
            assert!(
                peer.read_calls() <= 3,
                "expected skip wasted EAGAIN reads, got {} poll_read calls",
                peer.read_calls()
            );

            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver)
                .await
                .expect("driver exits cleanly")
                .unwrap();
        });
    }

    #[test]
    fn coding_key_memo_and_route_memo_l1_first_preserve_exact_semantics() {
        use caph_files::front::{CodingKey, hash_path};

        let br_key = CodingKey::from_coding(caph_files::Coding::Br);
        let mut cm = CodingKeyMemo::new();
        assert_eq!(cm.lookup(1, 1, 0, Some(b"gzip, br")), None);
        cm.record(1, 1, 0, Some(b"gzip, br"), br_key);
        assert_eq!(cm.lookup(1, 1, 0, Some(b"gzip, br")), Some(br_key));
        // Byte mismatch, None vs Some, site change, and generation bump MUST miss!
        assert_eq!(cm.lookup(1, 1, 0, Some(b"gzip")), None);
        assert_eq!(cm.lookup(1, 1, 0, None), None);
        assert_eq!(cm.lookup(1, 1, 1, Some(b"gzip, br")), None);
        assert_eq!(cm.lookup(1, 2, 0, Some(b"gzip, br")), None);
        assert_eq!(cm.lookup(2, 1, 0, Some(b"gzip, br")), None);

        // Record None accept-encoding and verify exact None hit vs Some miss.
        cm.record(1, 2, 0, None, CodingKey::IDENTITY);
        assert_eq!(cm.lookup(1, 2, 0, None), Some(CodingKey::IDENTITY));
        assert_eq!(cm.lookup(1, 2, 0, Some(b"")), None);
        cm.invalidate();
        assert_eq!(cm.lookup(1, 2, 0, None), None);

        // RouteMemo + WorkerRouteMemo: once worker L1 is allocated for rotating
        // paths, L1 resolves both paths with exact `hash_path(path)` without
        // clobbering inline L0!
        let ctx_g3 = WorkerRouteContext {
            instance: 7,
            generation: 3,
            port: 8443,
            local_port: 8443,
            tls: true,
            trusted: false,
            sni: Some(b"cdn.test"),
        };
        let mut ctx_g4 = ctx_g3;
        ctx_g4.generation = 4;
        let mut worker_l1: Option<Box<WorkerRouteMemo>> = None;
        let mut rm = RouteMemo::new();
        let h_a = hash_path(b"/a.js");
        let h_b = hash_path(b"/b.css");
        let id_a = FastRouteId::Static { site: 0, route: 0 };
        let id_b = FastRouteId::Static { site: 0, route: 1 };
        rm.record_route(
            &ctx_g3,
            Some(&mut worker_l1),
            b"cdn.test",
            b"/a.js",
            h_a,
            id_a,
        );
        assert!(worker_l1.is_none(), "single URI stays in inline L0");
        assert!(!rm.is_multi_route());
        assert_eq!(
            rm.lookup_route_with_hash(&ctx_g3, worker_l1.as_deref(), b"cdn.test", b"/a.js"),
            Some((id_a, h_a))
        );
        rm.record_route(
            &ctx_g3,
            Some(&mut worker_l1),
            b"cdn.test",
            b"/b.css",
            h_b,
            id_b,
        );
        assert!(
            worker_l1.is_some(),
            "second distinct URI promotes to worker owned associative L1"
        );
        assert!(rm.is_multi_route());
        assert_eq!(
            rm.lookup_route_with_hash(&ctx_g3, worker_l1.as_deref(), b"cdn.test", b"/a.js"),
            Some((id_a, h_a))
        );
        assert_eq!(
            rm.lookup_route_with_hash(&ctx_g3, worker_l1.as_deref(), b"cdn.test", b"/b.css"),
            Some((id_b, h_b))
        );
        // Generation bump invalidates both L0 and worker L1 cleanly.
        assert_eq!(
            rm.lookup_route_with_hash(&ctx_g4, worker_l1.as_deref(), b"cdn.test", b"/a.js"),
            None
        );
        assert_eq!(
            rm.lookup_route_with_hash(&ctx_g4, worker_l1.as_deref(), b"cdn.test", b"/b.css"),
            None
        );
    }

    #[test]
    fn driver_reads_ping_and_rst_stream_during_sustained_runnable_output() {
        block_on(async {
            struct BigBody;
            impl Module for BigBody {
                fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                    resp.set_status(200);
                    resp.set_content_type(b"application/octet-stream");
                    // 2 MiB body: spans many 128 KiB single stream runnable output passes!
                    resp.set_body(vec![b'Z'; 2 * 1024 * 1024]);
                }
            }
            let mut reg = ModuleRegistry::new();
            reg.register("big", Arc::new(BigBody));
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n access_log off\n}\nhttp://app.test:8080 {\n module big\n}\n",
                &|_| None,
            )
            .unwrap();
            let server = Server::new_with_modules(cfg, reg).unwrap();
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12445".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let core = H2ConnCore::new(Arc::clone(&server), info, Instant::now());
            let idle = core.idle;
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let shutdown_rx = server.shutdown_signal();
            let shutdown_signal = make_shutdown_signal(&server);
            let mut driver = Driver {
                core,
                shutdown_rx,
                _admitted: None,
                _conn_guard: guard,
                io,
                commands,
                commands_tx,
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(idle)),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal,
                grace_timer: None,
            };

            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);

            // Send preface + wide flow control window + GET /big (stream 1).
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[(setting::INITIAL_WINDOW_SIZE, 8 << 20)]);
            frame::window_update(&mut init, 0, 8 << 20);
            init.extend_from_slice(&get_request_frame(1, "/big"));
            peer.push_input(&init);

            // First poll starts streaming 128 KiB runnable passes and yields at H2_SERVICE_BUDGET.
            assert!(driver.poll(&mut cx).is_pending());
            assert!(
                driver.conn.has_runnable_output(),
                "2 MiB download must still have runnable output after first budget turn"
            );

            // Now client sends PING + RST_STREAM(1) while output is still continuously runnable!
            let mut ctrl = Vec::new();
            let ping_opaque = [1, 2, 3, 4, 5, 6, 7, 8];
            frame::ping(&mut ctrl, ping_opaque, false);
            frame::rst_stream(&mut ctrl, 1, ErrorCode::Cancel);
            peer.push_input(&ctrl);

            // Next single poll turn MUST read and process BOTH PING and RST_STREAM
            // (never starving reads while runnable_output is true)!
            assert!(driver.poll(&mut cx).is_pending());
            assert!(
                !driver.conn.has_runnable_output(),
                "RST_STREAM(1) must be read and cancel the 2 MiB download on the very next turn"
            );
            let saw_ping_ack =
                parse_frames(&peer.written())
                    .iter()
                    .any(|(kind, flags, _, payload)| {
                        *kind == frame::PING
                            && (*flags & frame::ACK) != 0
                            && payload.as_slice() == ping_opaque
                    });
            assert!(
                saw_ping_ack,
                "PING ACK must be emitted without starving behind sustained runnable output"
            );
        });
    }

    #[test]
    fn driver_flushes_pending_tls_control_write_queued_during_pending_read() {
        block_on(async {
            struct KeyUpdateOnReadState {
                inbound: VecDeque<u8>,
                trigger_key_update: bool,
                wants_write: bool,
                flush_calls_while_wants_write: usize,
            }

            struct KeyUpdateOnReadStream(Arc<Mutex<KeyUpdateOnReadState>>);

            impl AsyncRead for KeyUpdateOnReadStream {
                fn poll_read(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    let mut st = self.0.lock().unwrap();
                    if !st.inbound.is_empty() {
                        let n = buf.remaining().min(st.inbound.len());
                        let chunk: Vec<u8> = st.inbound.drain(..n).collect();
                        buf.put_slice(&chunk);
                        return Poll::Ready(Ok(()));
                    }
                    if st.trigger_key_update {
                        st.trigger_key_update = false;
                        // Simulate peer KeyUpdate(1) queueing KeyUpdate(0) whose
                        // opportunistic write hit WouldBlock before poll_read returned Pending.
                        st.wants_write = true;
                    }
                    Poll::Pending
                }
            }

            impl AsyncWrite for KeyUpdateOnReadStream {
                fn poll_write(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    Poll::Ready(Ok(buf.len()))
                }

                fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    let mut st = self.0.lock().unwrap();
                    if st.wants_write {
                        st.flush_calls_while_wants_write += 1;
                        // Still WouldBlock -> registers WRITABLE before parking.
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(()))
                }

                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }

            impl ReadReady for KeyUpdateOnReadStream {
                fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Poll::Pending
                }
            }

            impl Stream for KeyUpdateOnReadStream {
                fn is_flushed(&self) -> bool {
                    !self.0.lock().unwrap().wants_write
                }
            }

            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n access_log off\n}\nhttp://app.test:8080 {\n respond \"ok\"\n}\n",
                &|_| None,
            )
            .unwrap();
            let server = Server::new(cfg).unwrap();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            let state = Arc::new(Mutex::new(KeyUpdateOnReadState {
                inbound: init.into(),
                trigger_key_update: true,
                wants_write: false,
                flush_calls_while_wants_write: 0,
            }));
            let io = KeyUpdateOnReadStream(Arc::clone(&state));
            let info = ConnInfo::new(
                "127.0.0.1:12446".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let core = H2ConnCore::new(Arc::clone(&server), info, Instant::now());
            let idle = core.idle;
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let shutdown_rx = server.shutdown_signal();
            let shutdown_signal = make_shutdown_signal(&server);
            let mut driver = Driver {
                core,
                shutdown_rx,
                _admitted: None,
                _conn_guard: guard,
                io,
                commands,
                commands_tx,
                streams: HashMap::new(),
                header_timer: None,
                header_deadline: None,
                idle_timer: Box::pin(tokio::time::sleep(idle)),
                write_timer: None,
                write_timer_armed: false,
                abort_timer: None,
                eof_timer: None,
                shutdown_signal,
                grace_timer: None,
            };

            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            // Poll once: consumes preface + SETTINGS, flushes SETTINGS ACK,
            // then reads again -> hits Pending while flipping `wants_write = true`!
            // Driver MUST invoke `poll_flush` after `wants_write` becomes true before
            // parking so Tokio registers WRITABLE for the queued KeyUpdate(0)!
            assert!(driver.poll(&mut cx).is_pending());
            let st = state.lock().unwrap();
            assert!(st.wants_write);
            assert!(
                st.flush_calls_while_wants_write >= 1,
                "Driver::poll must flush queued TLS control record before parking, got {} post trigger flush calls",
                st.flush_calls_while_wants_write
            );
        });
    }

    #[test]
    fn h2_inline_body_max_256_keeps_output_queue_compact_and_preserves_tdg() {
        use caph_http::hpack::{Decoder, FieldList};

        assert_eq!(files::FastStaticQuery::H2_INLINE_BODY_MAX, 256);
        assert_eq!(
            files::FastStaticQuery::H2_INLINE_BODY_MAX,
            caph_http::h2::server::TERMINAL_BODY_MAX
        );

        let dir =
            std::env::temp_dir().join(format!("caph-h2-inline256-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let body_256: Vec<u8> = (0..256).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let body_257: Vec<u8> = (0..257).map(|i| ((i * 11 + 5) % 251) as u8).collect();
        let body_735: Vec<u8> = (0..735).map(|i| ((i * 13 + 7) % 251) as u8).collect();
        let body_3899: Vec<u8> = (0..3899).map(|i| ((i * 17 + 9) % 251) as u8).collect();
        std::fs::write(dir.join("b256.bin"), &body_256).unwrap();
        std::fs::write(dir.join("b257.bin"), &body_257).unwrap();
        std::fs::write(dir.join("b735.bin"), &body_735).unwrap();
        std::fs::write(dir.join("b3899.bin"), &body_3899).unwrap();

        let caphfile = format!(
            "{{\n  access_log off\n}}\nhttp://compact.test:8080 {{\n  files {}\n}}\n",
            dir.display()
        );
        let server =
            Server::new(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap()).unwrap();
        let now = Instant::now();

        block_on(async {
            let (io, peer) = mock_stream(None);
            let info = ConnInfo::new(
                "127.0.0.1:12450".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            let guard = ConnGuard::new(Arc::clone(&server));
            let driver_task = tokio::spawn(serve(Arc::clone(&server), io, info.clone(), guard));

            let mut enc = Encoder::new();
            let encode_req = |enc: &mut Encoder, sid: u32, path: &[u8]| {
                let mut blk = Vec::new();
                enc.encode(
                    [
                        (&b":method"[..], &b"GET"[..]),
                        (&b":scheme"[..], &b"http"[..]),
                        (&b":authority"[..], &b"compact.test"[..]),
                        (&b":path"[..], path),
                    ]
                    .into_iter(),
                    &mut blk,
                );
                let mut out = Vec::new();
                frame::headers(&mut out, sid, &blk, true, 16_384);
                out
            };

            // Warm FILE_CACHE + FRONT_CACHE through Driver.
            let mut warm_wire = PREFACE.to_vec();
            frame::settings(&mut warm_wire, &[]);
            for (i, path) in [
                &b"/b256.bin"[..],
                &b"/b257.bin"[..],
                &b"/b735.bin"[..],
                &b"/b3899.bin"[..],
            ]
            .iter()
            .enumerate()
            {
                warm_wire.extend_from_slice(&encode_req(&mut enc, 1 + (i as u32) * 2, path));
            }
            peer.push_input(&warm_wire);
            let dl = Instant::now() + Duration::from_secs(3);
            loop {
                let ended = parse_frames(&peer.written())
                    .iter()
                    .filter(|(k, f, _, _)| *k == frame::DATA && (*f & frame::END_STREAM) != 0)
                    .count();
                if ended >= 4 {
                    break;
                }
                assert!(Instant::now() < dl, "timed out warming files");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            peer.close_input();
            tokio::time::timeout(Duration::from_secs(2), driver_task)
                .await
                .unwrap()
                .unwrap();

            // Now inspect OutputQueue mode directly on a fresh H2ConnCore!
            let mut core = H2ConnCore::new(Arc::clone(&server), info, now);
            let mut worker_l1: Option<Box<WorkerRouteMemo>> = None;
            let mut enc2 = Encoder::new();
            let mut dec = Decoder::new(4096);
            let mut preface = PREFACE.to_vec();
            frame::settings(&mut preface, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut preface, 0, 1 << 20);
            core.input.extend_from_slice(&preface);
            let _ = core.process_input_with_grace_and_misses_capped(
                now,
                false,
                None,
                Some(&mut worker_l1),
                caph_http::h2::server::INTAKE_PAUSE_WATER,
            );
            let n = core.conn.pending_output_len();
            core.conn.advance_output(n);

            // Warm StaticPlanCache for all 4 files first.
            let mut sid = 1u32;
            for _ in 0..2 {
                for path in [
                    &b"/b256.bin"[..],
                    &b"/b257.bin"[..],
                    &b"/b735.bin"[..],
                    &b"/b3899.bin"[..],
                ] {
                    core.input
                        .extend_from_slice(&encode_req(&mut enc2, sid, path));
                    sid += 2;
                    let _ = core.process_input_with_grace_and_misses_capped(
                        now,
                        false,
                        None,
                        Some(&mut worker_l1),
                        caph_http::h2::server::INTAKE_PAUSE_WATER,
                    );
                    let mut out = Vec::new();
                    loop {
                        let advanced = {
                            let mut slices = [IoSlice::new(&[]); OUTPUT_IOV_LIMIT];
                            let cnt = core.conn.fill_output_slices(&mut slices);
                            if cnt == 0 {
                                0
                            } else {
                                let mut n = 0usize;
                                for s in &slices[..cnt] {
                                    out.extend_from_slice(s);
                                    n += s.len();
                                }
                                n
                            }
                        };
                        if advanced == 0 {
                            break;
                        }
                        core.conn.advance_output(advanced);
                    }
                    for (k, _, _, p) in parse_frames(&out) {
                        if k == frame::HEADERS {
                            let mut list = FieldList::default();
                            dec.decode(&p, 64 * 1024, &mut list).unwrap();
                        }
                    }
                }
            }
            assert!(core.static_plans.is_some());

            // 1. 256 B body (== H2_INLINE_BODY_MAX) stays pure contiguous inline!
            core.input
                .extend_from_slice(&encode_req(&mut enc2, sid, b"/b256.bin"));
            sid += 2;
            let _ = core.process_input_with_grace_and_misses_capped(
                now,
                false,
                None,
                Some(&mut worker_l1),
                caph_http::h2::server::INTAKE_PAUSE_WATER,
            );
            assert!(
                core.conn.inline_output_slice().is_some(),
                "256 B cached body must stay inline (contiguous OutputQueue::inline)"
            );
            let pending = core.conn.pending_output_len();
            let raw_256 = core.conn.inline_output_slice().unwrap().to_vec();
            core.conn.advance_output(pending);
            let mut got_256 = Vec::new();
            for (k, _, _, p) in parse_frames(&raw_256) {
                if k == frame::HEADERS {
                    let mut list = FieldList::default();
                    dec.decode(&p, 64 * 1024, &mut list).unwrap();
                } else if k == frame::DATA {
                    got_256.extend_from_slice(&p);
                }
            }
            assert_eq!(got_256, body_256);

            // 2. 257 B, 735 B, and 3899 B cached bodies MUST use zero copy
            //    SharedDataRun segments (`inline_output_slice().is_none()`)!
            for (path, expected) in [
                (&b"/b257.bin"[..], &body_257),
                (&b"/b735.bin"[..], &body_735),
                (&b"/b3899.bin"[..], &body_3899),
            ] {
                core.input
                    .extend_from_slice(&encode_req(&mut enc2, sid, path));
                sid += 2;
                let _ = core.process_input_with_grace_and_misses_capped(
                    now,
                    false,
                    None,
                    Some(&mut worker_l1),
                    caph_http::h2::server::INTAKE_PAUSE_WATER,
                );
                assert!(
                    core.conn.inline_output_slice().is_none(),
                    "{} B cached body must use segmented SharedDataRun instead of copying into inline",
                    expected.len()
                );
                let mut wire = Vec::new();
                loop {
                    let adv = {
                        let mut slices = [IoSlice::new(&[]); OUTPUT_IOV_LIMIT];
                        let cnt = core.conn.fill_output_slices(&mut slices);
                        if cnt == 0 {
                            0
                        } else {
                            let mut n = 0usize;
                            for s in &slices[..cnt] {
                                wire.extend_from_slice(s);
                                n += s.len();
                            }
                            n
                        }
                    };
                    if adv == 0 {
                        break;
                    }
                    core.conn.advance_output(adv);
                }
                let mut got = Vec::new();
                for (k, _, _, p) in parse_frames(&wire) {
                    if k == frame::HEADERS {
                        let mut list = FieldList::default();
                        dec.decode(&p, 64 * 1024, &mut list).unwrap();
                    } else if k == frame::DATA {
                        got.extend_from_slice(&p);
                    }
                }
                assert_eq!(got, *expected);
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_route_memo_exact_context_isolation_collision_and_size_bounds() {
        use caph_files::front::hash_path;

        // Per connection RouteMemo owns ZERO 19.6 KiB heap L1 table.
        assert!(
            std::mem::size_of::<RouteMemo>() <= 480,
            "per connection RouteMemo must stay compact inline L0 only, got {} B",
            std::mem::size_of::<RouteMemo>()
        );

        let base_ctx = WorkerRouteContext {
            instance: 10,
            generation: 3,
            port: 8443,
            local_port: 8443,
            tls: true,
            trusted: false,
            sni: Some(b"cdn.example"),
        };
        let mut memo = WorkerRouteMemo::new_boxed(base_ctx.instance, base_ctx.generation);
        let p = b"/assets/app.js";
        let ph = hash_path(p);
        let id0 = FastRouteId::Static { site: 0, route: 0 };
        let id1 = FastRouteId::Static { site: 1, route: 2 };
        memo.insert(&base_ctx, b"cdn.example:8443", p, ph, id0);
        assert_eq!(
            memo.lookup(&base_ctx, b"cdn.example:8443", p),
            Some((id0, ph))
        );

        // Every single context field mismatch MUST miss!
        let mismatches = [
            WorkerRouteContext {
                instance: 11,
                ..base_ctx
            },
            WorkerRouteContext {
                generation: 4,
                ..base_ctx
            },
            WorkerRouteContext {
                port: 443,
                ..base_ctx
            },
            WorkerRouteContext {
                local_port: 9443,
                ..base_ctx
            },
            WorkerRouteContext {
                tls: false,
                ..base_ctx
            },
            WorkerRouteContext {
                trusted: true,
                ..base_ctx
            },
            WorkerRouteContext {
                sni: None,
                ..base_ctx
            },
            WorkerRouteContext {
                sni: Some(b"other.example"),
                ..base_ctx
            },
        ];
        for (i, ctx) in mismatches.iter().enumerate() {
            assert!(
                memo.lookup(ctx, b"cdn.example:8443", p).is_none(),
                "context mismatch case {i} ({ctx:?}) MUST NOT hit cached entry"
            );
        }
        assert!(memo.lookup(&base_ctx, b"other.example:8443", p).is_none());
        assert!(
            memo.lookup(&base_ctx, b"cdn.example:8443", b"/assets/other.js")
                .is_none()
        );

        // Distinct SNI / port / trusted entries coexist cleanly without clobbering.
        let alt_ctx = WorkerRouteContext {
            port: 443,
            local_port: 443,
            sni: Some(b"other.example"),
            ..base_ctx
        };
        memo.insert(&alt_ctx, b"other.example", p, ph, id1);
        assert_eq!(
            memo.lookup(&base_ctx, b"cdn.example:8443", p),
            Some((id0, ph))
        );
        assert_eq!(memo.lookup(&alt_ctx, b"other.example", p), Some((id1, ph)));

        // Overlength authority, path, or SNI (> 128 B) and empty keys stay fail closed.
        let long_129 = vec![b'a'; MAX_MEMO_AUTH + 1];
        let long_sni_ctx = WorkerRouteContext {
            sni: Some(&long_129),
            ..base_ctx
        };
        memo.insert(&long_sni_ctx, b"cdn.example", p, ph, id0);
        assert!(memo.lookup(&long_sni_ctx, b"cdn.example", p).is_none());
        memo.insert(&base_ctx, &long_129, p, ph, id0);
        assert!(memo.lookup(&base_ctx, &long_129, p).is_none());
        memo.insert(
            &base_ctx,
            b"cdn.example",
            &long_129,
            hash_path(&long_129),
            id0,
        );
        assert!(memo.lookup(&base_ctx, b"cdn.example", &long_129).is_none());
        assert!(memo.lookup(&base_ctx, b"", p).is_none());
        assert!(memo.lookup(&base_ctx, b"cdn.example", b"").is_none());

        // Round robin eviction under heavy collisions (> 64 distinct keys) stays sound:
        // every hit MUST match the exact route_id recorded for that exact path.
        for i in 0..200usize {
            let path = format!("/stress/item/{i:04}.js").into_bytes();
            let rid = FastRouteId::Static {
                site: i % 3,
                route: i,
            };
            memo.insert(&base_ctx, b"cdn.example:8443", &path, hash_path(&path), rid);
            assert_eq!(
                memo.lookup(&base_ctx, b"cdn.example:8443", &path),
                Some((rid, hash_path(&path)))
            );
        }
        for i in 0..200usize {
            let path = format!("/stress/item/{i:04}.js").into_bytes();
            let expected = FastRouteId::Static {
                site: i % 3,
                route: i,
            };
            if let Some((got, got_hash)) = memo.lookup(&base_ctx, b"cdn.example:8443", &path) {
                assert_eq!(
                    got, expected,
                    "WorkerRouteMemo returned wrong route for item {i}"
                );
                assert_eq!(got_hash, hash_path(&path));
            }
        }
    }

    #[test]
    fn compact_static_plan_cache_hoisted_epoch_invalidation_and_hpack_equivalence() {
        use caph_http::hpack::{Decoder, FieldList};

        assert_eq!(std::mem::size_of::<StaticPlanCache>(), 2120);

        let mut conn_a = Connection::new(Config::default());
        let mut conn_b = Connection::new(Config::default());
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        assert_eq!(conn_a.recv(&init, Instant::now()), init.len());
        assert_eq!(conn_b.recv(&init, Instant::now()), init.len());
        conn_a.output().clear();
        conn_b.output().clear();

        type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;

        let mut dec_a = Decoder::new(4096);
        let decode_last_headers = |conn: &mut Connection, dec: &mut Decoder| -> HeaderPairs {
            let wire = std::mem::take(conn.output());
            let mut decoded = Vec::new();
            for (k, _, _, p) in parse_frames(&wire) {
                if k == frame::HEADERS {
                    let mut list = FieldList::default();
                    dec.decode(&p, 64 * 1024, &mut list).unwrap();
                    decoded = list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                }
            }
            decoded
        };

        let epoch1 = 1_760_100_001i64;
        let epoch2 = 1_760_100_002i64;
        let fields_1 = [
            (&b"content-type"[..], &b"application/javascript"[..]),
            (b"content-length", b"735"),
            (b"etag", b"\"v1-etag-0001\""),
            (b"cache-control", b"public, max-age=3600"),
        ];
        let fields_2 = [
            (&b"content-type"[..], &b"text/css"[..]),
            (b"content-length", b"3899"),
            (b"etag", b"\"v1-etag-0002\""),
            (b"cache-control", b"public, max-age=3600"),
        ];

        let mut sid = 1u32;
        let warm = |conn: &mut Connection,
                    dec: &mut Decoder,
                    sid: &mut u32,
                    fields: &[(&[u8], &[u8])],
                    epoch: i64|
         -> (IndexedFieldPlan, HeaderPairs) {
            let mut captured = None;
            let mut expected_hdrs = Vec::new();
            for _ in 0..4 {
                let wire = get_request_frame(*sid, "/s");
                *sid += 2;
                conn.recv_with_fast_path(&wire, Instant::now(), |_req, resp| {
                    let mut p = None;
                    assert!(resp.send_dynamic_shared_with_date_hint(
                        200,
                        fields.iter().copied(),
                        Some(epoch),
                        AdmissionHint::StableRepresentation,
                        None,
                        &mut p,
                    ));
                    if p.is_some() {
                        captured = p;
                    }
                });
                expected_hdrs = decode_last_headers(conn, dec);
                if captured.is_some() {
                    break;
                }
            }
            (captured.expect("warm plan"), expected_hdrs)
        };

        // 1. Warm dynamic table for both representations on conn_a at epoch1.
        //    Inserting fields_2 bumps table_epoch, verifying that inserting a
        //    newer table_epoch plan invalidates older table_epoch slots cleanly,
        //    and re-capturing fields_1 at the steady table_epoch lets BOTH slots
        //    coexist and replay bit identically to live dynamic HPACK!
        let (plan_1_stale, _) = warm(&mut conn_a, &mut dec_a, &mut sid, &fields_1, epoch1);
        let (plan_2_e1, expected_2_e1) = warm(&mut conn_a, &mut dec_a, &mut sid, &fields_2, epoch1);
        assert_ne!(plan_1_stale.table_epoch(), plan_2_e1.table_epoch());
        let mut cache = StaticPlanCache::new_boxed();
        cache.insert(101, true, false, plan_1_stale);
        cache.insert(102, true, false, plan_2_e1);
        assert!(
            cache.lookup(101, true, false, epoch1, |_| true).is_none(),
            "hoisted table_epoch advance must clear stale earlier table_epoch slots"
        );
        let (plan_1_e1, expected_1_e1) = warm(&mut conn_a, &mut dec_a, &mut sid, &fields_1, epoch1);
        assert_eq!(plan_1_e1.table_epoch(), plan_2_e1.table_epoch());
        cache.insert(101, true, false, plan_1_e1);

        for (hid, expected) in [(101u64, &expected_1_e1), (102u64, &expected_2_e1)] {
            let wire = get_request_frame(sid, "/s");
            sid += 2;
            let mut replayed = false;
            conn_a.recv_with_fast_path(&wire, Instant::now(), |_req, resp| {
                let compact = cache
                    .lookup(hid, true, false, epoch1, |anchor| {
                        resp.is_plan_valid(anchor)
                    })
                    .expect("compact plan hit");
                replayed = resp.send_preencoded_inline(&[compact.as_bytes()], &[]);
            });
            assert!(replayed);
            let actual = decode_last_headers(&mut conn_a, &mut dec_a);
            assert_eq!(
                actual, *expected,
                "compact plan replay for head_id={hid} must decode bit identically to live dynamic HPACK"
            );
        }

        // 2. Cross connection encoder_id check MUST reject conn_a's cache on conn_b!
        let wire_b = get_request_frame(1, "/s");
        let mut valid_on_b = true;
        conn_b.recv_with_fast_path(&wire_b, Instant::now(), |_req, resp| {
            valid_on_b = cache
                .lookup(101, true, false, epoch1, |anchor| {
                    resp.is_plan_valid(anchor)
                })
                .is_some();
        });
        assert!(
            !valid_on_b,
            "hoisted encoder_id must reject plans on another connection"
        );

        // 3. Date tick (epoch1 -> epoch2) invalidates ALL slots cleanly on lookup
        //    and clears stale epoch1 sibling slots when epoch2 is inserted!
        let wire_tick = get_request_frame(sid, "/s");
        sid += 2;
        let mut hit_after_tick = true;
        conn_a.recv_with_fast_path(&wire_tick, Instant::now(), |_req, resp| {
            hit_after_tick = cache
                .lookup(101, true, false, epoch2, |anchor| {
                    resp.is_plan_valid(anchor)
                })
                .is_some();
        });
        assert!(
            !hit_after_tick,
            "hoisted date_epoch must invalidate on second tick"
        );
        let _ = decode_last_headers(&mut conn_a, &mut dec_a);

        let (plan_1_e2, expected_1_e2) = warm(&mut conn_a, &mut dec_a, &mut sid, &fields_1, epoch2);
        cache.insert(101, true, false, plan_1_e2);
        // Sibling head_id 102 from epoch1 MUST have been cleared when anchor moved to epoch2!
        assert!(cache.lookup(102, true, false, epoch1, |_| true).is_none());
        assert!(cache.lookup(102, true, false, epoch2, |_| true).is_none());
        let wire_e2 = get_request_frame(sid, "/s");
        sid += 2;
        let mut replayed_e2 = false;
        conn_a.recv_with_fast_path(&wire_e2, Instant::now(), |_req, resp| {
            let compact = cache
                .lookup(101, true, false, epoch2, |anchor| {
                    resp.is_plan_valid(anchor)
                })
                .expect("epoch2 hit");
            replayed_e2 = resp.send_preencoded_inline(&[compact.as_bytes()], &[]);
        });
        assert!(replayed_e2);
        assert_eq!(decode_last_headers(&mut conn_a, &mut dec_a), expected_1_e2);

        // 4. Dynamic table eviction / mutation bumps `table_epoch` -> hoisted anchor
        //    invalidates immediately without corrupting HPACK decoder lockstep!
        for k in 0..80usize {
            let wire_evict = get_request_frame(sid, "/s");
            sid += 2;
            let val = format!("dynamic-eviction-value-{k:04}-padding-0123456789abcdef");
            conn_a.recv_with_fast_path(&wire_evict, Instant::now(), |_req, resp| {
                let mut p = None;
                let extra = [(&b"x-evict"[..], val.as_bytes())];
                assert!(resp.send_dynamic_shared_with_date_hint(
                    200,
                    extra.iter().copied(),
                    Some(epoch2),
                    AdmissionHint::StableRepresentation,
                    None,
                    &mut p,
                ));
            });
            let _ = decode_last_headers(&mut conn_a, &mut dec_a);
        }
        let wire_post_evict = get_request_frame(sid, "/s");
        let mut hit_after_evict = true;
        conn_a.recv_with_fast_path(&wire_post_evict, Instant::now(), |_req, resp| {
            hit_after_evict = cache
                .lookup(101, true, false, epoch2, |anchor| {
                    resp.is_plan_valid(anchor)
                })
                .is_some();
        });
        assert!(
            !hit_after_evict,
            "hoisted table_epoch anchor must reject stale plans after dynamic table eviction"
        );
    }
}
