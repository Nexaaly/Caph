//! One HTTP/1.x client connection: its stream, reusable buffers, head reading
//! with the idle and header timeouts (the slowloris defense), and the
//! [`Downstream`] implementation handlers use to answer it.

use std::{
    io,
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    time::{Duration, Instant},
};

use caph_config::ServerTimeouts;
use caph_http::{
    buf::{RecvBuf, Scratch},
    h1::{Decoder, Framing, HeadError, Limits, RequestHead, Step, Version, write},
    io::{ReadReady, copy_bidirectional_until_idle, read_ready, write_all},
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    downstream::{
        BodyFailure, BodyLength, BodySink, BodySource, ConnInfo, Downstream, Fields, H1Framing,
        Next, Protocol, ResponseStart, h1_fill, h1_try_next,
    },
    headers::Lines,
    slow::{
        RateWatch, flush_watched_with_sleep, is_slow_write_error,
        write_all_vectored_watched_with_sleep, write_all_watched_with_sleep,
    },
    workers::ActiveConnGuard,
};

/// Outcome of one non-blocking plain TCP synchronous write attempt.
pub enum SyncWriteAttempt {
    Complete,
    Partial(usize),
    WouldBlock,
    Err(io::Error),
}

/// Attempts one non-blocking write of `wire` onto a plain Tokio `TcpStream`,
/// retrying only `EINTR` and mapping `Ok(0)` to `WriteZero`. Uses direct
/// `send(MSG_DONTWAIT | MSG_NOSIGNAL)` so freshly accepted/resumed sockets
/// succeed synchronously without hitting Tokio's uninitialized `WRITABLE` flag.
#[inline]
pub(crate) fn try_write_tcp_once(tcp: &tokio::net::TcpStream, wire: &[u8]) -> SyncWriteAttempt {
    let fd = tcp.as_raw_fd();
    loop {
        match caph_sys::send_nonblocking(fd, wire) {
            Ok(n) if n == wire.len() => return SyncWriteAttempt::Complete,
            Ok(0) => return SyncWriteAttempt::Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => return SyncWriteAttempt::Partial(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return SyncWriteAttempt::WouldBlock;
            }
            Err(e) => return SyncWriteAttempt::Err(e),
        }
    }
}

/// Anything a connection can run over: plain TCP or TLS.
pub trait Stream: AsyncRead + AsyncWrite + ReadReady + Unpin + Send {
    /// Whether `poll_flush` can buffer bytes that need flushing on the wire.
    /// `TcpStream::poll_flush` is a no-op in Tokio, so plain TCP skips the
    /// watched flush wrapper completely.
    const NEEDS_FLUSH: bool = true;

    /// True when the stream has no buffered outbound bytes waiting to drain
    /// via `poll_flush`, allowing ready TLS writes that already drained their
    /// ciphertext to skip redundant watched flush calls while still flushing
    /// whenever socket backpressure leaves buffered ciphertext behind.
    #[inline]
    fn is_flushed(&self) -> bool {
        !Self::NEEDS_FLUSH
    }

    /// The plain TCP socket underneath, when bytes written to the stream go
    /// to it unchanged (so they may be spliced there); `None` for TLS.
    fn as_tcp(&self) -> Option<&tokio::net::TcpStream> {
        None
    }

    /// Underlying TCP file descriptor (for both plain TCP and TLS-over-TCP)
    /// so confirmed slow-attack aborts can apply `SO_LINGER(1, 0)` RST.
    fn raw_fd(&self) -> Option<RawFd> {
        None
    }

    /// Optional single-shot non-blocking synchronous write fast path for fresh
    /// complete plain responses (`None` for buffered/TLS streams).
    #[inline]
    fn try_write_fast(&self, _wire: &[u8]) -> Option<SyncWriteAttempt> {
        None
    }

    /// True when the underlying transport (currently a Linux kTLS socket on a
    /// kernel or cipher without in place TX rekey support) is approaching its
    /// AEAD confidentiality record limit and should drain gracefully (`GOAWAY`
    /// on HTTP/2, `Connection: close` on HTTP/1.1) before hitting the hard
    /// limit.
    #[inline]
    fn near_rekey_limit(&self) -> bool {
        false
    }
}

impl Stream for tokio::net::TcpStream {
    const NEEDS_FLUSH: bool = false;

    fn as_tcp(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }

    fn raw_fd(&self) -> Option<RawFd> {
        Some(self.as_raw_fd())
    }

    #[inline]
    fn try_write_fast(&self, wire: &[u8]) -> Option<SyncWriteAttempt> {
        Some(try_write_tcp_once(self, wire))
    }
}

impl Stream for caph_tls::TlsStream<tokio::net::TcpStream, rustls::ServerConnection> {
    #[inline]
    fn is_flushed(&self) -> bool {
        !self.wants_write()
    }

    fn raw_fd(&self) -> Option<RawFd> {
        Some(self.get_ref().as_raw_fd())
    }
}

impl Stream for caph_tls::ServerTcpTls {
    #[inline]
    fn is_flushed(&self) -> bool {
        !self.wants_write()
    }

    fn raw_fd(&self) -> Option<RawFd> {
        Some(self.get_ref().as_raw_fd())
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        caph_tls::ServerTcpTls::near_rekey_limit(self)
    }
}

/// Request bodies we answer without reading are drained up to this size so
/// the connection can be reused; larger ones close the connection instead.
const DRAIN_LIMIT: u64 = 64 * 1024;
/// Cumulative time limit for draining an unread request body (RFC 9112 section 9.6).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Initial and retained capacity for `Client::out`. Small bodies whose
/// total serialized head plus body fits within this already-allocated buffer
/// coalesce into `out` with zero reallocations; larger bodies (including 2 KiB
/// to 64 KiB static files) go out directly via vectored writes without growing
/// `out` or triggering `trim_out` shrink churn on the next keep-alive request.
const OUT_INIT_CAP: usize = 1024;
/// Upper bound retained in `Client::out` across idle boundaries when a large
/// response head temporarily grows it.
const OUT_MAX_CAP: usize = 4096;
/// Maximum request head size whose `RequestHead` backing buffer is retained
/// across keep-alive requests. Larger heads (e.g. 6 to 64 KiB adversarial
/// headers) shrink `self.head` back down to `4096` bytes via
/// [`RequestHead::shrink_to`] before the next request so tens of thousands of
/// keep-alive tasks neither pin 16 to 64 KiB buffers nor reallocate from zero.
const HEAD_MAX_RETAIN_BYTES: usize = 4096;
/// Header slot cap matching [`RequestHead::shrink_to`] for non-zero caps.
const HEAD_MAX_RETAIN_HEADERS: usize = 64;
/// Connection token slot cap matching [`RequestHead::shrink_to`] for non-zero caps.
const HEAD_MAX_RETAIN_TOKENS: usize = 16;
/// Maximum active non-parked connections on the current worker under which an
/// active plain burst retains an ordinary `POOLED` (16 KiB) `RecvBuf` across
/// back-to-back keep-alive requests (at most `256 * 16 KiB = 4 MiB`/worker).
/// Above this threshold, buffers release immediately on empty so active floods
/// never bloat RSS.
const BURST_BUF_RETAIN_MAX_ACTIVE: usize = 256;
/// Cap on decoded payload bytes for synchronous buffered chunked request bodies
/// (`try_borrow_buffered_body`). Larger buffered chunked payloads fall back
/// cleanly to the async `read_module_body` path with `buf` and `Decoder` untouched.
const SYNC_BUFFERED_CHUNKED_LIMIT: usize = 4 * 1024;

/// Result of synchronously decoding a complete already-buffered request body
/// through `caph_http::h1::Decoder`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BufferedBody {
    /// Complete zero-length body (`Framing::None`, `Framing::Length(0)`, or
    /// chunked `0\r\n[trailers]\r\n` with zero payload bytes). Call
    /// [`Client::finish_buffered_body`] with `consumed`.
    Empty { consumed: usize },
    /// Complete payload contiguous at `&client.buf.as_slice()[start..start + len]`
    /// (complete `Framing::Length` or single-chunk `Framing::Chunked`). Call
    /// [`Client::finish_buffered_body`] with `consumed` ONLY after reading the
    /// borrowed slice.
    Borrowed {
        start: usize,
        len: usize,
        consumed: usize,
    },
    /// Complete multi-chunk small body (`<= 4 KiB`) decoded into `out`. Call
    /// [`Client::finish_buffered_body`] with `consumed`.
    Collected { consumed: usize },
    /// Body requires async I/O (incomplete in `client.buf`, `Expect: 100-continue`,
    /// chunked body exceeding `4 KiB`, or `UntilClose`). Both `client.buf` and
    /// `client.body` remain untouched.
    NeedMore,
}

/// Synchronous buffered request-body error matching `read_module_body`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BufferedBodyError {
    /// Body exceeds `max_bytes` (`413 Payload Too Large`).
    TooLarge,
    /// Malformed chunked framing, chunk extension, or trailer (`400 Bad Request`).
    Malformed,
}

/// Adds `timeout` to `now` without panicking on extreme durations.
pub(crate) fn deadline_after(now: Instant, timeout: Duration) -> Instant {
    const MAX_SPAN: Duration = Duration::from_secs(365 * 24 * 60 * 60);
    now.checked_add(timeout)
        .or_else(|| now.checked_add(MAX_SPAN))
        .unwrap_or(now)
}

pub struct Client<S> {
    pub stream: S,
    pub buf: RecvBuf,
    pub head: RequestHead,
    /// Scratch space for serializing heads written to this client.
    pub out: Vec<u8>,
    pub info: ConnInfo,
    /// The current request's body decoder.
    body: Decoder,
    body_chunk: Option<Scratch>,
    body_eof: bool,
    continue_sent: bool,
    /// Framing of the response being written.
    framing_out: H1Framing,
    /// `out` holds a response head not yet written.
    head_pending: bool,
    /// Sustained client write rate watch (Slow Read defense; zero overhead
    /// on fast `Poll::Ready` writes).
    write_watch: RateWatch,
    /// Precomputed [`RateWatch`] template cached per config generation so
    /// keep-alive responses reset `write_watch` by copying fields without
    /// repeating `rate_grace` / `u128` credit arithmetic.
    write_watch_template: RateWatch,
    /// Config generation matching `write_watch_template` (`0` = uninitialized).
    write_watch_gen: u64,
    /// Cap passed to `RateWatch::next_wait` on write backpressure.
    write_idle: Duration,
    /// Lazily allocated timer reused across write backpressure stalls and idle
    /// head waits on this connection so keep alive loops do not reallocate a
    /// `Sleep` box on every suspend.
    stall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Set ONLY on confirmed slow-attack aborts so connection teardown applies
    /// `SO_LINGER(1, 0)` RST and skips graceful `SHUTDOWN_TIMEOUT`.
    aborted_slow: bool,
    /// Set once a response finishes with `!keep_alive` or a write fails
    /// mid-response so subsequent reads or writes fail closed and never
    /// desynchronize keep-alive framing.
    closed: bool,
    /// True when the last parsed head exceeded `HEAD_MAX_RETAIN_BYTES`, so
    /// the next idle boundary releases its oversized `RequestHead` buffer.
    oversized_head: bool,
    /// Per-worker active load guard held only during active request processing
    /// (or active plain burst windows) and released before idle TLS waits,
    /// connection shutdown, and long-lived WebSocket tunnels.
    active_conn: Option<ActiveConnGuard>,
    /// True when the most recent `send_static_head_and_body` or
    /// `send_contiguous_response` call crossed at least one `Poll::Pending`
    /// async yield while writing.
    last_write_yielded: bool,
    /// Enables bounded active-burst `RecvBuf` retention on plain connections
    /// (never enabled on idle TLS connections; always released on parking,
    /// oversized growth, or worker retention pressure).
    retain_burst_buf: bool,
}

pub enum HeadRead {
    Ready,
    /// The client closed or went idle between requests: close quietly.
    Closed,
    /// The client stopped mid-head: answer 408 and close.
    Timeout,
    /// No bytes arrived during the short active grace period. Only a plain
    /// connection uses this to shed its request future between bursts.
    Park,
    Invalid(HeadError),
}

// The quiet window only decides when an empty plain connection sheds its
// task; it is no deadline for the client. Bytes ready when the task runs are
// read however late the poll (parking them would only wake the socket again,
// closing would drop a request in flight). Only a wait still pending at the
// boundary gives up. The timer is armed on the first real wait: a busy
// client's next request is often here already, and then no timer is touched.
async fn quiet_before<F: std::future::Future>(
    at: Instant,
    mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
    armed: &mut bool,
    future: F,
) -> Result<F::Output, ()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let mut future = std::pin::pin!(future);
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        if Instant::now() >= at {
            return Poll::Ready(Err(()));
        }
        if !*armed {
            timer.as_mut().reset(at.into());
            *armed = true;
        }
        timer.as_mut().poll(cx).map(|()| Err(()))
    })
    .await
}

/// Tracks the deadline currently armed in a persistent `tokio::time::Sleep`
/// so advancing `logical_quiet_at` during an active request burst never resets
/// Tokio's timer wheel until the earlier registration actually fires (or the
/// logical deadline moves earlier).
#[derive(Clone, Copy, Debug, Default)]
pub struct QuietState {
    registered_at: Option<Instant>,
}

impl QuietState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            registered_at: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn registered_at(&self) -> Option<Instant> {
        self.registered_at
    }
}

/// Awaits `future` up to `logical_at`, maintaining the lazy timer invariant:
/// whenever `state.registered_at == Some(r)` on `Poll::Pending`, `r <= logical_at`.
///
/// Never calls `timer.reset(...)` when `logical_at >= r` and `now < r`; only
/// rearms when the earlier timer fires while `now < logical_at`, when no timer
/// is armed, or when `logical_at` moves earlier than `r`. Reuses `first_poll_now`
/// on the initial poll to avoid a redundant `Instant::now()` right after response
/// completion.
async fn quiet_before_lazy<F: std::future::Future>(
    logical_at: Instant,
    mut first_poll_now: Option<Instant>,
    mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
    state: &mut QuietState,
    future: F,
) -> Result<F::Output, ()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let mut future = std::pin::pin!(future);
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        let now = first_poll_now.take().unwrap_or_else(Instant::now);
        if now >= logical_at {
            if state.registered_at.is_some_and(|reg| now >= reg) {
                state.registered_at = None;
            }
            return Poll::Ready(Err(()));
        }
        let need_reset = match state.registered_at {
            None => true,
            Some(reg) => logical_at < reg || now >= reg,
        };
        if need_reset {
            timer.as_mut().reset(logical_at.into());
            state.registered_at = Some(logical_at);
        }
        if timer.as_mut().poll(cx).is_ready() {
            state.registered_at = None;
            let fresh = Instant::now();
            if fresh >= logical_at {
                return Poll::Ready(Err(()));
            }
            timer.as_mut().reset(logical_at.into());
            state.registered_at = Some(logical_at);
            if timer.as_mut().poll(cx).is_ready() {
                state.registered_at = None;
                return Poll::Ready(Err(()));
            }
        }
        Poll::Pending
    })
    .await
}

/// Like [`quiet_before_lazy`], but lazily boxes `tokio::time::Sleep` only on
/// the first `Poll::Pending` wait so compact plain connection futures hold one
/// 8-byte `Option<Pin<Box<Sleep>>>` instead of an inline timer struct.
pub(crate) async fn quiet_before_lazy_opt<F: std::future::Future>(
    logical_at: Instant,
    mut first_poll_now: Option<Instant>,
    timer: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    state: &mut QuietState,
    future: F,
) -> Result<F::Output, ()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let mut future = std::pin::pin!(future);
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        let now = first_poll_now.take().unwrap_or_else(Instant::now);
        if now >= logical_at {
            if state.registered_at.is_some_and(|reg| now >= reg) {
                state.registered_at = None;
            }
            return Poll::Ready(Err(()));
        }
        let need_reset = match state.registered_at {
            None => true,
            Some(reg) => logical_at < reg || now >= reg,
        };
        let sleep = match timer.as_mut() {
            Some(existing) => {
                if need_reset {
                    existing.as_mut().reset(logical_at.into());
                    state.registered_at = Some(logical_at);
                }
                existing
            }
            None => {
                state.registered_at = Some(logical_at);
                timer.insert(Box::pin(tokio::time::sleep_until(logical_at.into())))
            }
        };
        if sleep.as_mut().poll(cx).is_ready() {
            state.registered_at = None;
            let fresh = Instant::now();
            if fresh >= logical_at {
                return Poll::Ready(Err(()));
            }
            sleep.as_mut().reset(logical_at.into());
            state.registered_at = Some(logical_at);
            if sleep.as_mut().poll(cx).is_ready() {
                state.registered_at = None;
                return Poll::Ready(Err(()));
            }
        }
        Poll::Pending
    })
    .await
}

/// Polls once: the output if it is ready now, without waiting.
async fn poll_once<F: std::future::Future>(future: F) -> Option<F::Output> {
    use std::{future::poll_fn, task::Poll};
    let mut future = std::pin::pin!(future);
    poll_fn(|cx| {
        Poll::Ready(match future.as_mut().poll(cx) {
            Poll::Ready(value) => Some(value),
            Poll::Pending => None,
        })
    })
    .await
}

/// Awaits `future`, arming a `tokio::time::Sleep` only if the first poll
/// returns `Poll::Pending` (recording `*yielded = true`). Fast `Poll::Ready`
/// writes incur zero clock reads and zero timer allocations while stalled
/// writes stay bounded by `limit`.
async fn lazy_timeout<F: std::future::Future>(
    limit: Duration,
    yielded: &mut bool,
    future: F,
) -> io::Result<F::Output> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    const MAX_SPAN: Duration = Duration::from_secs(365 * 24 * 60 * 60);
    let mut future = std::pin::pin!(future);
    let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        *yielded = true;
        if limit.is_zero() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")));
        }
        let timer = sleep.get_or_insert_with(|| {
            let now = tokio::time::Instant::now();
            let deadline = now.checked_add(limit).unwrap_or_else(|| now + MAX_SPAN);
            Box::pin(tokio::time::sleep_until(deadline))
        });
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")));
        }
        Poll::Pending
    })
    .await
}

/// Awaits `future` bounded by `limit`, reusing `sleep` on `Poll::Pending` and
/// reporting the remaining timeout budget on `Poll::Ready`.
///
/// Fast `Poll::Ready` completions incur zero clock reads, zero timer
/// allocations, and zero timer wheel registrations. Keeps stack state to one
/// `bool` so `serve_plain` futures stay compact and warmed keep alive
/// connections avoid allocating a `Sleep` box on every idle gap.
async fn lazy_timeout_remaining_with_sleep<F: std::future::Future>(
    limit: Duration,
    sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    future: F,
) -> Result<(F::Output, Duration), ()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    const MAX_SPAN: Duration = Duration::from_secs(365 * 24 * 60 * 60);
    let mut future = std::pin::pin!(future);
    let mut armed = false;
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            let left = if armed {
                sleep.as_ref().map_or(Duration::ZERO, |t| {
                    t.deadline()
                        .saturating_duration_since(tokio::time::Instant::now())
                })
            } else {
                limit
            };
            return Poll::Ready(Ok((value, left)));
        }
        if limit.is_zero() {
            return Poll::Ready(Err(()));
        }
        if !armed {
            let now = tokio::time::Instant::now();
            let deadline = now.checked_add(limit).unwrap_or_else(|| now + MAX_SPAN);
            match sleep.as_mut() {
                Some(timer) => timer.as_mut().reset(deadline),
                None => *sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
            armed = true;
        }
        if sleep
            .as_mut()
            .expect("timer armed")
            .as_mut()
            .poll(cx)
            .is_ready()
        {
            return Poll::Ready(Err(()));
        }
        Poll::Pending
    })
    .await
}

/// How a plain connection waits for its next request before it parks.
pub enum Quiet<'t> {
    /// Up to an absolute boundary, with the connection's own timer: moving a
    /// pending timer later does not wake the runtime's driver, while a new
    /// timer that is the worker's earliest does (an eventfd write and an extra
    /// epoll_wait per request on a lightly loaded worker).
    Until(Instant, std::pin::Pin<&'t mut tokio::time::Sleep>),
    /// Active plain burst wait with lazy timer extension (never resets the
    /// timer wheel while `until` advances past `state.registered_at`) and
    /// direct `read_from` without a redundant `read_ready` poll when burst
    /// receive-buffer retention is permitted.
    Burst {
        until: Instant,
        now: Instant,
        timer: std::pin::Pin<&'t mut tokio::time::Sleep>,
        state: &'t mut QuietState,
    },
    /// Not at all: bytes already here are served, otherwise it parks at once.
    /// No timer, since even a past deadline registers one and wakes the driver.
    Now,
}

impl<S: Stream> Client<S> {
    pub fn new(stream: S, info: ConnInfo) -> Client<S> {
        Client {
            stream,
            buf: RecvBuf::default(),
            head: RequestHead::new(),
            out: Vec::with_capacity(OUT_INIT_CAP),
            info,
            body: Decoder::new(Framing::None),
            body_chunk: None,
            body_eof: false,
            continue_sent: false,
            framing_out: H1Framing::None,
            head_pending: false,
            write_watch: RateWatch::disabled(),
            write_watch_template: RateWatch::disabled(),
            write_watch_gen: 0,
            write_idle: Duration::from_secs(60),
            stall_sleep: None,
            aborted_slow: false,
            closed: false,
            oversized_head: false,
            active_conn: None,
            last_write_yielded: false,
            retain_burst_buf: false,
        }
    }

    /// Enables or disables bounded active-burst `RecvBuf` retention across
    /// back-to-back plain keep-alive requests.
    #[inline]
    pub(crate) fn set_retain_burst_buf(&mut self, retain: bool) {
        self.retain_burst_buf = retain;
    }

    /// True when the last [`Self::send_static_head_and_body`] or
    /// [`Self::send_contiguous_response`] crossed at least one `Poll::Pending`
    /// async yield while writing.
    #[inline]
    pub(crate) fn last_write_yielded(&self) -> bool {
        self.last_write_yielded
    }

    /// Marks this connection as actively carrying HTTP/1.1 load on the current
    /// worker thread. Idempotent while already active.
    #[inline]
    pub(crate) fn enter_active(&mut self) {
        if self.active_conn.is_none() {
            self.active_conn = Some(ActiveConnGuard::enter());
        }
    }

    /// Releases per-worker active load accounting before idle waits, stream
    /// shutdown, or WebSocket tunneling. Idempotent when already inactive.
    #[inline]
    pub(crate) fn leave_active(&mut self) {
        self.active_conn = None;
    }

    /// Arms a fresh per-response sustained write rate watch from `timeouts`,
    /// reusing the cached per-generation [`RateWatch`] template so keep-alive
    /// responses avoid recomputing `rate_grace` and `u128` credit arithmetic.
    #[inline]
    pub(crate) fn configure_write_watch_for_generation(
        &mut self,
        generation: u64,
        timeouts: &ServerTimeouts,
    ) {
        if self.write_watch_gen != generation {
            self.refresh_write_watch_template(generation, timeouts);
        }
        self.write_watch = self.write_watch_template;
    }

    /// Arms a fresh per-response sustained write rate watch from `timeouts`.
    #[cfg(test)]
    pub(crate) fn configure_write_watch(&mut self, timeouts: &ServerTimeouts) {
        self.refresh_write_watch_template(0, timeouts);
        self.write_watch = self.write_watch_template;
    }

    #[cold]
    #[inline(never)]
    fn refresh_write_watch_template(&mut self, generation: u64, timeouts: &ServerTimeouts) {
        self.write_watch_template =
            RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
        self.write_idle = timeouts.body_idle;
        self.write_watch_gen = generation;
    }

    /// Whether an ordinary `POOLED` (16 KiB) `RecvBuf` may be retained across
    /// an active plain burst without pinning buffers on idle connections,
    /// oversized growth, or overloaded workers.
    #[inline]
    fn should_retain_burst_buf(&self) -> bool {
        if !self.retain_burst_buf || self.buf.capacity() > caph_http::buf::POOLED {
            return false;
        }
        #[cfg(feature = "idle-profile")]
        if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
            return false;
        }
        crate::workers::active_conns() <= BURST_BUF_RETAIN_MAX_ACTIVE
    }

    pub(crate) fn was_aborted_slow(&self) -> bool {
        self.aborted_slow
    }

    pub(crate) fn mark_aborted_slow(&mut self) {
        self.aborted_slow = true;
    }

    /// True once a response finished with `!keep_alive` or a write failed
    /// mid-response, so the connection must not be reused for another request.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    fn check_slow(&mut self, res: io::Result<()>) -> io::Result<()> {
        if let Err(ref e) = res {
            self.mark_write_error(e);
        }
        res
    }

    #[cold]
    #[inline(never)]
    fn mark_write_error(&mut self, e: &io::Error) {
        self.closed = true;
        if is_slow_write_error(e) {
            self.aborted_slow = true;
        }
    }

    /// Maximum length `self.out` may reach while coalescing body bytes with a
    /// pending head without reallocating `self.out` or crossing `OUT_INIT_CAP`.
    #[inline]
    fn coalesce_cap(&self) -> usize {
        self.out.capacity().min(OUT_INIT_CAP)
    }

    fn trim_out(&mut self) {
        self.out.clear();
        if self.out.capacity() > OUT_MAX_CAP {
            self.out.shrink_to(OUT_INIT_CAP);
        }
    }

    #[inline]
    fn trim_head(&mut self) {
        if self.oversized_head {
            self.shrink_oversized_head();
        }
    }

    #[cold]
    #[inline(never)]
    fn shrink_oversized_head(&mut self) {
        self.head.shrink_to(HEAD_MAX_RETAIN_BYTES);
        self.oversized_head = false;
    }

    /// Finalizes a freshly parsed request head, releasing `self.buf`
    /// immediately when empty and either oversized (`> POOLED`) or not
    /// retaining across an active plain burst so slow writes, TLS idle waits,
    /// and overloaded workers never pin receive buffers.
    #[inline]
    fn finish_parsed_head(&mut self, consumed: usize) {
        self.buf.consume(consumed);
        let framing = self.head.framing();
        if self.buf.is_empty()
            && (self.buf.capacity() > caph_http::buf::POOLED
                || (matches!(framing, Framing::None | Framing::Length(0))
                    && !self.should_retain_burst_buf()))
        {
            self.buf.release();
        }
        let (buf_cap, hdr_cap, tok_cap) = self.head.capacities();
        self.oversized_head = consumed > HEAD_MAX_RETAIN_BYTES
            || buf_cap > HEAD_MAX_RETAIN_BYTES
            || hdr_cap > HEAD_MAX_RETAIN_HEADERS
            || tok_cap > HEAD_MAX_RETAIN_TOKENS;
        self.body.reset(framing);
        self.body_chunk = None;
        self.body_eof = false;
        self.continue_sent = false;
        self.head_pending = false;
    }

    /// Synchronously decodes a complete already-buffered `Content-Length` or
    /// small `Transfer-Encoding: chunked` request body directly through
    /// `caph_http::h1::Decoder`, avoiding `Box::pin(read_module_body)`,
    /// `Scratch` bounce copies, and `RateWatch` setup on single-packet `POST`s.
    ///
    /// - Complete `Framing::Length(n)` or single-chunk `Framing::Chunked`
    ///   borrows directly from `self.buf` with zero copy (`BufferedBody::Borrowed`).
    /// - Complete multi-chunk small bodies (`<= 4 KiB`) decode into `out`
    ///   (`BufferedBody::Collected`).
    /// - Incomplete bodies, chunked bodies `> 4 KiB`, or `Expect: 100-continue`
    ///   return `BufferedBody::NeedMore` leaving `self.buf` and `self.body`
    ///   completely untouched for the async `read_module_body` path.
    /// - Malformed framing or `max_bytes` overflow returns the exact error
    ///   matching `read_module_body`.
    #[inline]
    pub(crate) fn try_borrow_buffered_body(
        &mut self,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> Result<BufferedBody, BufferedBodyError> {
        match self.head.framing() {
            Framing::None | Framing::Length(0) => {
                if self.head.expect_continue() {
                    return Ok(BufferedBody::NeedMore);
                }
                debug_assert!(self.body.is_done());
                Ok(BufferedBody::Empty { consumed: 0 })
            }
            Framing::Length(n) => {
                if n > max_bytes as u64 {
                    return Err(BufferedBodyError::TooLarge);
                }
                if self.head.expect_continue()
                    || self.body_eof
                    || self.body_chunk.is_some()
                    || self.body.is_done()
                {
                    return Ok(BufferedBody::NeedMore);
                }
                let n_usize = n as usize;
                if self.buf.len() < n_usize {
                    return Ok(BufferedBody::NeedMore);
                }
                let (consumed, step) = self
                    .body
                    .decode(self.buf.as_slice())
                    .expect("Framing::Length decoder cannot fail");
                match step {
                    Step::Data(slice) => {
                        debug_assert_eq!(consumed, n_usize);
                        debug_assert_eq!(slice.len(), n_usize);
                        debug_assert!(self.body.is_done());
                        Ok(BufferedBody::Borrowed {
                            start: 0,
                            len: n_usize,
                            consumed,
                        })
                    }
                    Step::End | Step::NeedMore => {
                        unreachable!(
                            "fresh Framing::Length(n > 0) with buf.len() >= n yields Data(n)"
                        )
                    }
                }
            }
            Framing::Chunked => self.try_borrow_buffered_chunked_body(max_bytes, out),
            Framing::UntilClose => Ok(BufferedBody::NeedMore),
        }
    }

    fn try_borrow_buffered_chunked_body(
        &mut self,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> Result<BufferedBody, BufferedBodyError> {
        if self.head.expect_continue()
            || self.body_eof
            || self.body_chunk.is_some()
            || self.body.is_done()
            || self.buf.is_empty()
        {
            return Ok(BufferedBody::NeedMore);
        }
        let input = self.buf.as_slice();
        let base_ptr = input.as_ptr() as usize;
        let mut probe = Decoder::new(Framing::Chunked);
        let mut pos = 0usize;
        let mut total = 0usize;
        let mut first_chunk: Option<(usize, usize)> = None;
        let mut collected = false;
        loop {
            match probe.decode(&input[pos..]) {
                Ok((consumed, Step::Data(slice))) => {
                    debug_assert!(consumed > 0);
                    let len = slice.len();
                    let Some(new_total) = total.checked_add(len) else {
                        if collected {
                            out.clear();
                        }
                        return Err(BufferedBodyError::TooLarge);
                    };
                    if new_total > max_bytes {
                        if collected {
                            out.clear();
                        }
                        return Err(BufferedBodyError::TooLarge);
                    }
                    if new_total > SYNC_BUFFERED_CHUNKED_LIMIT {
                        if collected {
                            out.clear();
                        }
                        return Ok(BufferedBody::NeedMore);
                    }
                    let start = slice.as_ptr() as usize - base_ptr;
                    total = new_total;
                    pos += consumed;
                    if !collected {
                        if let Some((first_start, first_len)) = first_chunk {
                            out.clear();
                            out.extend_from_slice(&input[first_start..first_start + first_len]);
                            out.extend_from_slice(slice);
                            collected = true;
                        } else {
                            first_chunk = Some((start, len));
                        }
                    } else {
                        out.extend_from_slice(slice);
                    }
                }
                Ok((consumed, Step::End)) => {
                    pos += consumed;
                    debug_assert!(probe.is_done());
                    self.body = probe;
                    return Ok(if collected {
                        BufferedBody::Collected { consumed: pos }
                    } else if let Some((start, len)) = first_chunk {
                        BufferedBody::Borrowed {
                            start,
                            len,
                            consumed: pos,
                        }
                    } else {
                        BufferedBody::Empty { consumed: pos }
                    });
                }
                Ok((_, Step::NeedMore)) => {
                    if collected {
                        out.clear();
                    }
                    return Ok(BufferedBody::NeedMore);
                }
                Err(_) => {
                    if collected {
                        out.clear();
                    }
                    return Err(BufferedBodyError::Malformed);
                }
            }
        }
    }

    /// Consumes `consumed` wire bytes from `self.buf` after a synchronous
    /// [`BufferedBody`] has been handled, releasing `self.buf` when empty and
    /// not retained for an active plain burst.
    #[inline]
    pub(crate) fn finish_buffered_body(&mut self, consumed: usize) {
        if consumed > 0 {
            self.buf.consume(consumed);
        }
        if self.buf.is_empty() && !self.should_retain_burst_buf() {
            self.buf.release();
        }
    }

    /// Writes a complete preformatted contiguous HTTP/1.x response (head plus
    /// optional coalesced small body) via a single scalar watched write
    /// (`write_all_watched_with_sleep`) rather than `writev`.
    ///
    /// Preserves every invariant of [`Self::send_static_head_and_body`]:
    /// rejects closed connections with `BrokenPipe`, resets response framing
    /// and `last_write_yielded`, enforces `RateWatch` and `idle` timeout (plus
    /// `poll_flush` when `S::NEEDS_FLUSH`), marks `closed` / `aborted_slow` on
    /// write errors, and closes when `!keep_alive`.
    pub async fn send_contiguous_response(
        &mut self,
        wire: &[u8],
        keep_alive: bool,
        idle: Duration,
    ) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        self.head_pending = false;
        self.framing_out = H1Framing::None;
        self.out.clear();
        self.last_write_yielded = false;

        if !wire.is_empty() {
            // Fresh complete plain TCP response fast path: attempt one
            // non-blocking `try_write(wire)` before constructing any async
            // `write_slice_chunk` / `lazy_timeout` / `RateWatch` state.
            let remaining = if !S::NEEDS_FLUSH
                && let Some(attempt) = self.stream.try_write_fast(wire)
            {
                match attempt {
                    SyncWriteAttempt::Complete => {
                        if !keep_alive {
                            self.closed = true;
                        }
                        return Ok(());
                    }
                    SyncWriteAttempt::Partial(n) => {
                        self.write_watch.credit_bytes(n);
                        &wire[n..]
                    }
                    SyncWriteAttempt::WouldBlock => wire,
                    SyncWriteAttempt::Err(e) => {
                        self.mark_write_error(&e);
                        return Err(e);
                    }
                }
            } else {
                wire
            };

            if let Err(e) = self.write_slice_chunk(remaining, idle).await {
                self.mark_write_error(&e);
                return Err(e);
            }
        }

        if !keep_alive {
            self.closed = true;
        }
        Ok(())
    }

    /// Completes an already-started contiguous HTTP/1.x response whose prefix
    /// (`already_sent` bytes) was written synchronously before async handoff.
    ///
    /// Credits `already_sent` bytes to `self.write_watch`, writes ONLY `suffix`
    /// under `lazy_timeout` + `RateWatch`, and preserves every close/abort
    /// invariant of [`Self::send_contiguous_response`].
    pub(crate) async fn send_pending_suffix(
        &mut self,
        suffix: &[u8],
        already_sent: usize,
        keep_alive: bool,
        idle: Duration,
    ) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        self.head_pending = false;
        self.framing_out = H1Framing::None;
        self.out.clear();
        self.last_write_yielded = false;

        if already_sent > 0 {
            self.write_watch.credit_bytes(already_sent);
        }

        if !suffix.is_empty()
            && let Err(e) = self.write_slice_chunk(suffix, idle).await
        {
            self.mark_write_error(&e);
            return Err(e);
        }

        if !keep_alive {
            self.closed = true;
        }
        Ok(())
    }

    /// Writes a preformatted HTTP/1.x static response head and optional body
    /// directly via vectored I/O without touching `self.out` capacity or heap
    /// allocating.
    ///
    /// `head_slices` must form a complete HTTP/1.x response head ending in
    /// `\r\n\r\n` (including `Connection: close\r\n` when `!keep_alive`).
    ///
    /// - Up to 8 non-empty `head_slices` plus the first body chunk (up to
    ///   `chunk_size` bytes when `!head_only && !body.is_empty()`) are sent in
    ///   one vectored write loop under `idle` (plus `poll_flush` when
    ///   `S::NEEDS_FLUSH`).
    /// - Remaining `chunk_size` body slices each receive their own fresh
    ///   `idle` timeout (plus flush when needed), preserving per-chunk slow
    ///   client protection for large cached files.
    /// - Updates `RateWatch` when enabled, clears response framing state,
    ///   marks the connection closed on `!keep_alive` or any write error, and
    ///   returns total response body bytes sent (`0` for `HEAD`,
    ///   `body.len() as u64` for `GET`).
    pub async fn send_static_head_and_body(
        &mut self,
        head_slices: &[&[u8]],
        body: &[u8],
        head_only: bool,
        keep_alive: bool,
        idle: Duration,
        chunk_size: usize,
    ) -> io::Result<u64> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        self.head_pending = false;
        self.framing_out = H1Framing::None;
        self.out.clear();
        self.last_write_yielded = false;

        let payload = if head_only { &[][..] } else { body };
        let step = if chunk_size == 0 {
            payload.len().max(1)
        } else {
            chunk_size
        };
        let (first_body, rest_body) = if payload.len() > step {
            payload.split_at(step)
        } else {
            (payload, &[][..])
        };

        let mut parts: [&[u8]; 9] = [&[]; 9];
        let mut count = 0usize;
        let mut overflow = false;
        for &slice in head_slices {
            if slice.is_empty() {
                continue;
            }
            if count < 8 {
                parts[count] = slice;
                count += 1;
            } else {
                overflow = true;
                break;
            }
        }
        if !overflow && !first_body.is_empty() {
            parts[count] = first_body;
            count += 1;
        }

        let first_res = if !overflow {
            if count > 0 {
                self.write_vectored_chunk(&parts[..count], idle).await
            } else {
                Ok(())
            }
        } else {
            Box::pin(self.write_overflow_head_and_first(head_slices, first_body, idle)).await
        };
        if let Err(e) = first_res {
            self.mark_write_error(&e);
            return Err(e);
        }

        if !rest_body.is_empty() {
            for chunk in rest_body.chunks(step) {
                if let Err(e) = self.write_slice_chunk(chunk, idle).await {
                    self.mark_write_error(&e);
                    return Err(e);
                }
            }
        }

        if !keep_alive {
            self.closed = true;
        }
        Ok(payload.len() as u64)
    }

    async fn write_vectored_chunk(&mut self, parts: &[&[u8]], idle: Duration) -> io::Result<()> {
        let stream = &mut self.stream;
        let watch = &mut self.write_watch;
        let sleep = &mut self.stall_sleep;
        let yielded = &mut self.last_write_yielded;
        lazy_timeout(idle, yielded, async {
            write_all_vectored_watched_with_sleep(stream, parts, watch, idle, sleep).await?;
            if S::NEEDS_FLUSH && !stream.is_flushed() {
                flush_watched_with_sleep(stream, watch, idle, sleep).await?;
            }
            Ok(())
        })
        .await?
    }

    async fn write_slice_chunk(&mut self, chunk: &[u8], idle: Duration) -> io::Result<()> {
        let stream = &mut self.stream;
        let watch = &mut self.write_watch;
        let sleep = &mut self.stall_sleep;
        let yielded = &mut self.last_write_yielded;
        lazy_timeout(idle, yielded, async {
            write_all_watched_with_sleep(stream, chunk, watch, idle, sleep).await?;
            if S::NEEDS_FLUSH && !stream.is_flushed() {
                flush_watched_with_sleep(stream, watch, idle, sleep).await?;
            }
            Ok(())
        })
        .await?
    }

    #[cold]
    async fn write_overflow_head_and_first(
        &mut self,
        head_slices: &[&[u8]],
        first_body: &[u8],
        idle: Duration,
    ) -> io::Result<()> {
        let stream = &mut self.stream;
        let watch = &mut self.write_watch;
        let sleep = &mut self.stall_sleep;
        let yielded = &mut self.last_write_yielded;
        lazy_timeout(idle, yielded, async {
            write_all_vectored_watched_with_sleep(stream, head_slices, watch, idle, sleep).await?;
            if !first_body.is_empty() {
                write_all_watched_with_sleep(stream, first_body, watch, idle, sleep).await?;
            }
            if S::NEEDS_FLUSH && !stream.is_flushed() {
                flush_watched_with_sleep(stream, watch, idle, sleep).await?;
            }
            Ok(())
        })
        .await?
    }

    /// Plain pipelining can finish an already buffered head without building
    /// a timed read future. Incomplete bytes still enter the normal header
    /// deadline path; parsing errors are never treated as a quiet boundary.
    pub(crate) fn try_buffered_head(&mut self, limits: &Limits) -> Option<HeadRead> {
        if self.closed {
            return Some(HeadRead::Closed);
        }
        self.trim_head();
        match self.head.parse(self.buf.as_slice(), limits) {
            Ok(Some(consumed)) => {
                self.finish_parsed_head(consumed);
                Some(HeadRead::Ready)
            }
            Ok(None) => None,
            Err(e) => Some(HeadRead::Invalid(e)),
        }
    }

    /// Waits up to `idle` for a request to start, then up to `read_header`
    /// for the rest of its head.
    pub async fn read_head(&mut self, timeouts: &ServerTimeouts, limits: &Limits) -> HeadRead {
        self.read_head_inner(timeouts, limits, None).await
    }

    /// Like `read_head`, but the wait for a request to start ends at an idle
    /// deadline set earlier (a parked socket's), instead of restarting the
    /// idle timeout now. The header deadline still starts at the first byte.
    pub async fn read_head_until(
        &mut self,
        timeouts: &ServerTimeouts,
        limits: &Limits,
        idle_until: Instant,
    ) -> HeadRead {
        self.read_head_inner(timeouts, limits, Some(idle_until))
            .await
    }

    /// Plain connections can give back their full request future after a
    /// quiet interval; TLS continues to use the original idle wait.
    pub async fn read_head_park(
        &mut self,
        timeouts: &ServerTimeouts,
        limits: &Limits,
        quiet: Quiet<'_>,
    ) -> HeadRead {
        if self.closed {
            return HeadRead::Closed;
        }
        self.trim_head();
        if !self.buf.is_empty() {
            return match self.head.parse(self.buf.as_slice(), limits) {
                Ok(Some(consumed)) => {
                    self.finish_parsed_head(consumed);
                    HeadRead::Ready
                }
                Ok(None) => Box::pin(self.finish_partial_head(timeouts, limits)).await,
                Err(e) => HeadRead::Invalid(e),
            };
        }
        self.body_chunk = None;
        self.trim_out();
        let read = match quiet {
            Quiet::Burst {
                until,
                now,
                timer,
                state,
            } => {
                if self.should_retain_burst_buf() {
                    let read = self.buf.read_from(&mut self.stream);
                    let res = quiet_before_lazy(until, Some(now), timer, state, read).await;
                    if !matches!(res, Ok(Ok(n)) if n > 0) {
                        self.buf.release();
                    }
                    res
                } else {
                    self.buf.release();
                    Box::pin(self.read_head_burst_released(until, now, timer, state)).await
                }
            }
            Quiet::Until(quiet_until, timer) => {
                self.buf.release();
                Box::pin(self.read_head_until_quiet(quiet_until, timer)).await
            }
            Quiet::Now => {
                self.buf.release();
                match poll_once(read_ready(&mut self.stream)).await {
                    Some(Ok(())) => {
                        let read = self.buf.read_from(&mut self.stream);
                        let res = poll_once(read).await.ok_or(());
                        if !matches!(res, Ok(Ok(n)) if n > 0) {
                            self.buf.release();
                        }
                        res
                    }
                    Some(Err(e)) => Ok(Err(e)),
                    None => Err(()),
                }
            }
        };
        match read {
            Ok(Ok(0)) | Ok(Err(_)) => HeadRead::Closed,
            Ok(Ok(_)) => match self.head.parse(self.buf.as_slice(), limits) {
                Ok(Some(consumed)) => {
                    self.finish_parsed_head(consumed);
                    HeadRead::Ready
                }
                Ok(None) => Box::pin(self.finish_partial_head(timeouts, limits)).await,
                Err(e) => HeadRead::Invalid(e),
            },
            Err(()) => HeadRead::Park,
        }
    }

    #[cold]
    #[inline(never)]
    async fn read_head_burst_released(
        &mut self,
        until: Instant,
        now: Instant,
        mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
        state: &mut QuietState,
    ) -> Result<io::Result<usize>, ()> {
        let ready = read_ready(&mut self.stream);
        match quiet_before_lazy(until, Some(now), timer.as_mut(), state, ready).await {
            Ok(Ok(())) => {
                let read = self.buf.read_from(&mut self.stream);
                let res = quiet_before_lazy(until, None, timer, state, read).await;
                if !matches!(res, Ok(Ok(n)) if n > 0) {
                    self.buf.release();
                }
                res
            }
            Ok(Err(e)) => Ok(Err(e)),
            Err(()) => Err(()),
        }
    }

    #[cold]
    #[inline(never)]
    async fn read_head_until_quiet(
        &mut self,
        quiet_until: Instant,
        mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
    ) -> Result<io::Result<usize>, ()> {
        let mut armed = false;
        let ready = read_ready(&mut self.stream);
        match quiet_before(quiet_until, timer.as_mut(), &mut armed, ready).await {
            Ok(Ok(())) => {
                let read = self.buf.read_from(&mut self.stream);
                let res = quiet_before(quiet_until, timer.as_mut(), &mut armed, read).await;
                if !matches!(res, Ok(Ok(n)) if n > 0) {
                    self.buf.release();
                }
                res
            }
            Ok(Err(e)) => Ok(Err(e)),
            Err(()) => Err(()),
        }
    }

    /// Completes a partial request head already started in `self.buf` under
    /// `timeouts.read_header` (slowloris defense). Outlined cold so the hot
    /// `read_head_park` burst future stays compact and never embeds a
    /// `tokio::time::Timeout` `Sleep`.
    #[cold]
    #[inline(never)]
    async fn finish_partial_head(
        &mut self,
        timeouts: &ServerTimeouts,
        limits: &Limits,
    ) -> HeadRead {
        let deadline = deadline_after(Instant::now(), timeouts.read_header);
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(wait, self.buf.read_from(&mut self.stream)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    self.buf.release();
                    return HeadRead::Closed;
                }
                Ok(Ok(_)) => match self.head.parse(self.buf.as_slice(), limits) {
                    Ok(Some(consumed)) => {
                        self.finish_parsed_head(consumed);
                        return HeadRead::Ready;
                    }
                    Ok(None) => {}
                    Err(e) => return HeadRead::Invalid(e),
                },
                Err(_) => return HeadRead::Timeout,
            }
        }
    }

    #[inline(never)]
    async fn read_head_inner(
        &mut self,
        timeouts: &ServerTimeouts,
        limits: &Limits,
        idle_until: Option<Instant>,
    ) -> HeadRead {
        if self.closed {
            return HeadRead::Closed;
        }
        // Shrink any prior > 4 KiB RequestHead down to 4 KiB before parsing
        // the next request (covering both idle waits and back-to-back
        // pipelined keep-alive requests without reallocating from zero).
        self.trim_head();
        if !self.buf.is_empty() {
            return match self.head.parse(self.buf.as_slice(), limits) {
                Ok(Some(consumed)) => {
                    self.finish_parsed_head(consumed);
                    HeadRead::Ready
                }
                Ok(None) => Box::pin(self.finish_partial_head(timeouts, limits)).await,
                Err(e) => HeadRead::Invalid(e),
            };
        }
        // Idle between requests: hold no buffer while waiting (it goes back to
        // the pool) and take one once bytes arrive. The idle limit covers the
        // wait and the read together, while already-ready sockets skip clock
        // reads and timer setup.
        self.buf.release();
        self.body_chunk = None;
        self.trim_out();
        let wait = match idle_until {
            Some(at) => at.saturating_duration_since(Instant::now()),
            None => timeouts.idle,
        };
        let left = match lazy_timeout_remaining_with_sleep(
            wait,
            &mut self.stall_sleep,
            read_ready(&mut self.stream),
        )
        .await
        {
            Ok((Ok(()), left)) => left,
            Ok((Err(_), _)) | Err(()) => return HeadRead::Closed,
        };
        match lazy_timeout_remaining_with_sleep(
            left,
            &mut self.stall_sleep,
            self.buf.read_from(&mut self.stream),
        )
        .await
        {
            Ok((Ok(0), _)) | Ok((Err(_), _)) | Err(()) => {
                self.buf.release();
                return HeadRead::Closed;
            }
            Ok((Ok(_), _)) => {}
        }
        match self.head.parse(self.buf.as_slice(), limits) {
            Ok(Some(consumed)) => {
                self.finish_parsed_head(consumed);
                HeadRead::Ready
            }
            Ok(None) => Box::pin(self.finish_partial_head(timeouts, limits)).await,
            Err(e) => HeadRead::Invalid(e),
        }
    }

    async fn write_pending_head(&mut self) -> std::io::Result<()> {
        if self.head_pending {
            self.head_pending = false;
            let res = write_all_watched_with_sleep(
                &mut self.stream,
                &self.out,
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            self.check_slow(res)?;
        }
        Ok(())
    }

    async fn discard_body_within(&mut self, limit: Duration) -> bool {
        if self.body.is_done() {
            return true;
        }
        // A client waiting for 100-continue has not sent its body; do not wait for it.
        if self.head.expect_continue() && !self.continue_sent {
            return false;
        }
        // RFC 9112 section 9.6: bound body draining with one cumulative
        // deadline so a trickle sender cannot pin the connection.
        let deadline = deadline_after(Instant::now(), limit);
        let mut seen = 0u64;
        loop {
            match self.try_next() {
                Ok(Next::Data(data)) => {
                    seen += data.len() as u64;
                    if seen > DRAIN_LIMIT {
                        return false;
                    }
                }
                Ok(Next::End) => return true,
                Ok(Next::Wait) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        return false;
                    };
                    if left.is_zero() || self.fill(left).await.is_err() {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
    }
}

impl<S: Stream> BodySource for Client<S> {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        h1_try_next(
            &mut self.buf,
            &mut self.body,
            &mut self.body_chunk,
            self.body_eof,
        )
    }

    async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
        h1_fill(
            &mut self.stream,
            &mut self.buf,
            &mut self.body,
            &mut self.body_eof,
            idle,
        )
        .await
    }

    fn trailers(&self) -> &[u8] {
        self.body.trailers()
    }
}

impl<S: Stream> BodySink for Client<S> {
    async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.head_pending {
            self.head_pending = false;
            let res = match self.framing_out {
                H1Framing::None => {
                    write_all_watched_with_sleep(
                        &mut self.stream,
                        &self.out,
                        &mut self.write_watch,
                        self.write_idle,
                        &mut self.stall_sleep,
                    )
                    .await
                }
                H1Framing::Length | H1Framing::Close => {
                    let spare = self.coalesce_cap().saturating_sub(self.out.len());
                    if bytes.len() <= spare {
                        self.out.extend_from_slice(bytes);
                        write_all_watched_with_sleep(
                            &mut self.stream,
                            &self.out,
                            &mut self.write_watch,
                            self.write_idle,
                            &mut self.stall_sleep,
                        )
                        .await
                    } else {
                        write_all_vectored_watched_with_sleep(
                            &mut self.stream,
                            &[&self.out, bytes],
                            &mut self.write_watch,
                            self.write_idle,
                            &mut self.stall_sleep,
                        )
                        .await
                    }
                }
                H1Framing::Chunked if bytes.is_empty() => {
                    write_all_watched_with_sleep(
                        &mut self.stream,
                        &self.out,
                        &mut self.write_watch,
                        self.write_idle,
                        &mut self.stall_sleep,
                    )
                    .await
                }
                H1Framing::Chunked => {
                    let mut size = [0u8; 18];
                    let line = write::chunk_size_line(bytes.len(), &mut size);
                    let extra = line
                        .len()
                        .saturating_add(bytes.len())
                        .saturating_add(write::CRLF.len());
                    let spare = self.coalesce_cap().saturating_sub(self.out.len());
                    if extra <= spare {
                        self.out.extend_from_slice(line);
                        self.out.extend_from_slice(bytes);
                        self.out.extend_from_slice(write::CRLF);
                        write_all_watched_with_sleep(
                            &mut self.stream,
                            &self.out,
                            &mut self.write_watch,
                            self.write_idle,
                            &mut self.stall_sleep,
                        )
                        .await
                    } else {
                        write_all_vectored_watched_with_sleep(
                            &mut self.stream,
                            &[&self.out, line, bytes, write::CRLF],
                            &mut self.write_watch,
                            self.write_idle,
                            &mut self.stall_sleep,
                        )
                        .await
                    }
                }
            };
            self.check_slow(res)?;
        } else {
            if bytes.is_empty() || self.framing_out == H1Framing::None {
                return Ok(());
            }
            let res = match self.framing_out {
                H1Framing::Chunked => {
                    let mut size = [0u8; 18];
                    let line = write::chunk_size_line(bytes.len(), &mut size);
                    write_all_vectored_watched_with_sleep(
                        &mut self.stream,
                        &[line, bytes, write::CRLF],
                        &mut self.write_watch,
                        self.write_idle,
                        &mut self.stall_sleep,
                    )
                    .await
                }
                H1Framing::Length | H1Framing::Close => {
                    write_all_watched_with_sleep(
                        &mut self.stream,
                        bytes,
                        &mut self.write_watch,
                        self.write_idle,
                        &mut self.stall_sleep,
                    )
                    .await
                }
                H1Framing::None => unreachable!(),
            };
            self.check_slow(res)?;
        }
        if S::NEEDS_FLUSH && !self.stream.is_flushed() {
            let res = flush_watched_with_sleep(
                &mut self.stream,
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            return self.check_slow(res);
        }
        Ok(())
    }

    async fn end(&mut self, trailers: &[u8]) -> io::Result<()> {
        if self.head_pending && self.framing_out == H1Framing::Chunked {
            let extra = write::LAST_CHUNK
                .len()
                .saturating_add(trailers.len())
                .saturating_add(write::CRLF.len());
            if extra <= self.coalesce_cap().saturating_sub(self.out.len()) {
                self.out.extend_from_slice(write::LAST_CHUNK);
                self.out.extend_from_slice(trailers);
                self.out.extend_from_slice(write::CRLF);
                self.framing_out = H1Framing::None;
            } else {
                self.head_pending = false;
                self.framing_out = H1Framing::None;
                let res = write_all_vectored_watched_with_sleep(
                    &mut self.stream,
                    &[&self.out, write::LAST_CHUNK, trailers, write::CRLF],
                    &mut self.write_watch,
                    self.write_idle,
                    &mut self.stall_sleep,
                )
                .await;
                self.check_slow(res)?;
            }
        }
        self.write_pending_head().await?;
        if self.framing_out == H1Framing::Chunked {
            let res = write_all_vectored_watched_with_sleep(
                &mut self.stream,
                &[write::LAST_CHUNK, trailers, write::CRLF],
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            self.check_slow(res)?;
        }
        if S::NEEDS_FLUSH && !self.stream.is_flushed() {
            let res = flush_watched_with_sleep(
                &mut self.stream,
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            return self.check_slow(res);
        }
        Ok(())
    }
}

impl<S: Stream> Downstream for Client<S> {
    type Body = crate::downstream::NoBody;

    fn detach_body(&mut self) -> Option<Self::Body> {
        None
    }

    fn head(&self) -> &RequestHead {
        &self.head
    }

    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn protocol(&self) -> Protocol {
        match self.head.version() {
            Version::Http10 => Protocol::Http10,
            Version::Http11 => Protocol::Http11,
        }
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        self.stream.near_rekey_limit()
    }

    async fn continue_100(&mut self) -> std::io::Result<()> {
        if self.head.expect_continue()
            && self.head.version() == Version::Http11
            && !self.continue_sent
        {
            self.continue_sent = true;
            let res = write_all_watched_with_sleep(
                &mut self.stream,
                b"HTTP/1.1 100 Continue\r\n\r\n",
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            self.check_slow(res)?;
            if S::NEEDS_FLUSH && !self.stream.is_flushed() {
                // RFC 9110 section 10.1.1: flush 100 Continue before waiting for
                // the client's body so buffered streams (TLS) send it on the wire.
                let res = flush_watched_with_sleep(
                    &mut self.stream,
                    &mut self.write_watch,
                    self.write_idle,
                    &mut self.stall_sleep,
                )
                .await;
                self.check_slow(res)?;
            }
        }
        Ok(())
    }

    async fn discard_body(&mut self) -> bool {
        self.discard_body_within(DRAIN_TIMEOUT).await
    }

    async fn interim(&mut self, status: u16, fields: Fields<'_>) -> std::io::Result<()> {
        if self.head.version() != Version::Http11 {
            return Ok(()); // HTTP/1.0 has no interim responses
        }
        let mut out = Vec::with_capacity(256);
        write::status_line(&mut out, status, b"");
        fields(&mut Lines(&mut out));
        write::end_head(&mut out);
        let res = write_all_watched_with_sleep(
            &mut self.stream,
            &out,
            &mut self.write_watch,
            self.write_idle,
            &mut self.stall_sleep,
        )
        .await;
        self.check_slow(res)?;
        if S::NEEDS_FLUSH && !self.stream.is_flushed() {
            // RFC 8297 / 9110 section 15.2: interim responses must flush to the
            // client before the proxy waits for the final upstream response head.
            let res = flush_watched_with_sleep(
                &mut self.stream,
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            return self.check_slow(res);
        }
        Ok(())
    }

    async fn start(
        &mut self,
        response: &ResponseStart<'_>,
        fields: Fields<'_>,
    ) -> std::io::Result<()> {
        let out = &mut self.out;
        out.clear();
        write::status_line(out, response.status, response.reason);
        fields(&mut Lines(out));
        if let Some(alt_svc) = &self.info.alt_svc {
            write::header(out, b"Alt-Svc", alt_svc.as_bytes());
        }
        if let Some(upgrade) = response.upgrade {
            write::header(out, b"Connection", b"upgrade");
            write::header(out, b"Upgrade", upgrade);
        } else if !response.keep_alive {
            write::header(out, b"Connection", b"close");
        }
        self.framing_out = match response.length {
            BodyLength::None => {
                if let Some(length) = response.bodiless_length {
                    write::header(out, b"Content-Length", length);
                }
                H1Framing::None
            }
            BodyLength::Known(n) => {
                write::content_length(out, n);
                H1Framing::Length
            }
            BodyLength::Unknown if self.head.version() == Version::Http11 => {
                write::header(out, b"Transfer-Encoding", b"chunked");
                H1Framing::Chunked
            }
            BodyLength::Unknown => H1Framing::Close,
        };
        write::end_head(out);
        self.head_pending = true;
        if response.flush {
            self.write_pending_head().await?;
            if S::NEEDS_FLUSH && !self.stream.is_flushed() {
                let res = flush_watched_with_sleep(
                    &mut self.stream,
                    &mut self.write_watch,
                    self.write_idle,
                    &mut self.stall_sleep,
                )
                .await;
                self.check_slow(res)?;
            }
        }
        Ok(())
    }

    fn can_splice(&self) -> bool {
        self.framing_out == H1Framing::Length && self.stream.as_tcp().is_some()
    }

    fn mark_aborted_slow(&mut self) {
        self.aborted_slow = true;
    }

    async fn splice_target(&mut self) -> std::io::Result<Option<&tokio::net::TcpStream>> {
        if !self.can_splice() {
            return Ok(None);
        }
        // Everything before the spliced bytes must be on the wire first.
        self.write_pending_head().await?;
        Ok(self.stream.as_tcp())
    }

    async fn tunnel(
        &mut self,
        upstream: &mut crate::upconn::UpstreamStream,
        early_from_upstream: Vec<u8>,
        idle: Duration,
    ) -> std::io::Result<Option<u64>> {
        // Long-lived WebSocket tunnels are not active HTTP request load; drop
        // any worker active-load guard before flushing or tunneling so idle
        // WebSockets never trigger false keep-alive shedding or congestion shifts.
        self.leave_active();
        let timed = |res: Result<std::io::Result<()>, tokio::time::error::Elapsed>| {
            res.unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "tunnel write timed out",
                ))
            })
        };
        let early_len = early_from_upstream.len() as u64;
        // Bytes either side already sent past the heads belong to the tunnel;
        // flush both directions under `idle` so buffered streams (TLS) do not
        // hold early frames when entering `copy_bidirectional_until_idle`.
        timed(
            tokio::time::timeout(idle, async {
                self.write_pending_head().await?;
                if !early_from_upstream.is_empty() {
                    write_all(&mut self.stream, &early_from_upstream).await?;
                }
                caph_http::io::flush(&mut self.stream).await
            })
            .await,
        )?;
        drop(early_from_upstream);
        let early_client = self.buf.take_all();
        // Release per-request buffers before entering a long-lived tunnel so
        // idle WebSocket connections do not pin unused header storage, while
        // preserving parsed head spans for post-close access logging.
        self.buf.release();
        self.body_chunk = None;
        self.out = Vec::new();
        self.stall_sleep = None;
        self.head.compact();
        self.oversized_head = false;
        if !early_client.is_empty() {
            timed(
                tokio::time::timeout(idle, async {
                    write_all(upstream, &early_client).await?;
                    caph_http::io::flush(upstream).await
                })
                .await,
            )?;
        }
        drop(early_client);
        let done = copy_bidirectional_until_idle(&mut self.stream, upstream, idle).await;
        Ok(Some(done.b_to_a.saturating_add(early_len)))
    }
}

/// The request's host without port, lowercased: from an absolute-form target
/// when present (RFC 9112 section 3.2.2), otherwise from the Host header.
pub fn host_without_port(authority: &[u8]) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let text = String::from_utf8_lossy(authority);
    let host = |text: &str| -> (usize, usize) {
        let (start, host) = match text.strip_prefix('[') {
            Some(rest) => (1, rest.split(']').next().unwrap_or_default()),
            None => (0, text.rsplit_once(':').map_or(text, |(host, _)| host)),
        };
        (start, start + host.trim_end_matches('.').len())
    };
    match text {
        // The usual case, already lowercase: borrowed, no allocation.
        Cow::Borrowed(text) => {
            let (start, end) = host(text);
            let name = &text[start..end];
            if name.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(name.to_ascii_lowercase())
            } else {
                Cow::Borrowed(name)
            }
        }
        Cow::Owned(text) => {
            let (start, end) = host(&text);
            Cow::Owned(text[start..end].to_ascii_lowercase())
        }
    }
}

/// Splits `authority` (`host[:port]` or `[ipv6][:port]`) into host slice and
/// optional explicit port slice (without the leading `:`), or `None` if
/// syntactically malformed.
fn split_authority(authority: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if authority.is_empty() || authority.len() > 255 {
        return None;
    }
    if authority[0] == b'[' {
        let close = authority.iter().position(|&b| b == b']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        let port = match rest {
            [] => None,
            [b':', digits @ ..] => Some(digits),
            _ => return None,
        };
        return Some((host, port));
    }
    match authority.iter().position(|&b| b == b':') {
        Some(colon) => Some((&authority[..colon], Some(&authority[colon + 1..]))),
        None => Some((authority, None)),
    }
}

fn parse_strict_port(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() || digits.len() > 5 || digits[0] == b'0' {
        return None;
    }
    let mut port = 0u32;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        port = port * 10 + u32::from(b - b'0');
    }
    u16::try_from(port).ok().filter(|&p| p > 0)
}

/// Strict `Host` / authority syntax check (RFC 9110 section 7.2, RFC 3986
/// section 3.2): delegates to the single-pass `caph_http::h1::head::valid_host`.
#[inline]
pub(crate) fn valid_authority(authority: &[u8]) -> bool {
    caph_http::h1::head::valid_host(authority)
}

/// Explicit valid port on `authority`, if one was sent.
pub(crate) fn authority_port(authority: &[u8]) -> Option<u16> {
    let (_, port) = split_authority(authority)?;
    parse_strict_port(port?)
}

/// RFC 3986 section 6.2.3 / RFC 9112 section 3.2.2 scheme-normalized authority
/// equality (case-insensitive, optional single trailing dot, implicit default
/// port `:80`/`:443`), zero allocations.
pub(crate) fn same_authority(a: &[u8], b: &[u8], scheme: &str) -> bool {
    fn norm_host(h: &[u8]) -> &[u8] {
        h.strip_suffix(b".").unwrap_or(h)
    }
    let (Some((ha, pa)), Some((hb, pb))) = (split_authority(a), split_authority(b)) else {
        return false;
    };
    if !norm_host(ha).eq_ignore_ascii_case(norm_host(hb)) {
        return false;
    }
    let default_port = match scheme {
        "http" => Some(80u16),
        "https" => Some(443u16),
        _ => None,
    };
    let resolve = |p: Option<&[u8]>| -> Option<Option<u16>> {
        match p {
            Some(digits) => Some(Some(parse_strict_port(digits)?)),
            None => Some(default_port),
        }
    };
    match (resolve(pa), resolve(pb)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

#[cfg(test)]
#[path = "conn_deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
mod tests {
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
        time::{Duration, Instant},
    };

    use caph_config::ServerTimeouts;
    use caph_http::{
        buf::Scratch,
        h1::{Framing, Limits},
        io::ReadReady,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::{Client, HeadRead, OUT_INIT_CAP, OUT_MAX_CAP, Stream, host_without_port};
    use crate::downstream::{BodyLength, BodySink, ConnInfo, Downstream, ResponseStart};

    #[test]
    fn buffered_heads_reset_body_state_resume_fragments_and_fail_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (_peer, _) = listener.accept().await.unwrap();
            let mut client = Client::new(stream, ConnInfo::new(addr, 8080, false, None));
            let limits = Limits::default();
            let mut bytes = &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\ndataGET / HTTP/1.1\r\nHost:"[..];
            client.buf.read_from(&mut bytes).await.unwrap();
            client.body_chunk = Some(Scratch::take());
            client.body_eof = true;
            client.continue_sent = true;
            client.head_pending = true;
            assert!(matches!(client.try_buffered_head(&limits), Some(HeadRead::Ready)));
            assert_eq!(client.head.framing(), Framing::Length(4));
            assert!(client.body_chunk.is_none());
            assert!(!client.body_eof && !client.continue_sent && !client.head_pending);
            assert!(client.buf.as_slice().starts_with(b"dataGET"));
            client.buf.consume(4);
            assert!(client.try_buffered_head(&limits).is_none());
            assert_eq!(client.buf.as_slice(), b"GET / HTTP/1.1\r\nHost:");
            let mut tail = &b" localhost\r\n\r\n"[..];
            client.buf.read_from(&mut tail).await.unwrap();
            assert!(matches!(client.try_buffered_head(&limits), Some(HeadRead::Ready)));
            assert_eq!(client.head.framing(), Framing::None);
            assert!(client.buf.is_empty());
            // RFC 9112 sections 6.3 and 11.2: the buffered shortcut must
            // reject ambiguous framing and malformed line endings too.
            for bad in [
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                &b"GET / HTTP/1.1\nHost: localhost\n\n"[..],
            ] {
                let mut bytes = bad;
                client.buf.read_from(&mut bytes).await.unwrap();
                assert!(matches!(client.try_buffered_head(&limits), Some(HeadRead::Invalid(_))));
                client.buf.consume(client.buf.len());
                client.head = caph_http::h1::RequestHead::new();
            }
            let mut bytes = &b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            client.buf.read_from(&mut bytes).await.unwrap();
            let small = Limits { max_head_bytes: 8, ..limits };
            assert!(matches!(client.try_buffered_head(&small), Some(HeadRead::Invalid(_))));
        });
    }

    #[test]
    fn strips_ports_and_normalizes() {
        assert_eq!(host_without_port(b"Example.COM:8080"), "example.com");
        assert_eq!(host_without_port(b"example.com."), "example.com");
        assert_eq!(host_without_port(b"[::1]:443"), "::1");
        assert_eq!(host_without_port(b"10.0.0.1"), "10.0.0.1");
        assert!(
            matches!(
                host_without_port(b"example.com:443"),
                std::borrow::Cow::Borrowed("example.com")
            ),
            "a lowercase host is borrowed, not copied"
        );
        assert_eq!(host_without_port(b"EXAMPLE.com.:80"), "example.com");
        assert_eq!(host_without_port(b"[::1]"), "::1");
    }

    /// Delivers 1 byte per interval to simulate a slow-trickle body sender.
    struct TrickleStream {
        remaining: usize,
        interval: Duration,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl ReadReady for TrickleStream {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for TrickleStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            use std::future::Future;
            if self.remaining == 0 {
                return Poll::Ready(Ok(()));
            }
            let interval = self.interval;
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(interval)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.sleep = None;
            self.remaining -= 1;
            buf.put_slice(b"x");
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for TrickleStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for TrickleStream {}

    /// Buffers writes until `poll_flush` completes (after one deferred Pending),
    /// mimicking `TlsStream`'s write-vs-flush contract.
    struct DeferredFlush {
        buffered: Vec<u8>,
        flushed: Vec<u8>,
        defer_next_flush: bool,
        flush_calls: usize,
        stall_writes: bool,
    }

    impl DeferredFlush {
        fn new() -> Self {
            Self {
                buffered: Vec::new(),
                flushed: Vec::new(),
                defer_next_flush: true,
                flush_calls: 0,
                stall_writes: false,
            }
        }
    }

    impl ReadReady for DeferredFlush {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for DeferredFlush {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for DeferredFlush {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stall_writes {
                return Poll::Pending;
            }
            self.buffered.extend_from_slice(data);
            self.defer_next_flush = true;
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.stall_writes {
                return Poll::Pending;
            }
            self.flush_calls += 1;
            if self.defer_next_flush {
                self.defer_next_flush = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let bytes = std::mem::take(&mut self.buffered);
            self.flushed.extend_from_slice(&bytes);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for DeferredFlush {}

    fn test_info() -> ConnInfo {
        ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, true, None)
    }

    #[test]
    fn discard_body_enforces_one_cumulative_deadline_on_trickle_stream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let stream = TrickleStream {
                remaining: 100,
                interval: Duration::from_millis(30),
                sleep: None,
            };
            let mut client = Client::new(stream, test_info());
            let mut req = &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n"[..];
            client.buf.read_from(&mut req).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));
            let started = Instant::now();
            // Without a cumulative deadline, 100 * 30 ms = 3 s would succeed
            // under a 150 ms per-read timeout; one cumulative deadline stops it.
            assert!(!client.discard_body_within(Duration::from_millis(150)).await);
            let elapsed = started.elapsed();
            assert!(
                elapsed >= Duration::from_millis(140) && elapsed < Duration::from_millis(800),
                "unexpected trickle drain duration: {elapsed:?}"
            );
            assert!(client.stream.remaining > 80);
        });
    }

    #[test]
    fn interim_103_and_continue_100_flush_before_returning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut client = Client::new(DeferredFlush::new(), test_info());
            let mut req =
                &b"PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"[..];
            client.buf.read_from(&mut req).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));

            client.continue_100().await.unwrap();
            assert!(client.stream.buffered.is_empty(), "100 Continue must flush");
            assert_eq!(client.stream.flushed, b"HTTP/1.1 100 Continue\r\n\r\n");

            client.stream.flushed.clear();
            let fields = |sink: &mut dyn crate::downstream::FieldSink| {
                sink.field(b"Link", b"</app.css>; rel=preload");
            };
            client.interim(103, &fields).await.unwrap();
            assert!(client.stream.buffered.is_empty(), "103 Early Hints must flush");
            assert_eq!(
                client.stream.flushed,
                b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n"
            );
            assert!(client.stream.flush_calls >= 4);
        });
    }

    #[test]
    fn tunnel_flushes_early_bytes_and_bounds_stalled_pre_relay_writes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let up_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (peer, _) = listener.accept().await.unwrap();
            drop(peer); // immediate EOF once relay begins
            let mut upstream = crate::upconn::UpstreamStream::Plain(up_tcp);

            let mut client = Client::new(DeferredFlush::new(), test_info());
            let mut req = &b"GET /ws HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            client.buf.read_from(&mut req).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.buf.capacity(),
                0,
                "empty bodyless head releases recv buffer immediately"
            );
            client
                .start(
                    &ResponseStart {
                        status: 101,
                        reason: b"Switching Protocols",
                        length: BodyLength::None,
                        bodiless_length: None,
                        keep_alive: false,
                        upgrade: Some(b"websocket"),
                        flush: false,
                    },
                    &|_| {},
                )
                .await
                .unwrap();
            assert!(client.out.capacity() > 0);
            let copied = client
                .tunnel(
                    &mut upstream,
                    b"EARLY_FRAME".to_vec(),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert!(client.stream.buffered.is_empty());
            assert!(client.stream.flushed.ends_with(b"EARLY_FRAME"));
            assert_eq!(copied, Some(11));
            assert_eq!(client.buf.capacity(), 0, "recv buffer released for tunnel");
            assert_eq!(client.out.capacity(), 0, "out buffer released for tunnel");

            // Early client bytes trailing an upgrade head keep `buf` allocated
            // until `tunnel` forwards them and releases the buffer.
            let up_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut upstream = crate::upconn::UpstreamStream::Plain(up_tcp);
            let mut client = Client::new(DeferredFlush::new(), test_info());
            let mut req = &b"GET /ws HTTP/1.1\r\nHost: localhost\r\n\r\nCLIENT_EARLY"[..];
            client.buf.read_from(&mut req).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));
            assert!(
                client.buf.capacity() > 0,
                "unread early bytes keep recv buf"
            );
            let peer_read = tokio::spawn(async move {
                let mut got = Vec::new();
                while caph_http::io::read_buf(&mut peer, &mut got).await.unwrap() > 0 {
                    if got.len() >= b"CLIENT_EARLY".len() {
                        break;
                    }
                }
                got
            });
            client
                .tunnel(&mut upstream, Vec::new(), Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(peer_read.await.unwrap(), b"CLIENT_EARLY");
            assert_eq!(
                client.buf.capacity(),
                0,
                "tunnel must release recv buf after forwarding early client bytes"
            );

            // Stalled client write during pre-relay tunnel setup must time out.
            let up_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (_stalled_peer, _) = listener.accept().await.unwrap();
            let mut upstream = crate::upconn::UpstreamStream::Plain(up_tcp);
            let mut stalled = DeferredFlush::new();
            stalled.stall_writes = true;
            let mut client = Client::new(stalled, test_info());
            let err = client
                .tunnel(
                    &mut upstream,
                    b"STALLED".to_vec(),
                    Duration::from_millis(50),
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);

            // An active H1 tunnel that hits idle timeout still reports all
            // upstream-to-client bytes (early + relayed) as `Ok(Some(bytes_out))`.
            let c_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c_addr = c_listener.local_addr().unwrap();
            let mut client_peer = tokio::net::TcpStream::connect(c_addr).await.unwrap();
            let (client_side, _) = c_listener.accept().await.unwrap();
            let up_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut up_peer, _) = listener.accept().await.unwrap();
            let mut upstream = crate::upconn::UpstreamStream::Plain(up_tcp);
            let mut client = Client::new(client_side, test_info());
            let relay = tokio::spawn(async move {
                client
                    .tunnel(&mut upstream, b"EARLY".to_vec(), Duration::from_millis(80))
                    .await
            });
            caph_http::io::write_all(&mut up_peer, b"RELAYED")
                .await
                .unwrap();
            let mut got = Vec::new();
            while got.len() < 12 {
                assert!(
                    caph_http::io::read_buf(&mut client_peer, &mut got)
                        .await
                        .unwrap()
                        > 0
                );
            }
            assert_eq!(got, b"EARLYRELAYED");
            // Keep both peers open without sending more: idle timeout ends the
            // tunnel cleanly and returns the full 12 upstream-to-client bytes.
            let bytes_out = relay.await.unwrap().unwrap();
            assert_eq!(bytes_out, Some(12));
            drop((client_peer, up_peer));
        });
    }

    #[test]
    fn out_buffer_reuses_mid_connection_and_shrinks_when_idle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut client = Client::new(DeferredFlush::new(), test_info());
            let large_header = vec![b'h'; 8 * 1024];
            let fields = |sink: &mut dyn crate::downstream::FieldSink| {
                sink.field(b"X-Large", &large_header);
            };
            let start = ResponseStart {
                status: 200,
                reason: b"OK",
                length: BodyLength::Known(4),
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };
            client.start(&start, &fields).await.unwrap();
            client.data(b"body").await.unwrap();
            assert!(
                client.out.capacity() > OUT_MAX_CAP,
                "large response head should grow out capacity"
            );
            assert!(client.stream.flushed.ends_with(b"body"));
            // Starting another response mid-connection reuses capacity without churn.
            let grown_cap = client.out.capacity();
            client.start(&start, &fields).await.unwrap();
            assert_eq!(client.out.capacity(), grown_cap);
            client.data(b"body").await.unwrap();
            // Entering an idle wait between requests trims `out` back down.
            let head = client
                .read_head(&ServerTimeouts::default(), &Limits::default())
                .await;
            assert!(matches!(head, HeadRead::Closed));
            assert!(
                client.out.capacity() <= OUT_MAX_CAP,
                "out buffer retained {} bytes while idle",
                client.out.capacity()
            );
        });
    }

    #[test]
    fn huge_timeouts_do_not_panic_when_building_deadlines() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut client = Client::new(DeferredFlush::new(), test_info());
            let mut req = &b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            client.buf.read_from(&mut req).await.unwrap();
            let huge = ServerTimeouts {
                read_header: Duration::MAX,
                idle: Duration::MAX,
                body_idle: Duration::MAX,
                grace: Duration::MAX,
                min_body_rate: None,
            };
            assert!(matches!(
                client.read_head(&huge, &Limits::default()).await,
                HeadRead::Ready
            ));
        });
    }

    #[derive(Clone, Copy)]
    enum VectoredStep {
        /// Consume up to `n` bytes across the provided `IoSlice`s.
        Take(usize),
        /// Yield `Poll::Pending` once and wake immediately.
        PendingOnce,
        /// Sleep for `Duration`, then consume up to `usize` bytes.
        DelayThenTake(Duration, usize),
        /// Yield `Poll::Pending` forever (to trigger slow-write timeout).
        StallForever,
        /// Return `Poll::Ready(Ok(0))` (triggers `WriteZero`).
        Zero,
    }

    struct ScriptedVectoredStream<const FLUSH: bool> {
        steps: std::collections::VecDeque<VectoredStep>,
        read_chunks: std::collections::VecDeque<Vec<u8>>,
        delay: Option<(Pin<Box<tokio::time::Sleep>>, usize)>,
        written: Vec<u8>,
        vectored_calls: usize,
        saw_multi_slice: bool,
        max_slices_seen: usize,
        flush_calls: usize,
        stall_flush: bool,
    }

    impl<const FLUSH: bool> ScriptedVectoredStream<FLUSH> {
        fn new(steps: impl IntoIterator<Item = VectoredStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                read_chunks: std::collections::VecDeque::new(),
                delay: None,
                written: Vec::new(),
                vectored_calls: 0,
                saw_multi_slice: false,
                max_slices_seen: 0,
                flush_calls: 0,
                stall_flush: false,
            }
        }

        fn push_read(&mut self, bytes: &[u8]) {
            self.read_chunks.push_back(bytes.to_vec());
        }
    }

    impl<const FLUSH: bool> ReadReady for ScriptedVectoredStream<FLUSH> {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl<const FLUSH: bool> AsyncRead for ScriptedVectoredStream<FLUSH> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(front) = self.read_chunks.front_mut() else {
                return Poll::Ready(Ok(()));
            };
            let take = front.len().min(buf.remaining());
            buf.put_slice(&front[..take]);
            if take == front.len() {
                self.read_chunks.pop_front();
            } else {
                front.drain(..take);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl<const FLUSH: bool> AsyncWrite for ScriptedVectoredStream<FLUSH> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let slice = [io::IoSlice::new(buf)];
            self.as_mut().poll_write_vectored(cx, &slice)
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            use std::future::Future;
            if let Some((sleep, limit)) = self.delay.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let limit = *limit;
                self.delay = None;
                return Poll::Ready(Ok(self.consume_slices(bufs, limit)));
            }
            self.vectored_calls += 1;
            let non_empty = bufs.iter().filter(|s| !s.is_empty()).count();
            self.max_slices_seen = self.max_slices_seen.max(non_empty);
            if non_empty >= 2 {
                self.saw_multi_slice = true;
            }
            let step = match self.steps.front().copied() {
                Some(VectoredStep::StallForever) => return Poll::Pending,
                Some(step) => {
                    self.steps.pop_front();
                    step
                }
                None => VectoredStep::Take(usize::MAX),
            };
            match step {
                VectoredStep::PendingOnce => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                VectoredStep::DelayThenTake(dur, limit) => {
                    let mut sleep = Box::pin(tokio::time::sleep(dur));
                    if sleep.as_mut().poll(cx).is_pending() {
                        self.delay = Some((sleep, limit));
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(self.consume_slices(bufs, limit)))
                }
                VectoredStep::StallForever => Poll::Pending,
                VectoredStep::Zero => Poll::Ready(Ok(0)),
                VectoredStep::Take(limit) => Poll::Ready(Ok(self.consume_slices(bufs, limit))),
            }
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            if self.stall_flush {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl<const FLUSH: bool> ScriptedVectoredStream<FLUSH> {
        fn consume_slices(&mut self, bufs: &[io::IoSlice<'_>], limit: usize) -> usize {
            let mut left = limit;
            let mut total = 0usize;
            for s in bufs {
                if left == 0 {
                    break;
                }
                let take = s.len().min(left);
                self.written.extend_from_slice(&s[..take]);
                total += take;
                left -= take;
            }
            total
        }
    }

    impl<const FLUSH: bool> Stream for ScriptedVectoredStream<FLUSH> {
        const NEEDS_FLUSH: bool = FLUSH;
    }

    #[test]
    fn client_data_vectored_head_plus_large_body_partial_pending_flush_write_zero_and_slow_timeout()
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let payload: Vec<u8> = (0usize..64 * 1024 + 12_345)
                .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
                .collect();
            let start = ResponseStart {
                status: 200,
                reason: b"OK",
                length: BodyLength::Known(payload.len() as u64),
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };

            // 1. NEEDS_FLUSH = true: partial head write (10 B), boundary split
            // (remaining head + 17 B of body), Poll::Pending, then partial body
            // writes to completion; must invoke poll_flush.
            let mut client = Client::new(ScriptedVectoredStream::<true>::new([]), test_info());
            client.start(&start, &|_| {}).await.unwrap();
            let expected_head = client.out.clone();
            assert!(expected_head.len() > 20);
            let boundary_step = (expected_head.len() - 10) + 17;
            client.stream.steps.extend([
                VectoredStep::Take(10),
                VectoredStep::Take(boundary_step),
                VectoredStep::PendingOnce,
                VectoredStep::Take(8192),
                VectoredStep::PendingOnce,
                VectoredStep::Take(usize::MAX),
            ]);
            client.data(&payload).await.unwrap();
            assert!(client.stream.saw_multi_slice, "must use vectored head+body");
            assert_eq!(client.stream.flush_calls, 1, "NEEDS_FLUSH=true must flush");
            let mut expected = expected_head.clone();
            expected.extend_from_slice(&payload);
            assert_eq!(client.stream.written, expected);
            assert!(!client.head_pending);

            // 2. NEEDS_FLUSH = false (plain TCP): completes identically with 0 flushes.
            let mut tcp_like = Client::new(
                ScriptedVectoredStream::<false>::new([
                    VectoredStep::Take(7),
                    VectoredStep::PendingOnce,
                    VectoredStep::Take(usize::MAX),
                ]),
                test_info(),
            );
            tcp_like.start(&start, &|_| {}).await.unwrap();
            tcp_like.data(&payload).await.unwrap();
            assert!(tcp_like.stream.saw_multi_slice);
            assert_eq!(
                tcp_like.stream.flush_calls, 0,
                "NEEDS_FLUSH=false must skip flush"
            );
            assert_eq!(tcp_like.stream.written, expected);

            // 3. WriteZero mid-vectored-write fails closed with ErrorKind::WriteZero.
            let mut zero_client = Client::new(
                ScriptedVectoredStream::<true>::new([VectoredStep::Take(12), VectoredStep::Zero]),
                test_info(),
            );
            zero_client.start(&start, &|_| {}).await.unwrap();
            let err = zero_client.data(&payload).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            assert!(!zero_client.was_aborted_slow());
            assert!(zero_client.is_closed());

            // 4. Slow-write stall during vectored write trips RateWatch timeout
            // and marks `aborted_slow`.
            let mut slow_client = Client::new(
                ScriptedVectoredStream::<true>::new([
                    VectoredStep::Take(10),
                    VectoredStep::StallForever,
                ]),
                test_info(),
            );
            slow_client.configure_write_watch(&ServerTimeouts {
                read_header: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                body_idle: Duration::from_millis(80),
                grace: Duration::from_secs(1),
                min_body_rate: Some(4096),
            });
            slow_client.start(&start, &|_| {}).await.unwrap();
            let started = Instant::now();
            let err = slow_client.data(&payload).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(crate::slow::is_slow_write_error(&err));
            assert!(slow_client.was_aborted_slow());
            assert!(slow_client.is_closed());
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn client_data_keep_alive_never_grows_out_capacity_for_16k_and_64k_bodies() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut stream = ScriptedVectoredStream::<true>::new([]);
            for _ in 0..8 {
                stream.push_read(b"GET /static HTTP/1.1\r\nHost: localhost\r\n\r\n");
            }
            let mut client = Client::new(stream, test_info());
            let initial_cap = client.out.capacity();
            let initial_ptr = client.out.as_ptr();
            assert_eq!(initial_cap, OUT_INIT_CAP);

            let timeouts = ServerTimeouts::default();
            let limits = Limits::default();

            // 1. Tiny body fits in `OUT_INIT_CAP` and coalesces into `out` with zero realloc.
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            let tiny = vec![b't'; 64];
            let start_tiny = ResponseStart {
                status: 200,
                reason: b"OK",
                length: BodyLength::Known(tiny.len() as u64),
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };
            client.start(&start_tiny, &|_| {}).await.unwrap();
            client.data(&tiny).await.unwrap();
            client.end(b"").await.unwrap();
            assert_eq!(client.out.capacity(), initial_cap);
            assert_eq!(client.out.as_ptr(), initial_ptr);
            assert!(!client.stream.saw_multi_slice);

            // 2. Repeated 2 KiB, 16 KiB, and 64 KiB responses over keep-alive
            // (including idle `read_head` + `trim_out` between requests) must
            // use vectored writes and NEVER reallocate `self.out`.
            for size in [2 * 1024, 16 * 1024, 16 * 1024, 64 * 1024, 64 * 1024] {
                assert!(matches!(
                    client.read_head(&timeouts, &limits).await,
                    HeadRead::Ready
                ));
                assert_eq!(client.out.capacity(), initial_cap);
                assert_eq!(client.out.as_ptr(), initial_ptr);
                client.stream.written.clear();
                client.stream.saw_multi_slice = false;

                let body: Vec<u8> = (0usize..size)
                    .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                    .collect();
                let start = ResponseStart {
                    status: 200,
                    reason: b"OK",
                    length: BodyLength::Known(body.len() as u64),
                    bodiless_length: None,
                    keep_alive: true,
                    upgrade: None,
                    flush: false,
                };
                client.start(&start, &|_| {}).await.unwrap();
                let head = client.out.clone();
                client.data(&body).await.unwrap();
                client.end(b"").await.unwrap();

                assert!(
                    client.stream.saw_multi_slice,
                    "size {size} must bypass self.out copy and use vectored write"
                );
                assert_eq!(
                    client.out.capacity(),
                    initial_cap,
                    "size {size} must not grow out capacity"
                );
                assert_eq!(
                    client.out.as_ptr(),
                    initial_ptr,
                    "size {size} must not reallocate out buffer"
                );
                assert!(client.stream.written.starts_with(&head));
                assert_eq!(&client.stream.written[head.len()..], body.as_slice());
            }

            // 3. 16 KiB chunked response with pending head also uses vectored
            // write `[head, chunk_size, body, CRLF]` without growing `out`.
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            client.stream.written.clear();
            client.stream.saw_multi_slice = false;
            let chunked_body = vec![b'c'; 16 * 1024];
            let start_chunked = ResponseStart {
                status: 200,
                reason: b"OK",
                length: BodyLength::Unknown,
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };
            client.start(&start_chunked, &|_| {}).await.unwrap();
            let head = client.out.clone();
            client.data(&chunked_body).await.unwrap();
            client.end(b"").await.unwrap();
            assert!(client.stream.saw_multi_slice);
            assert_eq!(client.out.capacity(), initial_cap);
            assert_eq!(client.out.as_ptr(), initial_ptr);
            let mut expected = head;
            expected.extend_from_slice(b"4000\r\n");
            expected.extend_from_slice(&chunked_body);
            expected.extend_from_slice(b"\r\n0\r\n\r\n");
            assert_eq!(client.stream.written, expected);
        });
    }

    #[test]
    fn send_static_head_and_body_head_empty_single_and_multichunk_keep_alive() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let timeouts = ServerTimeouts::default();
            let limits = Limits::default();
            let idle = Duration::from_secs(5);
            let chunk_size = 256 * 1024;

            // 1. HEAD (head_only = true) sends headers only, returns 0, and
            // keeps the connection clean for the next keep-alive request.
            let mut stream = ScriptedVectoredStream::<true>::new([]);
            stream.push_read(b"HEAD /a HTTP/1.1\r\nHost: localhost\r\n\r\n");
            stream.push_read(b"GET /b HTTP/1.1\r\nHost: localhost\r\n\r\n");
            stream.push_read(b"GET /c HTTP/1.1\r\nHost: localhost\r\n\r\n");
            stream.push_read(b"GET /d HTTP/1.1\r\nHost: localhost\r\n\r\n");
            stream.push_read(b"GET /e HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut client = Client::new(stream, test_info());
            let initial_cap = client.out.capacity();
            let initial_ptr = client.out.as_ptr();

            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            let body_16k: Vec<u8> = (0..16 * 1024).map(|i| (i & 0xff) as u8).collect();
            let h_prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 16384\r\n";
            let h_date = b"Date: Tue, 22 Dec 2026 06:00:00 GMT\r\n";
            let h_end = b"\r\n";
            let sent = client
                .send_static_head_and_body(
                    &[h_prefix, h_date, h_end],
                    &body_16k,
                    true,
                    true,
                    idle,
                    chunk_size,
                )
                .await
                .unwrap();
            assert_eq!(sent, 0);
            assert!(!client.is_closed());
            assert_eq!(client.stream.flush_calls, 1);
            assert_eq!(client.out.capacity(), initial_cap);
            assert_eq!(client.out.as_ptr(), initial_ptr);
            let mut expected_head = Vec::new();
            expected_head.extend_from_slice(h_prefix);
            expected_head.extend_from_slice(h_date);
            expected_head.extend_from_slice(h_end);
            assert_eq!(client.stream.written, expected_head);

            // 2. GET with empty body over the same keep-alive connection (also
            // exercises `chunk_size == 0` defensively without panicking).
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(client.head.target(), b"/b");
            client.stream.written.clear();
            let empty_head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            let sent = client
                .send_static_head_and_body(&[empty_head], b"", false, true, idle, 0)
                .await
                .unwrap();
            assert_eq!(sent, 0);
            assert_eq!(client.stream.written, empty_head);
            assert!(!client.is_closed());

            // 3. GET with 16 KiB single-chunk body (including an empty slice in
            // head_slices that must be skipped cleanly) in one vectored call.
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(client.head.target(), b"/c");
            client.stream.written.clear();
            client.stream.vectored_calls = 0;
            client.stream.flush_calls = 0;
            let sent = client
                .send_static_head_and_body(
                    &[h_prefix, b"", h_date, h_end],
                    &body_16k,
                    false,
                    true,
                    idle,
                    chunk_size,
                )
                .await
                .unwrap();
            assert_eq!(sent, body_16k.len() as u64);
            assert_eq!(client.stream.vectored_calls, 1);
            assert_eq!(client.stream.flush_calls, 1);
            assert_eq!(client.stream.max_slices_seen, 4);
            assert_eq!(client.out.capacity(), initial_cap);
            assert_eq!(client.out.as_ptr(), initial_ptr);
            let mut expected_16k = expected_head.clone();
            expected_16k.extend_from_slice(&body_16k);
            assert_eq!(client.stream.written, expected_16k);

            // 4. 8 head slices + body (boundary) and 10 head slices + body
            // (overflow fallback) both deliver exact bytes without growing `out`.
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            client.stream.written.clear();
            let eight_heads: [&[u8]; 8] = [
                b"HTTP/1.1 200 OK\r\n",
                b"A: 1\r\n",
                b"B: 2\r\n",
                b"C: 3\r\n",
                b"D: 4\r\n",
                b"E: 5\r\n",
                b"Content-Length: 4\r\n",
                b"\r\n",
            ];
            let sent = client
                .send_static_head_and_body(&eight_heads, b"test", false, true, idle, chunk_size)
                .await
                .unwrap();
            assert_eq!(sent, 4);
            let mut exp8: Vec<u8> = eight_heads.concat();
            exp8.extend_from_slice(b"test");
            assert_eq!(client.stream.written, exp8);

            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            client.stream.written.clear();
            let ten_heads: [&[u8]; 10] = [
                b"HTTP/1.1 200 OK\r\n",
                b"H1: 1\r\n",
                b"H2: 2\r\n",
                b"H3: 3\r\n",
                b"H4: 4\r\n",
                b"H5: 5\r\n",
                b"H6: 6\r\n",
                b"H7: 7\r\n",
                b"Content-Length: 5\r\n",
                b"\r\n",
            ];
            let sent = client
                .send_static_head_and_body(&ten_heads, b"hello", false, true, idle, chunk_size)
                .await
                .unwrap();
            assert_eq!(sent, 5);
            let mut exp10: Vec<u8> = ten_heads.concat();
            exp10.extend_from_slice(b"hello");
            assert_eq!(client.stream.written, exp10);
            assert_eq!(client.out.capacity(), initial_cap);
            assert_eq!(client.out.as_ptr(), initial_ptr);

            // 5. >256 KiB multi-chunk body (520 KiB = 3 chunks of 256 KiB,
            // 256 KiB, 8 KiB): each chunk sleeps 50 ms under a 110 ms per-chunk
            // timeout. Total duration (>= 140 ms) exceeds one 110 ms timeout,
            // proving per-chunk timeout resets cleanly across chunks.
            let big_body: Vec<u8> = (0usize..520 * 1024)
                .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
                .collect();
            let big_head = b"HTTP/1.1 200 OK\r\nContent-Length: 532480\r\n\r\n";
            let mut multi_client = Client::new(
                ScriptedVectoredStream::<true>::new([
                    VectoredStep::DelayThenTake(Duration::from_millis(50), usize::MAX),
                    VectoredStep::DelayThenTake(Duration::from_millis(50), usize::MAX),
                    VectoredStep::DelayThenTake(Duration::from_millis(50), usize::MAX),
                ]),
                test_info(),
            );
            let started = Instant::now();
            let sent = multi_client
                .send_static_head_and_body(
                    &[big_head],
                    &big_body,
                    false,
                    true,
                    Duration::from_millis(110),
                    chunk_size,
                )
                .await
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(sent, big_body.len() as u64);
            assert!(
                elapsed >= Duration::from_millis(135),
                "expected 3 delayed chunks (> single idle), elapsed {elapsed:?}"
            );
            assert_eq!(multi_client.stream.flush_calls, 3);
            assert!(!multi_client.is_closed());
            assert_eq!(multi_client.out.capacity(), OUT_INIT_CAP);
            let mut expected_big = big_head.to_vec();
            expected_big.extend_from_slice(&big_body);
            assert_eq!(multi_client.stream.written, expected_big);

            // 6. Multi-chunk stall on chunk 2 trips the per-chunk idle timeout
            // and marks the connection closed so keep-alive can never desync.
            let mut stalled_chunk2 = Client::new(
                ScriptedVectoredStream::<true>::new([
                    VectoredStep::Take(usize::MAX),
                    VectoredStep::StallForever,
                ]),
                test_info(),
            );
            let err = stalled_chunk2
                .send_static_head_and_body(
                    &[big_head],
                    &big_body,
                    false,
                    true,
                    Duration::from_millis(60),
                    chunk_size,
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(stalled_chunk2.is_closed());
            assert!(!stalled_chunk2.was_aborted_slow());
        });
    }

    #[test]
    fn send_static_head_and_body_partial_pending_flush_write_zero_slow_and_close() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let h0 = b"HTTP/1.1 200 OK\r\nETag: \"abc\"\r\n";
            let h1 = b"Date: Tue, 22 Dec 2026 06:00:00 GMT\r\n";
            let h2 = b"Content-Length: 32768\r\n";
            let h3 = b"\r\n";
            let body: Vec<u8> = (0usize..32 * 1024)
                .map(|i| (i.wrapping_mul(13) & 0xff) as u8)
                .collect();
            let mut expected = Vec::new();
            expected.extend_from_slice(h0);
            expected.extend_from_slice(h1);
            expected.extend_from_slice(h2);
            expected.extend_from_slice(h3);
            expected.extend_from_slice(&body);

            // 1. NEEDS_FLUSH = true: partial writes across every head/body slice
            // boundary plus Poll::Pending cycles.
            let mut client = Client::new(
                ScriptedVectoredStream::<true>::new([
                    VectoredStep::Take(8),
                    VectoredStep::Take(h0.len() - 8 + 5),
                    VectoredStep::PendingOnce,
                    VectoredStep::Take(h1.len() - 5 + h2.len() + 1),
                    VectoredStep::Take(1 + 19),
                    VectoredStep::PendingOnce,
                    VectoredStep::Take(4096),
                    VectoredStep::Take(usize::MAX),
                ]),
                test_info(),
            );
            let sent = client
                .send_static_head_and_body(
                    &[h0, h1, h2, h3],
                    &body,
                    false,
                    true,
                    Duration::from_secs(5),
                    256 * 1024,
                )
                .await
                .unwrap();
            assert_eq!(sent, body.len() as u64);
            assert!(client.stream.saw_multi_slice);
            assert_eq!(client.stream.flush_calls, 1);
            assert_eq!(client.stream.written, expected);
            assert!(!client.is_closed());

            // 2. NEEDS_FLUSH = false (plain TCP): completes with 0 flushes.
            let mut tcp_like = Client::new(
                ScriptedVectoredStream::<false>::new([
                    VectoredStep::Take(11),
                    VectoredStep::PendingOnce,
                    VectoredStep::Take(usize::MAX),
                ]),
                test_info(),
            );
            let sent = tcp_like
                .send_static_head_and_body(
                    &[h0, h1, h2, h3],
                    &body,
                    false,
                    true,
                    Duration::from_secs(5),
                    256 * 1024,
                )
                .await
                .unwrap();
            assert_eq!(sent, body.len() as u64);
            assert_eq!(tcp_like.stream.flush_calls, 0);
            assert_eq!(tcp_like.stream.written, expected);

            // 3. WriteZero mid-write fails closed and permanently poisons the
            // connection against keep-alive reuse even with pipelined bytes.
            let mut zero_client = Client::new(
                ScriptedVectoredStream::<true>::new([VectoredStep::Take(12), VectoredStep::Zero]),
                test_info(),
            );
            let mut pipelined = &b"GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            zero_client.buf.read_from(&mut pipelined).await.unwrap();
            let err = zero_client
                .send_static_head_and_body(
                    &[h0, h1, h2, h3],
                    &body,
                    false,
                    true,
                    Duration::from_secs(5),
                    256 * 1024,
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            assert!(!zero_client.was_aborted_slow());
            assert!(zero_client.is_closed());
            assert!(matches!(
                zero_client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Closed)
            ));
            assert!(matches!(
                zero_client
                    .read_head(&ServerTimeouts::default(), &Limits::default())
                    .await,
                HeadRead::Closed
            ));
            let reuse_err = zero_client
                .send_static_head_and_body(
                    &[b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"],
                    b"",
                    false,
                    true,
                    Duration::from_secs(5),
                    256 * 1024,
                )
                .await
                .unwrap_err();
            assert_eq!(reuse_err.kind(), io::ErrorKind::BrokenPipe);

            // 4. RateWatch slow-write timeout aborts promptly and marks both
            // `aborted_slow` and `closed`.
            let mut slow_client = Client::new(
                ScriptedVectoredStream::<true>::new([
                    VectoredStep::Take(10),
                    VectoredStep::StallForever,
                ]),
                test_info(),
            );
            slow_client.configure_write_watch(&ServerTimeouts {
                read_header: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                body_idle: Duration::from_millis(80),
                grace: Duration::from_secs(1),
                min_body_rate: Some(4096),
            });
            let started = Instant::now();
            let err = slow_client
                .send_static_head_and_body(
                    &[h0, h1, h2, h3],
                    &body,
                    false,
                    true,
                    Duration::from_millis(80),
                    256 * 1024,
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(crate::slow::is_slow_write_error(&err));
            assert!(slow_client.was_aborted_slow());
            assert!(slow_client.is_closed());
            assert!(started.elapsed() < Duration::from_secs(1));

            // 5. Stalled poll_flush under NEEDS_FLUSH = true also respects idle
            // timeout and marks the connection closed.
            let mut flush_stall = Client::new(ScriptedVectoredStream::<true>::new([]), test_info());
            flush_stall.stream.stall_flush = true;
            let err = flush_stall
                .send_static_head_and_body(
                    &[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"],
                    b"ok",
                    false,
                    true,
                    Duration::from_millis(50),
                    256 * 1024,
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(flush_stall.is_closed());

            // 6. !keep_alive completes cleanly, returns body length, and marks
            // the connection closed so buffered/subsequent requests are never parsed.
            let mut close_client =
                Client::new(ScriptedVectoredStream::<true>::new([]), test_info());
            let mut reqs = &b"GET /1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\nGET /2 HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            close_client.buf.read_from(&mut reqs).await.unwrap();
            assert!(matches!(
                close_client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));
            let close_head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
            let sent = close_client
                .send_static_head_and_body(
                    &[close_head],
                    b"done",
                    false,
                    false,
                    Duration::from_secs(5),
                    256 * 1024,
                )
                .await
                .unwrap();
            assert_eq!(sent, 4);
            assert!(!close_client.was_aborted_slow());
            assert!(close_client.is_closed());
            assert_eq!(
                close_client.stream.written,
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
            );
            assert!(matches!(
                close_client.try_buffered_head(&Limits::default()),
                Some(HeadRead::Closed)
            ));
            assert!(matches!(
                close_client
                    .read_head(&ServerTimeouts::default(), &Limits::default())
                    .await,
                HeadRead::Closed
            ));
        });

        // 7. Fast Poll::Ready writes execute outside any Tokio runtime,
        // proving zero timer registrations and zero Box<Sleep> allocations on
        // the uncontended fast path.
        {
            use std::{future::Future, pin::pin, task::Waker};
            let mut fast_client = Client::new(ScriptedVectoredStream::<true>::new([]), test_info());
            fast_client.configure_write_watch(&ServerTimeouts {
                read_header: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                body_idle: Duration::from_secs(60),
                grace: Duration::from_secs(1),
                min_body_rate: Some(4096),
            });
            let mut cx = Context::from_waker(Waker::noop());
            {
                let fut = pin!(fast_client.send_static_head_and_body(
                    &[b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"],
                    b"ready",
                    false,
                    true,
                    Duration::from_secs(60),
                    256 * 1024,
                ));
                match fut.poll(&mut cx) {
                    Poll::Ready(Ok(5)) => {}
                    other => panic!("expected Ready(Ok(5)), got {other:?}"),
                }
            }
            assert!(fast_client.stall_sleep.is_none());
            assert_eq!(
                fast_client.stream.written,
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready"
            );
        }
    }

    #[test]
    fn send_static_head_and_body_64k_single_write_and_300k_32k_watched_chunks() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. 64 KiB body goes out in ONE single vectored write (head + full 64 KiB).
            let body_64k = vec![b'A'; 64 * 1024];
            let head_64k = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
            let mut c64 = Client::new(ScriptedVectoredStream::<false>::new([]), test_info());
            let sent = c64
                .send_static_head_and_body(
                    &[head_64k],
                    &body_64k,
                    false,
                    true,
                    Duration::from_secs(5),
                    crate::files::h1_static_chunk_size(body_64k.len()),
                )
                .await
                .unwrap();
            assert_eq!(sent, body_64k.len() as u64);
            assert_eq!(c64.stream.vectored_calls, 1);
            assert_eq!(c64.stream.written.len(), head_64k.len() + body_64k.len());

            // 2. 300 KiB body (vendor.js): head + first 32 KiB go out together vectored,
            // then subsequent 32 KiB chunks go through watched writes; stalling on
            // chunk 2 triggers RateWatch and sets `aborted_slow`.
            let body_300k = vec![b'V'; 300 * 1024];
            let head_300k = b"HTTP/1.1 200 OK\r\nContent-Length: 307200\r\n\r\n";
            let mut c300 = Client::new(
                ScriptedVectoredStream::<false>::new([
                    VectoredStep::Take(usize::MAX),
                    VectoredStep::StallForever,
                ]),
                test_info(),
            );
            c300.configure_write_watch(&ServerTimeouts {
                read_header: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                body_idle: Duration::from_millis(200),
                grace: Duration::from_secs(1),
                min_body_rate: Some(4096),
            });
            let started = Instant::now();
            let err = c300
                .send_static_head_and_body(
                    &[head_300k],
                    &body_300k,
                    false,
                    true,
                    Duration::from_millis(200),
                    crate::files::h1_static_chunk_size(body_300k.len()),
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(crate::slow::is_slow_write_error(&err));
            assert!(c300.was_aborted_slow());
            assert!(c300.is_closed());
            assert!(c300.stream.saw_multi_slice);
            assert_eq!(c300.stream.max_slices_seen, 2);
            assert_eq!(
                c300.stream.written.len(),
                head_300k.len() + crate::files::H1_LARGE_CHUNK,
                "only head + first 32 KiB chunk should have been written before chunk 2 stalled"
            );
            assert!(started.elapsed() < Duration::from_secs(1));

            // 3. Fast 300 KiB write completes in 10 watched writes (head+32 KiB + 8*32 KiB + 12 KiB).
            let mut c300_fast = Client::new(ScriptedVectoredStream::<false>::new([]), test_info());
            let sent = c300_fast
                .send_static_head_and_body(
                    &[head_300k],
                    &body_300k,
                    false,
                    true,
                    Duration::from_secs(5),
                    crate::files::h1_static_chunk_size(body_300k.len()),
                )
                .await
                .unwrap();
            assert_eq!(sent, body_300k.len() as u64);
            assert_eq!(c300_fast.stream.vectored_calls, 10);
            assert!(c300_fast.stream.saw_multi_slice);
            assert_eq!(
                c300_fast.stream.written.len(),
                head_300k.len() + body_300k.len()
            );
        });
    }

    #[test]
    fn oversized_recv_buf_and_head_are_released_after_large_head_requests() {
        struct SliceReadStream {
            chunks: std::collections::VecDeque<Vec<u8>>,
        }
        impl ReadReady for SliceReadStream {
            fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncRead for SliceReadStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if let Some(mut chunk) = self.chunks.pop_front() {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.chunks.push_front(chunk.split_off(n));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for SliceReadStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for SliceReadStream {}

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let limits = Limits::default();
            let timeouts = ServerTimeouts::default();

            // 1. Oversized (> 16 KiB) bodyless GET grows RecvBuf past POOLED
            //    (to 32 KiB) during read, then releases RecvBuf immediately
            //    after head.parse and resets oversized RequestHead on next idle.
            let big_val = "a".repeat(18 * 1024);
            let req = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX-Big: {big_val}\r\n\r\n");
            let mut client = Client::new(
                SliceReadStream {
                    chunks: std::collections::VecDeque::from([
                        req.as_bytes()[..9000].to_vec(),
                        req.as_bytes()[9000..].to_vec(),
                    ]),
                },
                test_info(),
            );
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(
                client.buf.capacity(),
                0,
                "empty oversized RecvBuf must be released immediately after head.parse"
            );
            assert!(client.oversized_head, "large head flagged for idle reset");
            assert_eq!(
                client.head.header(b"x-big").map(<[u8]>::len),
                Some(18 * 1024)
            );

            // Transitioning into the next idle wait (EOF) resets oversized head.
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Closed
            ));
            assert!(
                !client.oversized_head,
                "oversized RequestHead must reset at idle boundary"
            );

            // 2. Oversized head with Content-Length > 0 whose body has not
            //    arrived yet (buf is empty and capacity > POOLED) also releases
            //    the 32 KiB RecvBuf right after head.parse instead of pinning it.
            let post = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nX-Big: {big_val}\r\n\r\n"
            );
            let mut post_client = Client::new(
                SliceReadStream {
                    chunks: std::collections::VecDeque::from([
                        post.as_bytes()[..9000].to_vec(),
                        post.as_bytes()[9000..].to_vec(),
                    ]),
                },
                test_info(),
            );
            assert!(matches!(
                post_client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(
                post_client.buf.capacity(),
                0,
                "oversized (> POOLED) empty RecvBuf must release even before body arrives"
            );
        });
    }

    #[test]
    fn request_head_shrinks_to_4096_after_12k_header_on_keep_alive_and_pipelined_socket() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let limits = Limits::default();
            let timeouts = ServerTimeouts::default();
            let pad_12k = "x".repeat(12 * 1024);
            let req_12k =
                format!("GET /big HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad_12k}\r\n\r\n");
            let req_small = b"GET /small HTTP/1.1\r\nHost: localhost\r\n\r\n";

            // 1. Sequential keep-alive over a real TCP socket: 12 KiB head
            //    followed by a small head shrinks RequestHead to <= 4096 B
            //    while keeping the buffer warm (capacity > 0, no cold discard).
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (server_tcp, remote) = listener.accept().await.unwrap();
            let mut client = Client::new(server_tcp, ConnInfo::new(remote, 8080, false, None));

            caph_http::io::write_all(&mut peer, req_12k.as_bytes())
                .await
                .unwrap();
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(client.head.target(), b"/big");
            assert_eq!(
                client.head.header(b"x-pad").map(<[u8]>::len),
                Some(12 * 1024)
            );
            assert!(client.oversized_head);
            let (big_buf_cap, _, _) = client.head.capacities();
            assert!(
                big_buf_cap >= 12 * 1024,
                "12 KiB head must grow buf capacity: {big_buf_cap}"
            );

            caph_http::io::write_all(&mut peer, req_small)
                .await
                .unwrap();
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(client.head.target(), b"/small");
            assert!(!client.oversized_head);
            let (shrunk_buf, shrunk_hdrs, shrunk_toks) = client.head.capacities();
            assert!(
                shrunk_buf > 0 && shrunk_buf <= super::HEAD_MAX_RETAIN_BYTES,
                "expected warm shrunk buf capacity in 1..=4096, got {shrunk_buf}"
            );
            assert!(shrunk_hdrs <= super::HEAD_MAX_RETAIN_HEADERS);
            assert!(shrunk_toks <= super::HEAD_MAX_RETAIN_TOKENS);

            // 2. Pipelined keep-alive: 12 KiB head + small head in one write
            //    must STILL shrink RequestHead on try_buffered_head (never
            //    pinning 16 KiB across pipelined bursts).
            let mut pipelined = Vec::with_capacity(req_12k.len() + req_small.len());
            pipelined.extend_from_slice(req_12k.as_bytes());
            pipelined.extend_from_slice(req_small);
            caph_http::io::write_all(&mut peer, &pipelined)
                .await
                .unwrap();
            assert!(matches!(
                client.read_head(&timeouts, &limits).await,
                HeadRead::Ready
            ));
            assert_eq!(client.head.target(), b"/big");
            assert!(client.oversized_head);
            assert!(client.head.capacities().0 >= 12 * 1024);

            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(client.head.target(), b"/small");
            assert!(!client.oversized_head);
            let (pipe_buf, pipe_hdrs, pipe_toks) = client.head.capacities();
            assert!(
                pipe_buf > 0 && pipe_buf <= super::HEAD_MAX_RETAIN_BYTES,
                "pipelined follow-up must shrink buf to <= 4096, got {pipe_buf}"
            );
            assert!(pipe_hdrs <= super::HEAD_MAX_RETAIN_HEADERS);
            assert!(pipe_toks <= super::HEAD_MAX_RETAIN_TOKENS);
        });
    }

    #[test]
    fn try_borrow_buffered_body_handles_length_single_and_multi_chunk_trailers_errors_and_pipelining()
     {
        use super::{BufferedBody, BufferedBodyError};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let limits = Limits::default();
            let mut client = Client::new(DeferredFlush::new(), test_info());
            let mut out = Vec::new();

            // 1. Exact buffered Content-Length body with pipelined GET behind it:
            //    zero-copy borrow directly into `client.buf`, consumed only by
            //    `finish_buffered_body`.
            let mut wire = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nhello worldGET /next HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            client.buf.read_from(&mut wire).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(64, &mut out),
                Ok(BufferedBody::Borrowed {
                    start: 0,
                    len: 11,
                    consumed: 11,
                })
            );
            assert!(out.is_empty(), "zero-copy borrow must not copy into out");
            assert_eq!(&client.buf.as_slice()[0..11], b"hello world");
            assert!(client.body.is_done());
            client.finish_buffered_body(11);
            assert_eq!(
                client.buf.as_slice(),
                b"GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n"
            );
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(client.head.target(), b"/next");
            assert!(client.buf.is_empty());

            // 2. Exact buffered Content-Length body with nothing behind it releases RecvBuf.
            let mut single = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n1234"[..];
            client.buf.read_from(&mut single).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(4, &mut out),
                Ok(BufferedBody::Borrowed {
                    start: 0,
                    len: 4,
                    consumed: 4,
                })
            );
            assert_eq!(&client.buf.as_slice()[0..4], b"1234");
            client.finish_buffered_body(4);
            assert_eq!(client.buf.capacity(), 0);

            // 3. Content-Length > max_bytes returns TooLarge without consuming body.
            let mut too_big = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n0123456789"[..];
            client.buf.read_from(&mut too_big).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(9, &mut out),
                Err(BufferedBodyError::TooLarge)
            );
            assert_eq!(client.buf.as_slice(), b"0123456789");
            client.buf.consume(10);

            // 4. Split/partial Content-Length body returns NeedMore leaving buf untouched.
            let mut partial = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n01234"[..];
            client.buf.read_from(&mut partial).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(64, &mut out),
                Ok(BufferedBody::NeedMore)
            );
            assert_eq!(client.buf.as_slice(), b"01234");
            assert!(!client.body.is_done());
            client.buf.consume(5);

            // 5. Expect: 100-continue bails out to async path.
            let mut expect = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nab"[..];
            client.buf.read_from(&mut expect).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(64, &mut out),
                Ok(BufferedBody::NeedMore)
            );
            client.buf.consume(2);

            // 6. Single-chunk complete chunked body with chunk ext, trailers, and
            //    pipelined next request -> zero-copy Borrowed + preserves trailers & next req!
            let mut single_chunk = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2;e=1\r\n20\r\n0\r\nX-Check: ok\r\nContent-Length: 99\r\n\r\nGET /pipe HTTP/1.1\r\nHost: localhost\r\n\r\n"[..];
            client.buf.read_from(&mut single_chunk).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            let res = client.try_borrow_buffered_body(64, &mut out).unwrap();
            let BufferedBody::Borrowed {
                start,
                len,
                consumed,
            } = res
            else {
                panic!("expected zero-copy Borrowed for single chunk, got {res:?}");
            };
            assert!(out.is_empty(), "single chunk must not copy into out");
            assert_eq!(&client.buf.as_slice()[start..start + len], b"20");
            assert!(client.body.is_done());
            assert_eq!(client.body.trailers(), b"X-Check: ok\r\n");
            client.finish_buffered_body(consumed);
            assert_eq!(
                client.buf.as_slice(),
                b"GET /pipe HTTP/1.1\r\nHost: localhost\r\n\r\n"
            );
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(client.head.target(), b"/pipe");

            // 7. Empty chunked body (`0\r\n\r\n`) + pipelined bytes -> Empty { consumed: 5 }.
            let mut empty_chunk = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nNEXT"[..];
            client.buf.read_from(&mut empty_chunk).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(0, &mut out),
                Ok(BufferedBody::Empty { consumed: 5 })
            );
            assert!(client.body.is_done());
            client.finish_buffered_body(5);
            assert_eq!(client.buf.as_slice(), b"NEXT");
            client.buf.consume(4);

            // 8. Multi-chunk complete small body (<= 4 KiB) + pipelined trailing bytes -> Collected.
            let mut multi_chunk = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\nTAIL"[..];
            client.buf.read_from(&mut multi_chunk).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(64, &mut out),
                Ok(BufferedBody::Collected { consumed: 24 })
            );
            assert_eq!(out, b"Wikipedia");
            assert!(client.body.is_done());
            client.finish_buffered_body(24);
            assert_eq!(client.buf.as_slice(), b"TAIL");
            client.buf.consume(4);

            // 9. Incomplete chunked body (both single-chunk missing terminator and
            //    multi-chunk missing final CRLF) -> NeedMore, leaving buf & Decoder untouched.
            for partial_chunk in [
                &b"2\r\nhi\r\n0\r\n"[..],
                b"4\r\nWiki\r\n5\r\nped",
                b"2\r\nhi\r\n1\r\n!\r\n0\r\n",
            ] {
                let mut raw = b"POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                raw.extend_from_slice(partial_chunk);
                let mut src = raw.as_slice();
                client.buf.read_from(&mut src).await.unwrap();
                assert!(matches!(
                    client.try_buffered_head(&limits),
                    Some(HeadRead::Ready)
                ));
                assert_eq!(
                    client.try_borrow_buffered_body(64, &mut out),
                    Ok(BufferedBody::NeedMore)
                );
                assert_eq!(client.buf.as_slice(), partial_chunk);
                assert!(!client.body.is_done());
                client.buf.consume(partial_chunk.len());
            }

            // 10. Chunked body exceeding max_bytes -> TooLarge (`413`).
            let mut over_max = &b"POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"[..];
            client.buf.read_from(&mut over_max).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            assert_eq!(
                client.try_borrow_buffered_body(5, &mut out),
                Err(BufferedBodyError::TooLarge)
            );
            client.buf.consume(client.buf.len());

            // 11. Chunked body > 4 KiB sync cap (but <= max_bytes) -> NeedMore untouched.
            let big_chunk = format!(
                "POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                5000,
                "a".repeat(5000)
            );
            let mut big_src = big_chunk.as_bytes();
            client.buf.read_from(&mut big_src).await.unwrap();
            assert!(matches!(
                client.try_buffered_head(&limits),
                Some(HeadRead::Ready)
            ));
            let before_len = client.buf.len();
            assert_eq!(
                client.try_borrow_buffered_body(64 * 1024, &mut out),
                Ok(BufferedBody::NeedMore)
            );
            assert_eq!(client.buf.len(), before_len);
            assert!(!client.body.is_done());
            client.buf.consume(before_len);

            // 12. Malformed chunked framing and malformed trailers -> Malformed (`400`).
            for bad_body in [
                &b"zz\r\n"[..],
                b"2\r\nhiXX0\r\n\r\n",
                b"2 \r\nhi\r\n0\r\n\r\n",
                b"2\r\nhi\r\n0\r\nBad Header: x\r\n\r\n",
                b"2\r\nhi\r\n0\r\n folded: x\r\n\r\n",
                b"11111111111111111\r\n",
            ] {
                let mut raw = b"POST /m HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                raw.extend_from_slice(bad_body);
                let mut src = raw.as_slice();
                client.buf.read_from(&mut src).await.unwrap();
                assert!(matches!(
                    client.try_buffered_head(&limits),
                    Some(HeadRead::Ready)
                ));
                assert_eq!(
                    client.try_borrow_buffered_body(64, &mut out),
                    Err(BufferedBodyError::Malformed),
                    "must reject malformed chunked body {bad_body:?}"
                );
                client.buf.consume(client.buf.len());
            }
        });
    }

    #[test]
    fn send_contiguous_response_handles_scalar_partial_flush_slow_rate_and_close() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let wire = b"HTTP/1.1 200 OK\r\ndate: Thu, 01 Jan 1970 00:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n55";

            // 1. Plain TCP (NEEDS_FLUSH=false): single scalar write, 0 flushes, !last_write_yielded.
            let mut tcp = Client::new(ScriptedVectoredStream::<false>::new([]), test_info());
            tcp.send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(tcp.stream.written, wire);
            assert_eq!(tcp.stream.flush_calls, 0);
            assert!(!tcp.stream.saw_multi_slice);
            assert!(!tcp.last_write_yielded());
            assert!(!tcp.is_closed());

            // 2. Partial write + Poll::Pending + NEEDS_FLUSH=true flushes and sets last_write_yielded.
            let mut tls = Client::new(
                ScriptedVectoredStream::<true>::new([
                    VectoredStep::Take(15),
                    VectoredStep::PendingOnce,
                    VectoredStep::Take(20),
                    VectoredStep::Take(usize::MAX),
                ]),
                test_info(),
            );
            tls.send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(tls.stream.written, wire);
            assert_eq!(tls.stream.flush_calls, 1);
            assert!(tls.last_write_yielded());
            assert!(!tls.is_closed());

            // 3. !keep_alive marks closed and subsequent writes fail with BrokenPipe.
            tls.send_contiguous_response(b"HTTP/1.1 204 No Content\r\n\r\n", false, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(tls.is_closed());
            let err = tls
                .send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

            // 4. RateWatch template cached per generation trips slow write abort cleanly.
            let mut slow = Client::new(
                ScriptedVectoredStream::<false>::new([
                    VectoredStep::Take(8),
                    VectoredStep::StallForever,
                ]),
                test_info(),
            );
            let timeouts = ServerTimeouts {
                read_header: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                body_idle: Duration::from_millis(80),
                grace: Duration::from_secs(1),
                min_body_rate: Some(4096),
            };
            slow.configure_write_watch_for_generation(1, &timeouts);
            let first_tpl = slow.write_watch_template;
            slow.configure_write_watch_for_generation(1, &timeouts);
            assert_eq!(slow.write_watch_template, first_tpl);
            assert_eq!(slow.write_watch, first_tpl);
            let err = slow
                .send_contiguous_response(wire, true, Duration::from_millis(80))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(crate::slow::is_slow_write_error(&err));
            assert!(slow.was_aborted_slow());
            assert!(slow.is_closed());

            // 5. Config generation bump refreshes template with updated timeouts.
            let mut reloaded = Client::new(ScriptedVectoredStream::<false>::new([]), test_info());
            reloaded.configure_write_watch_for_generation(1, &timeouts);
            assert!(reloaded.write_watch.is_enabled());
            let disabled = ServerTimeouts {
                min_body_rate: None,
                ..timeouts
            };
            reloaded.configure_write_watch_for_generation(2, &disabled);
            assert!(!reloaded.write_watch.is_enabled());
            assert_eq!(reloaded.write_watch_gen, 2);
        });
    }

    #[test]
    fn lazy_quiet_timer_skips_forward_reset_honors_earlier_shrink_and_expires_at_logical_deadline()
    {
        use std::future::Future;
        use std::task::Waker;

        use super::{Quiet, QuietState, quiet_before_lazy};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Advancing logical_at > registered_at MUST NOT reset the Sleep deadline.
            let mut timer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut state = QuietState::new();
            let base = Instant::now();
            let t1 = base + Duration::from_millis(60);
            let t2 = base + Duration::from_millis(120);
            let mut cx = Context::from_waker(Waker::noop());
            {
                let mut f1 = std::pin::pin!(quiet_before_lazy(
                    t1,
                    Some(base),
                    timer.as_mut(),
                    &mut state,
                    std::future::pending::<()>(),
                ));
                assert!(f1.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(state.registered_at(), Some(t1));
            let armed_deadline_1 = timer.as_ref().deadline();

            {
                let mut f2 = std::pin::pin!(quiet_before_lazy(
                    t2,
                    Some(base + Duration::from_millis(5)),
                    timer.as_mut(),
                    &mut state,
                    std::future::pending::<()>(),
                ));
                assert!(f2.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(
                state.registered_at(),
                Some(t1),
                "advancing logical_at > registered_at must NOT reset timer"
            );
            assert_eq!(timer.as_ref().deadline(), armed_deadline_1);

            // 2. When earlier t1 fires while now < t2, lazy timer rearms to t2
            //    and expires right at t2 (not early at t1!).
            let started = Instant::now();
            let res = quiet_before_lazy(
                t2,
                Some(started),
                timer.as_mut(),
                &mut state,
                std::future::pending::<()>(),
            )
            .await;
            assert_eq!(res, Err(()));
            assert!(
                Instant::now() >= t2,
                "must not park early when earlier timer fires before logical_at"
            );

            // 3. Moving logical_at EARLIER than registered_at DOES reset immediately.
            let now = Instant::now();
            let far = now + Duration::from_secs(5);
            let near = now + Duration::from_millis(40);
            {
                let mut f_far = std::pin::pin!(quiet_before_lazy(
                    far,
                    Some(now),
                    timer.as_mut(),
                    &mut state,
                    std::future::pending::<()>(),
                ));
                assert!(f_far.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(state.registered_at(), Some(far));

            let shrink_start = Instant::now();
            let res = quiet_before_lazy(
                near,
                Some(shrink_start),
                timer.as_mut(),
                &mut state,
                std::future::pending::<()>(),
            )
            .await;
            assert_eq!(res, Err(()));
            let shrink_elapsed = shrink_start.elapsed();
            assert!(
                shrink_elapsed >= Duration::from_millis(30)
                    && shrink_elapsed < Duration::from_millis(500),
                "shrunk logical_at must fire at ~40ms, not wait 5s: {shrink_elapsed:?}"
            );

            // 4. Quiet::Burst with retained RecvBuf reads directly without read_ready,
            //    retains POOLED buffer across active requests, and releases on Park.
            struct BurstStream {
                chunks: std::collections::VecDeque<Option<Vec<u8>>>,
                ready_polls: usize,
            }
            impl ReadReady for BurstStream {
                fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                    self.ready_polls += 1;
                    Poll::Ready(Ok(()))
                }
            }
            impl AsyncRead for BurstStream {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    _: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.chunks.front() {
                        Some(Some(_)) => {
                            let data = self.chunks.pop_front().unwrap().unwrap();
                            buf.put_slice(&data);
                            Poll::Ready(Ok(()))
                        }
                        Some(None) => Poll::Pending,
                        None => Poll::Ready(Ok(())),
                    }
                }
            }
            impl AsyncWrite for BurstStream {
                fn poll_write(
                    self: Pin<&mut Self>,
                    _: &mut Context<'_>,
                    b: &[u8],
                ) -> Poll<io::Result<usize>> {
                    Poll::Ready(Ok(b.len()))
                }
                fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }
            impl Stream for BurstStream {}

            let mut client = Client::new(
                BurstStream {
                    chunks: std::collections::VecDeque::from([
                        Some(b"GET /1 HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()),
                        Some(b"GET /2 HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()),
                        None,
                    ]),
                    ready_polls: 0,
                },
                test_info(),
            );
            client.set_retain_burst_buf(true);
            let timeouts = ServerTimeouts::default();
            let limits = Limits::default();
            let mut qstate = QuietState::new();
            let mut qtimer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));

            let now = Instant::now();
            assert!(matches!(
                client
                    .read_head_park(
                        &timeouts,
                        &limits,
                        Quiet::Burst {
                            until: now + Duration::from_millis(50),
                            now,
                            timer: qtimer.as_mut(),
                            state: &mut qstate,
                        },
                    )
                    .await,
                HeadRead::Ready
            ));
            assert_eq!(
                client.stream.ready_polls, 0,
                "Quiet::Burst skips read_ready"
            );
            assert_eq!(
                client.buf.capacity(),
                caph_http::buf::POOLED,
                "active burst retains POOLED RecvBuf across request"
            );

            let now = Instant::now();
            assert!(matches!(
                client
                    .read_head_park(
                        &timeouts,
                        &limits,
                        Quiet::Burst {
                            until: now + Duration::from_millis(50),
                            now,
                            timer: qtimer.as_mut(),
                            state: &mut qstate,
                        },
                    )
                    .await,
                HeadRead::Ready
            ));
            assert_eq!(client.stream.ready_polls, 0);
            assert_eq!(client.head.target(), b"/2");

            // Parking on quiet boundary releases RecvBuf immediately (zero idle pin).
            let now = Instant::now();
            assert!(matches!(
                client
                    .read_head_park(
                        &timeouts,
                        &limits,
                        Quiet::Burst {
                            until: now + Duration::from_millis(25),
                            now,
                            timer: qtimer.as_mut(),
                            state: &mut qstate,
                        },
                    )
                    .await,
                HeadRead::Park
            ));
            assert_eq!(
                client.buf.capacity(),
                0,
                "parking must release RecvBuf immediately"
            );
        });
    }

    #[test]
    fn send_contiguous_response_try_write_complete_partial_wouldblock_and_rate_watch() {
        use std::cell::RefCell;

        use super::SyncWriteAttempt;

        #[derive(Clone, Copy)]
        enum SyncMode {
            Complete,
            Partial(usize),
            WouldBlock,
        }

        struct ScriptedTryWriteStream {
            mode: SyncMode,
            sync_calls: RefCell<usize>,
            async_calls: usize,
            stall_async_forever: bool,
            written: RefCell<Vec<u8>>,
        }

        impl ScriptedTryWriteStream {
            fn new(mode: SyncMode, stall_async_forever: bool) -> Self {
                Self {
                    mode,
                    sync_calls: RefCell::new(0),
                    async_calls: 0,
                    stall_async_forever,
                    written: RefCell::new(Vec::new()),
                }
            }
        }

        impl AsyncRead for ScriptedTryWriteStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for ScriptedTryWriteStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.async_calls += 1;
                if self.stall_async_forever {
                    return Poll::Pending;
                }
                self.written.borrow_mut().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl ReadReady for ScriptedTryWriteStream {
            fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl Stream for ScriptedTryWriteStream {
            const NEEDS_FLUSH: bool = false;

            fn try_write_fast(&self, wire: &[u8]) -> Option<SyncWriteAttempt> {
                *self.sync_calls.borrow_mut() += 1;
                match self.mode {
                    SyncMode::Complete => {
                        self.written.borrow_mut().extend_from_slice(wire);
                        Some(SyncWriteAttempt::Complete)
                    }
                    SyncMode::Partial(n) => {
                        let take = n.min(wire.len());
                        self.written.borrow_mut().extend_from_slice(&wire[..take]);
                        Some(SyncWriteAttempt::Partial(take))
                    }
                    SyncMode::WouldBlock => Some(SyncWriteAttempt::WouldBlock),
                }
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let wire =
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";

            // 1. Complete try_write skips async write_slice_chunk completely.
            let mut complete = Client::new(
                ScriptedTryWriteStream::new(SyncMode::Complete, true),
                test_info(),
            );
            complete
                .send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(*complete.stream.sync_calls.borrow(), 1);
            assert_eq!(complete.stream.async_calls, 0);
            assert_eq!(complete.stream.written.borrow().as_slice(), wire);
            assert!(!complete.last_write_yielded());
            assert!(!complete.is_closed());

            // 2. Partial try_write advances to &wire[n..] with ZERO prefix retransmission.
            let mut partial = Client::new(
                ScriptedTryWriteStream::new(SyncMode::Partial(17), false),
                test_info(),
            );
            partial
                .send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(*partial.stream.sync_calls.borrow(), 1);
            assert_eq!(partial.stream.async_calls, 1);
            assert_eq!(
                partial.stream.written.borrow().as_slice(),
                wire,
                "exact bytes written without duplicating prefix"
            );

            // 3. Partial try_write + stalled suffix triggers RateWatch abort cleanly.
            let mut slow_partial = Client::new(
                ScriptedTryWriteStream::new(SyncMode::Partial(12), true),
                test_info(),
            );
            let timeouts = ServerTimeouts {
                read_header: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                body_idle: Duration::from_millis(80),
                grace: Duration::from_secs(1),
                min_body_rate: Some(4096),
            };
            slow_partial.configure_write_watch_for_generation(1, &timeouts);
            let err = slow_partial
                .send_contiguous_response(wire, true, Duration::from_millis(80))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(crate::slow::is_slow_write_error(&err));
            assert!(slow_partial.was_aborted_slow());
            assert!(slow_partial.is_closed());
            assert_eq!(slow_partial.stream.written.borrow().as_slice(), &wire[..12]);

            // 4. WouldBlock falls through to async write_slice_chunk with full wire.
            let mut blocked = Client::new(
                ScriptedTryWriteStream::new(SyncMode::WouldBlock, false),
                test_info(),
            );
            blocked
                .send_contiguous_response(wire, false, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(*blocked.stream.sync_calls.borrow(), 1);
            assert_eq!(blocked.stream.async_calls, 1);
            assert_eq!(blocked.stream.written.borrow().as_slice(), wire);
            assert!(blocked.is_closed());

            // 5. Real loopback TcpStream hits try_write fast path cleanly once writable.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            server.writable().await.unwrap();
            let mut real_client = Client::new(server, test_info());
            real_client
                .send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(!real_client.last_write_yielded());
            let mut got = Vec::new();
            while got.len() < wire.len() {
                let n = caph_http::io::read_buf(&mut peer, &mut got).await.unwrap();
                assert!(n > 0);
            }
            assert_eq!(got.as_slice(), wire);

            // 6. send_pending_suffix writes ONLY suffix and honors RateWatch + close.
            let mut pending = Client::new(
                ScriptedTryWriteStream::new(SyncMode::Complete, false),
                test_info(),
            );
            pending.configure_write_watch_for_generation(1, &timeouts);
            pending
                .send_pending_suffix(&wire[17..], 17, false, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(pending.stream.async_calls, 1);
            assert_eq!(pending.stream.written.borrow().as_slice(), &wire[17..]);
            assert!(pending.is_closed());
        });
    }

    #[test]
    fn is_flushed_skips_redundant_flush_when_drained_and_flushes_when_wants_write() {
        use std::sync::Arc;

        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };

        /// Stream with `NEEDS_FLUSH = true` mimicking `TlsStream`: when
        /// `drain_on_write` is true, writes drain immediately (`wants_write == false`),
        /// whereas when false, bytes remain buffered (`wants_write == true`) until
        /// `poll_flush` drains them.
        struct FlushAwareStream {
            drain_on_write: bool,
            wants_write: bool,
            buffered: Vec<u8>,
            flushed: Vec<u8>,
            flush_calls: usize,
        }

        impl FlushAwareStream {
            fn new(drain_on_write: bool) -> Self {
                Self {
                    drain_on_write,
                    wants_write: false,
                    buffered: Vec::new(),
                    flushed: Vec::new(),
                    flush_calls: 0,
                }
            }
        }

        impl ReadReady for FlushAwareStream {
            fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncRead for FlushAwareStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for FlushAwareStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.drain_on_write {
                    self.flushed.extend_from_slice(data);
                    self.wants_write = false;
                } else {
                    self.buffered.extend_from_slice(data);
                    self.wants_write = !self.buffered.is_empty();
                }
                Poll::Ready(Ok(data.len()))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut total = 0usize;
                for s in bufs {
                    if self.drain_on_write {
                        self.flushed.extend_from_slice(s);
                    } else {
                        self.buffered.extend_from_slice(s);
                    }
                    total += s.len();
                }
                self.wants_write = !self.buffered.is_empty();
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flush_calls += 1;
                let drained = std::mem::take(&mut self.buffered);
                self.flushed.extend_from_slice(&drained);
                self.wants_write = false;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for FlushAwareStream {
            const NEEDS_FLUSH: bool = true;

            fn is_flushed(&self) -> bool {
                !self.wants_write
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Drained stream (`is_flushed() == true`) skips redundant flushes
            //    across contiguous, vectored static, BodySink, and Downstream paths.
            let mut drained = Client::new(FlushAwareStream::new(true), test_info());
            let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            drained
                .send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            drained
                .send_static_head_and_body(
                    &[b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"],
                    b"body",
                    false,
                    true,
                    Duration::from_secs(5),
                    64 * 1024,
                )
                .await
                .unwrap();
            let mut req =
                &b"PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n"[..];
            drained.buf.read_from(&mut req).await.unwrap();
            assert!(matches!(
                drained.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));
            drained.continue_100().await.unwrap();
            drained.interim(103, &|_| {}).await.unwrap();
            drained
                .start(
                    &ResponseStart {
                        status: 200,
                        reason: b"OK",
                        length: BodyLength::Known(3),
                        bodiless_length: None,
                        keep_alive: true,
                        upgrade: None,
                        flush: true,
                    },
                    &|_| {},
                )
                .await
                .unwrap();
            drained.data(b"xyz").await.unwrap();
            drained.end(b"").await.unwrap();
            assert_eq!(
                drained.stream.flush_calls, 0,
                "drained stream with is_flushed() == true must skip redundant poll_flush"
            );
            assert!(drained.stream.buffered.is_empty());
            assert!(drained.stream.flushed.ends_with(b"xyz"));

            // 2. Backpressured stream (`wants_write == true` -> `is_flushed() == false`)
            //    MUST still flush so zero buffered bytes are ever stranded.
            let mut buffered = Client::new(FlushAwareStream::new(false), test_info());
            buffered
                .send_contiguous_response(wire, true, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(buffered.stream.flush_calls, 1);
            assert!(buffered.stream.buffered.is_empty());
            assert_eq!(buffered.stream.flushed, wire);

            buffered
                .send_static_head_and_body(
                    &[b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"],
                    b"body",
                    false,
                    true,
                    Duration::from_secs(5),
                    64 * 1024,
                )
                .await
                .unwrap();
            assert_eq!(buffered.stream.flush_calls, 2);
            assert!(buffered.stream.buffered.is_empty());

            let mut req2 =
                &b"PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n"[..];
            buffered.buf.read_from(&mut req2).await.unwrap();
            assert!(matches!(
                buffered.try_buffered_head(&Limits::default()),
                Some(HeadRead::Ready)
            ));
            buffered.continue_100().await.unwrap();
            assert_eq!(buffered.stream.flush_calls, 3);
            assert!(buffered.stream.buffered.is_empty());

            buffered.interim(103, &|_| {}).await.unwrap();
            assert_eq!(buffered.stream.flush_calls, 4);
            assert!(buffered.stream.buffered.is_empty());

            buffered
                .start(
                    &ResponseStart {
                        status: 200,
                        reason: b"OK",
                        length: BodyLength::Known(3),
                        bodiless_length: None,
                        keep_alive: true,
                        upgrade: None,
                        flush: true,
                    },
                    &|_| {},
                )
                .await
                .unwrap();
            assert_eq!(buffered.stream.flush_calls, 5);
            assert!(buffered.stream.buffered.is_empty());

            buffered.data(b"xyz").await.unwrap();
            assert_eq!(buffered.stream.flush_calls, 6);
            assert!(buffered.stream.buffered.is_empty());
            assert!(buffered.stream.flushed.ends_with(b"xyz"));

            // 3. Real `ServerTls<TcpStream>` and `ServerTcpTls` preserve
            //    `NEEDS_FLUSH = true` and mirror `!wants_write()` via `is_flushed()`.
            const { assert!(<caph_tls::ServerTls<tokio::net::TcpStream> as Stream>::NEEDS_FLUSH) };
            const { assert!(<caph_tls::ServerTcpTls as Stream>::NEEDS_FLUSH) };

            let issued =
                caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[])
                    .unwrap();
            let cert_key = caph_tls::store::certified_key(
                vec![CertificateDer::from(issued.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8.clone())),
            )
            .unwrap();
            let mut certs = caph_tls::Certs::default();
            certs.insert("localhost", cert_key);
            let store = Arc::new(caph_tls::CertStore::new());
            store.replace_files(certs);
            let srv_cfg = caph_tls::config::server_config(store, &[b"http/1.1"]).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let cli_cfg = caph_tls::config::client_config(roots, &[b"http/1.1"]).unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cli_task = tokio::spawn(async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let mut tls = caph_tls::connect(
                    tcp,
                    cli_cfg,
                    ServerName::try_from("localhost").unwrap(),
                )
                .await
                .unwrap();
                let mut got = Vec::new();
                while got.len() < wire.len() + 6 {
                    let n = caph_http::io::read_buf(&mut tls, &mut got).await.unwrap();
                    assert!(n > 0);
                }
                got
            });
            let (srv_tcp, _) = listener.accept().await.unwrap();
            let srv_tls = caph_tls::accept(srv_tcp, srv_cfg).await.unwrap();
            let mut tls_client = Client::new(srv_tls, test_info());
            assert!(
                tls_client.stream.is_flushed(),
                "freshly handshaked ServerTls starts drained"
            );
            // Stage ciphertext without flushing: wants_write() becomes true and is_flushed() false.
            let staged = tls_client
                .stream
                .stage_write_vectored(&[io::IoSlice::new(b"STAGED")])
                .unwrap();
            assert_eq!(staged, 6);
            assert!(tls_client.stream.wants_write());
            assert!(!tls_client.stream.is_flushed());
            // Sending contiguous response drains both staged and new ciphertext cleanly.
            tls_client
                .send_contiguous_response(wire, false, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(tls_client.stream.is_flushed());
            let got = cli_task.await.unwrap();
            let mut expected = b"STAGED".to_vec();
            expected.extend_from_slice(wire);
            assert_eq!(got, expected);
        });
    }
}
