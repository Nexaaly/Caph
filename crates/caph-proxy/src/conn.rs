//! One HTTP/1.x client connection: its stream, reusable buffers, head reading
//! with the idle and header timeouts (the slowloris defense), and the
//! [`Downstream`] implementation handlers use to answer it.

use std::{
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    time::{Duration, Instant},
};

use caph_config::ServerTimeouts;
use caph_http::{
    buf::{RecvBuf, Scratch},
    h1::{Decoder, Framing, HeadError, Limits, RequestHead, Version, write},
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
};

/// Anything a connection can run over: plain TCP or TLS.
pub trait Stream: AsyncRead + AsyncWrite + ReadReady + Unpin + Send {
    /// Whether `poll_flush` can buffer bytes that need flushing on the wire.
    /// `TcpStream::poll_flush` is a no-op in Tokio, so plain TCP skips the
    /// watched flush wrapper completely.
    const NEEDS_FLUSH: bool = true;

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
}

impl Stream for tokio::net::TcpStream {
    const NEEDS_FLUSH: bool = false;

    fn as_tcp(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }

    fn raw_fd(&self) -> Option<RawFd> {
        Some(self.as_raw_fd())
    }
}

impl Stream for caph_tls::TlsStream<tokio::net::TcpStream, rustls::ServerConnection> {
    fn raw_fd(&self) -> Option<RawFd> {
        Some(self.get_ref().as_raw_fd())
    }
}

/// Request bodies we answer without reading are drained up to this size so
/// the connection can be reused; larger ones close the connection instead.
const DRAIN_LIMIT: u64 = 64 * 1024;
/// Cumulative time limit for draining an unread request body (RFC 9112 section 9.6).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Body bytes that go out in the same write as a still-buffered head.
const COALESCE_LIMIT: usize = 64 * 1024;
/// Initial and retained capacity for `Client::out` so idle TLS connections do
/// not keep 64–128 KiB after coalescing a large response.
const OUT_INIT_CAP: usize = 1024;
const OUT_MAX_CAP: usize = 4096;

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
    /// Cap passed to `RateWatch::next_wait` on write backpressure.
    write_idle: Duration,
    /// Lazily allocated stall timer reused across backpressure cycles on this
    /// connection so keep-alive responses do not reallocate per `EAGAIN`.
    stall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Set ONLY on confirmed slow-attack aborts so connection teardown applies
    /// `SO_LINGER(1, 0)` RST and skips graceful `SHUTDOWN_TIMEOUT`.
    aborted_slow: bool,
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

/// How a plain connection waits for its next request before it parks.
pub enum Quiet<'t> {
    /// Up to an absolute boundary, with the connection's own timer: moving a
    /// pending timer later does not wake the runtime's driver, while a new
    /// timer that is the worker's earliest does (an eventfd write and an extra
    /// epoll_wait per request on a lightly loaded worker).
    Until(Instant, std::pin::Pin<&'t mut tokio::time::Sleep>),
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
            write_idle: Duration::from_secs(60),
            stall_sleep: None,
            aborted_slow: false,
        }
    }

    /// Arms a fresh per-response sustained write rate watch from `timeouts`.
    pub(crate) fn configure_write_watch(&mut self, timeouts: &ServerTimeouts) {
        self.write_watch = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
        self.write_idle = timeouts.body_idle;
    }

    pub(crate) fn was_aborted_slow(&self) -> bool {
        self.aborted_slow
    }

    pub(crate) fn mark_aborted_slow(&mut self) {
        self.aborted_slow = true;
    }

    #[inline]
    fn check_slow(&mut self, res: std::io::Result<()>) -> std::io::Result<()> {
        if let Err(ref e) = res {
            self.mark_slow_if(e);
        }
        res
    }

    #[cold]
    #[inline(never)]
    fn mark_slow_if(&mut self, e: &std::io::Error) {
        if is_slow_write_error(e) {
            self.aborted_slow = true;
        }
    }

    fn trim_out(&mut self) {
        self.out.clear();
        if self.out.capacity() > OUT_MAX_CAP {
            self.out.shrink_to(OUT_INIT_CAP);
        }
    }

    /// Plain pipelining can finish an already buffered head without building
    /// a timed read future. Incomplete bytes still enter the normal header
    /// deadline path; parsing errors are never treated as a quiet boundary.
    pub(crate) fn try_buffered_head(&mut self, limits: &Limits) -> Option<HeadRead> {
        match self.head.parse(self.buf.as_slice(), limits) {
            Ok(Some(consumed)) => {
                self.buf.consume(consumed);
                self.body = Decoder::new(self.head.framing());
                self.body_chunk = None;
                self.body_eof = false;
                self.continue_sent = false;
                self.head_pending = false;
                Some(HeadRead::Ready)
            }
            Ok(None) => None,
            Err(e) => Some(HeadRead::Invalid(e)),
        }
    }

    /// Waits up to `idle` for a request to start, then up to `read_header`
    /// for the rest of its head.
    pub async fn read_head(&mut self, timeouts: &ServerTimeouts, limits: &Limits) -> HeadRead {
        self.read_head_inner(timeouts, limits, None, None).await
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
        self.read_head_inner(timeouts, limits, None, Some(idle_until))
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
        self.read_head_inner(timeouts, limits, Some(quiet), None)
            .await
    }

    async fn read_head_inner(
        &mut self,
        timeouts: &ServerTimeouts,
        limits: &Limits,
        mut park_after: Option<Quiet<'_>>,
        idle_until: Option<Instant>,
    ) -> HeadRead {
        let mut deadline: Option<Instant> =
            (!self.buf.is_empty()).then(|| deadline_after(Instant::now(), timeouts.read_header));
        loop {
            match self.head.parse(self.buf.as_slice(), limits) {
                Ok(Some(consumed)) => {
                    self.buf.consume(consumed);
                    self.body = Decoder::new(self.head.framing());
                    self.body_chunk = None;
                    self.body_eof = false;
                    self.continue_sent = false;
                    self.head_pending = false;
                    return HeadRead::Ready;
                }
                Ok(None) => {}
                Err(e) => return HeadRead::Invalid(e),
            }
            let wait = match (deadline, idle_until) {
                (Some(at), _) | (None, Some(at)) => at.saturating_duration_since(Instant::now()),
                (None, None) => timeouts.idle,
            };
            if deadline.is_none()
                && self.buf.is_empty()
                && let Some(quiet) = park_after.as_mut()
            {
                self.buf.release();
                self.body_chunk = None;
                self.trim_out();
                // One boundary and one timer cover readiness and the first
                // read; neither restarts it. Readiness can be spurious, so a
                // read still pending at the boundary consumed nothing: park.
                let read = match quiet {
                    Quiet::Until(quiet_until, timer) => {
                        let (quiet_until, mut armed) = (*quiet_until, false);
                        let ready = read_ready(&mut self.stream);
                        match quiet_before(quiet_until, timer.as_mut(), &mut armed, ready).await {
                            Ok(Ok(())) => {
                                let read = self.buf.read_from(&mut self.stream);
                                quiet_before(quiet_until, timer.as_mut(), &mut armed, read).await
                            }
                            Ok(Err(e)) => Ok(Err(e)),
                            Err(()) => Err(()),
                        }
                    }
                    Quiet::Now => match poll_once(read_ready(&mut self.stream)).await {
                        Some(Ok(())) => {
                            let read = self.buf.read_from(&mut self.stream);
                            poll_once(read).await.ok_or(())
                        }
                        Some(Err(e)) => Ok(Err(e)),
                        None => Err(()),
                    },
                };
                match read {
                    Ok(Ok(0)) | Ok(Err(_)) => return HeadRead::Closed,
                    Ok(Ok(_)) => {
                        deadline = Some(deadline_after(Instant::now(), timeouts.read_header));
                    }
                    Err(()) => return HeadRead::Park,
                }
                continue;
            }
            if deadline.is_none() && self.buf.is_empty() {
                // Idle between requests: hold no buffer while waiting (it
                // goes back to the pool) and take one once bytes arrive. The
                // idle limit covers the wait and the read together.
                let idle_since = Instant::now();
                self.buf.release();
                self.body_chunk = None;
                self.trim_out();
                match tokio::time::timeout(wait, read_ready(&mut self.stream)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return HeadRead::Closed,
                }
                let left = wait.saturating_sub(idle_since.elapsed());
                match tokio::time::timeout(left, self.buf.read_from(&mut self.stream)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return HeadRead::Closed,
                    Ok(Ok(_)) => {
                        deadline = Some(deadline_after(Instant::now(), timeouts.read_header));
                    }
                }
                continue;
            }
            match tokio::time::timeout(wait, self.buf.read_from(&mut self.stream)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return HeadRead::Closed,
                Ok(Ok(_)) => {
                    deadline.get_or_insert_with(|| {
                        deadline_after(Instant::now(), timeouts.read_header)
                    });
                }
                Err(_) if deadline.is_some() => return HeadRead::Timeout,
                Err(_) => return HeadRead::Closed,
            }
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
    async fn data(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.head_pending && bytes.len() <= COALESCE_LIMIT {
            self.head_pending = false;
            match self.framing_out {
                H1Framing::Chunked if !bytes.is_empty() => {
                    let mut size = [0u8; 18];
                    self.out
                        .extend_from_slice(write::chunk_size_line(bytes.len(), &mut size));
                    self.out.extend_from_slice(bytes);
                    self.out.extend_from_slice(write::CRLF);
                }
                H1Framing::Length | H1Framing::Close => self.out.extend_from_slice(bytes),
                _ => {}
            }
            let res = write_all_watched_with_sleep(
                &mut self.stream,
                &self.out,
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            self.check_slow(res)?;
            if S::NEEDS_FLUSH {
                let res = flush_watched_with_sleep(
                    &mut self.stream,
                    &mut self.write_watch,
                    self.write_idle,
                    &mut self.stall_sleep,
                )
                .await;
                return self.check_slow(res);
            }
            return Ok(());
        }
        if self.head_pending
            && !bytes.is_empty()
            && matches!(self.framing_out, H1Framing::Length | H1Framing::Close)
        {
            self.head_pending = false;
            let res = write_all_vectored_watched_with_sleep(
                &mut self.stream,
                &[&self.out, bytes],
                &mut self.write_watch,
                self.write_idle,
                &mut self.stall_sleep,
            )
            .await;
            self.check_slow(res)?;
            if S::NEEDS_FLUSH {
                let res = flush_watched_with_sleep(
                    &mut self.stream,
                    &mut self.write_watch,
                    self.write_idle,
                    &mut self.stall_sleep,
                )
                .await;
                return self.check_slow(res);
            }
            return Ok(());
        }
        self.write_pending_head().await?;
        if bytes.is_empty() {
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
            H1Framing::None => return Ok(()),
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
        };
        self.check_slow(res)?;
        if S::NEEDS_FLUSH {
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

    async fn end(&mut self, trailers: &[u8]) -> std::io::Result<()> {
        if self.head_pending && self.framing_out == H1Framing::Chunked {
            self.out.extend_from_slice(write::LAST_CHUNK);
            self.out.extend_from_slice(trailers);
            self.out.extend_from_slice(write::CRLF);
            self.framing_out = H1Framing::None;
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
        if S::NEEDS_FLUSH {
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
            if S::NEEDS_FLUSH {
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
        if S::NEEDS_FLUSH {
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
            if S::NEEDS_FLUSH {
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
        // idle WebSocket connections do not pin unused header storage.
        self.buf.release();
        self.body_chunk = None;
        self.out = Vec::new();
        self.stall_sleep = None;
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

    use super::{Client, HeadRead, OUT_MAX_CAP, Stream, host_without_port};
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
            assert!(client.buf.capacity() > 0);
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
            let payload = vec![b'a'; 32 * 1024];
            let start = ResponseStart {
                status: 200,
                reason: b"OK",
                length: BodyLength::Known(payload.len() as u64),
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };
            client.start(&start, &|_| {}).await.unwrap();
            client.data(&payload).await.unwrap();
            assert!(
                client.out.capacity() >= payload.len(),
                "mid-connection coalescing should keep capacity for keep-alive reuse"
            );
            assert!(client.stream.flushed.ends_with(&payload));
            // Starting another response mid-connection reuses capacity without churn.
            client.start(&start, &|_| {}).await.unwrap();
            assert!(client.out.capacity() >= payload.len());
            client.data(&payload).await.unwrap();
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
        /// Yield `Poll::Pending` forever (to trigger slow-write timeout).
        StallForever,
        /// Return `Poll::Ready(Ok(0))` (triggers `WriteZero`).
        Zero,
    }

    struct ScriptedVectoredStream<const FLUSH: bool> {
        steps: std::collections::VecDeque<VectoredStep>,
        written: Vec<u8>,
        vectored_calls: usize,
        saw_multi_slice: bool,
        flush_calls: usize,
    }

    impl<const FLUSH: bool> ScriptedVectoredStream<FLUSH> {
        fn new(steps: impl IntoIterator<Item = VectoredStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                written: Vec::new(),
                vectored_calls: 0,
                saw_multi_slice: false,
                flush_calls: 0,
            }
        }
    }

    impl<const FLUSH: bool> ReadReady for ScriptedVectoredStream<FLUSH> {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl<const FLUSH: bool> AsyncRead for ScriptedVectoredStream<FLUSH> {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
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
            self.vectored_calls += 1;
            if bufs.len() >= 2 && !bufs[0].is_empty() && !bufs[1].is_empty() {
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
                VectoredStep::StallForever => Poll::Pending,
                VectoredStep::Zero => Poll::Ready(Ok(0)),
                VectoredStep::Take(limit) => {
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
                    Poll::Ready(Ok(total))
                }
            }
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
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
            let payload: Vec<u8> = (0..super::COALESCE_LIMIT + 12_345)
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
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }
}
