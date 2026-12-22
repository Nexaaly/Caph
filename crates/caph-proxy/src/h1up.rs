//! One HTTP/1.1 exchange on an upstream connection: sending the request
//! (head, then the client's body, answering `Expect: 100-continue` ourselves)
//! and reading until the final response head, relaying 103 Early Hints.

use std::{
    cell::RefCell,
    future::poll_fn,
    pin::Pin,
    task::Poll,
    time::{Duration, Instant},
};

use crate::{
    downstream::{Downstream, FieldSink, H1Framing, Next, h1_data, h1_end},
    forward::{Failure, Request},
    headers::{Rules, response_fields},
    slow::RateWatch,
    upconn::UpstreamStream,
};
use caph_config::ProxySpec;
use caph_http::{
    buf::RecvBuf,
    h1::{Framing, Limits, ResponseHead},
    io::{Either, flush, race, write_all},
};
use tokio::io::AsyncWrite;

/// Maximum consecutive 1xx interim responses (such as `103 Early Hints`)
/// accepted before the final response head (matches `h2up`, RFC 9110 §15.2).
const MAX_INTERIM: u8 = 8;

/// Pooled [`ResponseHead`] instances kept per worker thread.
const RESPONSE_POOL_PER_THREAD: usize = 16;
/// Maximum retained byte-buffer capacity for a pooled [`ResponseHead`].
const MAX_POOLED_BUF_BYTES: usize = 8 * 1024;
/// Maximum retained header-entry capacity for a pooled [`ResponseHead`].
const MAX_POOLED_HEADERS: usize = 64;
/// Maximum retained custom `Connection` token capacity for a pooled [`ResponseHead`].
const MAX_POOLED_CONNECTION_TOKENS: usize = 16;

thread_local! {
    static RESPONSE_POOL: RefCell<Vec<ResponseHead>> = const { RefCell::new(Vec::new()) };
}

/// A [`ResponseHead`] leased from a small per-thread pool for one upstream
/// exchange. On drop, parsed state and scan progress are cleared, oversized
/// capacities are shrunk back to pool limits, and warmed buffers are returned
/// to the thread-local pool so steady-state exchanges do not allocate.
#[derive(Debug)]
pub(crate) struct PooledResponseHead(ResponseHead);

impl PooledResponseHead {
    pub(crate) fn take() -> PooledResponseHead {
        let head = RESPONSE_POOL
            .with(|pool| pool.borrow_mut().pop())
            .unwrap_or_default();
        PooledResponseHead(head)
    }
}

impl std::ops::Deref for PooledResponseHead {
    type Target = ResponseHead;

    fn deref(&self) -> &ResponseHead {
        &self.0
    }
}

impl std::ops::DerefMut for PooledResponseHead {
    fn deref_mut(&mut self) -> &mut ResponseHead {
        &mut self.0
    }
}

impl Drop for PooledResponseHead {
    fn drop(&mut self) {
        let mut head = std::mem::take(&mut self.0);
        if !head.has_capacity() {
            return;
        }
        head.shrink_to(
            MAX_POOLED_BUF_BYTES,
            MAX_POOLED_HEADERS,
            MAX_POOLED_CONNECTION_TOKENS,
        );
        #[cfg(feature = "idle-profile")]
        if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
            return;
        }
        // `try_with`: during thread teardown the pool may already be gone.
        let _ = RESPONSE_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < RESPONSE_POOL_PER_THREAD {
                pool.push(head);
            }
        });
    }
}

pub(crate) enum SendFailure {
    /// The very first write to a plain socket failed before any byte left the
    /// process: safe to retry on a fresh connection regardless of method.
    HeadNotSent,
    /// Writing or flushing the head failed (or timed out) after bytes may have
    /// reached the upstream: only safe to retry if the request is replayable
    /// (RFC 9110 section 9.2.2).
    HeadWrite,
    /// The upstream stopped accepting the body.
    BodyWrite,
    /// The client's body was malformed, truncated or too slow before any
    /// response bytes were written.
    Client(u16),
    /// Writing `100 Continue` to the client failed or timed out: partial
    /// interim bytes may already be on the wire, so close without writing
    /// a second HTTP/1.1 response.
    ClientGone,
}

/// Writes `head` to `up` within `idle`, distinguishing a proven 0-byte first
/// write error on plain TCP or Unix sockets from any partial write, TLS write,
/// or flush error.
async fn write_head(
    up: &mut UpstreamStream,
    head: &[u8],
    idle: Duration,
    flush_now: bool,
) -> Result<(), SendFailure> {
    write_head_to(up, up.is_plain(), head, idle, flush_now).await
}

async fn write_head_to<W: AsyncWrite + Unpin>(
    up: &mut W,
    is_plain: bool,
    head: &[u8],
    idle: Duration,
    flush_now: bool,
) -> Result<(), SendFailure> {
    let write_step = async {
        if !head.is_empty() {
            match poll_fn(|cx| Pin::new(&mut *up).poll_write(cx, head)).await {
                Ok(0) | Err(_) => {
                    return Err(if is_plain {
                        SendFailure::HeadNotSent
                    } else {
                        SendFailure::HeadWrite
                    });
                }
                Ok(n) if n < head.len() => {
                    write_all(up, &head[n..])
                        .await
                        .map_err(|_| SendFailure::HeadWrite)?;
                }
                Ok(_) => {}
            }
        }
        if flush_now {
            flush(up).await.map_err(|_| SendFailure::HeadWrite)?;
        }
        Ok(())
    };
    tokio::time::timeout(idle, write_step)
        .await
        .map_err(|_| SendFailure::HeadWrite)?
}

/// Incremental classification of bytes already buffered in `up_buf` while
/// uploading an HTTP/1 request body.
#[derive(Debug, PartialEq, Eq)]
enum EarlyHead {
    /// No complete head yet and still under `Limits::max_head_bytes`; retain
    /// buffered bytes in `up_buf` and keep uploading.
    Incomplete,
    /// Complete `103 Early Hints` head (`consumed` bytes) within `MAX_INTERIM`.
    /// Consume those bytes, relay `103` downstream, and keep uploading.
    EarlyHints(usize),
    /// Complete non-101, non-103 `1xx` informational head (e.g. `100 Continue`,
    /// `102 Processing`) within `MAX_INTERIM`. Consume and keep uploading.
    Informational { status: u16, consumed: usize },
    /// Final response (`>= 200`), `101 Switching Protocols`, malformed or
    /// oversized head, or `> MAX_INTERIM` informational head. Leave buffered
    /// bytes intact in `up_buf` for `read_final_head` and stop uploading.
    Stop,
}

/// Incrementally parses the head at the front of `up_buf` during upload.
/// Preserves unread bytes for `read_final_head` whenever returning
/// [`EarlyHead::Incomplete`] or [`EarlyHead::Stop`].
fn classify_early_head(
    up_buf: &RecvBuf,
    response: &mut ResponseHead,
    limits: &Limits,
    interims: &mut u8,
) -> EarlyHead {
    if up_buf.is_empty() {
        return EarlyHead::Incomplete;
    }
    match response.parse(up_buf.as_slice(), limits) {
        Ok(None) => EarlyHead::Incomplete,
        Ok(Some(consumed)) => match response.status() {
            101 => EarlyHead::Stop,
            status @ 100..=199 => {
                // RFC 9110 section 15.2: keep the (MAX_INTERIM + 1)th head
                // unconsumed in `up_buf` so `read_final_head` observes it
                // immediately and aborts with 502 instead of waiting.
                if *interims >= MAX_INTERIM {
                    return EarlyHead::Stop;
                }
                *interims = interims.saturating_add(1);
                if status == 103 {
                    EarlyHead::EarlyHints(consumed)
                } else {
                    EarlyHead::Informational { status, consumed }
                }
            }
            _ => EarlyHead::Stop,
        },
        Err(_) => EarlyHead::Stop,
    }
}

/// Relays a parsed `103 Early Hints` response head downstream within `limit`.
async fn relay_103<D: Downstream>(
    d: &mut D,
    response: &ResponseHead,
    request: &Request<'_>,
    limit: Duration,
) -> Result<(), ()> {
    let rules = Rules::new(&[], &[]);
    let hop = |name: &[u8]| response.is_hop_by_hop(name);
    let write_fields = |sink: &mut dyn FieldSink| {
        response_fields(sink, false, response.headers(), hop, &rules, request.vars);
    };
    match tokio::time::timeout(limit, d.interim(103, &write_fields)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

/// Non-blocking single read from `up` into `up_buf`. For TLS upstreams, TLS 1.3
/// `NewSessionTicket` handshake records are absorbed cleanly and return
/// `Ok(None)`.
async fn poll_read_early(
    up: &mut UpstreamStream,
    up_buf: &mut RecvBuf,
) -> Result<Option<usize>, ()> {
    let mut read_fut = std::pin::pin!(up_buf.read_from(up));
    poll_fn(|cx| match read_fut.as_mut().poll(cx) {
        Poll::Ready(Ok(n)) => Poll::Ready(Ok(Some(n))),
        Poll::Ready(Err(_)) => Poll::Ready(Err(())),
        Poll::Pending => Poll::Ready(Ok(None)),
    })
    .await
}

/// Drains any complete `1xx` informational heads buffered in `up_buf`,
/// relaying `103 Early Hints` downstream and accounting every `1xx` against
/// `MAX_INTERIM`. Returns `Ok(())` when uploading should continue,
/// `Err(SendFailure::BodyWrite)` on any final response / `101` / protocol error
/// / excessive interims, or `Err(SendFailure::ClientGone)` if relaying `103`
/// to the client failed.
async fn drain_early_heads<D: Downstream>(
    d: &mut D,
    up_buf: &mut RecvBuf,
    response: &mut ResponseHead,
    limits: &Limits,
    interims: &mut u8,
    spec: &ProxySpec,
    request: &Request<'_>,
) -> Result<(), SendFailure> {
    let interim_limit = spec.timeouts.idle.min(request.body_idle);
    loop {
        match classify_early_head(up_buf, response, limits, interims) {
            EarlyHead::Incomplete => return Ok(()),
            EarlyHead::EarlyHints(consumed) => {
                up_buf.consume(consumed);
                relay_103(d, response, request, interim_limit)
                    .await
                    .map_err(|()| SendFailure::ClientGone)?;
            }
            EarlyHead::Informational { consumed, .. } => {
                up_buf.consume(consumed);
            }
            EarlyHead::Stop => return Err(SendFailure::BodyWrite),
        }
    }
}

/// Non-blocking incremental probe for an early upstream response (or EOF)
/// during a request body upload. Reads any arrived bytes directly into `up_buf`
/// and classifies heads bounded by `Limits::max_head_bytes` and `MAX_INTERIM`:
/// incomplete heads and `1xx` responses (excluding `101`) let the upload
/// continue, while final responses (`>= 200` or `101`), malformed/oversized
/// heads, excessive interims, EOF, or I/O errors abort the upload while
/// preserving buffered bytes in `up_buf` for `read_final_head`.
#[allow(clippy::too_many_arguments)]
async fn probe_early_upstream<D: Downstream>(
    d: &mut D,
    up: &mut UpstreamStream,
    up_buf: &mut RecvBuf,
    response: &mut ResponseHead,
    limits: &Limits,
    interims: &mut u8,
    spec: &ProxySpec,
    request: &Request<'_>,
) -> Result<(), SendFailure> {
    loop {
        match poll_read_early(up, up_buf).await {
            Ok(None) => return Ok(()),
            Ok(Some(0)) | Err(()) => return Err(SendFailure::BodyWrite),
            Ok(Some(_)) => {
                drain_early_heads(d, up_buf, response, limits, interims, spec, request).await?;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_request<D: Downstream>(
    d: &mut D,
    up: &mut UpstreamStream,
    up_buf: &mut RecvBuf,
    response: &mut ResponseHead,
    interims: &mut u8,
    head: &[u8],
    framing: Framing,
    spec: &ProxySpec,
    request: &Request<'_>,
    mut rate: RateWatch,
) -> Result<(), SendFailure> {
    let idle = request.body_idle;
    let bodiless = matches!(framing, Framing::None | Framing::Length(0));
    let expect_continue = d.head().expect_continue();
    let flush_head = bodiless || expect_continue;
    write_head(up, head, idle, flush_head).await?;
    if bodiless {
        return Ok(());
    }
    response.reset();
    let limits = Limits::default();
    let (out_framing, mut remaining_length) = match framing {
        Framing::Chunked => (H1Framing::Chunked, None),
        Framing::Length(n) => (H1Framing::Length, Some(n)),
        Framing::None | Framing::UntilClose => (H1Framing::Length, Some(0)),
    };
    let mut head_flushed = flush_head;
    // Avoid redundant back-to-back upstream probes before an already-buffered
    // first body chunk when there was no intervening wait after `write_head`.
    let mut probe_upstream = false;
    if expect_continue {
        // RFC 9112 section 9.6 / RFC 9110 section 10.1.1: if the upstream
        // already answered with a final status (e.g. 0.CL redirect or early
        // 401/413) or closed before we tell the client to upload its body,
        // stop here so delayed body bytes cannot desynchronize or poison the
        // upstream socket.
        probe_early_upstream(d, up, up_buf, response, &limits, interims, spec, request).await?;
        match tokio::time::timeout(idle, d.continue_100()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Err(SendFailure::ClientGone),
        }
        probe_upstream = true;
    }
    let mut body_wait_deadline: Option<tokio::time::Instant> = None;
    loop {
        // Never probe upstream once all fixed-length bytes are already written:
        // a fast `200 OK` arriving before `Next::End` (which writes nothing)
        // belongs to the completed request and must not mark it incomplete.
        let more_to_write = remaining_length != Some(0);
        if probe_upstream && more_to_write {
            probe_early_upstream(d, up, up_buf, response, &limits, interims, spec, request).await?;
            probe_upstream = false;
        }
        match d.try_next() {
            Ok(Next::Data(data)) => {
                body_wait_deadline = None;
                rate.credit_bytes(data.len());
                let written = data.len() as u64;
                match tokio::time::timeout(idle, h1_data(up, out_framing, data)).await {
                    Ok(Ok(())) => {
                        head_flushed = true;
                        if let Some(rem) = &mut remaining_length {
                            *rem = rem.saturating_sub(written);
                        }
                        probe_upstream = remaining_length != Some(0);
                    }
                    Ok(Err(_)) | Err(_) => return Err(SendFailure::BodyWrite),
                }
            }
            Ok(Next::Wait) => {
                if !head_flushed {
                    match tokio::time::timeout(idle, flush(up)).await {
                        Ok(Ok(())) => head_flushed = true,
                        Ok(Err(_)) | Err(_) => return Err(SendFailure::BodyWrite),
                    }
                }
                let now = tokio::time::Instant::now();
                let deadline = *body_wait_deadline.get_or_insert_with(|| {
                    now.checked_add(idle)
                        .unwrap_or_else(|| now + Duration::from_secs(365 * 86_400))
                });
                let Some(remaining_idle) = deadline.checked_duration_since(now) else {
                    return Err(SendFailure::Client(408));
                };
                if remaining_idle.is_zero() {
                    return Err(SendFailure::Client(408));
                }
                let wait = rate.next_wait(remaining_idle);
                let started = rate.is_enabled().then(Instant::now);
                // Cancel safety: `d.fill` loses no bytes on drop (`BodySource::fill`),
                // and `up_buf.read_from(up)` only returns Ready after appending to
                // `up_buf`. Racing catches early upstream replies immediately
                // during client pauses (RFC 9112 section 9.6).
                match race(d.fill(wait), up_buf.read_from(up)).await {
                    Either::Left(Ok(())) => {
                        body_wait_deadline = None;
                        if let Some(started) = started
                            && !rate.charge(started.elapsed())
                        {
                            return Err(SendFailure::Client(408));
                        }
                        probe_upstream = remaining_length != Some(0);
                    }
                    Either::Left(Err(e)) => {
                        return Err(SendFailure::Client(if e.timed_out { 408 } else { 400 }));
                    }
                    Either::Right(Ok(0)) | Either::Right(Err(_)) => {
                        return Err(SendFailure::BodyWrite);
                    }
                    Either::Right(Ok(_)) => {
                        let wait_elapsed = started.map(|s| s.elapsed());
                        drain_early_heads(d, up_buf, response, &limits, interims, spec, request)
                            .await?;
                        // Drain any immediately queued follow-up packets (e.g. a
                        // final response arriving right behind a `103` head) so
                        // `MuxStream` chunks arriving concurrently never bypass it.
                        probe_early_upstream(
                            d, up, up_buf, response, &limits, interims, spec, request,
                        )
                        .await?;
                        if let Some(elapsed) = wait_elapsed
                            && !rate.charge(elapsed)
                        {
                            return Err(SendFailure::Client(408));
                        }
                    }
                }
            }
            Ok(Next::End) => {
                match tokio::time::timeout(idle, h1_end(up, out_framing, d.trailers())).await {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(_)) | Err(_) => return Err(SendFailure::BodyWrite),
                }
            }
            Err(e) => {
                return Err(SendFailure::Client(if e.timed_out { 408 } else { 400 }));
            }
        }
    }
}

pub(crate) enum ReadFailure {
    /// EOF before any response byte: possibly a stale pooled connection.
    ClosedEarly,
    Closed,
    Timeout,
    Protocol,
    Client,
}

impl ReadFailure {
    pub(crate) fn status(&self) -> Failure {
        match self {
            ReadFailure::ClosedEarly | ReadFailure::Closed => (502, "connection_terminated"),
            ReadFailure::Timeout => (504, "http_response_timeout"),
            ReadFailure::Protocol => (502, "http_protocol_error"),
            ReadFailure::Client => (502, "connection_terminated"),
        }
    }
}

/// Reads response heads until a final one (or a 101), relaying 103s.
/// Shares `interims` with [`send_request`] so total `1xx` responses across
/// upload and post-upload never exceed `MAX_INTERIM` (RFC 9110 section 15.2).
pub(crate) async fn read_final_head<D: Downstream>(
    d: &mut D,
    up: &mut UpstreamStream,
    buf: &mut RecvBuf,
    response: &mut ResponseHead,
    interims: &mut u8,
    spec: &ProxySpec,
    request: &Request<'_>,
) -> Result<(), ReadFailure> {
    response.reset();
    let limits = Limits::default();
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(spec.timeouts.response_header)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 86_400));
    let mut received_any = !buf.is_empty() || *interims > 0;
    loop {
        match response.parse(buf.as_slice(), &limits) {
            Ok(Some(consumed)) => {
                buf.consume(consumed);
                match response.status() {
                    101 => return Ok(()),
                    103 => {
                        *interims = interims.saturating_add(1);
                        if *interims > MAX_INTERIM {
                            return Err(ReadFailure::Protocol);
                        }
                        let Some(left) =
                            deadline.checked_duration_since(tokio::time::Instant::now())
                        else {
                            return Err(ReadFailure::Timeout);
                        };
                        if left.is_zero() {
                            return Err(ReadFailure::Timeout);
                        }
                        relay_103(d, response, request, spec.timeouts.idle.min(left))
                            .await
                            .map_err(|()| ReadFailure::Client)?;
                    }
                    100..=199 => {
                        *interims = interims.saturating_add(1);
                        if *interims > MAX_INTERIM {
                            return Err(ReadFailure::Protocol);
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Err(ReadFailure::Timeout);
                        }
                    }
                    _ => return Ok(()),
                }
                continue;
            }
            Ok(None) => {}
            Err(_) => return Err(ReadFailure::Protocol),
        }
        match tokio::time::timeout_at(deadline, buf.read_from(up)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                return Err(if received_any {
                    ReadFailure::Closed
                } else {
                    ReadFailure::ClosedEarly
                });
            }
            Ok(Ok(_)) => received_any = true,
            Err(_) => return Err(ReadFailure::Timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        task::{Context, Poll},
    };

    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct MockWriter {
        /// Bytes accepted before either stalling (`fail_at_zero = false`) or
        /// failing (`fail_at_zero = true`).
        allow: usize,
        fail_at_zero: bool,
        written: usize,
    }

    impl AsyncWrite for MockWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.fail_at_zero && self.written == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            if self.allow == 0 {
                return Poll::Pending;
            }
            let n = self.allow.min(buf.len());
            self.allow -= n;
            self.written += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn write_head_distinguishes_partial_timeout_and_byte_zero_errors() {
        block_on(async {
            // Partial write followed by a permanent stall must time out as
            // `HeadWrite` (never `HeadNotSent`), regardless of host TCP buffers.
            let mut stalled = MockWriter {
                allow: 4,
                fail_at_zero: false,
                written: 0,
            };
            let started = std::time::Instant::now();
            let err = write_head_to(
                &mut stalled,
                true,
                b"POST /pay HTTP/1.1\r\nHost: up\r\n\r\n",
                Duration::from_millis(80),
                true,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, SendFailure::HeadWrite),
                "timed-out partial head write must be HeadWrite, not HeadNotSent"
            );
            assert_eq!(stalled.written, 4);
            assert!(
                started.elapsed() >= Duration::from_millis(60),
                "write_head must wait for its idle timeout before failing"
            );

            // Byte-0 failure on plain TCP is proven unsent (`HeadNotSent`);
            // on TLS (`is_plain = false`) it stays `HeadWrite`.
            let mut plain_broken = MockWriter {
                allow: 0,
                fail_at_zero: true,
                written: 0,
            };
            assert!(matches!(
                write_head_to(
                    &mut plain_broken,
                    true,
                    b"POST /pay HTTP/1.1\r\n\r\n",
                    Duration::from_secs(1),
                    true,
                )
                .await,
                Err(SendFailure::HeadNotSent)
            ));

            let mut tls_broken = MockWriter {
                allow: 0,
                fail_at_zero: true,
                written: 0,
            };
            assert!(matches!(
                write_head_to(
                    &mut tls_broken,
                    false,
                    b"POST /pay HTTP/1.1\r\n\r\n",
                    Duration::from_secs(1),
                    true,
                )
                .await,
                Err(SendFailure::HeadWrite)
            ));

            // A closed Unix socket upstream also proves byte-0 HeadNotSent.
            let (client, peer) = tokio::net::UnixStream::pair().unwrap();
            drop(peer);
            let mut unix = UpstreamStream::Unix(client);
            assert!(matches!(
                write_head(
                    &mut unix,
                    b"POST /pay HTTP/1.1\r\nHost: app.test\r\n\r\n",
                    Duration::from_secs(1),
                    true,
                )
                .await,
                Err(SendFailure::HeadNotSent)
            ));
        });
    }

    fn clear_response_pool() {
        RESPONSE_POOL.with(|pool| pool.borrow_mut().clear());
    }

    #[test]
    fn pooled_response_head_reuses_buffers_with_zero_allocations_after_warmup() {
        clear_response_pool();
        let limits = Limits::default();
        let sample_a = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 42\r\n",
            "Connection: keep-alive, X-Hop-A\r\n",
            "Keep-Alive: timeout=15\r\n",
            "X-Request-Id: req-alpha-123456\r\n",
            "\r\n",
        );
        let sample_b = concat!(
            "HTTP/1.1 201 Created\r\n",
            "Content-Type: text/plain\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: X-Hop-B\r\n",
            "\r\n",
        );

        let (reason_ptr, caps) = {
            let mut head = PooledResponseHead::take();
            assert_eq!(
                head.parse(sample_a.as_bytes(), &limits).unwrap(),
                Some(sample_a.len())
            );
            // `reason()` points at byte 13 of `head`'s backing `buf`.
            (head.reason().as_ptr(), head.capacities())
        };
        assert!(caps.0 >= sample_a.len());
        assert!(caps.1 >= 5);
        assert!(caps.2 >= 1);

        let (pool_ptr, pool_cap) =
            RESPONSE_POOL.with(|pool| (pool.borrow().as_ptr(), pool.borrow().capacity()));

        for i in 0..200 {
            let mut head = PooledResponseHead::take();
            assert_eq!(head.capacities(), caps);
            assert_eq!(head.status(), 0);
            assert!(head.headers().next().is_none());

            if i % 2 == 0 {
                assert_eq!(
                    head.parse(sample_b.as_bytes(), &limits).unwrap(),
                    Some(sample_b.len())
                );
                assert_eq!(head.status(), 201);
                assert_eq!(head.reason(), b"Created");
                assert_eq!(head.framing(b"GET").unwrap(), Framing::Chunked);
                assert_eq!(head.keep_alive_timeout(), None);
                assert!(head.is_hop_by_hop(b"x-hop-b"));
                assert!(!head.is_hop_by_hop(b"x-hop-a"));
                assert_eq!(head.header(b"x-request-id"), None);
            } else {
                assert_eq!(
                    head.parse(sample_a.as_bytes(), &limits).unwrap(),
                    Some(sample_a.len())
                );
                assert_eq!(head.status(), 200);
                assert_eq!(head.reason(), b"OK");
                assert_eq!(head.framing(b"GET").unwrap(), Framing::Length(42));
                assert_eq!(head.keep_alive_timeout(), Some(15));
                assert!(head.is_hop_by_hop(b"x-hop-a"));
                assert!(!head.is_hop_by_hop(b"x-hop-b"));
                assert_eq!(head.header(b"x-request-id"), Some(&b"req-alpha-123456"[..]));
            }

            assert_eq!(head.reason().as_ptr(), reason_ptr);
            assert_eq!(head.capacities(), caps);
            drop(head);

            RESPONSE_POOL.with(|pool| {
                let pool = pool.borrow();
                assert_eq!(pool.len(), 1);
                assert_eq!(pool.as_ptr(), pool_ptr);
                assert_eq!(pool.capacity(), pool_cap);
            });
        }
        clear_response_pool();
    }

    #[test]
    fn pooled_response_head_shrinks_oversized_capacity_on_return() {
        clear_response_pool();
        let limits = Limits::default();
        let mut raw = String::from("HTTP/1.1 200 OK\r\n");
        let tokens: Vec<String> = (0..24).map(|i| format!("X-Tok-{i}")).collect();
        raw.push_str(&format!("Connection: {}\r\n", tokens.join(", ")));
        let big_val = "v".repeat(160);
        for i in 0..90 {
            raw.push_str(&format!("X-H-{i}: {big_val}\r\n"));
        }
        raw.push_str("\r\n");
        assert!(raw.len() > MAX_POOLED_BUF_BYTES);

        {
            let mut head = PooledResponseHead::take();
            assert_eq!(
                head.parse(raw.as_bytes(), &limits).unwrap(),
                Some(raw.len())
            );
            let (buf_cap, headers_cap, tokens_cap) = head.capacities();
            assert!(buf_cap > MAX_POOLED_BUF_BYTES);
            assert!(headers_cap > MAX_POOLED_HEADERS);
            assert!(tokens_cap > MAX_POOLED_CONNECTION_TOKENS);
        }

        let mut reused = PooledResponseHead::take();
        let (buf_cap, headers_cap, tokens_cap) = reused.capacities();
        assert!(buf_cap <= MAX_POOLED_BUF_BYTES && buf_cap > 0);
        assert!(headers_cap <= MAX_POOLED_HEADERS && headers_cap > 0);
        assert!(tokens_cap <= MAX_POOLED_CONNECTION_TOKENS && tokens_cap > 0);

        let small =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX-Ok: 1\r\n\r\n";
        assert_eq!(reused.parse(small, &limits).unwrap(), Some(small.len()));
        assert_eq!(reused.capacities(), (buf_cap, headers_cap, tokens_cap));
        assert_eq!(reused.header(b"x-ok"), Some(&b"1"[..]));
        drop(reused);
        clear_response_pool();
    }

    #[test]
    fn pooled_response_head_resets_after_partial_and_malformed_parses() {
        clear_response_pool();
        let limits = Limits::default();

        {
            let mut head = PooledResponseHead::take();
            let warm = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Warm: yes\r\n\r\n";
            assert_eq!(head.parse(warm, &limits).unwrap(), Some(warm.len()));
        }

        // Feed an incomplete response longer than the next valid response,
        // then drop without completing.
        {
            let mut head = PooledResponseHead::take();
            let partial =
                b"HTTP/1.1 200 OK\r\nX-Long-Header: 0123456789abcdefghijklmnopqrstuvwxyz\r\n";
            assert_eq!(head.parse(partial, &limits).unwrap(), None);
        }

        // Next lease must start at `scanned == 0` so a shorter response parses.
        {
            let mut head = PooledResponseHead::take();
            let short = b"HTTP/1.1 204 No Content\r\n\r\n";
            assert_eq!(head.parse(short, &limits).unwrap(), Some(short.len()));
            assert_eq!(head.status(), 204);
            assert_eq!(head.header(b"x-warm"), None);
        }

        // Feed a response that fails mid-header after recording earlier fields.
        {
            let mut head = PooledResponseHead::take();
            let bad = b"HTTP/1.1 200 OK\r\nX-Valid: 1\r\nBad Header: 2\r\n\r\n";
            assert!(head.parse(bad, &limits).is_err());
        }

        // Next lease must carry no stale fields from the rejected head.
        {
            let mut head = PooledResponseHead::take();
            let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            assert_eq!(head.parse(ok, &limits).unwrap(), Some(ok.len()));
            assert_eq!(head.header(b"x-valid"), None);
            assert_eq!(head.framing(b"GET").unwrap(), Framing::Length(0));
        }
        clear_response_pool();
    }

    #[test]
    fn pooled_response_head_caps_pool_size_and_skips_unused_heads() {
        clear_response_pool();
        let limits = Limits::default();

        let unused = PooledResponseHead::take();
        drop(unused);
        RESPONSE_POOL.with(|pool| assert_eq!(pool.borrow().len(), 0));

        let sample = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
        let mut live = Vec::new();
        for _ in 0..RESPONSE_POOL_PER_THREAD + 4 {
            let mut head = PooledResponseHead::take();
            assert_eq!(head.parse(sample, &limits).unwrap(), Some(sample.len()));
            live.push(head);
        }
        drop(live);
        RESPONSE_POOL.with(|pool| assert_eq!(pool.borrow().len(), RESPONSE_POOL_PER_THREAD));
        clear_response_pool();
    }

    #[test]
    fn classify_early_head_distinguishes_incomplete_1xx_final_errors_and_cap() {
        let limits = Limits::default();
        let mut response = ResponseHead::new();
        let mut interims = 0u8;
        let mut buf = RecvBuf::default();

        // Empty buffer is incomplete.
        assert_eq!(
            classify_early_head(&buf, &mut response, &limits, &mut interims),
            EarlyHead::Incomplete
        );

        // Fragmented 103 head stays Incomplete until CRLFCRLF arrives, then
        // parses as EarlyHints without losing scan progress.
        buf.read_with(|d| {
            d.extend_from_slice(b"HTTP/1.1 103 Early ");
            Ok(19)
        })
        .unwrap();
        assert_eq!(
            classify_early_head(&buf, &mut response, &limits, &mut interims),
            EarlyHead::Incomplete
        );
        assert_eq!(interims, 0);
        buf.read_with(|d| {
            let rest = b"Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
            d.extend_from_slice(rest);
            Ok(rest.len())
        })
        .unwrap();
        let EarlyHead::EarlyHints(consumed) =
            classify_early_head(&buf, &mut response, &limits, &mut interims)
        else {
            panic!("expected EarlyHints");
        };
        assert_eq!(consumed, buf.len());
        assert_eq!(interims, 1);
        assert_eq!(
            response.header(b"link"),
            Some(&b"</a.css>; rel=preload"[..])
        );
        buf.consume(consumed);

        // Non-103 1xx (100, 102) classifies as Informational and increments interims.
        buf.read_with(|d| {
            let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n";
            d.extend_from_slice(raw);
            Ok(raw.len())
        })
        .unwrap();
        assert_eq!(
            classify_early_head(&buf, &mut response, &limits, &mut interims),
            EarlyHead::Informational {
                status: 100,
                consumed: 25,
            }
        );
        buf.consume(25);
        assert_eq!(
            classify_early_head(&buf, &mut response, &limits, &mut interims),
            EarlyHead::Informational {
                status: 102,
                consumed: 27,
            }
        );
        buf.consume(27);
        assert_eq!(interims, 3);

        // 101 Switching Protocols and >= 200 final responses return Stop and keep
        // bytes unconsumed in `buf`.
        for raw in [
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"[..],
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            b"GARBAGE\n\n",
        ] {
            let mut b = RecvBuf::default();
            b.read_with(|d| {
                d.extend_from_slice(raw);
                Ok(raw.len())
            })
            .unwrap();
            let mut r = ResponseHead::new();
            let mut count = 0u8;
            assert_eq!(
                classify_early_head(&b, &mut r, &limits, &mut count),
                EarlyHead::Stop
            );
            assert_eq!(b.as_slice(), raw, "Stop must preserve buffered bytes");
            assert_eq!(count, 0);
        }

        // Oversized head (> max_head_bytes) returns Stop.
        let mut big = RecvBuf::default();
        let small_limits = Limits {
            max_head_bytes: 32,
            ..Limits::default()
        };
        big.read_with(|d| {
            d.extend_from_slice(&[b'A'; 40]);
            Ok(40)
        })
        .unwrap();
        let mut r = ResponseHead::new();
        let mut count = 0u8;
        assert_eq!(
            classify_early_head(&big, &mut r, &small_limits, &mut count),
            EarlyHead::Stop
        );

        // Exceeding MAX_INTERIM (9th 1xx) returns Stop without consuming or
        // incrementing past MAX_INTERIM so `read_final_head` immediately fails 502.
        let mut capped = RecvBuf::default();
        let hint = b"HTTP/1.1 103 Early Hints\r\n\r\n";
        capped
            .read_with(|d| {
                d.extend_from_slice(hint);
                Ok(hint.len())
            })
            .unwrap();
        let mut r = ResponseHead::new();
        let mut count = MAX_INTERIM;
        assert_eq!(
            classify_early_head(&capped, &mut r, &limits, &mut count),
            EarlyHead::Stop
        );
        assert_eq!(count, MAX_INTERIM);
        assert_eq!(capped.as_slice(), hint);
    }
}
