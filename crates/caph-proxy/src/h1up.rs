//! One HTTP/1.1 exchange on an upstream connection: sending the request
//! (head, then the client's body, answering `Expect: 100-continue` ourselves)
//! and reading until the final response head, relaying 103 Early Hints.

use std::{cell::RefCell, future::poll_fn, pin::Pin, time::Duration};

use crate::{
    downstream::{Downstream, FieldSink, H1Framing, H1Sink},
    forward::{Failure, Request},
    headers::{Rules, response_fields},
    pump::{Side, pump},
    upconn::UpstreamStream,
};
use caph_config::ProxySpec;
use caph_http::{
    buf::RecvBuf,
    h1::{Framing, Limits, ResponseHead},
    io::{flush, write_all},
};
use tokio::io::AsyncWrite;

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
/// write error on plain TCP from any partial write, TLS write, or flush error.
async fn write_head(
    up: &mut UpstreamStream,
    head: &[u8],
    idle: Duration,
    flush_now: bool,
) -> Result<(), SendFailure> {
    write_head_to(up, up.as_tcp().is_some(), head, idle, flush_now).await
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

pub(crate) async fn send_request<D: Downstream>(
    d: &mut D,
    up: &mut UpstreamStream,
    head: &[u8],
    framing: Framing,
    idle: Duration,
) -> Result<(), SendFailure> {
    let bodiless = matches!(framing, Framing::None | Framing::Length(0));
    write_head(up, head, idle, bodiless).await?;
    if bodiless {
        return Ok(());
    }
    match tokio::time::timeout(idle, d.continue_100()).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => return Err(SendFailure::ClientGone),
    }
    let mut sink = H1Sink {
        stream: up,
        framing: if framing == Framing::Chunked {
            H1Framing::Chunked
        } else {
            H1Framing::Length
        },
    };
    match pump(d, &mut sink, idle, None).await {
        Ok(_) => Ok(()),
        Err(e) if e.side == Side::Sink => Err(SendFailure::BodyWrite),
        Err(e) => Err(SendFailure::Client(if e.timed_out { 408 } else { 400 })),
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
pub(crate) async fn read_final_head<D: Downstream>(
    d: &mut D,
    up: &mut UpstreamStream,
    buf: &mut RecvBuf,
    response: &mut ResponseHead,
    spec: &ProxySpec,
    request: &Request<'_>,
) -> Result<(), ReadFailure> {
    response.reset();
    let limits = Limits::default();
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(spec.timeouts.response_header)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 86_400));
    let mut received_any = !buf.is_empty();
    loop {
        match response.parse(buf.as_slice(), &limits) {
            Ok(Some(consumed)) => {
                buf.consume(consumed);
                match response.status() {
                    101 => return Ok(()),
                    103 => {
                        let Some(left) =
                            deadline.checked_duration_since(tokio::time::Instant::now())
                        else {
                            return Err(ReadFailure::Timeout);
                        };
                        if left.is_zero() {
                            return Err(ReadFailure::Timeout);
                        }
                        let rules = Rules::new(&[], &[]);
                        let hop = |name: &[u8]| response.is_hop_by_hop(name);
                        let write_fields = |sink: &mut dyn FieldSink| {
                            response_fields(
                                sink,
                                false,
                                response.headers(),
                                hop,
                                &rules,
                                request.vars,
                            );
                        };
                        match tokio::time::timeout(
                            spec.timeouts.idle.min(left),
                            d.interim(103, &write_fields),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) | Err(_) => return Err(ReadFailure::Client),
                        }
                    }
                    100..=199 => {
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
}
