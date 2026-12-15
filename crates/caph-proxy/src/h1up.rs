//! One HTTP/1.1 exchange on an upstream connection: sending the request
//! (head, then the client's body, answering `Expect: 100-continue` ourselves)
//! and reading until the final response head, relaying 103 Early Hints.

use std::{future::poll_fn, pin::Pin, time::Duration};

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
}
