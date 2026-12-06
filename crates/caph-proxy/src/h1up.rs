//! One HTTP/1.1 exchange on an upstream connection: sending the request
//! (head, then the client's body, answering `Expect: 100-continue` ourselves)
//! and reading until the final response head, relaying 103 Early Hints.

use std::time::Duration;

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

pub(crate) enum SendFailure {
    /// Writing the head failed: nothing reached the upstream.
    HeadWrite,
    /// The upstream stopped accepting the body.
    BodyWrite,
    /// The client's body was malformed, truncated or too slow.
    Client(u16),
}

pub(crate) async fn send_request<D: Downstream>(
    d: &mut D,
    up: &mut UpstreamStream,
    head: &[u8],
    framing: Framing,
    idle: Duration,
) -> Result<(), SendFailure> {
    write_all(up, head)
        .await
        .map_err(|_| SendFailure::HeadWrite)?;
    if matches!(framing, Framing::None | Framing::Length(0)) {
        flush(up).await.map_err(|_| SendFailure::HeadWrite)?;
        return Ok(());
    }
    d.continue_100()
        .await
        .map_err(|_| SendFailure::Client(400))?;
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
    let deadline = tokio::time::Instant::now() + spec.timeouts.response_header;
    let mut received_any = !buf.is_empty();
    loop {
        match response.parse(buf.as_slice(), &limits) {
            Ok(Some(consumed)) => {
                buf.consume(consumed);
                match response.status() {
                    101 => return Ok(()),
                    103 => {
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
                        d.interim(103, &write_fields)
                            .await
                            .map_err(|_| ReadFailure::Client)?;
                    }
                    100..=199 => {}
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
