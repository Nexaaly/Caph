//! One stream of a multiplexed connection (HTTP/2 or HTTP/3) as a
//! [`Downstream`], so `serve_request` and every handler run unchanged on
//! it. The stream's task and the connection driver share a [`Shared`]
//! record: the driver pushes request body chunks into it and the task sends
//! [`Command`]s back, which each driver turns into its own frames. Response
//! data waits (backpressure) while more than [`QUEUE_LIMIT`] bytes of it are
//! queued in the connection.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_http::h1::{RequestHead, Version};
use tokio::sync::{Notify, mpsc::UnboundedSender};

use crate::downstream::{
    BodyFailure, BodyLength, BodySink, BodySource, Cancellation, ConnInfo, Downstream, FieldSink,
    Fields, Next, Protocol, ResponseStart,
};

/// Response bytes a stream may have queued before `data` waits.
pub const QUEUE_LIMIT: usize = 128 * 1024;
/// An unread request body `discard_body` drains before responding, at most.
const DISCARD_LIMIT: usize = 64 * 1024;
/// How long `discard_body` waits for the rest of it.
const DISCARD_WAIT: Duration = Duration::from_millis(250);

/// Header fields as owned pairs, for the trip to the driver.
pub type FieldVec = Vec<(Vec<u8>, Vec<u8>)>;

/// What a stream's task asks the connection to do.
pub enum Command {
    Response {
        stream: u64,
        status: u16,
        fields: FieldVec,
        end: bool,
    },
    Interim {
        stream: u64,
        status: u16,
        fields: FieldVec,
    },
    Data {
        stream: u64,
        data: Vec<u8>,
    },
    End {
        stream: u64,
        trailers: FieldVec,
    },
    /// Request body bytes the handler consumed: their window may return.
    Release {
        stream: u64,
        bytes: usize,
    },
    /// The handler is finished with the stream (sent from `Drop`).
    Done {
        stream: u64,
    },
}

#[derive(Default)]
pub struct Inbound {
    pub chunks: VecDeque<Vec<u8>>,
    pub ended: bool,
    pub trailers: Vec<u8>,
}

/// State one stream's task shares with the connection driver.
#[derive(Default)]
pub struct Shared {
    pub inbound: Mutex<Inbound>,
    /// Wakes the task when body data, the end, or a reset arrives. In an
    /// `Arc` so a poll-based waiter can own its registration (`MuxIo`).
    pub inbound_ready: Arc<Notify>,
    /// Response bytes queued in the connection, not yet in the output.
    pub queued: AtomicUsize,
    /// Wakes the task when queued bytes drain, or on a reset.
    pub drained: Arc<Notify>,
    /// The protocol's error code once the stream is reset or the
    /// connection is gone.
    reset: Mutex<Option<u64>>,
    /// Wakes every [`Shared::cancelled`] waiter on a reset. Separate from
    /// `inbound_ready` so a waiter here never takes a body reader's wakeup.
    cancel: Notify,
}

impl Shared {
    pub fn reset(&self, code: u64) {
        *self.reset.lock().unwrap_or_else(|p| p.into_inner()) = Some(code);
        self.inbound_ready.notify_one();
        self.drained.notify_one();
        self.cancel.notify_waiters();
    }

    pub fn is_reset(&self) -> Option<u64> {
        *self.reset.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Resolves once the stream is reset: the client cancelled the request
    /// (RST_STREAM, RESET_STREAM or STOP_SENDING) or the connection is gone.
    pub async fn cancelled(&self) {
        loop {
            // Register before checking, so a reset in between still wakes us.
            let mut notified = std::pin::pin!(self.cancel.notified());
            notified.as_mut().enable();
            if self.is_reset().is_some() {
                return;
            }
            notified.await;
        }
    }
}

pub struct MuxStream {
    id: u64,
    protocol: Protocol,
    head: RequestHead,
    info: Arc<ConnInfo>,
    shared: Arc<Shared>,
    commands: UnboundedSender<Command>,
    /// The request body, until a handler detaches it.
    body: Option<MuxBody>,
    sent_100: bool,
    /// The response ended with its head (no body).
    finished: bool,
}

/// A stream's request body: chunks the driver pushed into [`Shared`], whose
/// flow-control credit returns as they are consumed. Detachable from its
/// [`MuxStream`] so it can be read while the response is written.
pub struct MuxBody {
    pub(crate) id: u64,
    pub(crate) shared: Arc<Shared>,
    pub(crate) commands: UnboundedSender<Command>,
    /// The chunk `try_next` last handed out, released on the next call.
    current: Vec<u8>,
    trailers: Vec<u8>,
}

impl MuxStream {
    pub fn new(
        protocol: Protocol,
        id: u64,
        head: RequestHead,
        info: Arc<ConnInfo>,
        shared: Arc<Shared>,
        commands: UnboundedSender<Command>,
    ) -> MuxStream {
        MuxStream {
            body: Some(MuxBody {
                id,
                shared: Arc::clone(&shared),
                commands: commands.clone(),
                current: Vec::new(),
                trailers: Vec::new(),
            }),
            id,
            protocol,
            head,
            info,
            shared,
            commands,
            sent_100: false,
            finished: false,
        }
    }

    fn send(&self, command: Command) -> io::Result<()> {
        if let Some(code) = self.shared.is_reset() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("stream reset: error 0x{code:x}"),
            ));
        }
        self.commands
            .send(command)
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed"))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Done { stream: self.id });
    }
}

/// Collects response fields, dropping those that cannot exist in HTTP/2 or
/// HTTP/3 (RFC 9113 section 8.2.2, RFC 9114 section 4.2); the connection
/// drops them too, but earlier is cheaper.
struct Collect(FieldVec);

impl FieldSink for Collect {
    fn field(&mut self, name: &[u8], value: &[u8]) {
        let connection_specific = [
            &b"connection"[..],
            b"keep-alive",
            b"proxy-connection",
            b"transfer-encoding",
            b"upgrade",
        ]
        .iter()
        .any(|c| name.eq_ignore_ascii_case(c));
        if !connection_specific {
            self.0.push((name.to_vec(), value.to_vec()));
        }
    }
}

fn collect(fields: Fields<'_>) -> FieldVec {
    let mut sink = Collect(Vec::new());
    fields(&mut sink);
    sink.0
}

/// Trailer lines (`name: value\r\n`) back to fields.
fn trailer_fields(lines: &[u8]) -> FieldVec {
    lines
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&b| b == b':')?;
            Some((
                line[..colon].trim_ascii().to_vec(),
                line[colon + 1..].trim_ascii().to_vec(),
            ))
        })
        .collect()
}

impl BodySource for MuxStream {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        match &mut self.body {
            Some(body) => body.try_next(),
            None => Err(BodyFailure::new("the request body was detached")),
        }
    }

    async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
        match &mut self.body {
            Some(body) => body.fill(idle).await,
            None => Ok(()), // try_next reports it
        }
    }

    fn trailers(&self) -> &[u8] {
        self.body.as_ref().map_or(&[], |body| &body.trailers)
    }
}

impl BodySource for MuxBody {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        if !self.current.is_empty() {
            let bytes = self.current.len();
            self.current.clear();
            let _ = self.commands.send(Command::Release {
                stream: self.id,
                bytes,
            });
        }
        if let Some(code) = self.shared.is_reset() {
            return Err(BodyFailure::new(format!("stream reset: error 0x{code:x}")));
        }
        let mut inbound = self
            .shared
            .inbound
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(chunk) = inbound.chunks.pop_front() {
            drop(inbound);
            self.current = chunk;
            return Ok(Next::Data(&self.current));
        }
        if inbound.ended {
            self.trailers = std::mem::take(&mut inbound.trailers);
            return Ok(Next::End);
        }
        Ok(Next::Wait)
    }

    async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
        loop {
            {
                let inbound = self
                    .shared
                    .inbound
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if !inbound.chunks.is_empty() || inbound.ended {
                    return Ok(());
                }
            }
            if self.shared.is_reset().is_some() {
                return Ok(()); // try_next reports it
            }
            // A notify_one permit left by the driver makes this return at
            // once, so a wake-up between the check and here is not lost; and
            // dropping this future loses nothing (BodySource::fill).
            tokio::time::timeout(idle, self.shared.inbound_ready.notified())
                .await
                .map_err(|_| BodyFailure::timeout())?;
        }
    }

    fn trailers(&self) -> &[u8] {
        &self.trailers
    }
}

impl BodySink for MuxStream {
    async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || self.finished {
            return Ok(());
        }
        while self.shared.queued.load(Ordering::Acquire) >= QUEUE_LIMIT {
            if let Some(code) = self.shared.is_reset() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream reset: error 0x{code:x}"),
                ));
            }
            self.shared.drained.notified().await;
        }
        self.shared.queued.fetch_add(bytes.len(), Ordering::AcqRel);
        self.send(Command::Data {
            stream: self.id,
            data: bytes.to_vec(),
        })
    }

    async fn end(&mut self, trailers: &[u8]) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.send(Command::End {
            stream: self.id,
            trailers: trailer_fields(trailers),
        })
    }
}

impl Downstream for MuxStream {
    type Body = MuxBody;

    /// A WebSocket over this stream (RFC 8441, RFC 9220): after `start`
    /// answered 200, the stream's DATA is relayed to and from `upstream`.
    async fn tunnel(
        &mut self,
        upstream: &mut crate::upconn::UpstreamStream,
        early_from_upstream: &[u8],
        idle: Duration,
    ) -> io::Result<Option<u64>> {
        self.data(early_from_upstream).await?;
        let Some(body) = self.body.as_mut() else {
            return Ok(None);
        };
        let mut io = crate::mux_io::MuxIo::new(body);
        let copied = caph_http::io::copy_bidirectional(&mut io, upstream, idle).await;
        // The relay ended the stream (END_STREAM or a reset).
        self.finished = true;
        Ok(Some(
            copied.map(|(_, to_client)| to_client).unwrap_or(0) + early_from_upstream.len() as u64,
        ))
    }

    fn detach_body(&mut self) -> Option<MuxBody> {
        self.body.take()
    }

    fn head(&self) -> &RequestHead {
        &self.head
    }

    fn cancellation(&self) -> Cancellation {
        Cancellation::of(Arc::clone(&self.shared))
    }

    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn protocol(&self) -> Protocol {
        debug_assert_eq!(
            self.head.version(),
            Version::Http11,
            "rebuilt heads say HTTP/1.1"
        );
        self.protocol
    }

    async fn continue_100(&mut self) -> io::Result<()> {
        if self.head.expect_continue() && !self.sent_100 {
            self.sent_100 = true;
            self.send(Command::Interim {
                stream: self.id,
                status: 100,
                fields: Vec::new(),
            })?;
        }
        Ok(())
    }

    /// Drains a small unread body first, as HTTP/1 does, so the client sees
    /// its request finish before the response and a malformed ending (bad
    /// trailers, a wrong content-length) still fails the stream. A body over
    /// [`DISCARD_LIMIT`] or slower than [`DISCARD_WAIT`] is left for the
    /// connection to stop after the response (RST_STREAM or STOP_SENDING
    /// with NO_ERROR). The connection always carries on.
    async fn discard_body(&mut self) -> bool {
        let deadline = tokio::time::Instant::now() + DISCARD_WAIT;
        let mut discarded = 0;
        loop {
            match self.try_next() {
                Ok(Next::Data(data)) => {
                    discarded += data.len();
                    if discarded > DISCARD_LIMIT {
                        return true;
                    }
                }
                Ok(Next::Wait) => {
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() || self.fill(left).await.is_err() {
                        return true;
                    }
                }
                Ok(Next::End) | Err(_) => return true,
            }
        }
    }

    async fn interim(&mut self, status: u16, fields: Fields<'_>) -> io::Result<()> {
        self.send(Command::Interim {
            stream: self.id,
            status,
            fields: collect(fields),
        })
    }

    async fn start(&mut self, response: &ResponseStart<'_>, fields: Fields<'_>) -> io::Result<()> {
        let mut fields = collect(fields);
        match (response.length, response.bodiless_length) {
            (BodyLength::Known(n), _) => {
                fields.push((b"content-length".to_vec(), n.to_string().into_bytes()))
            }
            (BodyLength::None, Some(length)) => {
                fields.push((b"content-length".to_vec(), length.to_vec()))
            }
            _ => {}
        }
        if let Some(alt_svc) = &self.info.alt_svc {
            fields.push((b"alt-svc".to_vec(), alt_svc.as_bytes().to_vec()));
        }
        // An upgraded WebSocket (the upstream's 101) is a successful
        // extended CONNECT: 200, and the stream stays open as the tunnel
        // (RFC 8441 section 5, RFC 9220). The key's hash has no meaning here.
        let (status, end) = if response.upgrade.is_some() {
            fields.retain(|(name, _)| !name.eq_ignore_ascii_case(b"sec-websocket-accept"));
            (200, false)
        } else {
            (response.status, response.length == BodyLength::None)
        };
        self.finished = end;
        self.send(Command::Response {
            stream: self.id,
            status,
            fields,
            end,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailer_lines_become_fields() {
        assert_eq!(
            trailer_fields(b"grpc-status: 0\r\nx-sum:abc\r\n"),
            [
                (b"grpc-status".to_vec(), b"0".to_vec()),
                (b"x-sum".to_vec(), b"abc".to_vec())
            ]
        );
        assert!(trailer_fields(b"").is_empty());
    }
}
