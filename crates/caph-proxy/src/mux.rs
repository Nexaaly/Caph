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

/// Leading headroom reserved in every [`PayloadChunk`] built from response
/// body data so HTTP/3 can write its 2 to 9 byte DATA frame header in place
/// without copying the payload (RFC 9114 section 7.2.1).
pub const H3_HEADROOM: usize = 9;

/// Initial reservations on the first push into a fresh [`PackedFields`],
/// covering typical responses in 2 allocations total instead of 1 + 2N.
const INITIAL_FIELD_BYTES: usize = 512;
const INITIAL_FIELD_COUNT: usize = 16;

#[derive(Clone, Copy, Debug)]
struct FieldSpan {
    name_start: usize,
    name_end: usize,
    value_end: usize,
}

/// Header or trailer fields packed into one contiguous byte buffer, with
/// ASCII field names already lowercased for HTTP/2 and HTTP/3 (RFC 9113
/// section 8.2, RFC 9114 section 4.2).
#[derive(Debug, Default)]
pub struct PackedFields {
    data: Vec<u8>,
    spans: Vec<FieldSpan>,
}

impl PackedFields {
    pub const fn new() -> PackedFields {
        PackedFields {
            data: Vec::new(),
            spans: Vec::new(),
        }
    }

    pub fn with_capacity(bytes: usize, fields: usize) -> PackedFields {
        PackedFields {
            data: Vec::with_capacity(bytes),
            spans: Vec::with_capacity(fields),
        }
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    fn reserve_initial(&mut self, needed_bytes: usize) {
        if self.spans.is_empty() && self.data.capacity() == 0 {
            self.data.reserve(INITIAL_FIELD_BYTES.max(needed_bytes));
            self.spans.reserve(INITIAL_FIELD_COUNT);
        }
    }

    /// Appends `(name, value)`, lowercasing ASCII uppercase bytes in `name`
    /// during the single copy into `self.data`.
    pub fn push_lower(&mut self, name: &[u8], value: &[u8]) {
        self.reserve_initial(name.len() + value.len());
        let name_start = self.data.len();
        if name.iter().any(u8::is_ascii_uppercase) {
            self.data.extend(name.iter().map(u8::to_ascii_lowercase));
        } else {
            self.data.extend_from_slice(name);
        }
        let name_end = self.data.len();
        self.data.extend_from_slice(value);
        let value_end = self.data.len();
        self.spans.push(FieldSpan {
            name_start,
            name_end,
            value_end,
        });
    }

    /// Appends `(name, value)` when `name` is known to be lowercase ASCII.
    pub fn push_lowercase(&mut self, name: &[u8], value: &[u8]) {
        debug_assert!(
            !name.iter().any(u8::is_ascii_uppercase),
            "push_lowercase requires lowercase ASCII field names"
        );
        self.reserve_initial(name.len() + value.len());
        let name_start = self.data.len();
        self.data.extend_from_slice(name);
        let name_end = self.data.len();
        self.data.extend_from_slice(value);
        let value_end = self.data.len();
        self.spans.push(FieldSpan {
            name_start,
            name_end,
            value_end,
        });
    }

    /// Drops every field whose lowercased name equals `lower_name`.
    pub fn remove_name(&mut self, lower_name: &[u8]) {
        debug_assert!(!lower_name.iter().any(u8::is_ascii_uppercase));
        self.spans
            .retain(|span| &self.data[span.name_start..span.name_end] != lower_name);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        self.spans.iter().map(|span| {
            (
                &self.data[span.name_start..span.name_end],
                &self.data[span.name_end..span.value_end],
            )
        })
    }
}

/// Unpacked payload handed directly into `caph_http::h2::Connection` with zero
/// copy for both owned buffers and shared cached static slices.
pub enum H2Payload {
    Owned(Vec<u8>, usize),
    Shared(Arc<[u8]>, usize),
}

#[derive(Debug)]
enum ChunkBacking {
    Owned {
        buf: Vec<u8>,
        start: usize,
    },
    Shared {
        /// Optional inline HTTP/3 DATA frame header sent before `bytes`.
        prefix: [u8; H3_HEADROOM],
        prefix_start: usize,
        prefix_len: usize,
        bytes: Arc<[u8]>,
        start: usize,
    },
}

/// Response bytes with an O(1) read cursor and zero-copy support for both
/// owned buffers (with in-place HTTP/3 DATA headroom) and shared immutable
/// slices (with an inline HTTP/3 DATA header prefix).
#[derive(Debug)]
pub struct PayloadChunk {
    backing: ChunkBacking,
}

impl Default for PayloadChunk {
    fn default() -> PayloadChunk {
        PayloadChunk {
            backing: ChunkBacking::Owned {
                buf: Vec::new(),
                start: 0,
            },
        }
    }
}

impl PayloadChunk {
    /// Copies `bytes` once after [`H3_HEADROOM`] reserved leading bytes.
    pub fn from_slice(bytes: &[u8]) -> PayloadChunk {
        if bytes.is_empty() {
            return PayloadChunk::default();
        }
        let mut buf = Vec::with_capacity(H3_HEADROOM + bytes.len());
        buf.resize(H3_HEADROOM, 0);
        buf.extend_from_slice(bytes);
        PayloadChunk {
            backing: ChunkBacking::Owned {
                buf,
                start: H3_HEADROOM,
            },
        }
    }

    /// Wraps a shared immutable payload with zero allocation and zero copy.
    pub fn from_shared(bytes: Arc<[u8]>) -> PayloadChunk {
        if bytes.is_empty() {
            return PayloadChunk::default();
        }
        PayloadChunk {
            backing: ChunkBacking::Shared {
                prefix: [0u8; H3_HEADROOM],
                prefix_start: 0,
                prefix_len: 0,
                bytes,
                start: 0,
            },
        }
    }

    /// Wraps already-framed bytes (such as HEADERS or control frames) with
    /// cursor at 0 and no copy.
    pub fn from_raw(buf: Vec<u8>) -> PayloadChunk {
        PayloadChunk {
            backing: ChunkBacking::Owned { buf, start: 0 },
        }
    }

    /// Next contiguous unread slice. For `Shared` chunks with an HTTP/3 DATA
    /// prefix, callers drain the prefix slice first and then the shared body
    /// slice until [`Self::is_empty`] becomes true.
    pub fn as_slice(&self) -> &[u8] {
        match &self.backing {
            ChunkBacking::Owned { buf, start } => &buf[*start..],
            ChunkBacking::Shared {
                prefix,
                prefix_start,
                prefix_len,
                bytes,
                start,
            } => {
                if *prefix_start < *prefix_len {
                    &prefix[*prefix_start..*prefix_len]
                } else {
                    &bytes[*start..]
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        match &self.backing {
            ChunkBacking::Owned { buf, start } => buf.len() - *start,
            ChunkBacking::Shared {
                prefix_start,
                prefix_len,
                bytes,
                start,
                ..
            } => (*prefix_len - *prefix_start) + (bytes.len() - *start),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Advances the read cursor by `n` bytes in O(1) without shifting the
    /// remaining payload.
    pub fn advance(&mut self, mut n: usize) {
        debug_assert!(n <= self.len(), "advance past end of PayloadChunk");
        match &mut self.backing {
            ChunkBacking::Owned { buf, start } => {
                *start = start.saturating_add(n).min(buf.len());
            }
            ChunkBacking::Shared {
                prefix_start,
                prefix_len,
                bytes,
                start,
                ..
            } => {
                let rem_prefix = *prefix_len - *prefix_start;
                if n <= rem_prefix {
                    *prefix_start += n;
                } else {
                    *prefix_start = *prefix_len;
                    n -= rem_prefix;
                    *start = start.saturating_add(n).min(bytes.len());
                }
            }
        }
    }

    /// Writes the HTTP/3 DATA frame header for the current payload length
    /// without copying the payload (in place for `Owned`, inline prefix for
    /// `Shared`).
    pub fn prepend_h3_data_frame(&mut self) {
        let payload_len = self.len();
        let mut hdr_buf = [0u8; H3_HEADROOM];
        let hdr = caph_http::h3::server::data_header_bytes(payload_len, &mut hdr_buf);
        match &mut self.backing {
            ChunkBacking::Owned { buf, start } => {
                if *start >= hdr.len() {
                    *start -= hdr.len();
                    buf[*start..*start + hdr.len()].copy_from_slice(hdr);
                } else {
                    let mut framed = Vec::with_capacity(hdr.len() + payload_len);
                    framed.extend_from_slice(hdr);
                    framed.extend_from_slice(&buf[*start..]);
                    *buf = framed;
                    *start = 0;
                }
            }
            ChunkBacking::Shared {
                prefix,
                prefix_start,
                prefix_len,
                ..
            } => {
                debug_assert_eq!(*prefix_start, *prefix_len, "DATA frame prepended twice");
                prefix[..hdr.len()].copy_from_slice(hdr);
                *prefix_start = 0;
                *prefix_len = hdr.len();
            }
        }
    }

    /// Converts into an HTTP/2 payload without copying either owned or shared
    /// backing bytes.
    pub fn into_h2(self) -> H2Payload {
        match self.backing {
            ChunkBacking::Owned { buf, start } => H2Payload::Owned(buf, start),
            ChunkBacking::Shared { bytes, start, .. } => H2Payload::Shared(bytes, start),
        }
    }

    /// If this chunk holds a shared immutable body at offset 0, returns its
    /// unread inline HTTP/3 DATA prefix bytes and shared `Arc<[u8]>` so HTTP/3
    /// can hand it directly to `Connection::write_shared` without copying.
    pub fn h3_shared(&self) -> Option<(&[u8], &Arc<[u8]>)> {
        match &self.backing {
            ChunkBacking::Shared {
                prefix,
                prefix_start,
                prefix_len,
                bytes,
                start: 0,
            } => Some((&prefix[*prefix_start..*prefix_len], bytes)),
            _ => None,
        }
    }
}

/// Command sink targeting either a per-connection channel (HTTP/2) or a shared
/// per-worker reactor channel tagged with its connection handle (HTTP/3).
#[derive(Clone)]
pub(crate) enum CommandTx {
    Direct(UnboundedSender<Command>),
    Tagged {
        conn: u64,
        tx: UnboundedSender<(u64, Command)>,
    },
}

impl CommandTx {
    pub(crate) fn send(&self, command: Command) -> Result<(), ()> {
        match self {
            CommandTx::Direct(tx) => tx.send(command).map_err(|_| ()),
            CommandTx::Tagged { conn, tx } => tx.send((*conn, command)).map_err(|_| ()),
        }
    }
}

/// What a stream's task asks the connection to do.
pub enum Command {
    Response {
        stream: u64,
        status: u16,
        fields: PackedFields,
        end: bool,
    },
    Interim {
        stream: u64,
        status: u16,
        fields: PackedFields,
    },
    Data {
        stream: u64,
        data: PayloadChunk,
    },
    End {
        stream: u64,
        trailers: PackedFields,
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
    /// True when the request opened as an HTTP/2 or HTTP/3 extended CONNECT
    /// (RFC 8441, RFC 9220) rather than a regular request.
    extended_connect: bool,
    info: Arc<ConnInfo>,
    shared: Arc<Shared>,
    commands: CommandTx,
    /// The request body, until a handler detaches it.
    body: Option<MuxBody>,
    sent_100: bool,
    /// The response ended with its head (no body).
    finished: bool,
    /// Whether `MuxStream::start` appends Caph's automatic `info.alt_svc`
    /// header on HTTP/2 (controlled by `http2 { altSvc header }`; HTTP/3 is
    /// always unaffected).
    emit_auto_alt_svc: bool,
}

/// A stream's request body: chunks the driver pushed into [`Shared`], whose
/// flow-control credit returns as they are consumed. Detachable from its
/// [`MuxStream`] so it can be read while the response is written.
pub struct MuxBody {
    pub(crate) id: u64,
    pub(crate) shared: Arc<Shared>,
    pub(crate) commands: CommandTx,
    /// The chunk `try_next` last handed out, released on the next call.
    current: Vec<u8>,
    trailers: Vec<u8>,
}

impl MuxStream {
    pub fn new(
        protocol: Protocol,
        id: u64,
        head: RequestHead,
        extended_connect: bool,
        info: Arc<ConnInfo>,
        shared: Arc<Shared>,
        commands: UnboundedSender<Command>,
    ) -> MuxStream {
        MuxStream::with_tx(
            protocol,
            id,
            head,
            extended_connect,
            info,
            shared,
            CommandTx::Direct(commands),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_tagged(
        protocol: Protocol,
        id: u64,
        head: RequestHead,
        extended_connect: bool,
        info: Arc<ConnInfo>,
        shared: Arc<Shared>,
        conn: u64,
        commands: UnboundedSender<(u64, Command)>,
    ) -> MuxStream {
        MuxStream::with_tx(
            protocol,
            id,
            head,
            extended_connect,
            info,
            shared,
            CommandTx::Tagged { conn, tx: commands },
        )
    }

    fn with_tx(
        protocol: Protocol,
        id: u64,
        head: RequestHead,
        extended_connect: bool,
        info: Arc<ConnInfo>,
        shared: Arc<Shared>,
        commands: CommandTx,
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
            extended_connect,
            info,
            shared,
            commands,
            sent_100: false,
            finished: false,
            emit_auto_alt_svc: true,
        }
    }

    /// Controls whether `MuxStream::start` appends Caph's automatic
    /// `info.alt_svc` header on HTTP/2 responses. Operator configured
    /// `Alt-Svc` headers passed via `fields` are never stripped here, and
    /// HTTP/3 behavior is always unchanged.
    pub fn set_auto_alt_svc(&mut self, emit: bool) {
        self.emit_auto_alt_svc = emit;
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

// RFC 9113 section 8.2.2 / RFC 9114 section 4.2: connection-specific fields
// (including `te` on responses and trailers, and `http2-settings`) are
// forbidden in HTTP/2 and HTTP/3.
fn is_connection_specific(name: &[u8]) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case(b"te"),
        7 => name.eq_ignore_ascii_case(b"upgrade"),
        10 => name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive"),
        14 => name.eq_ignore_ascii_case(b"http2-settings"),
        16 => name.eq_ignore_ascii_case(b"proxy-connection"),
        17 => name.eq_ignore_ascii_case(b"transfer-encoding"),
        _ => false,
    }
}

/// Strips leading and trailing SP/HTAB (RFC 9110 section 5.5) so rendered
/// config templates never emit edge-whitespace HTTP/2 or HTTP/3 field values
/// (RFC 9113 section 8.2.1, RFC 9114 section 4.2).
fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// Formats a `u64` in base 10 into a stack buffer without heap allocation.
fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

/// Collects response fields, dropping those that cannot exist in HTTP/2 or
/// HTTP/3 (RFC 9113 section 8.2.2, RFC 9114 section 4.2); the connection
/// drops them too, but earlier is cheaper.
struct Collect(PackedFields);

impl FieldSink for Collect {
    fn field(&mut self, name: &[u8], value: &[u8]) {
        if !is_connection_specific(name) {
            self.0.push_lower(name, trim_ows(value));
        }
    }
}

fn collect(fields: Fields<'_>) -> PackedFields {
    let mut sink = Collect(PackedFields::new());
    fields(&mut sink);
    sink.0
}

/// Trailer lines (`name: value\r\n`) back to packed lowercase fields.
fn trailer_fields(lines: &[u8]) -> PackedFields {
    if lines.is_empty() {
        return PackedFields::new();
    }
    let mut fields = PackedFields::new();
    for line in lines.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        if is_connection_specific(name) {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        if fields.is_empty() {
            fields = PackedFields::with_capacity(lines.len(), 4);
        }
        fields.push_lower(name, value);
    }
    fields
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

impl MuxStream {
    async fn wait_queue_room(&self) -> io::Result<()> {
        while self.shared.queued.load(Ordering::Acquire) >= QUEUE_LIMIT {
            if let Some(code) = self.shared.is_reset() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream reset: error 0x{code:x}"),
                ));
            }
            self.shared.drained.notified().await;
        }
        Ok(())
    }
}

impl BodySink for MuxStream {
    async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || self.finished {
            return Ok(());
        }
        self.wait_queue_room().await?;
        self.shared.queued.fetch_add(bytes.len(), Ordering::AcqRel);
        self.send(Command::Data {
            stream: self.id,
            data: PayloadChunk::from_slice(bytes),
        })
    }

    async fn data_shared(&mut self, bytes: Arc<[u8]>) -> io::Result<()> {
        if bytes.is_empty() || self.finished {
            return Ok(());
        }
        self.wait_queue_room().await?;
        self.shared.queued.fetch_add(bytes.len(), Ordering::AcqRel);
        self.send(Command::Data {
            stream: self.id,
            data: PayloadChunk::from_shared(bytes),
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
        early_from_upstream: Vec<u8>,
        idle: Duration,
    ) -> io::Result<Option<u64>> {
        let early_len = early_from_upstream.len() as u64;
        self.data(&early_from_upstream).await?;
        drop(early_from_upstream);
        let Some(body) = self.body.as_mut() else {
            return Ok(None);
        };
        let (done, io_ended) = {
            let mut io = crate::mux_io::MuxIo::new(body);
            let done = caph_http::io::copy_bidirectional_until_idle(&mut io, upstream, idle).await;
            (done, io.is_ended())
        };
        if !io_ended && self.shared.is_reset().is_none() {
            // RFC 8441 section 5 / RFC 9220: finish the sending half cleanly
            // with END_STREAM / FIN on idle timeout so H2 and H3 drivers close
            // the stream with NO_ERROR instead of reporting INTERNAL_ERROR on
            // `Command::Done`.
            let _ = self.end(b"").await;
        } else {
            // The relay ended the stream (END_STREAM or a reset).
            self.finished = true;
        }
        Ok(Some(done.b_to_a.saturating_add(early_len)))
    }

    fn detach_body(&mut self) -> Option<MuxBody> {
        self.body.take()
    }

    fn head(&self) -> &RequestHead {
        &self.head
    }

    fn is_extended_connect(&self) -> bool {
        self.extended_connect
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
                fields: PackedFields::new(),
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
        if self.extended_connect {
            // RFC 8441 section 5 / RFC 9220: an extended CONNECT stream stays
            // open until the server responds, so draining would always stall
            // for `DISCARD_WAIT` before sending a local rejection.
            return true;
        }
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
        // RFC 9110 section 8.6: 1xx and 204 responses MUST NOT carry
        // Content-Length. RFC 9113 section 8.1.1 / RFC 9114 section 4.1.2:
        // HTTP/2 and HTTP/3 require a single canonical decimal integer.
        let forbids_cl = response.status == 204 || (100..200).contains(&response.status);
        if !forbids_cl {
            match (response.length, response.bodiless_length) {
                (BodyLength::Known(n), _) => {
                    let mut len_buf = [0u8; 20];
                    fields.push_lowercase(b"content-length", format_u64(n, &mut len_buf));
                }
                (BodyLength::None, Some(length)) => {
                    let trimmed = trim_ows(length);
                    if let Some(n) = caph_http::h1::head::parse_decimal(trimmed) {
                        let mut len_buf = [0u8; 20];
                        fields.push_lowercase(b"content-length", format_u64(n, &mut len_buf));
                    }
                }
                _ => {}
            }
        }
        if (self.protocol != Protocol::Http2 || self.emit_auto_alt_svc)
            && let Some(alt_svc) = &self.info.alt_svc
        {
            fields.push_lowercase(b"alt-svc", alt_svc.as_bytes());
        }
        // An upgraded WebSocket (the upstream's 101) is a successful
        // extended CONNECT: 200, and the stream stays open as the tunnel
        // (RFC 8441 section 5, RFC 9220). The key's hash has no meaning here.
        let (status, end) = if response.upgrade.is_some() {
            fields.remove_name(b"sec-websocket-accept");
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
    use std::net::SocketAddr;

    use tokio::sync::mpsc;

    use super::*;

    fn slice_in_buffer(slice: &[u8], buf: &[u8]) -> bool {
        let base = buf.as_ptr() as usize;
        let end = base + buf.len();
        let ptr = slice.as_ptr() as usize;
        ptr >= base && ptr + slice.len() <= end
    }

    #[test]
    fn trailer_lines_become_fields() {
        let parsed = trailer_fields(b"Grpc-Status: 0\r\nx-sum:abc\r\nConnection: close\r\n");
        assert_eq!(
            parsed.iter().collect::<Vec<_>>(),
            [(&b"grpc-status"[..], &b"0"[..]), (b"x-sum", b"abc")]
        );
        for (name, value) in parsed.iter() {
            assert!(slice_in_buffer(name, &parsed.data));
            assert!(slice_in_buffer(value, &parsed.data));
        }

        let empty = trailer_fields(b"");
        assert!(empty.is_empty());
        assert_eq!(empty.data.capacity(), 0);
        assert_eq!(empty.spans.capacity(), 0);

        let no_colons = trailer_fields(b"\r\n");
        assert!(no_colons.is_empty());
        assert_eq!(no_colons.data.capacity(), 0);
    }

    #[test]
    fn packed_fields_zero_to_64_headers_contiguous_and_lowercased() {
        let zero = collect(&|_| {});
        assert!(zero.is_empty());
        assert_eq!(zero.data.capacity(), 0);
        assert_eq!(zero.spans.capacity(), 0);

        for count in [1usize, 4, 8, 16, 64] {
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..count)
                .map(|i| {
                    let name = if i % 2 == 0 {
                        format!("X-Mixed-{i:02}")
                    } else {
                        format!("x-lower-{i:02}")
                    };
                    (name.into_bytes(), format!("val-{i:02}").into_bytes())
                })
                .collect();

            let mut sink = Collect(PackedFields::new());
            // Push first field, then check capacity stability across 1..=16.
            let mut data_ptr = std::ptr::null();
            let mut spans_ptr = std::ptr::null();
            for (i, (name, value)) in pairs.iter().enumerate() {
                sink.field(name, value);
                if i == 0 {
                    data_ptr = sink.0.data.as_ptr();
                    spans_ptr = sink.0.spans.as_ptr();
                } else if count <= INITIAL_FIELD_COUNT {
                    assert_eq!(
                        sink.0.data.as_ptr(),
                        data_ptr,
                        "data reallocated within initial capacity (count={count}, i={i})"
                    );
                    assert_eq!(
                        sink.0.spans.as_ptr(),
                        spans_ptr,
                        "spans reallocated within initial capacity (count={count}, i={i})"
                    );
                }
            }
            // Connection-specific headers must be dropped.
            sink.field(b"Connection", b"keep-alive");
            sink.field(b"Transfer-Encoding", b"chunked");
            sink.field(b"Upgrade", b"websocket");
            sink.field(b"Keep-Alive", b"timeout=5");
            sink.field(b"Proxy-Connection", b"keep-alive");

            let packed = sink.0;
            assert_eq!(packed.len(), count);
            for (i, (name, value)) in packed.iter().enumerate() {
                assert!(slice_in_buffer(name, &packed.data));
                assert!(slice_in_buffer(value, &packed.data));
                assert_eq!(name, pairs[i].0.to_ascii_lowercase().as_slice());
                assert_eq!(value, pairs[i].1.as_slice());
            }
        }
    }

    #[test]
    fn format_u64_and_mux_stream_start_pack_generated_headers() {
        for n in [0u64, 1, 9, 10, 42, 65_535, 123_456_789, u64::MAX] {
            let mut buf = [0u8; 20];
            assert_eq!(format_u64(n, &mut buf), n.to_string().as_bytes());
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut head = RequestHead::new();
            head.parse(
                b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n",
                &caph_http::h1::Limits::default(),
            )
            .unwrap();
            let mut info = ConnInfo::new(
                "127.0.0.1:1234".parse::<SocketAddr>().unwrap(),
                443,
                true,
                None,
            );
            info.alt_svc = Some(Arc::from("h3=\":443\"; ma=86400"));
            let info = Arc::new(info);
            let shared = Arc::new(Shared::default());
            let (tx, mut rx) = mpsc::unbounded_channel();
            let mut stream = MuxStream::new(Protocol::Http3, 4, head, false, info, shared, tx);

            let start = ResponseStart {
                status: 200,
                reason: b"",
                length: BodyLength::Known(1048576),
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };
            stream
                .start(&start, &|sink| {
                    sink.field(b"Content-Type", b"application/octet-stream");
                    sink.field(b"Connection", b"close");
                    sink.field(b"X-Custom", b"yes");
                })
                .await
                .unwrap();

            let Command::Response {
                stream: 4,
                status: 200,
                fields,
                end: false,
            } = rx.try_recv().unwrap()
            else {
                panic!("expected Command::Response");
            };
            assert_eq!(
                fields.iter().collect::<Vec<_>>(),
                [
                    (&b"content-type"[..], &b"application/octet-stream"[..]),
                    (b"x-custom", b"yes"),
                    (b"content-length", b"1048576"),
                    (b"alt-svc", b"h3=\":443\"; ma=86400"),
                ]
            );
            // Every field (including content-length and alt-svc) lives in one
            // contiguous backing buffer with no extra heap allocations.
            for (n, v) in fields.iter() {
                assert!(slice_in_buffer(n, &fields.data));
                assert!(slice_in_buffer(v, &fields.data));
            }

            // WebSocket upgrade maps 101 -> 200 and strips sec-websocket-accept.
            let upgrade_start = ResponseStart {
                status: 101,
                reason: b"",
                length: BodyLength::Unknown,
                bodiless_length: None,
                keep_alive: true,
                upgrade: Some(b"websocket"),
                flush: true,
            };
            stream
                .start(&upgrade_start, &|sink| {
                    sink.field(b"Upgrade", b"websocket");
                    sink.field(b"Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
                    sink.field(b"Sec-WebSocket-Protocol", b"chat");
                })
                .await
                .unwrap();
            let Command::Response {
                stream: 4,
                status: 200,
                fields: ws_fields,
                end: false,
            } = rx.try_recv().unwrap()
            else {
                panic!("expected Command::Response for upgrade");
            };
            assert_eq!(
                ws_fields.iter().collect::<Vec<_>>(),
                [
                    (&b"sec-websocket-protocol"[..], &b"chat"[..]),
                    (b"alt-svc", b"h3=\":443\"; ma=86400"),
                ]
            );
        });
    }

    #[test]
    fn payload_chunk_in_place_h3_framing_and_cursor_advance() {
        let owned_meta = |chunk: &PayloadChunk| match &chunk.backing {
            ChunkBacking::Owned { buf, .. } => (buf.as_ptr(), buf.capacity()),
            ChunkBacking::Shared { .. } => panic!("expected owned chunk"),
        };

        let empty = PayloadChunk::from_slice(&[]);
        assert!(empty.is_empty());
        assert_eq!(owned_meta(&empty).1, 0);

        for (len, expected_hdr_len) in [
            (1usize, 2),
            (5, 2),
            (63, 2),
            (64, 3),
            (16_383, 3),
            (16_384, 5),
            (131_072, 5),
        ] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
            let mut chunk = PayloadChunk::from_slice(&payload);
            assert_eq!(chunk.as_slice(), payload.as_slice());

            let (buf_ptr_before, buf_cap_before) = owned_meta(&chunk);
            let payload_ptr_before = chunk.as_slice().as_ptr();

            chunk.prepend_h3_data_frame();

            // Zero reallocation and zero payload copy: the payload bytes stayed
            // at the exact same address and the header landed right before them.
            assert_eq!(owned_meta(&chunk).0, buf_ptr_before, "len={len}");
            assert_eq!(owned_meta(&chunk).1, buf_cap_before, "len={len}");
            assert_eq!(
                &chunk.as_slice()[expected_hdr_len] as *const u8,
                payload_ptr_before,
                "payload was moved for len={len}"
            );

            let mut expected = Vec::with_capacity(expected_hdr_len + len);
            caph_http::h3::server::data_header(len, &mut expected);
            expected.extend_from_slice(&payload);
            assert_eq!(chunk.as_slice(), expected.as_slice(), "len={len}");

            // Advance in partial chunks: O(1) cursor increment, zero memmove.
            let mut consumed = 0;
            let mut reassembled = Vec::with_capacity(expected.len());
            while !chunk.is_empty() {
                let slice = chunk.as_slice();
                let step = slice.len().min(137);
                reassembled.extend_from_slice(&slice[..step]);
                chunk.advance(step);
                consumed += step;
                assert_eq!(owned_meta(&chunk).0, buf_ptr_before);
                assert_eq!(owned_meta(&chunk).1, buf_cap_before);
                assert_eq!(chunk.len(), expected.len() - consumed);
            }
            assert_eq!(reassembled, expected);
        }
    }

    #[test]
    fn payload_chunk_shared_zero_copy_h2_and_h3() {
        let bytes: Arc<[u8]> = Arc::from(
            (0..20_000)
                .map(|i| (i * 23 % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let raw_ptr = bytes.as_ptr();

        // HTTP/2 path passes the exact same Arc allocation through without copying.
        let h2_chunk = PayloadChunk::from_shared(Arc::clone(&bytes));
        assert_eq!(h2_chunk.len(), bytes.len());
        match h2_chunk.into_h2() {
            H2Payload::Shared(shared, start) => {
                assert_eq!(start, 0);
                assert_eq!(shared.as_ptr(), raw_ptr);
            }
            H2Payload::Owned(..) => panic!("expected shared HTTP/2 payload"),
        }

        // HTTP/3 path emits inline DATA frame header followed by the shared slice,
        // supporting tiny partial advances across the prefix/payload boundary.
        let mut h3_chunk = PayloadChunk::from_shared(Arc::clone(&bytes));
        h3_chunk.prepend_h3_data_frame();
        let mut expected = Vec::new();
        caph_http::h3::server::data_header(bytes.len(), &mut expected);
        expected.extend_from_slice(&bytes);
        assert_eq!(h3_chunk.len(), expected.len());

        let mut reassembled = Vec::with_capacity(expected.len());
        for step in [1usize, 2, 1, 7, 137, 4096, 65_536] {
            if h3_chunk.is_empty() {
                break;
            }
            let slice = h3_chunk.as_slice();
            let take = slice.len().min(step);
            reassembled.extend_from_slice(&slice[..take]);
            h3_chunk.advance(take);
        }
        while !h3_chunk.is_empty() {
            let slice = h3_chunk.as_slice();
            assert_eq!(slice.as_ptr(), bytes[bytes.len() - slice.len()..].as_ptr());
            let take = slice.len().min(3000);
            reassembled.extend_from_slice(&slice[..take]);
            h3_chunk.advance(take);
        }
        assert_eq!(reassembled, expected);
    }

    #[test]
    fn extended_connect_discard_body_skips_wait_and_tunnel_idle_ends_cleanly() {
        use std::time::Instant;
        use tokio::net::{TcpListener, TcpStream};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut head = RequestHead::new();
            head.parse(
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                &caph_http::h1::Limits::default(),
            )
            .unwrap();
            let info = Arc::new(ConnInfo::new(
                "127.0.0.1:1234".parse::<SocketAddr>().unwrap(),
                443,
                true,
                None,
            ));

            // 1. Extended CONNECT `discard_body` returns immediately even while
            //    the request stream stays open (never stalls for 250 ms DISCARD_WAIT).
            let shared = Arc::new(Shared::default());
            let (tx, _rx) = mpsc::unbounded_channel();
            let mut reject_stream = MuxStream::new(
                Protocol::Http2,
                1,
                head.clone(),
                true,
                Arc::clone(&info),
                shared,
                tx,
            );
            let started = Instant::now();
            assert!(reject_stream.discard_body().await);
            assert!(
                started.elapsed() < Duration::from_millis(100),
                "extended CONNECT discard_body stalled for {:?}",
                started.elapsed()
            );

            // 2. Idle timeout on a live MuxStream tunnel sends `Command::End`
            //    before `Command::Done` and reports non-zero `bytes_out`.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = listener.local_addr().unwrap();
            let up_tcp = TcpStream::connect(up_addr).await.unwrap();
            let (mut up_peer, _) = listener.accept().await.unwrap();
            let mut upstream = crate::upconn::UpstreamStream::Plain(up_tcp);

            let shared = Arc::new(Shared::default());
            let (tx, mut rx) = mpsc::unbounded_channel();
            let mut stream = MuxStream::new(Protocol::Http3, 4, head, true, info, shared, tx);
            caph_http::io::write_all(&mut up_peer, b"RELAYED")
                .await
                .unwrap();

            let bytes_out = stream
                .tunnel(&mut upstream, b"EARLY".to_vec(), Duration::from_millis(80))
                .await
                .unwrap();
            assert_eq!(bytes_out, Some(12));
            drop(stream);

            let mut payload = Vec::new();
            let mut saw_end = false;
            let mut saw_done = false;
            while let Ok(cmd) = rx.try_recv() {
                match cmd {
                    Command::Data { data, .. } => payload.extend_from_slice(data.as_slice()),
                    Command::End { stream: 4, .. } => {
                        assert!(!saw_done, "Command::End must precede Command::Done");
                        saw_end = true;
                    }
                    Command::Done { stream: 4 } => saw_done = true,
                    _ => {}
                }
            }
            assert_eq!(payload, b"EARLYRELAYED");
            assert!(saw_end, "idle timeout must send Command::End for clean FIN");
            assert!(saw_done);
            drop(up_peer);
        });
    }

    #[test]
    fn h2_auto_alt_svc_toggle_skips_automatic_header_keeps_operator_header_and_leaves_h3_unchanged()
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut head = RequestHead::new();
            head.parse(
                b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n",
                &caph_http::h1::Limits::default(),
            )
            .unwrap();
            let mut info = ConnInfo::new(
                "127.0.0.1:1234".parse::<SocketAddr>().unwrap(),
                443,
                true,
                None,
            );
            info.alt_svc = Some(Arc::from("h3=\":443\"; ma=86400"));
            let info = Arc::new(info);

            let start = ResponseStart {
                status: 200,
                reason: b"",
                length: BodyLength::Known(2),
                bodiless_length: None,
                keep_alive: true,
                upgrade: None,
                flush: false,
            };

            // 1. HTTP/2 with automatic alt-svc disabled skips `info.alt_svc`
            //    while keeping an explicit operator `Alt-Svc` header intact.
            let shared_h2 = Arc::new(Shared::default());
            let (tx_h2, mut rx_h2) = mpsc::unbounded_channel();
            let mut h2_stream = MuxStream::new(
                Protocol::Http2,
                1,
                head.clone(),
                false,
                Arc::clone(&info),
                shared_h2,
                tx_h2,
            );
            h2_stream.set_auto_alt_svc(false);
            h2_stream
                .start(&start, &|sink| {
                    sink.field(b"Alt-Svc", b"h3=\":9443\"; ma=60");
                })
                .await
                .unwrap();
            let Command::Response { fields, .. } = rx_h2.try_recv().unwrap() else {
                panic!("expected Command::Response");
            };
            let pairs: Vec<(&[u8], &[u8])> = fields.iter().collect();
            assert_eq!(
                pairs,
                [
                    (&b"alt-svc"[..], &b"h3=\":9443\"; ma=60"[..]),
                    (b"content-length", b"2"),
                ]
            );

            // 2. HTTP/3 is unaffected even if `set_auto_alt_svc(false)` is called.
            let shared_h3 = Arc::new(Shared::default());
            let (tx_h3, mut rx_h3) = mpsc::unbounded_channel();
            let mut h3_stream =
                MuxStream::new(Protocol::Http3, 4, head, false, info, shared_h3, tx_h3);
            h3_stream.set_auto_alt_svc(false);
            h3_stream.start(&start, &|_| {}).await.unwrap();
            let Command::Response { fields, .. } = rx_h3.try_recv().unwrap() else {
                panic!("expected Command::Response");
            };
            let h3_pairs: Vec<(&[u8], &[u8])> = fields.iter().collect();
            assert_eq!(
                h3_pairs,
                [
                    (&b"content-length"[..], &b"2"[..]),
                    (b"alt-svc", b"h3=\":443\"; ma=86400"),
                ]
            );
        });
    }
}
