//! The server side of one HTTP/2 connection (RFC 9113), without I/O.
//!
//! [`Connection::recv`] consumes whole frames and turns them into
//! [`Event`]s (a request, body data, its end, a reset); the application
//! answers through `send_response`, `queue_data`, `queue_end` and friends,
//! and [`Connection::flush`] moves queued body data into the output as the
//! peer's flow-control windows allow. The driver writes
//! [`Connection::output`] to the socket.
//!
//! Stream bookkeeping: a stream stays in the map until it is closed on the
//! wire *and* its handler has called [`Connection::app_done`], and the map's
//! size is what `max_concurrent_streams` limits. So a client resetting
//! streams it just opened (Rapid Reset, CVE-2023-44487), or provoking our
//! resets with malformed frames (MadeYouReset, CVE-2025-8671), cannot run
//! more handlers than the limit: new streams are refused until handlers
//! finish, and every reset, sent or received, drains a token bucket whose
//! exhaustion ends the connection with ENHANCE_YOUR_CALM. Frames that cost us
//! work without progress (PING, SETTINGS, PRIORITY, empty DATA, unknown
//! types) drain a second bucket. Field blocks are capped before decoding
//! (CONTINUATION floods), and decoded lists above `max_header_list` get 431.
//!
//! Receive windows are returned as the handler consumes body data, for the
//! stream and the connection alike, so the connection window bounds how much
//! unread request body one connection can make us hold.
//!
//! Files: this one holds the state and the frame loop; `frames.rs` handles
//! each frame type; `app.rs` is the application's side; `tests.rs` drives it
//! all with hand-built frames.

use std::{
    collections::{HashMap, VecDeque},
    panic::Location,
    sync::Arc,
    time::{Duration, Instant},
};

use caph_obs::trace::Trace;

use super::{
    DEFAULT_WINDOW, ErrorCode, MIN_FRAME_SIZE, PREFACE,
    frame::{self, FrameHeader, HEADER_LEN},
    setting,
};
use crate::{
    fields::Request,
    hpack::{Decoder, Encoder, FieldList},
    limit::Bucket,
};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub max_concurrent_streams: u32,
    /// Receive window per stream (SETTINGS_INITIAL_WINDOW_SIZE).
    pub stream_window: u32,
    /// Receive window for the whole connection.
    pub connection_window: u32,
    /// Largest decoded field section (names + values + 32 per field).
    pub max_header_list: usize,
    /// Largest compressed field block, across CONTINUATION frames.
    pub max_field_block: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            max_concurrent_streams: 128,
            stream_window: 256 * 1024,
            connection_window: 1024 * 1024,
            max_header_list: 64 * 1024,
            max_field_block: 128 * 1024,
        }
    }
}

/// What the application needs to act on.
#[derive(Debug)]
pub enum Event {
    /// A new request; `end_stream` means it has no body.
    Request {
        stream: u32,
        request: Box<Request>,
        end_stream: bool,
    },
    /// Request body bytes. Call [`Connection::release`] once consumed.
    Data { stream: u32, data: Vec<u8> },
    /// The request body ended, with trailer lines (`name: value\r\n`).
    End { stream: u32, trailers: Vec<u8> },
    /// The stream is gone (reset by the client, or by us for a protocol
    /// error, or the connection failed): stop, then call `app_done`.
    Reset { stream: u32, code: ErrorCode },
    /// This many of the stream's queued body bytes went into the output.
    Drained { stream: u32, bytes: usize },
    /// The client sent GOAWAY: finish open streams, start no new ones.
    GoAway { code: ErrorCode },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedBy {
    /// We sent RST_STREAM: frames the peer sent meanwhile are expected and
    /// quietly discarded (section 5.1, "closed").
    Us,
    /// Closed normally or reset by the peer: further frames are errors.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Preface,
    /// The first frame must be SETTINGS (section 3.4).
    Settings,
    Open,
    /// A connection error was sent; nothing more is read.
    Failed,
}

/// How a response ends once its queued data is out.
#[derive(Debug)]
enum End {
    /// END_STREAM on the last DATA frame.
    Plain,
    /// A trailer section with END_STREAM. Kept as packed fields and encoded
    /// only when written: HPACK state follows the order blocks go on the wire.
    Trailers(FieldList),
}

/// Backing bytes of a queued HTTP/2 response chunk: either an owned buffer
/// or a shared immutable slice (such as a cached static file) queued without
/// copying.
#[derive(Debug)]
enum ChunkBytes {
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}

impl ChunkBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            ChunkBytes::Owned(v) => v,
            ChunkBytes::Shared(s) => s,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

/// Queued response body bytes starting at `start` within `data`, allowing
/// callers to reserve leading framing headroom or share cached buffers without
/// copying the payload.
#[derive(Debug)]
struct PendingChunk {
    data: ChunkBytes,
    start: usize,
}

#[derive(Debug)]
struct Stream {
    /// The client may still send (no END_STREAM or reset yet).
    recv_open: bool,
    /// We may still send.
    send_open: bool,
    closed_by: Option<ClosedBy>,
    app_done: bool,
    /// The final response head went out.
    responded: bool,
    send_window: i64,
    recv_window: i64,
    /// Consumed receive window not yet returned with WINDOW_UPDATE.
    recv_credit: u32,
    /// Body bytes handed to the application and not yet released.
    unreleased: usize,
    content_length: Option<u64>,
    received: u64,
    pending: VecDeque<PendingChunk>,
    /// Bytes of `pending[0]` past its `start` already sent.
    offset: usize,
    end: Option<End>,
    scheduled: bool,
}

impl Stream {
    fn closed(&self) -> bool {
        self.closed_by.is_some() || (!self.recv_open && !self.send_open)
    }

    fn has_output(&self) -> bool {
        !self.pending.is_empty() || self.end.is_some()
    }
}

/// A field block being reassembled from HEADERS and CONTINUATION frames.
#[derive(Debug)]
struct Continuation {
    stream: u32,
    end_stream: bool,
    self_dependent: bool,
    frames: u16,
    /// When the opening `HEADERS` frame (without `END_HEADERS`) arrived; never
    /// reset by subsequent `CONTINUATION` frames so `readHeader` bounds the
    /// whole field block (RFC 9113 section 6.10).
    started: Instant,
    block: Vec<u8>,
}

/// Cap on CONTINUATION frames for one field block (RFC 9113 section 10.5:
/// guards against zero-length CONTINUATION floods).
const MAX_CONTINUATION_FRAMES: u16 = 32;

/// How many recently closed streams we remember, to tell late frames after
/// our reset (fine) from frames on streams the peer closed (an error).
const CLOSED_MEMORY: usize = 512;
/// Output queued beyond this pauses reading and data flushing.
const OUTPUT_HIGH_WATER: usize = 256 * 1024;
/// Bytes one stream may send before the next stream gets a turn.
const QUANTUM: usize = 16 * 1024;

pub struct Connection {
    config: Config,
    phase: Phase,
    out: Vec<u8>,
    /// Read cursor into `out` for amortized partial socket writes.
    out_offset: usize,
    /// Set when an inline response declined for output backpressure below
    /// `OUTPUT_HIGH_WATER`; pauses further frame intake until output drains to
    /// half of `OUTPUT_HIGH_WATER` so pipelined bursts never spin into the slow path.
    output_paused: bool,
    decoder: Decoder,
    encoder: Encoder,
    fields: FieldList,
    scratch: Vec<u8>,
    block: Vec<u8>,
    /// The peer's SETTINGS_INITIAL_WINDOW_SIZE: our send window for new streams.
    peer_window: i64,
    peer_max_frame: usize,
    send_window: i64,
    recv_window: i64,
    recv_credit: u32,
    streams: HashMap<u32, Stream>,
    highest: u32,
    closed: VecDeque<(u32, ClosedBy)>,
    continuation: Option<Continuation>,
    events: VecDeque<Event>,
    /// Streams with body data to send, in turn order.
    ready: VecDeque<u32>,
    /// The last stream id announced in our GOAWAY (graceful shutdown).
    goaway: Option<u32>,
    /// A graceful shutdown waits for this PING's ACK before naming the last stream.
    shutdown_ping: Option<[u8; 8]>,
    peer_gone: bool,
    junk: Bucket,
    resets: Bucket,
    /// The flight recorder: recent frames in both directions.
    pub(super) trace: Trace,
    /// Our connection error, with the line of code that raised it.
    failure: Option<(ErrorCode, &'static Location<'static>)>,
}

impl Connection {
    /// A new connection; the server preface (SETTINGS, then the connection
    /// window) is already in the output.
    pub fn new(config: Config) -> Connection {
        let mut out = Vec::with_capacity(16 * 1024);
        frame::settings(
            &mut out,
            &[
                (setting::ENABLE_PUSH, 0),
                (
                    setting::MAX_CONCURRENT_STREAMS,
                    config.max_concurrent_streams,
                ),
                (setting::INITIAL_WINDOW_SIZE, config.stream_window),
                (setting::MAX_HEADER_LIST_SIZE, config.max_header_list as u32),
                // RFC 8441: clients may open WebSockets as extended CONNECT.
                (setting::ENABLE_CONNECT_PROTOCOL, 1),
            ],
        );
        if config.connection_window > DEFAULT_WINDOW {
            frame::window_update(&mut out, 0, config.connection_window - DEFAULT_WINDOW);
        }
        Connection {
            config,
            phase: Phase::Preface,
            out,
            out_offset: 0,
            output_paused: false,
            decoder: Decoder::new(4096),
            encoder: Encoder::new(),
            fields: FieldList::default(),
            scratch: Vec::new(),
            block: Vec::new(),
            peer_window: i64::from(DEFAULT_WINDOW),
            peer_max_frame: MIN_FRAME_SIZE as usize,
            send_window: i64::from(DEFAULT_WINDOW),
            recv_window: i64::from(config.connection_window.max(DEFAULT_WINDOW)),
            recv_credit: 0,
            streams: HashMap::new(),
            highest: 0,
            closed: VecDeque::new(),
            continuation: None,
            events: VecDeque::new(),
            ready: VecDeque::new(),
            goaway: None,
            shutdown_ping: None,
            peer_gone: false,
            junk: Bucket::new(1000.0, 200.0),
            resets: Bucket::new(200.0, 50.0),
            trace: Trace::new(),
            failure: None,
        }
    }

    /// The connection error we raised, if any, and where in this crate.
    pub fn failure(&self) -> Option<(ErrorCode, &'static Location<'static>)> {
        self.failure
    }

    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    fn pending_output_len(&self) -> usize {
        self.out.len() - self.out_offset
    }

    /// Bytes to write to the socket; compacts any cursor-consumed prefix first
    /// so direct callers always observe unwritten bytes from index 0.
    pub fn output(&mut self) -> &mut Vec<u8> {
        if self.out_offset > 0 {
            self.out.copy_within(self.out_offset.., 0);
            self.out.truncate(self.out.len() - self.out_offset);
            self.out_offset = 0;
        }
        &mut self.out
    }

    /// Unwritten bytes queued for the socket. Pair with
    /// [`Connection::advance_output`] to consume partial writes without
    /// shifting the remaining buffer on every call.
    pub fn output_slice(&self) -> &[u8] {
        &self.out[self.out_offset..]
    }

    /// Marks `n` bytes of [`Connection::output_slice`] as written.
    pub fn advance_output(&mut self, n: usize) {
        self.out_offset = self.out_offset.saturating_add(n).min(self.out.len());
        if self.out_offset == self.out.len() {
            self.out.clear();
            self.out_offset = 0;
        } else if self.out_offset >= OUTPUT_HIGH_WATER / 2
            || (self.out_offset >= 64 * 1024 && self.out_offset >= self.out.len() / 2)
        {
            self.out.copy_within(self.out_offset.., 0);
            self.out.truncate(self.out.len() - self.out_offset);
            self.out_offset = 0;
        }
        if self.output_paused && self.pending_output_len() <= OUTPUT_HIGH_WATER / 2 {
            self.output_paused = false;
        }
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Whether the driver should read more input now: not after a
    /// connection error, and not while the peer is not reading our output.
    pub fn wants_read(&self) -> bool {
        self.phase != Phase::Failed
            && self.pending_output_len() < OUTPUT_HIGH_WATER
            && !(self.output_paused && self.pending_output_len() > OUTPUT_HIGH_WATER / 2)
    }

    /// The connection has nothing left to do once the output is written.
    pub fn is_finished(&self) -> bool {
        self.phase == Phase::Failed
            || ((self.goaway.is_some() || self.peer_gone)
                && self.shutdown_ping.is_none()
                && self.streams.is_empty())
    }

    /// Streams whose handler has not finished, or that are still open.
    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    /// True until the client preface and initial `SETTINGS` frame have arrived
    /// (RFC 9113 section 3.4), and false once the connection has failed.
    pub fn is_awaiting_preface(&self) -> bool {
        matches!(self.phase, Phase::Preface | Phase::Settings)
    }

    /// True while a `HEADERS` block is waiting on `CONTINUATION` frames with
    /// `END_HEADERS` (RFC 9113 section 6.10), and false once failed.
    pub fn has_incomplete_headers(&self) -> bool {
        self.phase != Phase::Failed && self.continuation.is_some()
    }

    /// Monotonic start time of the active incomplete `HEADERS`/`CONTINUATION`
    /// block, or `None` when none is open or the connection has failed.
    pub fn header_started(&self) -> Option<Instant> {
        (self.phase != Phase::Failed)
            .then(|| self.continuation.as_ref().map(|c| c.started))
            .flatten()
    }

    /// Deadline by which an active `HEADERS`/`CONTINUATION` block must finish
    /// with `END_HEADERS` (RFC 9113 section 6.10), or `None` when none is open.
    pub fn next_header_deadline(&self, timeout: Duration) -> Option<Instant> {
        self.header_started()?.checked_add(timeout)
    }

    /// Fails the connection with `GOAWAY(ENHANCE_YOUR_CALM)` when an incomplete
    /// `HEADERS`/`CONTINUATION` block has been open for at least `timeout`
    /// (RFC 9113 section 6.10). Returns `true` if the connection was expired.
    #[track_caller]
    pub fn expire_continuation(&mut self, now: Instant, timeout: Duration) -> bool {
        let Some(started) = self.header_started() else {
            return false;
        };
        if now.saturating_duration_since(started) >= timeout {
            self.connection_error(ErrorCode::EnhanceYourCalm);
            return true;
        }
        false
    }

    /// Fails the connection with `GOAWAY(code)` and resets open streams
    /// (RFC 9113 section 5.4.1), for driver-enforced deadlines such as slow
    /// preface/partial-frame reads or slow response drains.
    #[track_caller]
    pub fn fail_connection(&mut self, code: ErrorCode) {
        self.connection_error(code);
    }

    /// Whether any open stream still has response data or an ending queued
    /// behind peer flow control or output backpressure (RFC 9113 section 6.9).
    pub fn has_pending_output(&self) -> bool {
        self.phase != Phase::Failed
            && self
                .streams
                .values()
                .any(|stream| stream.send_open && stream.closed_by.is_none() && stream.has_output())
    }

    /// Consumes complete frames from `input` while [`Connection::wants_read`]
    /// holds; returns the bytes used.
    ///
    /// Intake pauses at a frame boundary once pending output reaches
    /// `OUTPUT_HIGH_WATER` (or `output_paused` trips, resuming once pending
    /// output drains to `OUTPUT_HIGH_WATER / 2`), so callers must preserve
    /// `&input[used..]` and call again once [`Connection::wants_read`] becomes
    /// `true` without waiting for another socket read.
    pub fn recv(&mut self, input: &[u8], now: Instant) -> usize {
        self.recv_inner(input, now, &mut fast::NoFastPath)
    }

    /// Consumes complete frames from `input` while [`Connection::wants_read`]
    /// holds, invoking `on_fast` inline for each new `GET`/`HEAD` request with
    /// `END_STREAM` that passes full RFC 9113 sections 8.2 and 8.3 validation
    /// and carries no conditional, range, expectation, or repeated
    /// `accept-encoding` fields.
    ///
    /// When `on_fast` answers via [`FastH2Responder::send_preencoded`], the
    /// response is written or queued inline and no [`Event::Request`] is
    /// emitted; otherwise the request falls through seamlessly to the normal
    /// HTTP/1.1 rebuild and [`Event::Request`] path. Like [`Connection::recv`],
    /// intake pauses at a frame boundary under `OUTPUT_HIGH_WATER` backpressure
    /// (resuming at `OUTPUT_HIGH_WATER / 2`), so callers must keep
    /// `&input[used..]` and resume once [`Connection::wants_read`] is `true`.
    pub fn recv_with_fast_path<F>(&mut self, input: &[u8], now: Instant, on_fast: F) -> usize
    where
        F: FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>),
    {
        self.recv_inner(input, now, &mut fast::WithFastPath(on_fast))
    }

    fn recv_inner<H: fast::FastHook>(
        &mut self,
        input: &[u8],
        now: Instant,
        fast_path: &mut H,
    ) -> usize {
        let mut used = 0;
        if self.phase == Phase::Preface {
            let n = input.len().min(PREFACE.len());
            if input[..n] != PREFACE[..n] {
                self.connection_error(ErrorCode::Protocol);
                return input.len();
            }
            if n < PREFACE.len() {
                return 0;
            }
            used = PREFACE.len();
            self.phase = Phase::Settings;
        }
        while self.phase != Phase::Failed && input.len() - used >= HEADER_LEN {
            if self.output_paused && self.pending_output_len() <= OUTPUT_HIGH_WATER / 2 {
                self.output_paused = false;
            }
            if !self.wants_read() {
                break;
            }
            let header =
                FrameHeader::parse(input[used..used + HEADER_LEN].try_into().expect("9 bytes"));
            // Section 4.2: we never raise SETTINGS_MAX_FRAME_SIZE above 2^14.
            if header.length > MIN_FRAME_SIZE {
                self.connection_error(ErrorCode::FrameSize);
                return input.len();
            }
            let end = used + HEADER_LEN + header.length as usize;
            if end > input.len() {
                break;
            }
            self.trace.record(
                rx_name(header.kind, header.has(frame::END_STREAM)),
                u64::from(header.stream),
                u64::from(header.length),
            );
            self.frame(header, &input[used + HEADER_LEN..end], now, fast_path);
            used = end;
        }
        if self.phase == Phase::Failed {
            return input.len();
        }
        self.return_connection_credit();
        used
    }

    fn frame<H: fast::FastHook>(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        now: Instant,
        fast_path: &mut H,
    ) {
        if self.phase == Phase::Settings
            && (header.kind != frame::SETTINGS || header.has(frame::ACK))
        {
            return self.connection_error(ErrorCode::Protocol);
        }
        // Section 4.3: a field block's frames are contiguous.
        if let Some(pending) = &self.continuation
            && (header.kind != frame::CONTINUATION || header.stream != pending.stream)
        {
            return self.connection_error(ErrorCode::Protocol);
        }
        match header.kind {
            frame::DATA => self.on_data(header, payload, now),
            frame::HEADERS => self.on_headers(header, payload, now, fast_path),
            frame::PRIORITY => self.on_priority(header, payload, now),
            frame::RST_STREAM => self.on_rst_stream(header, payload, now),
            frame::SETTINGS => self.on_settings(header, payload, now),
            // Section 8.4: clients never push.
            frame::PUSH_PROMISE => self.connection_error(ErrorCode::Protocol),
            frame::PING => self.on_ping(header, payload, now),
            frame::GOAWAY => self.on_goaway(header, payload),
            frame::WINDOW_UPDATE => self.on_window_update(header, payload, now),
            frame::CONTINUATION => self.on_continuation(header, payload, now, fast_path),
            // Section 5.5: unknown frame types are ignored.
            _ => self.spend_junk(now),
        }
    }

    fn spend_junk(&mut self, now: Instant) {
        if !self.junk.take(now) {
            self.connection_error(ErrorCode::EnhanceYourCalm);
        }
    }

    /// Section 5.4.2: RST_STREAM, and the stream is closed for good.
    fn stream_error(&mut self, id: u32, code: ErrorCode, now: Instant) {
        if !self.resets.take(now) {
            return self.connection_error(ErrorCode::EnhanceYourCalm);
        }
        self.trace.record(
            "tx RST_STREAM stream={a} code={b:x}",
            u64::from(id),
            u64::from(code.to_u32()),
        );
        frame::rst_stream(&mut self.out, id, code);
        match self.streams.get_mut(&id) {
            Some(stream) => {
                let was_open = !stream.closed();
                stream.closed_by = Some(ClosedBy::Us);
                stream.recv_open = false;
                stream.send_open = false;
                stream.pending.clear();
                stream.offset = 0;
                stream.end = None;
                if was_open && !stream.app_done {
                    self.events.push_back(Event::Reset { stream: id, code });
                }
                self.after_close(id);
            }
            None => {
                self.highest = self.highest.max(id);
                self.remember_closed(id, ClosedBy::Us);
            }
        }
    }

    /// Section 5.4.1: GOAWAY, then the driver closes the connection. The
    /// caller's location is kept (`failure`), so a log names the exact rule.
    #[track_caller]
    fn connection_error(&mut self, code: ErrorCode) {
        if self.phase == Phase::Failed {
            return;
        }
        self.failure = Some((code, Location::caller()));
        self.continuation = None;
        self.trace
            .record("tx GOAWAY code={a:x}", u64::from(code.to_u32()), 0);
        self.phase = Phase::Failed;
        // RFC 9113 section 6.8: never increase last_stream_id across GOAWAYs.
        let last = self.goaway.map_or(self.highest, |g| g.min(self.highest));
        frame::goaway(&mut self.out, last, code);
        for (&id, stream) in &self.streams {
            if !stream.app_done && !stream.closed() {
                self.events.push_back(Event::Reset { stream: id, code });
            }
        }
    }

    /// Removes a stream that is closed on the wire and done in the app;
    /// returns the receive window it still held.
    fn after_close(&mut self, id: u32) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        if !(stream.closed() && stream.app_done) {
            return;
        }
        let stream = self.streams.remove(&id).expect("present");
        // Body the handler never read would otherwise hold connection window forever.
        self.recv_credit += stream.unreleased as u32;
        self.remember_closed(id, stream.closed_by.unwrap_or(ClosedBy::Other));
        self.return_connection_credit();
    }

    /// Returns connection window once enough is consumed (RFC 1122-style
    /// batching: no tiny WINDOW_UPDATEs).
    fn return_connection_credit(&mut self) {
        if self.phase == Phase::Failed {
            return;
        }
        let threshold = (self.config.connection_window / 4).max(1);
        if self.recv_credit >= threshold {
            frame::window_update(&mut self.out, 0, self.recv_credit);
            self.recv_window += i64::from(self.recv_credit);
            self.recv_credit = 0;
        }
    }

    fn return_stream_credit(&mut self, id: u32) {
        let threshold = (self.config.stream_window / 4).max(1);
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.recv_open
            && stream.recv_credit >= threshold
        {
            frame::window_update(&mut self.out, id, stream.recv_credit);
            stream.recv_window += i64::from(stream.recv_credit);
            stream.recv_credit = 0;
        }
    }

    fn schedule_blocked(&mut self) {
        for (&id, stream) in self.streams.iter_mut() {
            if stream.has_output() && !stream.scheduled {
                stream.scheduled = true;
                self.ready.push_back(id);
            }
        }
    }
}

mod app;
mod fast;
mod frames;

pub use fast::{FastH2Method, FastH2Request, FastH2Responder, validate_fast_request};

/// Trace names for received frames (static, so recording stays cheap).
fn rx_name(kind: u8, end_stream: bool) -> &'static str {
    match (kind, end_stream) {
        (frame::DATA, false) => "rx DATA stream={a} len={b}",
        (frame::DATA, true) => "rx DATA stream={a} len={b} END_STREAM",
        (frame::HEADERS, false) => "rx HEADERS stream={a} len={b}",
        (frame::HEADERS, true) => "rx HEADERS stream={a} len={b} END_STREAM",
        (frame::PRIORITY, _) => "rx PRIORITY stream={a}",
        (frame::RST_STREAM, _) => "rx RST_STREAM stream={a}",
        (frame::SETTINGS, _) => "rx SETTINGS len={b}",
        (frame::PUSH_PROMISE, _) => "rx PUSH_PROMISE stream={a}",
        (frame::PING, _) => "rx PING",
        (frame::GOAWAY, _) => "rx GOAWAY len={b}",
        (frame::WINDOW_UPDATE, _) => "rx WINDOW_UPDATE stream={a}",
        (frame::CONTINUATION, _) => "rx CONTINUATION stream={a} len={b}",
        _ => "rx unknown frame type, stream={a} len={b}",
    }
}

#[cfg(test)]
mod tests;
