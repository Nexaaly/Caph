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
    io::IoSlice,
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

/// Inline-first pending response body chunk queue: stores the first chunk
/// directly inside [`Stream`] so single-chunk responses (including queued
/// zero-copy static files) incur zero heap allocation, spilling into `rest`
/// only when a second chunk is queued.
///
/// Invariant: `first.is_none()` implies `rest.is_empty()`.
#[derive(Debug)]
struct PendingChunks {
    first: Option<PendingChunk>,
    rest: VecDeque<PendingChunk>,
}

impl PendingChunks {
    #[inline]
    fn new() -> Self {
        Self {
            first: None,
            rest: VecDeque::new(),
        }
    }

    #[inline]
    fn from_single(chunk: PendingChunk) -> Self {
        Self {
            first: Some(chunk),
            rest: VecDeque::new(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    #[inline]
    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.rest.len()
    }

    #[inline]
    fn front(&self) -> Option<&PendingChunk> {
        self.first.as_ref()
    }

    #[inline]
    fn front_mut(&mut self) -> Option<&mut PendingChunk> {
        self.first.as_mut()
    }

    #[inline]
    fn push_back(&mut self, chunk: PendingChunk) {
        if self.first.is_none() {
            self.first = Some(chunk);
        } else {
            self.rest.push_back(chunk);
        }
    }

    #[inline]
    fn pop_front(&mut self) -> Option<PendingChunk> {
        let popped = self.first.take()?;
        self.first = self.rest.pop_front();
        Some(popped)
    }

    #[inline]
    fn clear(&mut self) {
        self.first = None;
        self.rest.clear();
    }

    #[cfg(test)]
    fn rest_capacity(&self) -> usize {
        self.rest.capacity()
    }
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
    pending: PendingChunks,
    end: Option<End>,
    scheduled: bool,
    /// True while an entry for this stream sits in [`Connection::blocked`],
    /// guaranteeing at most one queued entry per stream.
    in_blocked: bool,
}

impl Stream {
    fn closed(&self) -> bool {
        self.closed_by.is_some() || (!self.recv_open && !self.send_open)
    }

    fn has_output(&self) -> bool {
        !self.pending.is_empty() || self.end.is_some()
    }

    /// True when the stream can make wire progress right now without blocking
    /// on peer stream or connection flow control (RFC 9113 section 6.9.1:
    /// empty `END_STREAM` and trailers require zero window).
    fn is_runnable(&self, conn_window: i64) -> bool {
        if !self.send_open || self.closed_by.is_some() || !self.has_output() {
            return false;
        }
        self.pending.is_empty() || (self.send_window > 0 && conn_window > 0)
    }
}

/// Encodes a 9-byte HTTP/2 frame header into a fixed array.
#[inline]
fn encode_frame_header(length: usize, kind: u8, flags: u8, stream: u32) -> [u8; HEADER_LEN] {
    debug_assert!(length < 1 << 24);
    let len = (length as u32).to_be_bytes();
    let sid = (stream & 0x7fff_ffff).to_be_bytes();
    [
        len[1], len[2], len[3], kind, flags, sid[0], sid[1], sid[2], sid[3],
    ]
}

/// Segment in the connection's segmented record-aware output queue.
#[derive(Debug)]
enum OutputSegment {
    /// Byte slice `[start..end]` inside [`OutputQueue::inline`].
    Inline { start: usize, end: usize },
    /// Single-owner zero-copy run of one or more `DATA` frames backed by one
    /// `Arc<[u8]>`, lazily emitting `(9 B DATA header, payload chunk)` slices
    /// in [`OutputQueue::fill_slices_capped`] with arbitrary byte advancement.
    SharedDataRun {
        data: Arc<[u8]>,
        /// Next unconsumed payload byte offset in `data` (`payload_pos < frame_end`).
        payload_pos: usize,
        /// Payload end offset of the current `DATA` frame (`frame_end <= payload_end`).
        frame_end: usize,
        /// Payload end offset of the entire run in `data`.
        payload_end: usize,
        /// Maximum payload bytes per `DATA` frame (`>= 1`).
        max_frame: usize,
        /// Consumed bytes of the current frame's 9-byte header (`0..=HEADER_LEN`).
        hdr_pos: u8,
        /// Precomputed 9-byte header for every full non-final `DATA` frame.
        full_hdr: [u8; HEADER_LEN],
        /// Precomputed 9-byte header for the final `DATA` frame (`END_STREAM` if set).
        last_hdr: [u8; HEADER_LEN],
    },
}

/// Reusable bounded staging buffer for small final `DATA(END_STREAM)` frames
/// (`Terminal DATA Grouping`, Proof #23 `tdg_causality_and_byte_conservation`,
/// formally verified via `nxmath` `lean_check` Lean 4.36.0 record
/// `a4630c737fb2-94t6snab` rather than `verification/src/proofs.rs`).
///
/// Loaned to a connection during a synchronous receive scope via
/// [`Connection::attach_terminal_scratch`] and always sealed before returning
/// via [`Connection::detach_terminal_scratch`], keeping idle per connection
/// overhead to a single `Option<Box<TerminalRun>>` (`8 B`).
#[derive(Debug)]
pub struct TerminalRun {
    bytes: Vec<u8>,
    frames: u16,
}

impl TerminalRun {
    /// Allocates an empty terminal-DATA staging run pre-sized to
    /// [`TERMINAL_RUN_MAX_BYTES`] (`2048 B`).
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(TERMINAL_RUN_MAX_BYTES),
            frames: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[inline]
    pub fn frames(&self) -> u16 {
        self.frames
    }

    #[inline]
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.frames = 0;
    }
}

impl Default for TerminalRun {
    fn default() -> Self {
        Self::new()
    }
}

/// Initial capacity of [`OutputQueue::inline`] (`4 KiB`).
///
/// Sized so steady state `baseline-h2` pipelines and `static-h2` `HEADERS`
/// bursts fit in one 4 KiB page with zero reallocations while capping idle and
/// steady state memory across 1024 connections to `4 MiB`.
const INLINE_INITIAL_CAP: usize = 4 * 1024;
/// Capacity above which [`OutputQueue::inline`] becomes eligible for
/// hysteresis shrinking once its live working set drops back down.
const INLINE_SHRINK_THRESHOLD: usize = 16 * 1024;
/// Target capacity after hysteresis shrinking a bloated [`OutputQueue::inline`]
/// buffer (`8 KiB`).
const INLINE_SHRINK_TARGET: usize = 8 * 1024;
/// Consecutive low water empty drains or compactions required before shrinking
/// an oversized [`OutputQueue::inline`] buffer, preventing allocator thrash on
/// connections streaming large owned chunks while reclaiming transient spikes.
const INLINE_SHRINK_HYSTERESIS: u8 = 4;
/// Default headroom hint for [`OutputQueue::inline_write`] callers that emit
/// small control or header frames without passing an explicit byte bound.
const INLINE_DEFAULT_WRITE_HINT: usize = 256;

/// Two-class HTTP/2 output queue:
/// - **Pure-inline fast mode** (`segments.is_empty()`): all pending bytes sit
///   contiguously in `&inline[inline_head..]`, keeping tiny-response paths
///   (`baseline-h2`) zero-overhead. When a [`TerminalRun`] scratch is attached,
///   small final `DATA(END_STREAM)` frames stage in `terminal` while `HEADERS`
///   go into `inline`, sealing contiguously onto `inline` at any barrier.
/// - **Segmented zero-copy mode** (`!segments.is_empty()`): mixes small
///   `Inline` frame headers/control frames with zero-copy `Shared` `Arc<[u8]>`
///   payload slices for vectored TLS writes via [`Connection::fill_output_slices`].
#[derive(Debug)]
pub(super) struct OutputQueue {
    inline: Vec<u8>,
    inline_head: usize,
    segments: VecDeque<OutputSegment>,
    segmented_len: usize,
    terminal: Option<Box<TerminalRun>>,
    inline_segments: u32,
    inline_shrink_streak: u8,
}

impl OutputQueue {
    fn new() -> Self {
        Self {
            inline: Vec::with_capacity(INLINE_INITIAL_CAP),
            inline_head: 0,
            segments: VecDeque::new(),
            segmented_len: 0,
            terminal: None,
            inline_segments: 0,
            inline_shrink_streak: 0,
        }
    }

    #[inline]
    fn live_inline_len(&self) -> usize {
        self.inline.len() - self.inline_head
    }

    #[inline]
    fn on_inline_empty(&mut self) {
        self.on_inline_empty_with_min_keep(0);
    }

    #[inline]
    fn on_inline_empty_with_min_keep(&mut self, min_keep: usize) {
        if self.inline.capacity() <= INLINE_SHRINK_THRESHOLD {
            self.inline_shrink_streak = 0;
            return;
        }
        self.maybe_shrink_low_water(min_keep);
    }

    #[inline]
    fn maybe_shrink_low_water(&mut self, min_keep: usize) {
        if self.inline.capacity() <= INLINE_SHRINK_THRESHOLD {
            self.inline_shrink_streak = 0;
            return;
        }
        if min_keep > INLINE_SHRINK_TARGET {
            if min_keep > INLINE_SHRINK_THRESHOLD {
                self.inline_shrink_streak = 0;
            }
            return;
        }
        self.inline_shrink_streak = self.inline_shrink_streak.saturating_add(1);
        if self.inline_shrink_streak >= INLINE_SHRINK_HYSTERESIS {
            self.inline.shrink_to(INLINE_SHRINK_TARGET);
            self.inline_shrink_streak = 0;
        }
    }

    /// Shifts live bytes `[inline_head..inline.len()]` to offset `0` in
    /// `self.inline` and adjusts all live `OutputSegment::Inline` bounds by
    /// `-inline_head`.
    fn compact_inline_prefix_with_min_keep(&mut self, min_keep: usize) {
        let shift = self.inline_head;
        if shift == 0 {
            return;
        }
        let live = self.inline.len() - shift;
        if live == 0 {
            self.inline.clear();
            self.inline_head = 0;
            debug_assert_eq!(self.inline_segments, 0);
            self.on_inline_empty_with_min_keep(min_keep);
            return;
        }
        self.inline.copy_within(shift.., 0);
        self.inline.truncate(live);
        self.inline_head = 0;
        if self.inline_segments > 0 {
            for seg in &mut self.segments {
                if let OutputSegment::Inline { start, end } = seg {
                    *start -= shift;
                    *end -= shift;
                }
            }
        }
        self.maybe_shrink_low_water(min_keep);
    }

    /// Reclaims dead leading bytes `[0..inline_head)` before `self.inline`
    /// would otherwise grow to accommodate `needed` additional bytes.
    #[inline]
    fn prepare_inline_for_write(&mut self, needed: usize) {
        if self.inline.capacity() - self.inline.len() >= needed {
            return;
        }
        self.prepare_inline_for_write_slow(needed);
    }

    #[cold]
    #[inline(never)]
    fn prepare_inline_for_write_slow(&mut self, needed: usize) {
        if self.inline_head > 0 {
            let min_keep = self.live_inline_len().saturating_add(needed);
            self.compact_inline_prefix_with_min_keep(min_keep);
            let live = self.inline.len();
            let new_cap = self.inline.capacity();
            // Prevent repeated compaction thrash when the genuine live inline
            // working set already occupies more than 75% of capacity.
            if new_cap < OUTPUT_HIGH_WATER && live > new_cap - (new_cap / 4) {
                self.inline.reserve(new_cap / 2);
            }
        }
    }

    #[inline]
    pub(super) fn terminal_len(&self) -> usize {
        self.terminal.as_ref().map_or(0, |r| r.bytes.len())
    }

    /// Appends any staged terminal `DATA(END_STREAM)` frames onto `self.inline`
    /// and clears the staging run. Idempotent and O(1) when empty or unattached.
    #[inline]
    pub(super) fn seal_terminal(&mut self) {
        let needed = match self.terminal.as_ref() {
            Some(run) if !run.bytes.is_empty() => run.bytes.len(),
            Some(run) => {
                debug_assert_eq!(run.frames, 0);
                return;
            }
            None => return,
        };
        debug_assert!(
            self.segments.is_empty(),
            "terminal run is only ever populated in pure-inline mode"
        );
        self.prepare_inline_for_write(needed);
        let run = self
            .terminal
            .as_mut()
            .expect("terminal scratch checked Some");
        self.inline.extend_from_slice(&run.bytes);
        run.bytes.clear();
        run.frames = 0;
        if self.inline_shrink_streak != 0 && self.live_inline_len() > INLINE_SHRINK_THRESHOLD {
            self.inline_shrink_streak = 0;
        }
    }

    #[inline]
    pub(super) fn attach_terminal_scratch(
        &mut self,
        mut run: Box<TerminalRun>,
    ) -> Option<Box<TerminalRun>> {
        let prev = self.detach_terminal_scratch();
        run.clear();
        self.terminal = Some(run);
        prev
    }

    #[inline]
    pub(super) fn detach_terminal_scratch(&mut self) -> Option<Box<TerminalRun>> {
        self.seal_terminal();
        self.terminal.take()
    }

    #[inline]
    pub(super) fn pending_len(&self) -> usize {
        let base = if self.segments.is_empty() {
            self.inline.len() - self.inline_head
        } else {
            self.segmented_len
        };
        base + self.terminal_len()
    }

    /// Writes a single-frame `HEADERS` (via `write_headers`) and a small
    /// single-frame terminal `DATA(END_STREAM)` response.
    ///
    /// When a [`TerminalRun`] scratch is attached, `segments.is_empty()`, and
    /// `1 <= body.len() <= TERMINAL_BODY_MAX`, writes `HEADERS` directly into
    /// `self.inline` ahead of the staged `DATA(END_STREAM)` frames in
    /// `self.terminal` (sealing any prior run first if `frames >= 128` or
    /// `terminal.bytes.len() + 9 + body.len() > 2048`), producing grouped
    /// `H1..Hn, D1..Dn` ordering on the wire. Otherwise seals any active run
    /// first and emits both frames contiguously via `inline_write_hint`.
    #[inline]
    pub(super) fn append_terminal_response(
        &mut self,
        stream_id: u32,
        header_wire_hint: usize,
        body: &[u8],
        write_headers: impl FnOnce(&mut Vec<u8>),
    ) {
        let data_wire = HEADER_LEN + body.len();
        let can_group = self.terminal.is_some()
            && self.segments.is_empty()
            && !body.is_empty()
            && body.len() <= TERMINAL_BODY_MAX
            && data_wire <= TERMINAL_RUN_MAX_BYTES;
        if !can_group {
            self.inline_write_hint(header_wire_hint.saturating_add(data_wire), |out| {
                write_headers(out);
                frame::write_header(out, body.len(), frame::DATA, frame::END_STREAM, stream_id);
                out.extend_from_slice(body);
            });
            return;
        }
        if let Some(run) = self.terminal.as_ref()
            && (run.frames >= TERMINAL_RUN_MAX_FRAMES
                || run.bytes.len().saturating_add(data_wire) > TERMINAL_RUN_MAX_BYTES)
        {
            self.seal_terminal();
        }
        self.prepare_inline_for_write(header_wire_hint);
        write_headers(&mut self.inline);
        if self.inline_shrink_streak != 0 && self.live_inline_len() > INLINE_SHRINK_THRESHOLD {
            self.inline_shrink_streak = 0;
        }
        let run = self
            .terminal
            .as_mut()
            .expect("terminal scratch checked Some");
        frame::write_header(
            &mut run.bytes,
            body.len(),
            frame::DATA,
            frame::END_STREAM,
            stream_id,
        );
        run.bytes.extend_from_slice(body);
        run.frames += 1;
    }

    #[inline]
    pub(super) fn inline_write(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        self.inline_write_hint(INLINE_DEFAULT_WRITE_HINT, write);
    }

    #[inline]
    pub(super) fn inline_write_hint(&mut self, needed: usize, write: impl FnOnce(&mut Vec<u8>)) {
        self.seal_terminal();
        self.prepare_inline_for_write(needed);
        if self.segments.is_empty() {
            write(&mut self.inline);
            if self.inline_shrink_streak != 0 && self.live_inline_len() > INLINE_SHRINK_THRESHOLD {
                self.inline_shrink_streak = 0;
            }
            return;
        }
        let start = self.inline.len();
        write(&mut self.inline);
        let end = self.inline.len();
        let added = end - start;
        if added == 0 {
            return;
        }
        if let Some(OutputSegment::Inline { end: prev_end, .. }) = self.segments.back_mut()
            && *prev_end == start
        {
            *prev_end = end;
        } else {
            self.segments
                .push_back(OutputSegment::Inline { start, end });
            self.inline_segments += 1;
        }
        self.segmented_len += added;
        if self.inline_shrink_streak != 0 && self.live_inline_len() > INLINE_SHRINK_THRESHOLD {
            self.inline_shrink_streak = 0;
        }
    }

    /// Appends one or more `DATA` frames covering `&data[start..end]` (with
    /// `END_STREAM` on the final frame when `end_stream` is true), retaining
    /// single ownership of `data` with zero per-frame `Arc::clone` or inline
    /// staging writes.
    pub(super) fn push_shared_data_run(
        &mut self,
        stream_id: u32,
        data: Arc<[u8]>,
        start: usize,
        end: usize,
        max_frame: usize,
        end_stream: bool,
    ) {
        self.seal_terminal();
        debug_assert!(start <= end && end <= data.len());
        let total = end - start;
        if total == 0 {
            return;
        }
        let max_frame = max_frame.max(1);
        if self.segments.is_empty() {
            if self.inline_head < self.inline.len() {
                self.segments.push_back(OutputSegment::Inline {
                    start: self.inline_head,
                    end: self.inline.len(),
                });
                self.segmented_len = self.inline.len() - self.inline_head;
                self.inline_segments = 1;
            } else {
                let had_inline = !self.inline.is_empty();
                self.inline.clear();
                self.inline_head = 0;
                self.segmented_len = 0;
                self.inline_segments = 0;
                if had_inline {
                    self.on_inline_empty();
                }
            }
        }
        let frames = total.div_ceil(max_frame);
        let total_wire = total + frames * HEADER_LEN;
        let rem = total % max_frame;
        let last_len = if rem == 0 { max_frame } else { rem };
        let last_flags = if end_stream { frame::END_STREAM } else { 0 };
        let full_hdr = encode_frame_header(max_frame, frame::DATA, 0, stream_id);
        let last_hdr = encode_frame_header(last_len, frame::DATA, last_flags, stream_id);
        let frame_end = (start + max_frame).min(end);
        self.segments.push_back(OutputSegment::SharedDataRun {
            data,
            payload_pos: start,
            frame_end,
            payload_end: end,
            max_frame,
            hdr_pos: 0,
            full_hdr,
            last_hdr,
        });
        self.segmented_len += total_wire;
    }

    /// Linearizes all pending segments into `inline` (starting at index 0)
    /// so legacy `&mut Vec<u8>` callers remain 100% consistent even if they
    /// mutate, clear, or `std::mem::take` the returned vector.
    fn linearize_mut(&mut self) -> &mut Vec<u8> {
        self.seal_terminal();
        if self.segments.is_empty() {
            if self.inline_head > 0 {
                self.inline.copy_within(self.inline_head.., 0);
                self.inline.truncate(self.inline.len() - self.inline_head);
                self.inline_head = 0;
            }
            return &mut self.inline;
        }
        let mut flat = Vec::with_capacity(self.segmented_len);
        for seg in self.segments.drain(..) {
            match seg {
                OutputSegment::Inline { start, end } => {
                    flat.extend_from_slice(&self.inline[start..end]);
                }
                OutputSegment::SharedDataRun {
                    data,
                    mut payload_pos,
                    mut frame_end,
                    payload_end,
                    max_frame,
                    mut hdr_pos,
                    full_hdr,
                    last_hdr,
                } => loop {
                    let hpos = usize::from(hdr_pos);
                    if hpos < HEADER_LEN {
                        let hdr = if frame_end == payload_end {
                            &last_hdr[hpos..]
                        } else {
                            &full_hdr[hpos..]
                        };
                        flat.extend_from_slice(hdr);
                    }
                    flat.extend_from_slice(&data[payload_pos..frame_end]);
                    if frame_end == payload_end {
                        break;
                    }
                    payload_pos = frame_end;
                    frame_end = (payload_pos + max_frame).min(payload_end);
                    hdr_pos = 0;
                },
            }
        }
        self.inline = flat;
        self.inline_head = 0;
        self.segmented_len = 0;
        self.inline_segments = 0;
        self.inline_shrink_streak = 0;
        &mut self.inline
    }

    #[inline]
    fn front_slice(&self) -> &[u8] {
        if self.segments.is_empty() {
            let inline = &self.inline[self.inline_head..];
            if !inline.is_empty() {
                return inline;
            }
            if let Some(run) = self.terminal.as_ref()
                && !run.bytes.is_empty()
            {
                return &run.bytes;
            }
            return &[];
        }
        match self.segments.front() {
            Some(OutputSegment::Inline { start, end }) => &self.inline[*start..*end],
            Some(OutputSegment::SharedDataRun {
                data,
                payload_pos,
                frame_end,
                payload_end,
                hdr_pos,
                full_hdr,
                last_hdr,
                ..
            }) => {
                let hpos = usize::from(*hdr_pos);
                if hpos < HEADER_LEN {
                    if *frame_end == *payload_end {
                        &last_hdr[hpos..]
                    } else {
                        &full_hdr[hpos..]
                    }
                } else {
                    &data[*payload_pos..*frame_end]
                }
            }
            None => &[],
        }
    }

    #[inline]
    fn inline_slice(&self) -> Option<&[u8]> {
        if self.terminal_len() > 0 {
            return None;
        }
        if self.segments.is_empty() {
            let slice = &self.inline[self.inline_head..];
            (!slice.is_empty()).then_some(slice)
        } else if self.segments.len() == 1
            && let Some(OutputSegment::Inline { start, end }) = self.segments.front()
        {
            let slice = &self.inline[*start..*end];
            (!slice.is_empty()).then_some(slice)
        } else {
            None
        }
    }

    /// Populates `dst` with up to `dst.len()` [`IoSlice`] descriptors across
    /// pending output segments (capped at `OUTPUT_HIGH_WATER` total bytes) for
    /// multi record vectored TLS and TCP writes without copying shared bodies.
    #[inline]
    fn fill_slices<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        self.fill_slices_capped(dst, OUTPUT_HIGH_WATER).0
    }

    /// Populates `dst` with up to `dst.len()` non-empty [`IoSlice`] descriptors
    /// across pending output segments capped at `max_bytes` total bytes,
    /// returning `(slice_count, total_bytes)`.
    #[inline]
    fn fill_slices_capped<'a>(
        &'a self,
        dst: &mut [IoSlice<'a>],
        max_bytes: usize,
    ) -> (usize, usize) {
        if dst.is_empty() || max_bytes == 0 {
            return (0, 0);
        }
        if self.segments.is_empty() {
            let mut count = 0usize;
            let mut total = 0usize;
            let slice = &self.inline[self.inline_head..];
            if !slice.is_empty() {
                let take = slice.len().min(max_bytes);
                dst[count] = IoSlice::new(&slice[..take]);
                count += 1;
                total += take;
            }
            if count < dst.len()
                && total < max_bytes
                && let Some(run) = self.terminal.as_ref()
                && !run.bytes.is_empty()
            {
                let take = run.bytes.len().min(max_bytes - total);
                dst[count] = IoSlice::new(&run.bytes[..take]);
                count += 1;
                total += take;
            }
            return (count, total);
        }
        let mut count = 0usize;
        let mut total = 0usize;
        for seg in &self.segments {
            if count == dst.len() || total >= max_bytes {
                break;
            }
            match seg {
                OutputSegment::Inline { start, end } => {
                    let slice = &self.inline[*start..*end];
                    if !slice.is_empty() {
                        let take = slice.len().min(max_bytes - total);
                        dst[count] = IoSlice::new(&slice[..take]);
                        count += 1;
                        total += take;
                    }
                }
                OutputSegment::SharedDataRun {
                    data,
                    payload_pos,
                    frame_end,
                    payload_end,
                    max_frame,
                    hdr_pos,
                    full_hdr,
                    last_hdr,
                } => {
                    let mut cur_hdr_pos = usize::from(*hdr_pos);
                    let mut cur_pos = *payload_pos;
                    let mut cur_end = *frame_end;
                    loop {
                        if cur_hdr_pos < HEADER_LEN {
                            if count == dst.len() || total >= max_bytes {
                                break;
                            }
                            let hdr = if cur_end == *payload_end {
                                &last_hdr[cur_hdr_pos..]
                            } else {
                                &full_hdr[cur_hdr_pos..]
                            };
                            let take = hdr.len().min(max_bytes - total);
                            dst[count] = IoSlice::new(&hdr[..take]);
                            count += 1;
                            total += take;
                            if take < hdr.len() {
                                break;
                            }
                        }
                        if count == dst.len() || total >= max_bytes {
                            break;
                        }
                        let chunk = &data[cur_pos..cur_end];
                        let take = chunk.len().min(max_bytes - total);
                        dst[count] = IoSlice::new(&chunk[..take]);
                        count += 1;
                        total += take;
                        if take < chunk.len() || cur_end == *payload_end {
                            break;
                        }
                        cur_pos = cur_end;
                        cur_end = (cur_pos + *max_frame).min(*payload_end);
                        cur_hdr_pos = 0;
                    }
                }
            }
        }
        (count, total)
    }

    fn advance(&mut self, n: usize) {
        self.seal_terminal();
        if self.segments.is_empty() {
            let had_inline = self.inline_head < self.inline.len();
            self.inline_head = self.inline_head.saturating_add(n).min(self.inline.len());
            if self.inline_head == self.inline.len() {
                self.inline.clear();
                self.inline_head = 0;
                if had_inline {
                    self.on_inline_empty();
                }
            } else if self.inline.capacity() > INLINE_SHRINK_THRESHOLD
                && self.inline_head >= INLINE_SHRINK_THRESHOLD
                && self.live_inline_len() <= INLINE_SHRINK_TARGET
            {
                let live = self.live_inline_len();
                self.compact_inline_prefix_with_min_keep(live);
            }
            return;
        }
        let had_inline = !self.inline.is_empty();
        let mut rem = n.min(self.segmented_len);
        self.segmented_len -= rem;
        while rem > 0 {
            let pop = match self.segments.front_mut() {
                Some(OutputSegment::Inline { start, end }) => {
                    let avail = *end - *start;
                    if rem < avail {
                        *start += rem;
                        self.inline_head = *start;
                        rem = 0;
                        false
                    } else {
                        rem -= avail;
                        self.inline_head = *end;
                        self.inline_segments -= 1;
                        true
                    }
                }
                Some(OutputSegment::SharedDataRun {
                    payload_pos,
                    frame_end,
                    payload_end,
                    max_frame,
                    hdr_pos,
                    ..
                }) => {
                    let mut exhausted = false;
                    while rem > 0 {
                        let hdr_rem = HEADER_LEN - usize::from(*hdr_pos);
                        if hdr_rem > 0 {
                            if rem < hdr_rem {
                                *hdr_pos += rem as u8;
                                rem = 0;
                                break;
                            }
                            rem -= hdr_rem;
                            *hdr_pos = HEADER_LEN as u8;
                            if rem == 0 {
                                break;
                            }
                        }
                        let body_rem = *frame_end - *payload_pos;
                        if rem < body_rem {
                            *payload_pos += rem;
                            rem = 0;
                            break;
                        }
                        rem -= body_rem;
                        *payload_pos = *frame_end;
                        if *frame_end == *payload_end {
                            exhausted = true;
                            break;
                        }
                        *frame_end = (*payload_pos + *max_frame).min(*payload_end);
                        *hdr_pos = 0;
                    }
                    exhausted
                }
                None => break,
            };
            if pop {
                self.segments.pop_front();
            }
        }
        if self.segments.is_empty() {
            self.inline.clear();
            self.inline_head = 0;
            self.segmented_len = 0;
            self.inline_segments = 0;
            if had_inline {
                self.on_inline_empty();
            }
            return;
        }
        if self.inline_segments == 0 {
            self.inline.clear();
            self.inline_head = 0;
            if had_inline {
                self.on_inline_empty();
            }
            return;
        }
        if self.segments.len() == 1
            && let Some(&OutputSegment::Inline { start, end }) = self.segments.front()
            && end == self.inline.len()
        {
            debug_assert_eq!(start, self.inline_head);
            self.segments.clear();
            self.inline_head = start;
            self.segmented_len = 0;
            self.inline_segments = 0;
            if self.inline_head == self.inline.len() {
                self.inline.clear();
                self.inline_head = 0;
                if had_inline {
                    self.on_inline_empty();
                }
            } else if self.inline.capacity() > INLINE_SHRINK_THRESHOLD
                && self.inline_head >= INLINE_SHRINK_THRESHOLD
                && self.live_inline_len() <= INLINE_SHRINK_TARGET
            {
                let live = self.live_inline_len();
                self.compact_inline_prefix_with_min_keep(live);
            }
            return;
        }
        if self.inline.capacity() > INLINE_SHRINK_THRESHOLD
            && self.inline_head >= INLINE_SHRINK_THRESHOLD
            && self.live_inline_len() <= INLINE_SHRINK_TARGET
        {
            let live = self.live_inline_len();
            self.compact_inline_prefix_with_min_keep(live);
        }
    }

    #[cfg(test)]
    fn assert_invariants(&self) {
        assert!(self.inline_head <= self.inline.len());
        if self.segments.is_empty() {
            assert_eq!(self.inline_segments, 0);
            assert_eq!(self.segmented_len, 0);
            return;
        }
        assert_eq!(self.terminal_len(), 0);
        let mut count = 0u32;
        let mut total = 0usize;
        let mut prev_end = self.inline_head;
        for seg in &self.segments {
            match seg {
                OutputSegment::Inline { start, end } => {
                    assert_eq!(*start, prev_end, "inline segments must stay contiguous");
                    assert!(*start < *end, "inline segment must be non-empty");
                    prev_end = *end;
                    total += *end - *start;
                    count += 1;
                }
                OutputSegment::SharedDataRun {
                    payload_pos,
                    frame_end,
                    payload_end,
                    max_frame,
                    hdr_pos,
                    ..
                } => {
                    assert!(*payload_pos < *frame_end && *frame_end <= *payload_end);
                    assert!(usize::from(*hdr_pos) <= HEADER_LEN);
                    let cur_wire =
                        (HEADER_LEN - usize::from(*hdr_pos)) + (*frame_end - *payload_pos);
                    let tail = *payload_end - *frame_end;
                    let tail_frames = if tail == 0 {
                        0
                    } else {
                        tail.div_ceil(*max_frame)
                    };
                    total += cur_wire + tail + tail_frames * HEADER_LEN;
                }
            }
        }
        assert_eq!(count, self.inline_segments);
        assert_eq!(total, self.segmented_len);
        if self.inline_segments == 0 {
            assert!(self.inline.is_empty());
            assert_eq!(self.inline_head, 0);
        } else {
            assert_eq!(prev_end, self.inline.len());
        }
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
/// Proactive `HEADERS` intake pause watermark: once pending output reaches
/// 192 KiB, `recv_frames` stops BEFORE decoding a `HEADERS` frame (zero HPACK
/// state mutation). Control frames (`WINDOW_UPDATE`, `PING`, `RST_STREAM`,
/// `GOAWAY`, `SETTINGS`) ahead of a paused `HEADERS` frame keep processing;
/// frames queued behind it wait until pending output drains below 192 KiB
/// (deadlock free because `out` drains on socket writability alone).
pub const INTAKE_PAUSE_WATER: usize = 192 * 1024;
/// Maximum HTTP/2 frames decoded in one `recv_frames` turn before returning
/// cleanly so busy connections flush and yield fairly to sibling sockets
/// (never splitting a `HEADERS`+`CONTINUATION` sequence mid block).
pub const H2_TURN_FRAME_BUDGET: usize = 128;
/// Maximum staged wire bytes inside one [`TerminalRun`] before sealing.
pub const TERMINAL_RUN_MAX_BYTES: usize = 2048;
/// Maximum staged terminal `DATA(END_STREAM)` frames inside one [`TerminalRun`].
pub const TERMINAL_RUN_MAX_FRAMES: u16 = H2_TURN_FRAME_BUDGET as u16;
/// Maximum response body size eligible for bounded `Terminal DATA Grouping`.
pub const TERMINAL_BODY_MAX: usize = 256;

/// Returns `true` when `buf` begins with at least one complete HTTP/2 frame
/// (`buf.len() >= 9` and `buf.len() >= 9 + frame_length`), or an oversized
/// frame header (`frame_length > MIN_FRAME_SIZE`) that `recv_frames` rejects
/// immediately with `FRAME_SIZE_ERROR` without waiting for payload bytes.
/// Allows drivers to gate record tail holds and buffered input resume without
/// stalling on partial frames.
#[inline]
pub fn buffered_input_has_complete_frame(buf: &[u8]) -> bool {
    if buf.len() < HEADER_LEN {
        return false;
    }
    let frame_len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
    frame_len > MIN_FRAME_SIZE || buf.len() >= HEADER_LEN + frame_len as usize
}
/// Finish-oriented per-stream `DATA` scheduling burst when multiple streams
/// are runnable (`80 KiB` = five 16 KiB frames) so typical `<= 67 KiB` static
/// assets complete in 1 visit instead of fragmenting across 32-stream
/// rotations, while larger downloads still interleave fairly.
pub const MAX_STREAM_BURST: usize = 80 * 1024;
/// Target payload bytes scheduled per multi stream flush pass before returning
/// to the transport (fills up to the 256 KiB output watermark).
const FLUSH_TARGET_BYTES: usize = 256 * 1024;
/// Maximum round robin rounds executed in a single multi stream flush pass.
const MAX_FLUSH_ROUNDS: usize = FLUSH_TARGET_BYTES / TLS_RECORD_CHUNK;
/// Work conserving flush budget when only 1 stream is runnable so a single
/// large static response drains 128 KiB per pass without filling the 256 KiB
/// output watermark and starving incoming streams.
const SINGLE_STREAM_FLUSH_BUDGET: usize = 128 * 1024;
/// Maximum `IoSlice` descriptors gathered per vectored write pass.
pub const OUTPUT_IOV_LIMIT: usize = 64;
/// Target chunk size coalesced per [`Connection::fill_output_slices`] call
/// (matches TLS 1.3 maximum plaintext record length of 16 KiB).
pub const TLS_RECORD_CHUNK: usize = 16 * 1024;

/// Fairness bypass credit parameters while `ready` is non-empty:
/// `bypass_immediate_bytes <= BYPASS_INITIAL_BURST + (alpha_num / alpha_den) * serviced_queued_bytes`
/// and `bypass_head_age < BYPASS_MAX_HEAD_AGE`.
const BYPASS_INITIAL_BURST: u64 = 64 * 1024;
const BYPASS_ALPHA_NUM: u64 = 1;
const BYPASS_ALPHA_DEN: u64 = 1;
const BYPASS_MAX_HEAD_AGE: u32 = 16;

/// Unwind safe RAII guard activating a batch scoped timestamp on
/// `Connection::trace` for one [`Connection::recv_inner`] call so frame
/// decoding and inline fast path responses share `now` without calling
/// `Instant::now()` per frame.
struct BatchTraceGuard<'a> {
    conn: &'a mut Connection,
    was_active: bool,
}

impl<'a> BatchTraceGuard<'a> {
    #[inline]
    fn enter(conn: &'a mut Connection, now: Instant) -> Self {
        let was_active = conn.trace.batch_active();
        if !was_active {
            let _ = conn.trace.set_batch_now(now);
        }
        Self { conn, was_active }
    }
}

impl Drop for BatchTraceGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.was_active {
            self.conn.trace.clear_batch_now();
        }
    }
}

pub struct Connection {
    config: Config,
    phase: Phase,
    out: OutputQueue,
    /// Set when an inline response declined for output backpressure below
    /// `OUTPUT_HIGH_WATER`; pauses further frame intake until output drains to
    /// half of `OUTPUT_HIGH_WATER` so pipelined bursts never spin into the slow path.
    output_paused: bool,
    decoder: Decoder,
    encoder: Encoder,
    /// Per-connection cached validated `:authority` / `host` bytes (`<= 128` B,
    /// zero heap allocation) so repeated requests on the same host skip full
    /// `valid_host` parsing.
    cached_authority: fast::CachedAuthority,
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
    /// Runnable streams with body data or ending to send, in turn order.
    ready: VecDeque<u32>,
    /// Window-blocked streams with queued body data waiting on stream or
    /// connection `WINDOW_UPDATE` / `SETTINGS_INITIAL_WINDOW_SIZE`.
    blocked: VecDeque<u32>,
    /// Inline payload bytes bypassed ahead of a non-empty `ready` queue.
    bypass_immediate_bytes: u64,
    /// Queued payload bytes serviced from `ready` since `ready` became non-empty.
    bypass_serviced_queued_bytes: u64,
    /// Consecutive inline responses bypassed since `ready`'s head was last serviced.
    bypass_head_age: u32,
    /// Aggregated drained `DATA` bytes for completed inline responses (and
    /// `app_done` streams flushed via [`Connection::flush_batched`]).
    direct_drained_bytes: usize,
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
        let mut out = OutputQueue::new();
        out.inline_write(|buf| {
            frame::settings(
                buf,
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
                frame::window_update(buf, 0, config.connection_window - DEFAULT_WINDOW);
            }
        });
        Connection {
            config,
            phase: Phase::Preface,
            out,
            output_paused: false,
            decoder: Decoder::new(4096),
            encoder: Encoder::new(),
            cached_authority: fast::CachedAuthority::default(),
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
            blocked: VecDeque::new(),
            bypass_immediate_bytes: 0,
            bypass_serviced_queued_bytes: 0,
            bypass_head_age: 0,
            direct_drained_bytes: 0,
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

    /// Total unwritten wire bytes currently queued across all output segments
    /// (including any staged terminal `DATA` frames).
    #[inline]
    pub fn pending_output_len(&self) -> usize {
        self.out.pending_len()
    }

    /// Wire bytes currently staged inside the attached [`TerminalRun`], or `0`
    /// when none is attached or all frames are sealed.
    #[inline]
    pub fn terminal_pending_len(&self) -> usize {
        self.out.terminal_len()
    }

    /// Attaches a worker-reusable [`TerminalRun`] scratch buffer so eligible
    /// small final `DATA(END_STREAM)` responses group behind their `HEADERS`
    /// (`H1..Hn, D1..Dn`). If a scratch was already attached, seals it first
    /// and returns it empty.
    #[inline]
    pub fn attach_terminal_scratch(&mut self, run: Box<TerminalRun>) -> Option<Box<TerminalRun>> {
        self.out.attach_terminal_scratch(run)
    }

    /// Seals any staged terminal `DATA(END_STREAM)` frames onto `inline` first,
    /// then detaches and returns the empty [`TerminalRun`] scratch to the
    /// caller.
    #[inline]
    pub fn detach_terminal_scratch(&mut self) -> Option<Box<TerminalRun>> {
        self.out.detach_terminal_scratch()
    }

    /// Seals any staged terminal `DATA(END_STREAM)` frames onto `inline` while
    /// keeping any attached [`TerminalRun`] scratch loaned to this connection.
    #[inline]
    pub fn seal_terminal(&mut self) {
        self.out.seal_terminal();
    }

    /// True when at least one unwritten wire byte is queued for the transport.
    #[inline]
    pub fn has_buffered_output(&self) -> bool {
        self.out.pending_len() > 0
    }

    /// Bytes to write to the socket; linearizes any segmented zero-copy output
    /// into a contiguous buffer starting at index 0 for legacy callers/tests.
    pub fn output(&mut self) -> &mut Vec<u8> {
        self.out.linearize_mut()
    }

    /// Front contiguous slice of unwritten bytes queued for the socket. Pair
    /// with [`Connection::advance_output`] in a loop until empty, or prefer
    /// [`Connection::fill_output_slices`] for zero-copy vectored writes.
    #[inline]
    pub fn output_slice(&self) -> &[u8] {
        self.out.front_slice()
    }

    /// Returns `Some(bytes)` (non-empty) when all pending output sits in a
    /// single contiguous inline slice with zero remaining segments, enabling
    /// direct single-slice `send(2)` without `[IoSlice; 64]` stack setup.
    #[inline]
    pub fn inline_output_slice(&self) -> Option<&[u8]> {
        self.out.inline_slice()
    }

    /// Populates `dst` with up to `dst.len()` [`IoSlice`] descriptors across
    /// pending output segments (up to `OUTPUT_HIGH_WATER` bytes) without copying
    /// shared `Arc<[u8]>` bodies, allowing a single `poll_write_vectored` call
    /// to flush multiple 16 KiB TLS records per syscall. Returns the number of
    /// slices written into `dst`. Pair with [`Connection::advance_output`] after
    /// `poll_write_vectored`.
    #[inline]
    pub fn fill_output_slices<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        self.out.fill_slices(dst)
    }

    /// Populates `out` with up to `out.len()` non-empty [`IoSlice`] descriptors
    /// across pending output segments capped at `max_bytes` total bytes without
    /// copying shared `Arc<[u8]>` bodies, returning `(slice_count, total_bytes)`.
    ///
    /// Takes an O(1) single-slice fast path when the output queue is purely
    /// inline, and slices the final `IoSlice` cleanly when a segment crosses
    /// `max_bytes`. Pair with [`Connection::advance_output`] after writing.
    #[inline]
    pub fn fill_output_slices_capped<'a>(
        &'a self,
        out: &mut [IoSlice<'a>],
        max_bytes: usize,
    ) -> (usize, usize) {
        self.out.fill_slices_capped(out, max_bytes)
    }

    /// Marks `n` bytes from [`Connection::output_slice`] or
    /// [`Connection::fill_output_slices`] as written.
    pub fn advance_output(&mut self, n: usize) {
        self.out.advance(n);
        if self.output_paused && self.pending_output_len() <= OUTPUT_HIGH_WATER / 2 {
            self.output_paused = false;
        }
    }

    /// Returns and resets aggregated `DATA` payload bytes drained by completed
    /// inline responses (and by `app_done` streams flushed via
    /// [`Connection::flush_batched`]), eliminating per-stream `Event::Drained`
    /// churn.
    #[inline]
    pub fn take_direct_drained(&mut self) -> usize {
        std::mem::take(&mut self.direct_drained_bytes)
    }

    #[inline]
    pub(super) fn record_direct_drained(&mut self, bytes: usize) {
        self.direct_drained_bytes = self.direct_drained_bytes.saturating_add(bytes);
    }

    #[inline]
    fn bypass_budget(&self) -> u64 {
        BYPASS_INITIAL_BURST.saturating_add(
            self.bypass_serviced_queued_bytes
                .saturating_mul(BYPASS_ALPHA_NUM)
                / BYPASS_ALPHA_DEN,
        )
    }

    /// True when an inline handler may execute ahead of `ready` without
    /// violating byte-credit or queued-head-age fairness bounds.
    #[inline]
    pub(super) fn can_bypass_ready_probe(&self) -> bool {
        self.ready.is_empty()
            || (self.bypass_head_age < BYPASS_MAX_HEAD_AGE
                && self.bypass_immediate_bytes < self.bypass_budget())
    }

    /// True when an inline response with `payload_len` `DATA` bytes may bypass
    /// a non-empty `ready` queue while preserving starvation-freedom.
    #[inline]
    pub(super) fn can_bypass_ready(&self, payload_len: usize) -> bool {
        self.ready.is_empty()
            || (self.bypass_head_age < BYPASS_MAX_HEAD_AGE
                && self
                    .bypass_immediate_bytes
                    .saturating_add(payload_len as u64)
                    <= self.bypass_budget())
    }

    #[inline]
    pub(super) fn record_bypass(&mut self, payload_len: usize) {
        if !self.ready.is_empty() {
            self.bypass_immediate_bytes = self
                .bypass_immediate_bytes
                .saturating_add(payload_len as u64);
            self.bypass_head_age = self.bypass_head_age.saturating_add(1);
        }
    }

    #[inline]
    pub(super) fn record_queued_serviced(&mut self, bytes: usize) {
        self.bypass_serviced_queued_bytes = self
            .bypass_serviced_queued_bytes
            .saturating_add(bytes as u64);
        self.bypass_head_age = 0;
    }

    #[inline]
    pub(super) fn reset_bypass_if_idle(&mut self) {
        if self.ready.is_empty() {
            self.bypass_immediate_bytes = 0;
            self.bypass_serviced_queued_bytes = 0;
            self.bypass_head_age = 0;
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
        if self.phase == Phase::Failed || self.streams.is_empty() {
            return false;
        }
        self.has_runnable_output()
            || self
                .streams
                .values()
                .any(|stream| stream.send_open && stream.closed_by.is_none() && stream.has_output())
    }

    /// True when at least one live stream in `ready` can currently emit frames
    /// without waiting on peer flow control windows (including zero-window
    /// `END_STREAM` and trailers per RFC 9113 section 6.9.1).
    #[inline]
    pub fn has_runnable_output(&self) -> bool {
        if self.phase == Phase::Failed || self.ready.is_empty() {
            return false;
        }
        self.ready.iter().any(|id| {
            self.streams
                .get(id)
                .is_some_and(|s| s.is_runnable(self.send_window))
        })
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
        self.recv_inner(input, now, INTAKE_PAUSE_WATER, &mut fast::NoFastPath)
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
        self.recv_inner(
            input,
            now,
            INTAKE_PAUSE_WATER,
            &mut fast::WithFastPath(on_fast),
        )
    }

    /// Like [`Connection::recv_with_fast_path`], additionally capping proactive
    /// new `HEADERS` intake at `intake_pause_water` (clamped to
    /// `1..=INTAKE_PAUSE_WATER`) so reactors with a bounded per visit TX quantum
    /// keep materialized `OutputQueue` depth aligned to one TX quantum while
    /// still processing leading control frames (`WINDOW_UPDATE`, `PING`,
    /// `RST_STREAM`, `SETTINGS`, `GOAWAY`).
    pub fn recv_with_fast_path_capped<F>(
        &mut self,
        input: &[u8],
        now: Instant,
        intake_pause_water: usize,
        on_fast: F,
    ) -> usize
    where
        F: FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>),
    {
        let cap = intake_pause_water.clamp(1, INTAKE_PAUSE_WATER);
        self.recv_inner(input, now, cap, &mut fast::WithFastPath(on_fast))
    }

    fn recv_inner<H: fast::FastHook>(
        &mut self,
        input: &[u8],
        now: Instant,
        intake_pause_water: usize,
        fast_path: &mut H,
    ) -> usize {
        let guard = BatchTraceGuard::enter(self, now);
        guard
            .conn
            .recv_frames(input, now, intake_pause_water, fast_path)
    }

    fn recv_frames<H: fast::FastHook>(
        &mut self,
        input: &[u8],
        now: Instant,
        intake_pause_water: usize,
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
        let mut decoded_frames = 0usize;
        while self.phase != Phase::Failed && input.len() - used >= HEADER_LEN {
            if self.output_paused && self.pending_output_len() <= OUTPUT_HIGH_WATER / 2 {
                self.output_paused = false;
            }
            if !self.wants_read() {
                break;
            }
            if decoded_frames >= H2_TURN_FRAME_BUDGET && self.continuation.is_none() {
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
            // Proactive HEADERS intake pause: stop cleanly before decoding a
            // new HEADERS frame when pending output already reached the
            // caller's intake cap (<= 192 KiB; zero HPACK state mutation;
            // control frames ahead already ran, and queued frames behind wait
            // until `out` drains below the cap).
            if self.phase == Phase::Open
                && header.kind == frame::HEADERS
                && self.continuation.is_none()
                && self.pending_output_len() >= intake_pause_water
            {
                break;
            }
            self.trace.record(
                rx_name(header.kind, header.has(frame::END_STREAM)),
                u64::from(header.stream),
                u64::from(header.length),
            );
            self.frame(header, &input[used + HEADER_LEN..end], now, fast_path);
            used = end;
            decoded_frames += 1;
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
        self.out
            .inline_write(|out| frame::rst_stream(out, id, code));
        match self.streams.get_mut(&id) {
            Some(stream) => {
                let was_open = !stream.closed();
                stream.closed_by = Some(ClosedBy::Us);
                stream.recv_open = false;
                stream.send_open = false;
                stream.pending.clear();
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
        self.out.inline_write(|out| frame::goaway(out, last, code));
        for (&id, stream) in &self.streams {
            if !stream.app_done && !stream.closed() {
                self.events.push_back(Event::Reset { stream: id, code });
            }
        }
    }

    /// Removes a stream that is closed on the wire and done in the app;
    /// returns the receive window it still held.
    fn after_close(&mut self, id: u32) {
        if let std::collections::hash_map::Entry::Occupied(entry) = self.streams.entry(id)
            && entry.get().closed()
            && entry.get().app_done
        {
            let stream = entry.remove();
            self.finish_removed_stream(id, stream);
        }
    }

    fn finish_removed_stream(&mut self, id: u32, stream: Stream) {
        // Body the handler never read would otherwise hold connection window forever.
        self.recv_credit += stream.unreleased as u32;
        self.remember_closed(id, stream.closed_by.unwrap_or(ClosedBy::Other));
        self.compact_blocked_if_oversized();
        self.return_connection_credit();
    }

    fn compact_blocked_if_oversized(&mut self) {
        let cap = (self.config.max_concurrent_streams as usize)
            .saturating_mul(2)
            .max(64);
        if self.blocked.len() > cap {
            self.blocked.retain(|id| {
                self.streams
                    .get(id)
                    .is_some_and(|s| s.in_blocked && s.send_open && s.closed_by.is_none())
            });
        }
    }

    /// Returns connection window once enough is consumed (RFC 1122-style
    /// batching: no tiny WINDOW_UPDATEs).
    fn return_connection_credit(&mut self) {
        if self.phase == Phase::Failed {
            return;
        }
        let threshold = (self.config.connection_window / 4).max(1);
        if self.recv_credit >= threshold {
            let credit = self.recv_credit;
            self.out
                .inline_write(|out| frame::window_update(out, 0, credit));
            self.recv_window += i64::from(self.recv_credit);
            self.recv_credit = 0;
        }
    }

    fn return_stream_credit(&mut self, id: u32) {
        if self.phase == Phase::Failed {
            return;
        }
        let threshold = (self.config.stream_window / 4).max(1);
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.recv_open
            && stream.recv_credit >= threshold
        {
            let credit = stream.recv_credit;
            stream.recv_window += i64::from(credit);
            stream.recv_credit = 0;
            self.out
                .inline_write(|out| frame::window_update(out, id, credit));
        }
    }

    fn schedule_blocked(&mut self) {
        let conn_window = self.send_window;
        let count = self.blocked.len();
        for _ in 0..count {
            let Some(id) = self.blocked.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            if !stream.in_blocked {
                continue;
            }
            if !stream.send_open || stream.closed_by.is_some() || !stream.has_output() {
                stream.in_blocked = false;
                continue;
            }
            if stream.is_runnable(conn_window) {
                stream.in_blocked = false;
                if !stream.scheduled {
                    stream.scheduled = true;
                    self.ready.push_back(id);
                }
            } else {
                self.blocked.push_back(id);
            }
        }
    }
}

mod app;
mod fast;
mod frames;

pub use fast::{
    AdmissionHint, FastH2Method, FastH2Request, FastH2Responder, IndexedFieldPlan,
    MAX_INDEXED_PLAN_BYTES, validate_fast_request,
};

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
