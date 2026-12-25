//! Zero-allocation RFC 9113 sections 8.2 and 8.3 inline request fast path for
//! HTTP/2 server connections.
//!
//! Right after HPACK decoding a new stream's `HEADERS` block with
//! `END_STREAM`, [`validate_fast_request`] performs a single zero-allocation
//! pass enforcing every RFC 9113 §8.2/§8.3 and `RequestHead` validity rule
//! (pseudo-header order/uniqueness, lowercase token names, valid field values,
//! no connection-specific fields, `te` only `trailers`, valid and matching
//! `host`/`:authority`, `content-length` absent or `0`, no conditional/range/
//! expectation headers, and at most one `accept-encoding`).
//!
//! Any ineligible or malformed request returns `None` and falls seamlessly
//! through to `fields::to_http1`, which emits the exact RFC stream error or
//! normal [`Event::Request`](super::Event::Request). When the caller's inline
//! hook accepts the request via [`FastH2Responder::send_preencoded`], headers
//! and body are written directly (or queued zero-copy with `app_done = true`
//! when flow-controlled), skipping HTTP/1.1 reconstruction and task spawning.

use std::sync::Arc;

use super::{
    ChunkBytes, ClosedBy, Connection, End, OUTPUT_HIGH_WATER, PendingChunk, PendingChunks, Stream,
};
use crate::{h2::frame, hpack::FieldList};

/// Admission hint for dynamic HPACK response encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AdmissionHint {
    /// Adaptive reuse admission for volatile-class fields (`etag`,
    /// `last-modified`, `content-length`, `date`, ...).
    #[default]
    Default,
    /// Stable cached static file representation: representation validators and
    /// length (`etag`, `last-modified`, `content-length`) admit cleanly into
    /// the dynamic table while sensitive headers remain strictly `NeverIndex`
    /// and `SETTINGS_HEADER_TABLE_SIZE = 0` disables all indexing.
    StableRepresentation,
}

/// Maximum encoded byte length cached in an [`IndexedFieldPlan`].
pub const MAX_INDEXED_PLAN_BYTES: usize = 32;

/// Epoch-validated replay plan for an HTTP/2 response header block made solely
/// of static and dynamic HPACK indexed field instructions (`0x80..`).
///
/// Replaying a plan skips per-request FNV hashing and dynamic table probing
/// while guaranteeing bit-exact HPACK synchronization: replay is permitted
/// ONLY while the connection encoder's `table_epoch` matches and no
/// `SETTINGS_HEADER_TABLE_SIZE` update is pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexedFieldPlan {
    pub(super) encoder_id: u64,
    pub(super) table_epoch: u64,
    date_epoch: Option<i64>,
    len: u8,
    bytes: [u8; MAX_INDEXED_PLAN_BYTES],
}

impl IndexedFieldPlan {
    pub(super) fn from_encoded(
        encoder_id: u64,
        table_epoch: u64,
        date_epoch: Option<i64>,
        encoded: &[u8],
    ) -> Option<Self> {
        if encoder_id == 0
            || table_epoch == 0
            || encoded.is_empty()
            || encoded.len() > MAX_INDEXED_PLAN_BYTES
        {
            return None;
        }
        let mut bytes = [0u8; MAX_INDEXED_PLAN_BYTES];
        bytes[..encoded.len()].copy_from_slice(encoded);
        Some(Self {
            encoder_id,
            table_epoch,
            date_epoch,
            len: encoded.len() as u8,
            bytes,
        })
    }

    #[inline]
    pub fn encoder_id(&self) -> u64 {
        self.encoder_id
    }

    #[inline]
    pub fn table_epoch(&self) -> u64 {
        self.table_epoch
    }

    #[inline]
    pub fn date_epoch(&self) -> Option<i64> {
        self.date_epoch
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// Request methods eligible for the inline HTTP/2 static fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastH2Method {
    Get,
    Head,
}

impl FastH2Method {
    /// Wire bytes of the method (`b"GET"` or `b"HEAD"`).
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            FastH2Method::Get => b"GET",
            FastH2Method::Head => b"HEAD",
        }
    }

    /// True when the method is `HEAD` (responses carry no body).
    #[inline]
    pub const fn is_head(self) -> bool {
        matches!(self, FastH2Method::Head)
    }
}

/// Borrowed view of a validated RFC 9113 `GET`/`HEAD` request with
/// `END_STREAM`, sliced directly from the connection's reusable HPACK
/// [`FieldList`] with zero allocation.
///
/// `:path` is validated and split via [`crate::uri::split_canonical_origin`]
/// into canonical origin-form [`Self::path`] and RFC 3986 [`Self::query`]
/// slices without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastH2Request<'a> {
    pub stream_id: u32,
    pub method: FastH2Method,
    /// Full raw `:path` target (`path` or `path?query`), guaranteed canonical
    /// ASCII origin-form via [`crate::uri::split_canonical_origin`].
    pub raw_target: &'a [u8],
    /// Canonical origin-form path component (without `?query`, starts with `/`).
    pub path: &'a [u8],
    /// Canonical RFC 3986 query component after `?` (empty when absent or
    /// trailing `?`).
    pub query: &'a [u8],
    pub authority: &'a [u8],
    pub scheme: &'a [u8],
    pub accept_encoding: Option<&'a [u8]>,
    /// Borrowed decoded HPACK field list for zero-copy inline header access.
    pub fields: &'a FieldList,
    /// True when the request carried more than one `cookie` field (which
    /// RFC 9113 section 8.2.3 joins with `"; "` on the HTTP/1.1 slow path).
    pub has_multi_cookie: bool,
}

impl<'a> FastH2Request<'a> {
    /// True when the request method is `HEAD` (responses carry no body).
    #[inline]
    pub const fn is_head(&self) -> bool {
        self.method.is_head()
    }

    /// Wire bytes of the request method (`b"GET"` or `b"HEAD"`).
    #[inline]
    pub const fn method_bytes(&self) -> &'static [u8] {
        self.method.as_bytes()
    }

    /// True when the raw `:path` target contained a `?` query delimiter
    /// (including an empty trailing `?`).
    #[inline]
    pub const fn has_query(&self) -> bool {
        self.path.len() < self.raw_target.len()
    }
}

/// Inline responder passed to the [`Connection::recv_with_fast_path`] callback.
///
/// Calling [`FastH2Responder::send_preencoded`] answers the stream inline
/// without allocating a `Request` or emitting [`Event::Request`](super::Event::Request).
/// Returning from the callback without calling `send_preencoded` declines the
/// fast path and falls through seamlessly to the normal request pipeline.
pub struct FastH2Responder<'a> {
    conn: &'a mut Connection,
    stream_id: u32,
    method: FastH2Method,
    handled: bool,
    direct_bytes: usize,
}

impl<'a> FastH2Responder<'a> {
    pub(super) fn new(conn: &'a mut Connection, stream_id: u32, method: FastH2Method) -> Self {
        Self {
            conn,
            stream_id,
            method,
            handled: false,
            direct_bytes: 0,
        }
    }

    /// Whether [`FastH2Responder::send_preencoded`] has already answered this stream.
    #[inline]
    pub fn is_handled(&self) -> bool {
        self.handled
    }

    /// Returns `true` when the connection has output headroom and fairness
    /// bypass credit (`ready.is_empty()` or within byte-credit and queued head
    /// age limits), so an inline handler can run without being poisoned by a
    /// single backpressured stream and without starving queued streams.
    #[inline]
    pub fn can_try_inline(&self) -> bool {
        !self.handled
            && self.conn.can_bypass_ready_probe()
            && self.conn.pending_output_len() < OUTPUT_HIGH_WATER
            && !(self.conn.output_paused && self.conn.pending_output_len() > OUTPUT_HIGH_WATER / 2)
    }

    /// Response `DATA` payload bytes written directly to the connection output
    /// buffer by this responder without entering the queued `Connection::flush`
    /// path (also aggregated per connection via [`Connection::take_direct_drained`]).
    #[inline]
    pub fn direct_data_bytes(&self) -> usize {
        self.direct_bytes
    }

    /// Queues an RFC 7838 section 4 `ALTSVC` frame on stream 0 for `origin`
    /// and `alt_svc`. Call ONLY after an authoritative response has been queued.
    #[inline]
    pub fn send_altsvc(&mut self, origin: &[u8], alt_svc: &[u8]) -> bool {
        self.conn.send_altsvc(origin, alt_svc)
    }

    /// True when `plan` is valid against the connection encoder's instance
    /// identity and current dynamic table epoch with no pending
    /// `SETTINGS_HEADER_TABLE_SIZE` update.
    #[inline]
    pub fn is_plan_valid(&self, plan: &IndexedFieldPlan) -> bool {
        self.conn
            .encoder
            .is_plan_valid(plan.encoder_id, plan.table_epoch)
    }

    /// Answers the stream inline with pre-encoded stateless HPACK header
    /// `blocks` and an optional shared body.
    ///
    /// - Always flushes pending encoder dynamic table size updates at byte 0
    ///   of the `HEADERS` field block (RFC 7541 sections 4.2 and 6.3).
    /// - For `HEAD` requests (or `None` / empty `body` on `GET`), sets
    ///   `END_STREAM` on `HEADERS` and emits no `DATA` frames.
    /// - For non-empty `GET` bodies that fit inside the peer's stream window,
    ///   connection send window, fairness bypass credit, and output budget,
    ///   writes `HEADERS` inline and queues `DATA(END_STREAM)` zero-copy as
    ///   segmented shared slices without allocating a `Stream` map entry.
    /// - Otherwise inserts a stream with `app_done = true` and queues `body`
    ///   zero-copy so [`Connection::flush`] / [`Connection::flush_batched`]
    ///   drains it under flow control and automatically removes the stream on
    ///   completion or reset (no `MAX_CONCURRENT_STREAMS` leak).
    pub fn send_preencoded(&mut self, blocks: &[&[u8]], body: Option<Arc<[u8]>>) -> bool {
        if self.handled {
            return false;
        }

        let headers_wire = self.conn.preencoded_headers_wire_len(blocks);

        // Enforce OUTPUT_HIGH_WATER for EVERY inline response (HEAD, empty GET,
        // direct body, and queued fallback) before writing any bytes to `out`.
        if self.conn.pending_output_len().saturating_add(headers_wire) > OUTPUT_HIGH_WATER {
            if self.conn.pending_output_len() > 0 {
                self.conn.output_paused = true;
            }
            return false;
        }

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            if !self.conn.can_bypass_ready(headers_wire) {
                return false;
            }
            self.handled = true;
            let before = self.conn.pending_output_len();
            self.conn
                .write_preencoded_headers(self.stream_id, blocks, true);
            let written = self.conn.pending_output_len().saturating_sub(before);
            self.conn.record_bypass(written);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        };

        self.handled = true;

        let body_len_usize = bytes.len();
        let body_len = body_len_usize as i64;
        let data_wire = self.conn.data_wire_len(body_len_usize);
        let total_wire = headers_wire.saturating_add(data_wire);

        if self.conn.can_bypass_ready(body_len_usize)
            && body_len <= self.conn.peer_window
            && body_len <= self.conn.send_window
            && self.conn.pending_output_len().saturating_add(total_wire) <= OUTPUT_HIGH_WATER
        {
            self.conn
                .write_preencoded_headers(self.stream_id, blocks, false);
            self.conn
                .write_data_frames_end_stream_shared(self.stream_id, bytes);
            self.conn.send_window -= body_len;
            self.conn.record_bypass(body_len_usize);
            self.direct_bytes = body_len_usize;
            self.conn.record_direct_drained(body_len_usize);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        // Flow-controlled, output-budgeted, or bypass credit exhausted:
        // hand the stream to `Connection::flush` with `app_done = true` so no
        // handler task is needed and `after_close` reclaims the slot as soon as
        // `END_STREAM` finishes or the peer resets.
        self.conn
            .write_preencoded_headers(self.stream_id, blocks, false);
        self.insert_queued_shared_stream(bytes);
        true
    }

    /// Answers the stream inline with pre-encoded stateless HPACK header
    /// `blocks` and a borrowed `body` slice, with zero `Arc` or `Vec`
    /// allocations.
    ///
    /// - Always flushes pending encoder dynamic table size updates at byte 0
    ///   of the `HEADERS` field block (RFC 7541 sections 4.2 and 6.3).
    /// - For `HEAD` requests (or empty `body` on `GET`), sets `END_STREAM` on
    ///   `HEADERS` and emits no `DATA` frames.
    /// - For non-empty `GET` bodies, succeeds when fairness bypass credit,
    ///   peer stream window, connection send window, and `OUTPUT_HIGH_WATER`
    ///   allow (splitting across multiple `DATA` frames when
    ///   `body.len() > peer_max_frame`).
    /// - Returns `false` without mutating connection output or stream state
    ///   when ineligible so the caller can fall back seamlessly to
    ///   [`FastH2Responder::send_preencoded`] or the normal slow path.
    pub fn send_preencoded_inline(&mut self, blocks: &[&[u8]], body: &[u8]) -> bool {
        if self.handled {
            return false;
        }

        let payload: &[u8] = match self.method {
            FastH2Method::Head => &[],
            FastH2Method::Get => body,
        };
        let headers_wire = self.conn.preencoded_headers_wire_len(blocks);
        let data_wire = self.conn.data_wire_len(payload.len());
        let total_wire = headers_wire.saturating_add(data_wire);

        if self.conn.pending_output_len().saturating_add(total_wire) > OUTPUT_HIGH_WATER {
            if self.conn.pending_output_len() > OUTPUT_HIGH_WATER / 2 {
                self.conn.output_paused = true;
            }
            return false;
        }

        if payload.is_empty() {
            if !self.conn.can_bypass_ready(headers_wire) {
                return false;
            }
            self.handled = true;
            let before = self.conn.pending_output_len();
            self.conn
                .write_preencoded_headers(self.stream_id, blocks, true);
            let written = self.conn.pending_output_len().saturating_sub(before);
            self.conn.record_bypass(written);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        let Ok(body_len) = i64::try_from(payload.len()) else {
            return false;
        };
        if !self.conn.can_bypass_ready(payload.len())
            || body_len > self.conn.peer_window
            || body_len > self.conn.send_window
        {
            return false;
        }

        self.handled = true;
        self.conn
            .write_preencoded_headers(self.stream_id, blocks, false);
        self.conn
            .write_data_frames_end_stream(self.stream_id, payload);
        self.conn.send_window -= body_len;
        self.conn.record_bypass(payload.len());
        self.direct_bytes = payload.len();
        self.conn.record_direct_drained(payload.len());
        self.conn.remember_closed(self.stream_id, ClosedBy::Other);
        true
    }

    /// Commits an already-produced response unconditionally (never declining back
    /// to `Event::Request`) when [`Self::send_preencoded_inline`] could not
    /// write the body directly due to peer/connection flow-control windows or
    /// `OUTPUT_HIGH_WATER`.
    pub fn queue_preencoded(&mut self, blocks: &[&[u8]], body: Option<Arc<[u8]>>) {
        if self.handled {
            return;
        }
        self.handled = true;

        let headers_wire = self.conn.preencoded_headers_wire_len(blocks);
        if self.conn.pending_output_len().saturating_add(headers_wire) > OUTPUT_HIGH_WATER {
            self.conn.output_paused = true;
        }

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            self.conn
                .write_preencoded_headers(self.stream_id, blocks, true);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return;
        };

        self.conn
            .write_preencoded_headers(self.stream_id, blocks, false);
        self.insert_queued_shared_stream(bytes);
    }

    /// Answers the stream inline by encoding `:status` + `fields` through the
    /// connection's live dynamic HPACK encoder in exact wire order, with a
    /// borrowed optional `body` slice and zero `Arc` allocations.
    ///
    /// - Respects peer `SETTINGS_HEADER_TABLE_SIZE` (including `0`) and flushes
    ///   pending dynamic table size updates at byte 0 of `HEADERS`.
    /// - Strips connection-specific headers, trims OWS, lowercases names, and
    ///   keeps sensitive headers strictly `never_indexed`.
    /// - Returns `false` with ZERO encoder, dynamic table, output, or stream
    ///   mutation when flow control, fairness bypass credit, or
    ///   `OUTPUT_HIGH_WATER` prevents inline transmission.
    pub fn send_dynamic_headers(
        &mut self,
        status: u16,
        fields: &[(&[u8], &[u8])],
        body: Option<&[u8]>,
    ) -> bool {
        self.send_dynamic_headers_with_date(status, fields.iter().copied(), None, body)
    }

    /// Zero-allocation iterator form of [`FastH2Responder::send_dynamic_headers`]
    /// with an optional 1-second Unix `date_epoch` encoded through the
    /// encoder's O(1) epoch-versioned `date` slot.
    pub fn send_dynamic_headers_with_date<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
        date_epoch: Option<i64>,
        body: Option<&[u8]>,
    ) -> bool {
        let mut plan = None;
        self.send_dynamic_headers_with_date_plan(status, fields, date_epoch, body, &mut plan)
    }

    /// Like [`Self::send_dynamic_headers_with_date`], also capturing an
    /// epoch-validated [`IndexedFieldPlan`] into `plan_out` whenever every
    /// emitted header resolved strictly to an indexed representation with zero
    /// dynamic table mutations.
    pub fn send_dynamic_headers_with_date_plan<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
        date_epoch: Option<i64>,
        body: Option<&[u8]>,
        plan_out: &mut Option<IndexedFieldPlan>,
    ) -> bool {
        if self.handled {
            return false;
        }

        let payload: &[u8] = match self.method {
            FastH2Method::Head => &[],
            FastH2Method::Get => body.unwrap_or(&[]),
        };
        let body_len = if payload.is_empty() {
            0i64
        } else {
            let Ok(len) = i64::try_from(payload.len()) else {
                return false;
            };
            if !self.conn.can_bypass_ready(payload.len())
                || len > self.conn.peer_window
                || len > self.conn.send_window
            {
                return false;
            }
            len
        };

        let pending = self.conn.pending_output_len();
        let data_wire = self.conn.data_wire_len(payload.len());
        let mut headers_wire = self.conn.dynamic_headers_wire_upper_bound(
            status,
            fields.clone(),
            date_epoch.is_some(),
        );
        if pending
            .saturating_add(headers_wire)
            .saturating_add(data_wire)
            > OUTPUT_HIGH_WATER
        {
            headers_wire =
                self.conn
                    .dynamic_headers_wire_tight_bound(status, fields.clone(), date_epoch);
            if pending
                .saturating_add(headers_wire)
                .saturating_add(data_wire)
                > OUTPUT_HIGH_WATER
            {
                if pending > OUTPUT_HIGH_WATER / 2 {
                    self.conn.output_paused = true;
                }
                return false;
            }
        }

        if payload.is_empty() {
            if !self.conn.can_bypass_ready(headers_wire) {
                return false;
            }
            self.handled = true;
            let before = self.conn.pending_output_len();
            *plan_out = self.conn.write_dynamic_headers_tracked(
                self.stream_id,
                status,
                fields,
                date_epoch,
                false,
                true,
            );
            let written = self.conn.pending_output_len().saturating_sub(before);
            self.conn.record_bypass(written);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        self.handled = true;

        *plan_out = self.conn.write_dynamic_headers_tracked(
            self.stream_id,
            status,
            fields,
            date_epoch,
            false,
            false,
        );
        self.conn
            .write_data_frames_end_stream(self.stream_id, payload);
        self.conn.send_window -= body_len;
        self.conn.record_bypass(payload.len());
        self.direct_bytes = payload.len();
        self.conn.record_direct_drained(payload.len());
        self.conn.remember_closed(self.stream_id, ClosedBy::Other);
        true
    }

    /// Replays a validated [`IndexedFieldPlan`] and borrowed optional `body`
    /// inline with zero FNV hashing, zero header iteration, and zero dynamic
    /// table lookups.
    ///
    /// Returns `false` with ZERO state mutation if the encoder's dynamic table
    /// epoch changed, a `SETTINGS_HEADER_TABLE_SIZE` update is pending, or flow
    /// control / `OUTPUT_HIGH_WATER` prevents inline transmission.
    pub fn send_indexed_plan_inline(
        &mut self,
        plan: &IndexedFieldPlan,
        body: Option<&[u8]>,
    ) -> bool {
        if self.handled
            || !self
                .conn
                .encoder
                .is_plan_valid(plan.encoder_id, plan.table_epoch)
        {
            return false;
        }

        let payload: &[u8] = match self.method {
            FastH2Method::Head => &[],
            FastH2Method::Get => body.unwrap_or(&[]),
        };
        let block = plan.as_bytes();
        let headers_wire = frame::HEADER_LEN + block.len();
        let data_wire = self.conn.data_wire_len(payload.len());
        let pending = self.conn.pending_output_len();

        if pending
            .saturating_add(headers_wire)
            .saturating_add(data_wire)
            > OUTPUT_HIGH_WATER
        {
            if pending > OUTPUT_HIGH_WATER / 2 {
                self.conn.output_paused = true;
            }
            return false;
        }

        if payload.is_empty() {
            if !self.conn.can_bypass_ready(headers_wire) {
                return false;
            }
            self.handled = true;
            self.conn
                .write_indexed_plan_headers(self.stream_id, plan, true);
            self.conn.record_bypass(headers_wire);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        let Ok(body_len) = i64::try_from(payload.len()) else {
            return false;
        };
        if !self.conn.can_bypass_ready(payload.len())
            || body_len > self.conn.peer_window
            || body_len > self.conn.send_window
        {
            return false;
        }

        self.handled = true;
        let max_frame = self.conn.peer_max_frame;
        let sid = self.stream_id;
        if block.len() <= max_frame && payload.len() <= max_frame {
            self.conn.out.inline_write(|out| {
                frame::write_header(out, block.len(), frame::HEADERS, frame::END_HEADERS, sid);
                out.extend_from_slice(block);
                frame::write_header(out, payload.len(), frame::DATA, frame::END_STREAM, sid);
                out.extend_from_slice(payload);
            });
            self.conn.trace.record(
                "tx HEADERS stream={a} plan={b}",
                u64::from(sid),
                block.len() as u64,
            );
        } else {
            self.conn.write_indexed_plan_headers(sid, plan, false);
            self.conn.write_data_frames_end_stream(sid, payload);
        }
        self.conn.send_window -= body_len;
        self.conn.record_bypass(payload.len());
        self.direct_bytes = payload.len();
        self.conn.record_direct_drained(payload.len());
        self.conn.remember_closed(sid, ClosedBy::Other);
        true
    }

    /// Dynamic-HPACK counterpart to [`FastH2Responder::send_preencoded`] for
    /// shared `Arc<[u8]>` bodies (e.g. cached static files).
    ///
    /// Writes inline zero-copy via segmented shared output when eligible, or
    /// queues zero-copy with `app_done = true` under flow control / credit
    /// limits. Declines cleanly with ZERO encoder/output mutation only when
    /// even `HEADERS` would exceed `OUTPUT_HIGH_WATER`.
    pub fn send_dynamic_shared(
        &mut self,
        status: u16,
        fields: &[(&[u8], &[u8])],
        body: Option<Arc<[u8]>>,
    ) -> bool {
        self.send_dynamic_shared_with_date(status, fields.iter().copied(), None, body)
    }

    /// Zero-allocation iterator form of [`FastH2Responder::send_dynamic_shared`]
    /// with an optional 1-second Unix `date_epoch`.
    pub fn send_dynamic_shared_with_date<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
        date_epoch: Option<i64>,
        body: Option<Arc<[u8]>>,
    ) -> bool {
        let mut plan = None;
        self.send_dynamic_shared_with_date_hint(
            status,
            fields,
            date_epoch,
            AdmissionHint::Default,
            body,
            &mut plan,
        )
    }

    /// Like [`Self::send_dynamic_shared_with_date`], accepting an explicit
    /// [`AdmissionHint`] (such as [`AdmissionHint::StableRepresentation`] for
    /// cached static files) and optionally returning an epoch-validated
    /// [`IndexedFieldPlan`].
    pub fn send_dynamic_shared_with_date_hint<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
        date_epoch: Option<i64>,
        hint: AdmissionHint,
        body: Option<Arc<[u8]>>,
        plan_out: &mut Option<IndexedFieldPlan>,
    ) -> bool {
        if self.handled {
            return false;
        }

        let stable = hint == AdmissionHint::StableRepresentation;
        let pending = self.conn.pending_output_len();
        let mut headers_bound = self.conn.dynamic_headers_wire_upper_bound(
            status,
            fields.clone(),
            date_epoch.is_some(),
        );
        if pending.saturating_add(headers_bound) > OUTPUT_HIGH_WATER {
            headers_bound =
                self.conn
                    .dynamic_headers_wire_tight_bound(status, fields.clone(), date_epoch);
            if pending.saturating_add(headers_bound) > OUTPUT_HIGH_WATER {
                if pending > 0 {
                    self.conn.output_paused = true;
                }
                return false;
            }
        }

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            if !self.conn.can_bypass_ready(headers_bound) {
                return false;
            }
            self.handled = true;
            let before = self.conn.pending_output_len();
            *plan_out = self.conn.write_dynamic_headers_tracked(
                self.stream_id,
                status,
                fields,
                date_epoch,
                stable,
                true,
            );
            let written = self.conn.pending_output_len().saturating_sub(before);
            self.conn.record_bypass(written);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        };

        self.handled = true;

        let body_len_usize = bytes.len();
        let body_len = body_len_usize as i64;
        let data_wire = self.conn.data_wire_len(body_len_usize);
        let fits_output = if pending
            .saturating_add(headers_bound)
            .saturating_add(data_wire)
            <= OUTPUT_HIGH_WATER
        {
            true
        } else {
            let tight =
                self.conn
                    .dynamic_headers_wire_tight_bound(status, fields.clone(), date_epoch);
            pending.saturating_add(tight).saturating_add(data_wire) <= OUTPUT_HIGH_WATER
        };

        if fits_output
            && self.conn.can_bypass_ready(body_len_usize)
            && body_len <= self.conn.peer_window
            && body_len <= self.conn.send_window
        {
            *plan_out = self.conn.write_dynamic_headers_tracked(
                self.stream_id,
                status,
                fields,
                date_epoch,
                stable,
                false,
            );
            self.conn
                .write_data_frames_end_stream_shared(self.stream_id, bytes);
            self.conn.send_window -= body_len;
            self.conn.record_bypass(body_len_usize);
            self.direct_bytes = body_len_usize;
            self.conn.record_direct_drained(body_len_usize);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        *plan_out = self.conn.write_dynamic_headers_tracked(
            self.stream_id,
            status,
            fields,
            date_epoch,
            stable,
            false,
        );
        self.insert_queued_shared_stream(bytes);
        true
    }

    /// Like [`Self::send_dynamic_shared_with_date_hint`], accepting a
    /// caller-precomputed conservative HPACK header block upper bound (e.g.
    /// from [`crate::hpack::estimate_response_block_upper_bound`]) so the
    /// output headroom check runs in O(1) without calling
    /// `dynamic_headers_wire_tight_bound` or traversing `fields` twice.
    ///
    /// Declines cleanly with ZERO encoder/output mutation when
    /// `pending + headers_wire > OUTPUT_HIGH_WATER`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_dynamic_shared_with_date_hint_bound<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        hint: AdmissionHint,
        header_block_upper_bound: usize,
        body: Option<Arc<[u8]>>,
        plan_out: &mut Option<IndexedFieldPlan>,
    ) -> bool {
        if self.handled {
            return false;
        }

        let stable = hint == AdmissionHint::StableRepresentation;
        let pending = self.conn.pending_output_len();
        let headers_wire = self
            .conn
            .headers_wire_from_block_bound(header_block_upper_bound);
        if pending.saturating_add(headers_wire) > OUTPUT_HIGH_WATER {
            if pending > 0 {
                self.conn.output_paused = true;
            }
            return false;
        }

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            if !self.conn.can_bypass_ready(headers_wire) {
                return false;
            }
            self.handled = true;
            let before = self.conn.pending_output_len();
            *plan_out = self.conn.write_dynamic_headers_tracked(
                self.stream_id,
                status,
                fields,
                date_epoch,
                stable,
                true,
            );
            let written = self.conn.pending_output_len().saturating_sub(before);
            debug_assert!(
                written <= headers_wire,
                "caller header_block_upper_bound underestimated actual wire bytes: {written} > {headers_wire}"
            );
            self.conn.record_bypass(written);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        };

        self.handled = true;

        let body_len_usize = bytes.len();
        let body_len = body_len_usize as i64;
        let data_wire = self.conn.data_wire_len(body_len_usize);
        let fits_output = pending
            .saturating_add(headers_wire)
            .saturating_add(data_wire)
            <= OUTPUT_HIGH_WATER;

        if fits_output
            && self.conn.can_bypass_ready(body_len_usize)
            && body_len <= self.conn.peer_window
            && body_len <= self.conn.send_window
        {
            let before = self.conn.pending_output_len();
            *plan_out = self.conn.write_dynamic_headers_tracked(
                self.stream_id,
                status,
                fields,
                date_epoch,
                stable,
                false,
            );
            debug_assert!(
                self.conn.pending_output_len().saturating_sub(before) <= headers_wire,
                "caller header_block_upper_bound underestimated actual wire bytes"
            );
            self.conn
                .write_data_frames_end_stream_shared(self.stream_id, bytes);
            self.conn.send_window -= body_len;
            self.conn.record_bypass(body_len_usize);
            self.direct_bytes = body_len_usize;
            self.conn.record_direct_drained(body_len_usize);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        let before = self.conn.pending_output_len();
        *plan_out = self.conn.write_dynamic_headers_tracked(
            self.stream_id,
            status,
            fields,
            date_epoch,
            stable,
            false,
        );
        debug_assert!(
            self.conn.pending_output_len().saturating_sub(before) <= headers_wire,
            "caller header_block_upper_bound underestimated actual wire bytes"
        );
        self.insert_queued_shared_stream(bytes);
        true
    }

    /// Replays a validated [`IndexedFieldPlan`] with a shared `Arc<[u8]>` body
    /// (inline zero-copy or queued zero-copy with `app_done = true`).
    ///
    /// Returns `false` with ZERO state mutation if the plan is invalid or
    /// `HEADERS` would exceed `OUTPUT_HIGH_WATER`.
    pub fn send_indexed_plan_shared(
        &mut self,
        plan: &IndexedFieldPlan,
        body: Option<Arc<[u8]>>,
    ) -> bool {
        if self.handled
            || !self
                .conn
                .encoder
                .is_plan_valid(plan.encoder_id, plan.table_epoch)
        {
            return false;
        }

        let headers_wire = frame::HEADER_LEN + plan.len();
        let pending = self.conn.pending_output_len();
        if pending.saturating_add(headers_wire) > OUTPUT_HIGH_WATER {
            if pending > 0 {
                self.conn.output_paused = true;
            }
            return false;
        }

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            if !self.conn.can_bypass_ready(headers_wire) {
                return false;
            }
            self.handled = true;
            self.conn
                .write_indexed_plan_headers(self.stream_id, plan, true);
            self.conn.record_bypass(headers_wire);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        };

        self.handled = true;

        let body_len_usize = bytes.len();
        let body_len = body_len_usize as i64;
        let data_wire = self.conn.data_wire_len(body_len_usize);

        if pending
            .saturating_add(headers_wire)
            .saturating_add(data_wire)
            <= OUTPUT_HIGH_WATER
            && self.conn.can_bypass_ready(body_len_usize)
            && body_len <= self.conn.peer_window
            && body_len <= self.conn.send_window
        {
            self.conn
                .write_indexed_plan_headers(self.stream_id, plan, false);
            self.conn
                .write_data_frames_end_stream_shared(self.stream_id, bytes);
            self.conn.send_window -= body_len;
            self.conn.record_bypass(body_len_usize);
            self.direct_bytes = body_len_usize;
            self.conn.record_direct_drained(body_len_usize);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        self.conn
            .write_indexed_plan_headers(self.stream_id, plan, false);
        self.insert_queued_shared_stream(bytes);
        true
    }

    /// Dynamic-HPACK counterpart to [`FastH2Responder::queue_preencoded`]:
    /// unconditionally commits an already-produced response when
    /// [`FastH2Responder::send_dynamic_headers`] /
    /// [`FastH2Responder::send_dynamic_headers_with_date`] declined after the
    /// handler already executed.
    pub fn queue_dynamic_with_date<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
        date_epoch: Option<i64>,
        body: Option<Arc<[u8]>>,
    ) {
        if self.handled {
            return;
        }
        self.handled = true;

        let headers_bound = self.conn.dynamic_headers_wire_upper_bound(
            status,
            fields.clone(),
            date_epoch.is_some(),
        );
        if self.conn.pending_output_len().saturating_add(headers_bound) > OUTPUT_HIGH_WATER {
            self.conn.output_paused = true;
        }

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            self.conn
                .write_dynamic_headers(self.stream_id, status, fields, date_epoch, true);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return;
        };

        self.conn
            .write_dynamic_headers(self.stream_id, status, fields, date_epoch, false);
        self.insert_queued_shared_stream(bytes);
    }

    fn insert_queued_shared_stream(&mut self, bytes: Arc<[u8]>) {
        debug_assert!(!bytes.is_empty());
        let conn_window = self.conn.send_window;
        let stream_window = self.conn.peer_window;
        let runnable = stream_window > 0 && conn_window > 0;
        let pending = PendingChunks::from_single(PendingChunk {
            data: ChunkBytes::Shared(bytes),
            start: 0,
        });
        let id = self.stream_id;
        self.conn.streams.insert(
            id,
            Stream {
                recv_open: false,
                send_open: true,
                closed_by: None,
                app_done: true,
                responded: true,
                send_window: stream_window,
                recv_window: i64::from(self.conn.config.stream_window),
                recv_credit: 0,
                unreleased: 0,
                content_length: None,
                received: 0,
                pending,
                end: Some(End::Plain),
                scheduled: runnable,
                in_blocked: !runnable,
            },
        );
        if runnable {
            self.conn.ready.push_back(id);
        } else {
            self.conn.blocked.push_back(id);
        }
    }
}

pub(super) trait FastHook {
    const ENABLED: bool;
    fn call(&mut self, req: &FastH2Request<'_>, resp: &mut FastH2Responder<'_>);
}

pub(super) struct NoFastPath;

impl FastHook for NoFastPath {
    const ENABLED: bool = false;

    #[inline]
    fn call(&mut self, _req: &FastH2Request<'_>, _resp: &mut FastH2Responder<'_>) {}
}

pub(super) struct WithFastPath<F>(pub(super) F);

impl<F> FastHook for WithFastPath<F>
where
    F: FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>),
{
    const ENABLED: bool = true;

    #[inline]
    fn call(&mut self, req: &FastH2Request<'_>, resp: &mut FastH2Responder<'_>) {
        (self.0)(req, resp);
    }
}

/// Per-connection inline cache storing the most recently validated `:authority`
/// or `host` bytes (`<= 128` B, zero heap allocation). Populated strictly AFTER
/// [`crate::h1::head::valid_host`] succeeds so empty or malformed authorities
/// can never enter the cache.
#[derive(Clone, Copy, Debug)]
pub(super) struct CachedAuthority {
    len: u8,
    bytes: [u8; 128],
}

impl Default for CachedAuthority {
    #[inline]
    fn default() -> Self {
        Self {
            len: 0,
            bytes: [0u8; 128],
        }
    }
}

impl CachedAuthority {
    /// Returns `true` when `value` is a valid RFC 9110 `Host` / `:authority`,
    /// short-circuiting [`crate::h1::head::valid_host`] on an exact byte match
    /// against the cached validated bytes.
    #[inline]
    pub(super) fn validate(&mut self, value: &[u8]) -> bool {
        let cached_len = usize::from(self.len);
        if cached_len != 0 && cached_len <= self.bytes.len() && value == &self.bytes[..cached_len] {
            return true;
        }
        self.validate_slow(value)
    }

    #[cold]
    #[inline(never)]
    fn validate_slow(&mut self, value: &[u8]) -> bool {
        if !crate::h1::head::valid_host(value) {
            return false;
        }
        if value.len() <= self.bytes.len() {
            self.bytes[..value.len()].copy_from_slice(value);
            self.len = value.len() as u8;
        }
        true
    }

    #[cfg(test)]
    pub(super) fn cached_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Mirror of `crate::h1::Limits::default()` so requests that `RequestHead::parse`
/// would reject (414 / 431 -> `Protocol`) always bail to the slow path.
const MAX_FAST_TARGET_BYTES: usize = 8 * 1024;
const MAX_FAST_HEADERS: usize = 128;
const MAX_FAST_HEAD_BYTES: usize = 64 * 1024;

/// Lookup table equal to `crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase()`
/// (`1` when allowed, `0` otherwise) for branchless 4-byte-at-a-time checking.
const LOWER_TCHAR: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
        {
            table[i] = 1;
        }
        i += 1;
    }
    table
};

#[inline]
fn valid_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    let (chunks, tail) = name.as_chunks::<4>();
    for &[a, b, c, d] in chunks {
        if (LOWER_TCHAR[usize::from(a)]
            & LOWER_TCHAR[usize::from(b)]
            & LOWER_TCHAR[usize::from(c)]
            & LOWER_TCHAR[usize::from(d)])
            == 0
        {
            return false;
        }
    }
    let mut ok = 1u8;
    for &b in tail {
        ok &= LOWER_TCHAR[usize::from(b)];
    }
    ok != 0
}

#[inline]
fn valid_value(value: &[u8]) -> bool {
    // RFC 9110 section 5.5 + RFC 9113 section 8.2.1: VCHAR, obs-text, SP and
    // HTAB (no NUL/CR/LF/controls), and never beginning or ending with SP/HTAB.
    let Some(&first) = value.first() else {
        return true;
    };
    let last = value[value.len() - 1];
    if matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t') {
        return false;
    }
    crate::h1::head::all_field_vchar(value)
}

#[inline]
fn validate_host_with_cache(value: &[u8], auth_cache: &mut Option<&mut CachedAuthority>) -> bool {
    match auth_cache.as_deref_mut() {
        Some(cache) => cache.validate(value),
        None => crate::h1::head::valid_host(value),
    }
}

/// Validates a decoded request `FieldList` (with `end_stream == true`) in one
/// zero-allocation pass under RFC 9113 sections 8.2 and 8.3.
///
/// Returns `None` on any invalid header or any feature that must go through
/// the normal slow path (non-`GET`/`HEAD`, non-`http`/`https`, `:protocol`,
/// non-zero `content-length`, conditional/range/expectation headers, repeated
/// `accept-encoding`, or HTTP/1.1 head limits).
pub fn validate_fast_request<'a>(
    stream_id: u32,
    fields: &'a FieldList,
) -> Option<FastH2Request<'a>> {
    validate_fast_request_cached(stream_id, fields, None)
}

/// Like [`validate_fast_request`], using an optional per-connection
/// [`CachedAuthority`] to skip repeated `valid_host` parsing on matching
/// validated `:authority` / `host` headers.
pub(super) fn validate_fast_request_cached<'a>(
    stream_id: u32,
    fields: &'a FieldList,
    mut auth_cache: Option<&mut CachedAuthority>,
) -> Option<FastH2Request<'a>> {
    // A valid fast-path request requires `:method`, `:scheme`, `:path`, and at
    // least one of `:authority` or `host`.
    if fields.len() < 4 {
        return None;
    }

    let mut method: Option<FastH2Method> = None;
    let mut scheme: Option<&'a [u8]> = None;
    let mut authority: Option<&'a [u8]> = None;
    let mut target: Option<(&'a [u8], &'a [u8], &'a [u8])> = None;
    let mut first_regular: Option<(&'a [u8], &'a [u8])> = None;

    let mut iter = fields.iter();

    // Phase 1: Pseudo-header prefix (RFC 9113 section 8.3: all pseudo-headers
    // MUST appear before any regular field). Every accepted pseudo-header value
    // below is a strict subset of `valid_value` (`GET`/`HEAD`, `http`/`https`,
    // `valid_host`, or `split_canonical_origin`), avoiding redundant scans.
    for (name, value) in &mut iter {
        let Some((&b':', rest)) = name.split_first() else {
            first_regular = Some((name, value));
            break;
        };
        match rest.len() {
            4 if rest == b"path" => {
                // RFC 9113 section 8.3.1: non-empty canonical origin-form `:path`.
                if target.is_some() || value.len() > MAX_FAST_TARGET_BYTES {
                    return None;
                }
                let (split_path, split_query) = crate::uri::split_canonical_origin(value)?;
                target = Some((value, split_path, split_query));
            }
            6 if rest == b"method" => {
                let parsed = if value == b"GET" {
                    FastH2Method::Get
                } else if value == b"HEAD" {
                    FastH2Method::Head
                } else {
                    return None;
                };
                if method.replace(parsed).is_some() {
                    return None;
                }
            }
            6 if rest == b"scheme" => {
                if !(value == b"https" || value == b"http") || scheme.replace(value).is_some() {
                    return None;
                }
            }
            9 if rest == b"authority" => {
                if authority.is_some() || !validate_host_with_cache(value, &mut auth_cache) {
                    return None;
                }
                authority = Some(value);
            }
            // `:protocol` and unknown pseudo-headers bail to `to_http1`.
            _ => return None,
        }
    }

    let method = method?;
    let scheme = scheme?;
    let (raw_target, path, query) = target?;

    // Pure pseudo-header fast exit (`baseline-h2` / minimal GET/HEAD):
    // `raw_target.len() <= 8192` and `authority.len() <= 255` mathematically
    // guarantee `h1_headers == 1 <= MAX_FAST_HEADERS` and
    // `head_bytes <= 8473 < MAX_FAST_HEAD_BYTES`.
    let Some(first) = first_regular else {
        let authority = authority?;
        return Some(FastH2Request {
            stream_id,
            method,
            raw_target,
            path,
            query,
            authority,
            scheme,
            accept_encoding: None,
            fields,
            has_multi_cookie: false,
        });
    };

    // Phase 2: Regular headers. Any misplaced pseudo-header (starting with `:`)
    // or uppercase name falls into `_` and is rejected by `valid_name` (since
    // `LOWER_TCHAR[b':'] == 0` and uppercase bytes are `0`).
    let mut host: Option<&'a [u8]> = None;
    let mut accept_encoding: Option<&'a [u8]> = None;
    let mut saw_cookie = false;
    let mut has_multi_cookie = false;
    let mut saw_cl = false;
    let mut h1_headers = 1usize; // synthesized `host` header line
    let mut regular_bytes = 0usize;

    let mut next_regular = Some(first);
    while let Some((name, value)) = next_regular {
        match name.len() {
            2 if name == b"te" => {
                // RFC 9113 section 8.2.2: `te` is only legal with `trailers`.
                if !value.eq_ignore_ascii_case(b"trailers") {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(2 + 4 + value.len());
            }
            4 if name == b"host" => {
                if host.is_some() {
                    return None;
                }
                let valid = match authority {
                    Some(auth) if value == auth => true,
                    Some(_) => crate::h1::head::valid_host(value),
                    None => validate_host_with_cache(value, &mut auth_cache),
                };
                if !valid {
                    return None;
                }
                host = Some(value);
            }
            5 if name == b"range" => return None,
            6 if name == b"expect" => return None,
            6 if name == b"cookie" => {
                if !valid_value(value) {
                    return None;
                }
                if !saw_cookie {
                    saw_cookie = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(6 + 4 + value.len());
                } else {
                    has_multi_cookie = true;
                    regular_bytes = regular_bytes.saturating_add(2 + value.len());
                }
            }
            7 if name == b"upgrade" => return None,
            8 if name == b"if-match" || name == b"if-range" => return None,
            10 if name == b"connection" || name == b"keep-alive" => return None,
            13 if name == b"if-none-match" => return None,
            14 if name == b"content-length" => {
                // `end_stream` is true: bail on invalid or non-zero length so
                // `to_http1` sends the exact RFC `Protocol` stream error.
                let n = crate::h1::head::parse_decimal(value)?;
                if n != 0 {
                    return None;
                }
                if !saw_cl {
                    saw_cl = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(14 + 4 + value.len());
                }
            }
            15 if name == b"accept-encoding" => {
                // Repeated list-valued `accept-encoding` falls back cleanly.
                if !valid_value(value) || accept_encoding.replace(value).is_some() {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(15 + 4 + value.len());
            }
            16 if name == b"proxy-connection" => return None,
            17 if name == b"transfer-encoding" || name == b"if-modified-since" => return None,
            19 if name == b"if-unmodified-since" => return None,
            _ => {
                if !valid_name(name) || !valid_value(value) {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(name.len() + 4 + value.len());
            }
        }
        next_regular = iter.next();
    }

    let authority = match (authority, host) {
        (Some(auth), Some(h)) => {
            if h != auth && !crate::h1::head::same_authority(h, auth, Some(scheme)) {
                return None;
            }
            auth
        }
        (Some(auth), None) => auth,
        (None, Some(h)) => h,
        (None, None) => return None,
    };

    if h1_headers > MAX_FAST_HEADERS {
        return None;
    }
    let head_bytes = method
        .as_bytes()
        .len()
        .saturating_add(1)
        .saturating_add(raw_target.len())
        .saturating_add(11)
        .saturating_add(8)
        .saturating_add(authority.len())
        .saturating_add(regular_bytes)
        .saturating_add(2);
    if head_bytes >= MAX_FAST_HEAD_BYTES {
        return None;
    }

    Some(FastH2Request {
        stream_id,
        method,
        raw_target,
        path,
        query,
        authority,
        scheme,
        accept_encoding,
        fields,
        has_multi_cookie,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2::frame;

    #[test]
    fn char_class_helpers_match_h1_head_for_every_byte() {
        for b in 0..=255u8 {
            assert_eq!(
                LOWER_TCHAR[usize::from(b)] != 0,
                crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase(),
                "LOWER_TCHAR mismatch at byte 0x{b:02x}"
            );
            let single = [b];
            let expected_vchar = crate::h1::head::is_field_vchar(b) && b != b' ' && b != b'\t';
            assert_eq!(
                valid_value(&single),
                expected_vchar,
                "valid_value single-byte mismatch at 0x{b:02x}"
            );
            let interior = [b'a', b, b'z'];
            assert_eq!(
                valid_value(&interior),
                crate::h1::head::is_field_vchar(b),
                "valid_value interior mismatch at 0x{b:02x}"
            );
        }
    }

    #[test]
    fn validate_fast_request_strictly_implies_to_http1_with_identical_routing_fields() {
        use crate::{fields::to_http1, h1::Framing};

        let make_list = |pairs: &[(&[u8], &[u8])]| -> FieldList {
            let mut list = FieldList::default();
            for &(n, v) in pairs {
                list.push(n, v);
            }
            list
        };

        let long_path_ok = format!("/{}", "a".repeat(MAX_FAST_TARGET_BYTES - 1));
        let long_path_over = format!("/{}", "a".repeat(MAX_FAST_TARGET_BYTES));

        type FieldPair<'a> = (&'a [u8], &'a [u8]);
        type ParityCase<'a> = (&'a str, &'a [FieldPair<'a>], bool);

        let cases: &[ParityCase<'_>] = &[
            (
                "minimal GET with authority",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", b"/index.html"),
                ],
                true,
            ),
            (
                "minimal HEAD with host only",
                &[
                    (b":method", b"HEAD"),
                    (b":scheme", b"http"),
                    (b":path", b"/app.js"),
                    (b"host", b"app.test:8080"),
                ],
                true,
            ),
            (
                "matching authority and host with default https port + case diff",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"App.Test:443"),
                    (b":path", b"/a/b"),
                    (b"host", b"app.test"),
                    (b"te", b"Trailers"),
                    (b"content-length", b"0"),
                    (b"cookie", b"a=1"),
                    (b"cookie", b"b=2"),
                    (b"accept-encoding", b"br, gzip"),
                    (b"x-trace", b"ok\t1"),
                ],
                true,
            ),
            (
                "matching IPv6 authority and host",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"[::1]:8443"),
                    (b":path", b"/v6"),
                    (b"host", b"[::1]:8443"),
                ],
                true,
            ),
            (
                "max allowed target length",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", long_path_ok.as_bytes()),
                ],
                true,
            ),
            (
                "overlong target bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", long_path_over.as_bytes()),
                ],
                false,
            ),
            (
                "mismatched host and authority bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"host", b"b.test"),
                ],
                false,
            ),
            (
                "invalid host port leading zero bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test:0443"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "pseudo after regular bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b"x-a", b"1"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "uppercase header name bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"X-Upper", b"1"),
                ],
                false,
            ),
            (
                "leading space in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b" lead"),
                ],
                false,
            ),
            (
                "trailing tab in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b"trail\t"),
                ],
                false,
            ),
            (
                "CR/LF control in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b"a\r\nb"),
                ],
                false,
            ),
            (
                "non-zero content-length bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"content-length", b"1"),
                ],
                false,
            ),
            (
                "te non-trailers bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"te", b"gzip"),
                ],
                false,
            ),
            (
                "connection header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"connection", b"keep-alive"),
                ],
                false,
            ),
            (
                "conditional if-none-match bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"if-none-match", b"\"abc\""),
                ],
                false,
            ),
            (
                "range header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"range", b"bytes=0-10"),
                ],
                false,
            ),
            (
                "duplicate accept-encoding bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"accept-encoding", b"br"),
                    (b"accept-encoding", b"gzip"),
                ],
                false,
            ),
            (
                "asterisk path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"*"),
                ],
                false,
            ),
            (
                "protocol pseudo bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b":protocol", b"websocket"),
                ],
                false,
            ),
            (
                "ftp scheme bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"ftp"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "canonical query string accepted and split",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/add?a=13&b=42"),
                ],
                true,
            ),
            (
                "empty trailing query accepted",
                &[
                    (b":method", b"HEAD"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/json?"),
                ],
                true,
            ),
            (
                "dot segment path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/a/../b?x=1"),
                ],
                false,
            ),
            (
                "percent encoded query bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/add?a=%20"),
                ],
                false,
            ),
            (
                "fragment in query bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/add?a=1#frag"),
                ],
                false,
            ),
        ];

        let mut scratch = Vec::new();
        for &(label, pairs, expect_some) in cases {
            let list = make_list(pairs);
            let fast = validate_fast_request(1, &list);
            assert_eq!(fast.is_some(), expect_some, "case mismatch: {label}");
            if let Some(req) = fast {
                let slow = to_http1(&list, true, true, &mut scratch).unwrap_or_else(|e| {
                    panic!("to_http1 rejected fast-accepted case {label}: {e:?}")
                });
                assert_eq!(slow.head.method(), req.method_bytes(), "{label}");
                assert_eq!(slow.head.target(), req.raw_target, "{label}");
                assert_eq!(slow.head.host(), Some(req.authority), "{label}");
                let parsed = crate::uri::parse_target_ref(slow.head.target()).expect("canonical");
                assert!(parsed.is_canonical(), "{label}");
                assert_eq!(parsed.path(), req.path, "{label}");
                assert_eq!(
                    parsed.query().unwrap_or("").as_bytes(),
                    req.query,
                    "{label}"
                );
                assert_eq!(parsed.query().is_some(), req.has_query(), "{label}");
                assert!(
                    matches!(slow.head.framing(), Framing::None | Framing::Length(0)),
                    "{label}"
                );
            }
        }

        // Exact header-count boundary: 127 regular headers + 1 synthesized host = 128 (ok);
        // 128 regular headers + 1 synthesized host = 129 (must bail to slow path).
        let mut at_limit = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a.test"),
            (b":path", b"/"),
        ]);
        for i in 0..127 {
            let name = format!("x-h{i}");
            at_limit.push(name.as_bytes(), b"1");
        }
        let fast_ok = validate_fast_request(3, &at_limit).expect("128 headers allowed");
        let slow_ok = to_http1(&at_limit, true, true, &mut scratch).expect("to_http1 agrees");
        assert_eq!(slow_ok.head.host(), Some(fast_ok.authority));

        at_limit.push(b"x-overflow", b"1");
        assert!(
            validate_fast_request(5, &at_limit).is_none(),
            "129 headers must bail"
        );
    }

    #[test]
    fn pipelined_2500_head_and_empty_get_burst_enforces_output_high_water_and_completes() {
        use std::time::Instant;

        use crate::{
            h2::{Config, Event, PREFACE, frame::FrameHeader},
            hpack::{Decoder, Encoder, encode_stateless_field, encode_stateless_status},
        };

        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut client_dec = Decoder::new(4096);
        let now = Instant::now();

        // Build a > 1 KiB stateless response head (mimicking large CSP / site headers).
        let big_csp = "default-src 'self'; ".repeat(64);
        let mut preencoded = Vec::new();
        encode_stateless_status(200, &mut preencoded);
        encode_stateless_field(b"content-type", b"text/plain", false, &mut preencoded);
        encode_stateless_field(b"content-length", b"0", false, &mut preencoded);
        encode_stateless_field(
            b"content-security-policy",
            big_csp.trim().as_bytes(),
            false,
            &mut preencoded,
        );
        assert!(preencoded.len() > 1024);

        let mut input = PREFACE.to_vec();
        frame::settings(&mut input, &[]);
        const TOTAL: u32 = 2500;
        for i in 0..TOTAL {
            let sid = 1 + i * 2;
            let method: &[u8] = if i % 2 == 0 { b"HEAD" } else { b"GET" };
            let mut block = Vec::new();
            client_enc.encode(
                [
                    (&b":method"[..], method),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", b"/empty"),
                ]
                .into_iter(),
                &mut block,
            );
            frame::headers(&mut input, sid, &block, true, 16_384);
        }

        let mut offset = 0usize;
        let mut peak_output = 0usize;
        let mut completed_streams = 0u32;
        let mut fallback_events = 0u32;
        let mut batches = 0u32;
        let mut wire_buf = Vec::new();

        while offset < input.len() {
            batches += 1;
            assert!(batches < 200, "backpressure loop must make steady progress");
            let used = conn.recv_with_fast_path(&input[offset..], now, |_req, resp| {
                resp.send_preencoded(&[&preencoded], None);
            });
            assert!(used > 0, "must consume frames when output was drained");
            offset += used;
            peak_output = peak_output.max(conn.output_slice().len());
            assert!(
                conn.output_slice().len() <= OUTPUT_HIGH_WATER,
                "inline HEAD/empty GET burst blew past OUTPUT_HIGH_WATER: {} > {}",
                conn.output_slice().len(),
                OUTPUT_HIGH_WATER
            );

            // Handle any single boundary request that declined cleanly to slow path.
            while let Some(ev) = conn.poll_event() {
                if let Event::Request { stream, .. } = ev {
                    fallback_events += 1;
                    assert!(conn.send_preencoded_response(stream, &[&preencoded], true));
                    conn.app_done(stream);
                }
            }
            conn.flush();
            // Simulate socket draining the output buffer.
            wire_buf.extend_from_slice(conn.output_slice());
            conn.advance_output(conn.output_slice().len());
            assert!(conn.wants_read());
        }

        assert!(
            batches > 5,
            "2,500 >1 KiB responses must pause across multiple backpressure batches, got {batches}"
        );
        assert!(
            fallback_events <= batches,
            "at most one boundary request per batch may fall back to slow path: {fallback_events} vs {batches}"
        );
        assert_eq!(conn.active_streams(), 0);
        assert!(conn.failure().is_none());

        // Decode every response frame on the wire and confirm all 2,500 streams answered 200.
        let mut rest = wire_buf.as_slice();
        while rest.len() >= frame::HEADER_LEN {
            let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + hdr.length as usize;
            let payload = &rest[frame::HEADER_LEN..end];
            rest = &rest[end..];
            if hdr.kind == frame::HEADERS {
                let mut list = FieldList::default();
                client_dec.decode(payload, 64 * 1024, &mut list).unwrap();
                assert_eq!(list.iter().next(), Some((&b":status"[..], &b"200"[..])));
                assert!(hdr.has(frame::END_STREAM));
                completed_streams += 1;
            }
            assert_ne!(hdr.kind, frame::RST_STREAM, "no stream may be refused");
            assert_ne!(hdr.kind, frame::GOAWAY, "no GOAWAY allowed");
        }
        assert!(rest.is_empty());
        assert_eq!(completed_streams, TOTAL);
    }

    #[test]
    fn pipelined_inline_json_burst_enforces_output_high_water_and_completes() {
        use std::time::Instant;

        use crate::{
            h2::{Config, Event, PREFACE, frame::FrameHeader},
            hpack::{Decoder, Encoder, encode_stateless_response_block},
        };

        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut client_dec = Decoder::new(4096);
        let now = Instant::now();

        let body = vec![b'j'; 512];
        let mut hdr = Vec::with_capacity(128);
        encode_stateless_response_block(
            200,
            Some(b"application/json"),
            Some(body.len()),
            std::iter::empty(),
            &mut hdr,
        );

        let mut input = PREFACE.to_vec();
        // Grant large stream and connection windows so OUTPUT_HIGH_WATER is the bound.
        frame::settings(
            &mut input,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
        );
        frame::window_update(&mut input, 0, 2 * 1024 * 1024);

        const TOTAL: u32 = 1200;
        for i in 0..TOTAL {
            let sid = 1 + i * 2;
            let path = format!("/add?a={i}&b=1");
            let mut block = Vec::new();
            client_enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"api.test"),
                    (b":path", path.as_bytes()),
                ]
                .into_iter(),
                &mut block,
            );
            frame::headers(&mut input, sid, &block, true, 16_384);
        }

        let mut offset = 0usize;
        let mut batches = 0u32;
        let mut inline_hits = 0u32;
        let mut fallback_hits = 0u32;
        let mut wire_buf = Vec::new();

        while offset < input.len() {
            batches += 1;
            assert!(batches < 200, "inline burst must make steady progress");
            let used = conn.recv_with_fast_path(&input[offset..], now, |req, resp| {
                assert_eq!(req.path, b"/add");
                assert!(req.has_query());
                if resp.send_preencoded_inline(&[&hdr], &body) {
                    inline_hits += 1;
                }
            });
            assert!(used > 0);
            offset += used;
            assert!(
                conn.output_slice().len() <= OUTPUT_HIGH_WATER,
                "inline JSON burst exceeded OUTPUT_HIGH_WATER: {} > {}",
                conn.output_slice().len(),
                OUTPUT_HIGH_WATER
            );

            while let Some(ev) = conn.poll_event() {
                if let Event::Request { stream, .. } = ev {
                    fallback_hits += 1;
                    assert!(conn.send_preencoded_response(stream, &[&hdr], false));
                    assert!(conn.queue_data(stream, body.clone()));
                    assert!(conn.queue_end(stream, std::iter::empty()));
                    conn.app_done(stream);
                }
            }
            loop {
                conn.flush();
                assert!(
                    conn.pending_output_len() <= OUTPUT_HIGH_WATER,
                    "fallback flush exceeded OUTPUT_HIGH_WATER: {} > {}",
                    conn.pending_output_len(),
                    OUTPUT_HIGH_WATER
                );
                let chunk = conn.output_slice();
                if chunk.is_empty() {
                    break;
                }
                wire_buf.extend_from_slice(chunk);
                let n = chunk.len();
                conn.advance_output(n);
            }
            assert!(conn.wants_read());
        }

        assert!(
            batches > 2,
            "expected multiple backpressure batches, got {batches}"
        );
        assert_eq!(inline_hits + fallback_hits, TOTAL);
        assert!(
            fallback_hits <= batches,
            "at most one boundary fallback per batch"
        );
        assert_eq!(conn.active_streams(), 0);
        assert!(conn.failure().is_none());

        let mut rest = wire_buf.as_slice();
        let mut headers_seen = 0u32;
        let mut data_bytes = 0usize;
        while rest.len() >= frame::HEADER_LEN {
            let hdr_frame = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + hdr_frame.length as usize;
            let payload = &rest[frame::HEADER_LEN..end];
            rest = &rest[end..];
            match hdr_frame.kind {
                frame::HEADERS => {
                    let mut list = FieldList::default();
                    client_dec.decode(payload, 64 * 1024, &mut list).unwrap();
                    assert_eq!(list.iter().next(), Some((&b":status"[..], &b"200"[..])));
                    headers_seen += 1;
                }
                frame::DATA => data_bytes += payload.len(),
                _ => {}
            }
        }
        assert!(rest.is_empty());
        assert_eq!(headers_seen, TOTAL);
        assert_eq!(data_bytes, TOTAL as usize * body.len());
    }

    #[test]
    fn empty_body_head_and_zero_byte_get_respect_ready_fairness_and_do_not_starve_queued_streams() {
        use std::time::Instant;

        use crate::{
            h2::{Config, Event, PREFACE},
            hpack::{Encoder, encode_stateless_status},
        };

        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let now = Instant::now();

        let mut preface = PREFACE.to_vec();
        frame::settings(
            &mut preface,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 256 * 1024)],
        );
        frame::window_update(&mut preface, 0, 1024 * 1024);
        assert_eq!(conn.recv(&preface, now), preface.len());
        conn.advance_output(conn.pending_output_len());

        let mut hdr = Vec::new();
        encode_stateless_status(200, &mut hdr);

        let make_req = |enc: &mut Encoder, sid: u32, method: &[u8], path: &[u8]| -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], method),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", path),
                ]
                .into_iter(),
                &mut block,
            );
            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, &block, true, 16_384);
            wire
        };

        // Queue a 300 KiB response on stream 1 (> OUTPUT_HIGH_WATER so it queues
        // rather than writing inline) so `ready` stays non empty even after a
        // 128 KiB work-conserving solo-stream flush.
        let large: Arc<[u8]> = Arc::from(vec![b'L'; 300_000]);
        let w1 = make_req(&mut client_enc, 1, b"GET", b"/big");
        assert_eq!(
            conn.recv_with_fast_path(&w1, now, |_req, resp| {
                assert!(resp.send_preencoded(&[&hdr], Some(Arc::clone(&large))));
            }),
            w1.len()
        );
        assert_eq!(conn.active_streams(), 1);
        assert!(conn.has_pending_output());

        // Exercise all four inline responder methods with empty bodies (HEAD and
        // 0 byte GET). Exactly 16 (BYPASS_MAX_HEAD_AGE) bypass before fairness
        // stops them so output stays far below OUTPUT_HIGH_WATER and queued
        // stream 1 can flush immediately.
        let mut bypassed = 0usize;
        let mut declined = 0usize;
        for i in 0..24u32 {
            let sid = 3 + i * 2;
            let method: &[u8] = if i % 2 == 0 { b"HEAD" } else { b"GET" };
            let wire = make_req(&mut client_enc, sid, method, b"/empty");
            assert_eq!(
                conn.recv_with_fast_path(&wire, now, |_req, resp| {
                    let ok = match i % 4 {
                        0 => resp.send_preencoded(&[&hdr], None),
                        1 => resp.send_preencoded_inline(&[&hdr], &[]),
                        2 => resp.send_dynamic_headers(200, &[], None),
                        _ => resp.send_dynamic_shared(200, &[], None),
                    };
                    if ok {
                        bypassed += 1;
                    } else {
                        declined += 1;
                    }
                }),
                wire.len()
            );
            while let Some(ev) = conn.poll_event() {
                if let Event::Request { stream, .. } = ev {
                    assert!(conn.send_preencoded_response(stream, &[&hdr], true));
                    conn.app_done(stream);
                }
            }
        }
        assert_eq!(bypassed, 16);
        assert_eq!(declined, 8);
        assert!(conn.pending_output_len() < OUTPUT_HIGH_WATER);

        // `flush_batched` services a 128 KiB work-conserving solo flush from
        // queued stream 1 (leaving 72 KiB still runnable in `ready`) and resets
        // bypass head age so inline HEAD responses resume afterwards.
        conn.flush_batched();
        assert_eq!(conn.take_direct_drained(), 128 * 1024);
        assert!(conn.has_runnable_output());

        let resume_wire = make_req(&mut client_enc, 51, b"HEAD", b"/after-flush");
        let mut resumed = false;
        assert_eq!(
            conn.recv_with_fast_path(&resume_wire, now, |_req, resp| {
                assert!(resp.can_try_inline());
                resumed = resp.send_preencoded(&[&hdr], None);
            }),
            resume_wire.len()
        );
        assert!(resumed);
    }

    #[test]
    fn indexed_field_plan_rejects_cross_connection_encoder_with_same_epoch() {
        use std::time::Instant;

        use crate::{
            h2::{Config, PREFACE},
            hpack::Encoder,
        };

        let now = Instant::now();
        let make_conn = || {
            let mut conn = Connection::new(Config::default());
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            assert_eq!(conn.recv(&init, now), init.len());
            conn.advance_output(conn.pending_output_len());
            conn
        };
        let make_req = |enc: &mut Encoder, sid: u32| -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", b"/item"),
                ]
                .into_iter(),
                &mut block,
            );
            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, &block, true, 16_384);
            wire
        };

        let mut conn_a = make_conn();
        let mut enc_a = Encoder::new();
        let mut captured: Option<IndexedFieldPlan> = None;
        for i in 0..4u32 {
            let w = make_req(&mut enc_a, 1 + i * 2);
            conn_a.recv_with_fast_path(&w, now, |_req, resp| {
                let mut plan = None;
                assert!(resp.send_dynamic_headers_with_date_plan(
                    200,
                    [(&b"content-type"[..], &b"text/plain"[..])].into_iter(),
                    None,
                    Some(b"ok"),
                    &mut plan,
                ));
                if plan.is_some() {
                    captured = plan;
                }
            });
            conn_a.advance_output(conn_a.pending_output_len());
        }
        let plan_a = captured.expect("warm response must yield an IndexedFieldPlan");
        assert_ne!(plan_a.encoder_id(), 0);

        // Bring conn_b to the exact same table_epoch with a different dynamic entry.
        let mut conn_b = make_conn();
        let mut enc_b = Encoder::new();
        let mut sid_b = 1u32;
        while conn_b.encoder.table_epoch() < plan_a.table_epoch() {
            let w = make_req(&mut enc_b, sid_b);
            sid_b += 2;
            let val = format!("other-{sid_b}");
            conn_b.recv_with_fast_path(&w, now, |_req, resp| {
                assert!(resp.send_dynamic_headers(
                    200,
                    &[(b"x-other", val.as_bytes())],
                    Some(b"ok"),
                ));
            });
            conn_b.advance_output(conn_b.pending_output_len());
        }
        assert_eq!(conn_b.encoder.table_epoch(), plan_a.table_epoch());

        // Plan from conn_a must be rejected on conn_b by every plan API.
        let probe = make_req(&mut enc_b, sid_b);
        let mut valid_on_b = true;
        let mut inline_on_b = true;
        let mut shared_on_b = true;
        conn_b.recv_with_fast_path(&probe, now, |_req, resp| {
            valid_on_b = resp.is_plan_valid(&plan_a);
            inline_on_b = resp.send_indexed_plan_inline(&plan_a, Some(b"ok"));
            shared_on_b = resp.send_indexed_plan_shared(&plan_a, Some(Arc::from(&b"ok"[..])));
        });
        assert!(!valid_on_b);
        assert!(!inline_on_b);
        assert!(!shared_on_b);
    }

    #[test]
    fn send_dynamic_shared_with_date_hint_bound_writes_queues_and_rejects_cleanly() {
        use std::time::Instant;

        use crate::{
            h2::{Config, PREFACE, frame::FrameHeader},
            hpack::{Decoder, Encoder, estimate_response_block_upper_bound},
        };

        let now = Instant::now();
        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut client_dec = Decoder::new(4096);
        let mut init = PREFACE.to_vec();
        frame::settings(
            &mut init,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 256 * 1024)],
        );
        frame::window_update(&mut init, 0, 1024 * 1024);
        assert_eq!(conn.recv(&init, now), init.len());
        conn.advance_output(conn.pending_output_len());

        let epoch = 1_766_467_500i64;
        let fields: [(&[u8], &[u8]); 4] = [
            (b"content-type", b"application/javascript"),
            (b"etag", b"\"bound-v1\""),
            (b"content-length", b"4096"),
            (b"alt-svc", b"h3=\":443\"; ma=86400"),
        ];
        let upper_bound = estimate_response_block_upper_bound(200, fields.iter().copied(), true);

        let make_req = |enc: &mut Encoder, sid: u32| -> Vec<u8> {
            let mut block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"static.test"),
                    (b":path", b"/bundle.js"),
                ]
                .into_iter(),
                &mut block,
            );
            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, &block, true, 16_384);
            wire
        };

        // 1. Warm inline shared writes succeed and capture an IndexedFieldPlan.
        let body: Arc<[u8]> = Arc::from(vec![b'J'; 4096]);
        let mut captured_plan = None;
        for i in 0..4u32 {
            let w = make_req(&mut client_enc, 1 + i * 2);
            let mut ok = false;
            assert_eq!(
                conn.recv_with_fast_path(&w, now, |_req, resp| {
                    let mut plan = None;
                    ok = resp.send_dynamic_shared_with_date_hint_bound(
                        200,
                        fields.iter().copied(),
                        Some(epoch),
                        AdmissionHint::StableRepresentation,
                        upper_bound,
                        Some(Arc::clone(&body)),
                        &mut plan,
                    );
                    if plan.is_some() {
                        captured_plan = plan;
                    }
                }),
                w.len()
            );
            assert!(ok);
            // Decode every emitted HEADERS frame in wire order to prove HPACK lockstep.
            let mut wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            let mut rest = wire.as_slice();
            let mut saw_hdr = false;
            let mut data_len = 0usize;
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                let payload = &rest[frame::HEADER_LEN..end];
                rest = &rest[end..];
                match hdr.kind {
                    frame::HEADERS => {
                        let mut list = FieldList::default();
                        client_dec.decode(payload, 64 * 1024, &mut list).unwrap();
                        assert_eq!(list.iter().next(), Some((&b":status"[..], &b"200"[..])));
                        saw_hdr = true;
                    }
                    frame::DATA => data_len += payload.len(),
                    _ => {}
                }
            }
            assert!(rest.is_empty());
            assert!(saw_hdr);
            assert_eq!(data_len, body.len());
        }
        assert!(
            captured_plan.is_some(),
            "warm stable response must produce IndexedFieldPlan"
        );
        assert_eq!(conn.active_streams(), 0);

        // 2. Tight buffer rejection: when pending + headers_wire > OUTPUT_HIGH_WATER,
        // `send_dynamic_shared_with_date_hint_bound` MUST return false with ZERO
        // output or encoder mutation (preserving pending SETTINGS_HEADER_TABLE_SIZE updates!).
        conn.encoder.set_peer_max(1024);
        assert!(conn.encoder.has_pending_table_update());
        let epoch_before = conn.encoder.table_epoch();
        let headers_wire = conn.headers_wire_from_block_bound(upper_bound);
        let fill_to = OUTPUT_HIGH_WATER - headers_wire + 1;
        conn.out.inline_write(|buf| buf.resize(fill_to, 0));
        assert_eq!(conn.pending_output_len(), fill_to);

        let w_tight = make_req(&mut client_enc, 9);
        let mut accepted = true;
        assert_eq!(
            conn.recv_with_fast_path(&w_tight, now, |_req, resp| {
                let mut plan = None;
                accepted = resp.send_dynamic_shared_with_date_hint_bound(
                    200,
                    fields.iter().copied(),
                    Some(epoch),
                    AdmissionHint::StableRepresentation,
                    upper_bound,
                    Some(Arc::clone(&body)),
                    &mut plan,
                );
            }),
            w_tight.len()
        );
        assert!(
            !accepted,
            "tight output buffer must decline before exceeding OUTPUT_HIGH_WATER"
        );
        assert_eq!(
            conn.pending_output_len(),
            fill_to,
            "declined bound call must write zero bytes"
        );
        assert!(conn.pending_output_len() <= OUTPUT_HIGH_WATER);
        assert!(
            conn.encoder.has_pending_table_update(),
            "declined bound call must not flush or mutate pending table size update"
        );
        assert_eq!(conn.encoder.table_epoch(), epoch_before);
        assert!(
            !conn.wants_read(),
            "declined tight buffer must pause intake"
        );
        // Declined request fell cleanly through to Event::Request on stream 9.
        assert!(matches!(
            conn.poll_event(),
            Some(crate::h2::Event::Request { stream: 9, .. })
        ));
    }

    #[test]
    fn cached_authority_hits_mismatches_overlong_and_rejects_malformed_requests() {
        use std::time::Instant;

        use crate::{
            h2::{Config, ErrorCode, PREFACE, frame::FrameHeader},
            hpack::Encoder,
        };

        let make_list = |pairs: &[(&[u8], &[u8])]| -> FieldList {
            let mut list = FieldList::default();
            for &(n, v) in pairs {
                list.push(n, v);
            }
            list
        };

        // 1. Direct unit tests on CachedAuthority + validate_fast_request_cached.
        let mut cache = CachedAuthority::default();
        assert!(cache.cached_bytes().is_empty());

        // Invalid authorities must NEVER be cached even when cache is empty.
        for bad in [
            &b""[..],
            b" app.test",
            b"app.test ",
            b"app.test\t",
            b"bad host",
            b"app.test:0",
            b"app.test:0443",
            b"app.test:70000",
            b"a..b.test",
            b".leading.test",
            b"[::zz]",
            b"app.test\r\n",
        ] {
            let list = make_list(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", bad),
                (b":path", b"/"),
            ]);
            assert!(
                validate_fast_request_cached(1, &list, Some(&mut cache)).is_none(),
                "invalid authority {bad:?} must fail"
            );
            assert!(
                cache.cached_bytes().is_empty(),
                "invalid authority {bad:?} must never populate cache"
            );
        }

        // First valid authority populates the cache; repeated request hits cache.
        let req1 = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"bench.local:8443"),
            (b":path", b"/baseline2"),
        ]);
        let parsed1 = validate_fast_request_cached(1, &req1, Some(&mut cache)).expect("valid");
        assert_eq!(parsed1.authority, b"bench.local:8443");
        assert_eq!(cache.cached_bytes(), b"bench.local:8443");

        let parsed2 = validate_fast_request_cached(3, &req1, Some(&mut cache)).expect("cache hit");
        assert_eq!(parsed2.authority, b"bench.local:8443");
        assert_eq!(cache.cached_bytes(), b"bench.local:8443");

        // Mismatch with a different valid authority validates and updates the cache.
        let req3 = make_list(&[
            (b":method", b"HEAD"),
            (b":scheme", b"http"),
            (b":authority", b"other.example"),
            (b":path", b"/health"),
        ]);
        let parsed3 = validate_fast_request_cached(5, &req3, Some(&mut cache)).expect("valid");
        assert_eq!(parsed3.authority, b"other.example");
        assert_eq!(cache.cached_bytes(), b"other.example");

        // Valid >128-byte authority succeeds via valid_host without corrupting cache.
        let long_auth = format!(
            "{}.{}.{}.test",
            "a".repeat(50),
            "b".repeat(50),
            "c".repeat(50)
        );
        assert!(long_auth.len() > 128 && long_auth.len() <= 253);
        let req_long = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", long_auth.as_bytes()),
            (b":path", b"/long-host"),
        ]);
        let parsed_long =
            validate_fast_request_cached(7, &req_long, Some(&mut cache)).expect("overlong valid");
        assert_eq!(parsed_long.authority, long_auth.as_bytes());
        assert_eq!(
            cache.cached_bytes(),
            b"other.example",
            ">128 B authority must leave existing cache slot intact"
        );

        // Invalid authority after warming cache must still fail and leave cache intact.
        let req_bad_after = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b""),
            (b":path", b"/"),
        ]);
        assert!(validate_fast_request_cached(9, &req_bad_after, Some(&mut cache)).is_none());
        assert_eq!(cache.cached_bytes(), b"other.example");

        // 2. End-to-end Connection test: warm cache, then verify every RFC 9113
        // malformed header case still produces exact RST_STREAM(PROTOCOL_ERROR).
        let now = Instant::now();
        let mut conn = Connection::new(Config::default());
        let mut enc = Encoder::new();
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        assert_eq!(conn.recv(&init, now), init.len());
        conn.advance_output(conn.pending_output_len());

        let send_headers = |conn: &mut Connection,
                            enc: &mut Encoder,
                            sid: u32,
                            pairs: &[(&[u8], &[u8])]|
         -> (bool, Vec<(u8, u32, Vec<u8>)>) {
            let mut block = Vec::new();
            enc.encode(pairs.iter().copied(), &mut block);
            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, &block, true, 16_384);
            let mut fast_hit = false;
            assert_eq!(
                conn.recv_with_fast_path(&wire, now, |_req, resp| {
                    fast_hit = resp.send_dynamic_headers(200, &[], Some(b"ok"));
                }),
                wire.len()
            );
            let mut out_wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                out_wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            let mut frames = Vec::new();
            let mut rest = out_wire.as_slice();
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                frames.push((hdr.kind, hdr.stream, rest[frame::HEADER_LEN..end].to_vec()));
                rest = &rest[end..];
            }
            assert!(rest.is_empty());
            (fast_hit, frames)
        };

        // Warm Connection's per-connection cached authority with two valid requests.
        for sid in [1u32, 3] {
            let (hit, frames) = send_headers(
                &mut conn,
                &mut enc,
                sid,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/ok"),
                ],
            );
            assert!(hit, "valid fast-path request {sid} must succeed");
            assert!(
                frames
                    .iter()
                    .any(|(k, s, _)| *k == frame::HEADERS && *s == sid)
            );
            assert_eq!(conn.cached_authority.cached_bytes(), b"cached.test:443");
        }

        // Now send malformed requests (using raw HPACK literals where needed for
        // uppercase names so Encoder::encode does not lowercase them!) and verify
        // every single one bails from fast path and emits RST_STREAM(Protocol).
        let send_raw_hpack = |conn: &mut Connection, sid: u32, pairs: &[(&[u8], &[u8])]| {
            let mut block = Vec::new();
            for &(name, value) in pairs {
                block.push(0x00); // Literal without indexing, new name (raw case!)
                crate::hpack::encode_int(&mut block, 0, 7, name.len() as u64);
                block.extend_from_slice(name);
                crate::hpack::encode_int(&mut block, 0, 7, value.len() as u64);
                block.extend_from_slice(value);
            }
            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, &block, true, 16_384);
            let mut fast_hit = false;
            assert_eq!(
                conn.recv_with_fast_path(&wire, now, |_req, resp| {
                    fast_hit = resp.send_dynamic_headers(200, &[], Some(b"ok"));
                }),
                wire.len()
            );
            assert!(!fast_hit, "malformed stream {sid} must NEVER hit fast path");
            let mut out_wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                out_wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            assert!(out_wire.len() >= frame::HEADER_LEN + 4);
            let hdr = FrameHeader::parse(out_wire[..frame::HEADER_LEN].try_into().unwrap());
            assert_eq!(hdr.kind, frame::RST_STREAM, "stream {sid} must RST_STREAM");
            assert_eq!(hdr.stream, sid);
            let code = ErrorCode::from_u32(u32::from_be_bytes(
                out_wire[frame::HEADER_LEN..frame::HEADER_LEN + 4]
                    .try_into()
                    .unwrap(),
            ));
            assert_eq!(code, ErrorCode::Protocol, "stream {sid} must be Protocol");
        };

        type FieldPair<'a> = (&'a [u8], &'a [u8]);
        type MalformedCase<'a> = (&'a str, &'a [FieldPair<'a>]);
        let malformed_cases: &[MalformedCase<'_>] = &[
            (
                "uppercase regular header",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"X-Bad", b"1"),
                ],
            ),
            (
                "pseudo after regular",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b"x-ok", b"1"),
                    (b":path", b"/"),
                ],
            ),
            (
                "duplicate :authority",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                ],
            ),
            (
                "unknown pseudo-header",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b":bogus", b"1"),
                ],
            ),
            (
                "forbidden connection header",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"connection", b"close"),
                ],
            ),
            (
                "invalid te header",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"te", b"gzip"),
                ],
            ),
            (
                "empty :authority",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b""),
                    (b":path", b"/"),
                ],
            ),
            (
                "leading space in value",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"accept-encoding", b" gzip"),
                ],
            ),
            (
                "CR/LF in cookie value",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"cookie", b"a=1\r\nb=2"),
                ],
            ),
            (
                "mismatched host and :authority",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"host", b"evil.test"),
                ],
            ),
            (
                "empty :path",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b""),
                ],
            ),
            (
                "invalid :scheme",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"1bad"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                ],
            ),
            (
                "non-zero content-length with END_STREAM",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"cached.test:443"),
                    (b":path", b"/"),
                    (b"content-length", b"5"),
                ],
            ),
        ];

        for (idx, &(_label, pairs)) in malformed_cases.iter().enumerate() {
            let sid = 5 + (idx as u32) * 2;
            send_raw_hpack(&mut conn, sid, pairs);
            assert_eq!(conn.cached_authority.cached_bytes(), b"cached.test:443");
        }
        assert!(conn.failure().is_none());
    }

    #[test]
    fn insert_queued_shared_stream_keeps_single_chunk_inline_with_zero_rest_allocation() {
        use std::time::Instant;

        use crate::{
            h2::{Config, PREFACE, frame::FrameHeader},
            hpack::Encoder,
        };

        let now = Instant::now();
        let mut conn = Connection::new(Config::default());
        let mut enc = Encoder::new();
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        assert_eq!(conn.recv(&init, now), init.len());
        conn.advance_output(conn.pending_output_len());

        let mut req_block = Vec::new();
        enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"static.test"),
                (b":path", b"/large.js.br"),
            ]
            .into_iter(),
            &mut req_block,
        );
        let mut req_wire = Vec::new();
        frame::headers(&mut req_wire, 1, &req_block, true, 16_384);

        // Body exceeds default 65,535-byte window so `send_dynamic_shared` enters
        // `insert_queued_shared_stream`.
        let body: Arc<[u8]> = Arc::from(
            (0..80_000usize)
                .map(|i| ((i.wrapping_mul(19) + 3) % 251) as u8)
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            conn.recv_with_fast_path(&req_wire, now, |_req, resp| {
                assert!(resp.send_dynamic_shared(200, &[], Some(Arc::clone(&body))));
            }),
            req_wire.len()
        );
        let stream = conn.streams.get(&1).expect("stream queued for flush");
        assert_eq!(stream.pending.len(), 1);
        assert_eq!(
            stream.pending.rest_capacity(),
            0,
            "single queued shared stream must incur zero VecDeque heap allocation"
        );

        // Drain initial 65,535-byte window, verify partial front offset advanced inline.
        conn.advance_output(conn.pending_output_len());
        conn.flush_batched();
        let stream_after_part = conn.streams.get(&1).expect("stream waiting on window");
        assert_eq!(stream_after_part.pending.len(), 1);
        assert_eq!(stream_after_part.pending.rest_capacity(), 0);
        assert_eq!(stream_after_part.pending.front().unwrap().start, 65_535);

        let mut received = Vec::new();
        let drain_data = |conn: &mut Connection, out: &mut Vec<u8>| {
            let mut wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            let mut rest = wire.as_slice();
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                if hdr.kind == frame::DATA {
                    out.extend_from_slice(&rest[frame::HEADER_LEN..end]);
                }
                rest = &rest[end..];
            }
            assert!(rest.is_empty());
        };
        drain_data(&mut conn, &mut received);
        assert_eq!(received.len(), 65_535);

        // Grant remaining window and finish cleanly.
        let mut wu = Vec::new();
        frame::window_update(&mut wu, 0, 32_768);
        frame::window_update(&mut wu, 1, 32_768);
        assert_eq!(conn.recv(&wu, now), wu.len());
        conn.flush_batched();
        drain_data(&mut conn, &mut received);
        assert_eq!(received.as_slice(), body.as_ref());
        assert_eq!(conn.active_streams(), 0);
    }
}
