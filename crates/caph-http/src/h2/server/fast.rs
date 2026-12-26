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
use crate::{
    h2::frame,
    hpack::{
        Decoder, FieldEntry, FieldList, HpackError, STATIC, decode_int, decode_str,
        table::{
            ENTRY_OVERHEAD, EntryMeta, FLAG_CANONICAL_PATH, FLAG_CL_ZERO, FLAG_METHOD_GET,
            FLAG_METHOD_HEAD, FLAG_SCHEME_OK, FLAG_TE_TRAILERS, FLAG_VALID_HOST, FLAG_VALID_VALUE,
            FieldKind, MAX_FAST_TARGET_BYTES, STATIC_META, classify_name, classify_value_for_kind,
            find_static, valid_field_name, valid_field_value,
        },
    },
};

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
    ///
    /// On the single-frame HPACK fast path, pseudo-headers and `host` are
    /// extracted directly into the typed fields above (avoiding redundant
    /// copies into `FieldList::data`), while all regular non-`host` headers
    /// remain present in exact wire order.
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
const MAX_FAST_HEADERS: usize = 128;
const MAX_FAST_HEAD_BYTES: usize = 64 * 1024;

#[cfg(test)]
use crate::hpack::table::LOWER_TCHAR;

#[inline]
fn valid_name(name: &[u8]) -> bool {
    valid_field_name(name)
}

#[inline]
fn valid_value(value: &[u8]) -> bool {
    valid_field_value(value)
}

#[inline]
fn validate_host_with_cache(value: &[u8], auth_cache: &mut Option<&mut CachedAuthority>) -> bool {
    match auth_cache.as_deref_mut() {
        Some(cache) => cache.validate(value),
        None => crate::h1::head::valid_host(value),
    }
}

/// Compact reference to a decoded field value living either in [`STATIC`]
/// (zero copy) or inside `FieldList::data`.
#[derive(Clone, Copy, Debug)]
enum ValRef {
    /// 1-based index into [`STATIC`] (`STATIC[idx - 1].1`).
    Static(u8),
    /// Byte slice `start..end` inside `FieldList::data`.
    Data(u32, u32),
}

impl ValRef {
    #[inline]
    fn slice(self, data: &[u8]) -> &[u8] {
        match self {
            ValRef::Static(idx) => STATIC[usize::from(idx) - 1].1.as_bytes(),
            ValRef::Data(start, end) => &data[start as usize..end as usize],
        }
    }

    #[inline]
    fn len(self) -> usize {
        match self {
            ValRef::Static(idx) => STATIC[usize::from(idx) - 1].1.len(),
            ValRef::Data(start, end) => (end - start) as usize,
        }
    }

    #[inline]
    fn to_field_entry(self, static_name_idx: u8) -> FieldEntry {
        match self {
            ValRef::Static(exact_idx) => FieldEntry::StaticExact(exact_idx),
            ValRef::Data(val_start, val_end) => FieldEntry::StaticName {
                name_idx: static_name_idx,
                val_start,
                val_end,
            },
        }
    }
}

/// Validated metadata produced by [`decode_fast_request`] with zero borrows of
/// `Connection` or `Decoder`, so [`FastH2Request`] borrows only the local
/// `FieldList` while [`FastH2Responder`] holds `&mut Connection`.
#[derive(Clone, Copy, Debug)]
pub(super) struct ParsedFastRequest {
    method: FastH2Method,
    scheme_https: bool,
    target: ValRef,
    path_len: u16,
    authority: ValRef,
    raw_authority: Option<ValRef>,
    raw_host: Option<ValRef>,
    accept_encoding: Option<ValRef>,
    has_multi_cookie: bool,
}

impl ParsedFastRequest {
    #[inline]
    pub(super) fn as_request<'a>(
        &self,
        stream_id: u32,
        fields: &'a FieldList,
    ) -> FastH2Request<'a> {
        let data = fields.data();
        let raw_target = self.target.slice(data);
        let path_len = usize::from(self.path_len);
        let path = &raw_target[..path_len];
        let query = if path_len < raw_target.len() {
            &raw_target[path_len + 1..]
        } else {
            b""
        };
        let authority = self.authority.slice(data);
        let scheme: &'static [u8] = if self.scheme_https { b"https" } else { b"http" };
        let accept_encoding = self.accept_encoding.map(|v| v.slice(data));
        FastH2Request {
            stream_id,
            method: self.method,
            raw_target,
            path,
            query,
            authority,
            scheme,
            accept_encoding,
            fields,
            has_multi_cookie: self.has_multi_cookie,
        }
    }

    /// Materializes pseudo-headers and optional `host` into `fields` when the
    /// fast-path hook declines so `fields::to_http1` sees the full field list.
    #[cold]
    pub(super) fn materialize_into(&self, fields: &mut FieldList) {
        materialize_partial(
            fields,
            Some(self.method),
            Some(self.scheme_https),
            self.raw_authority,
            Some(self.target),
            self.raw_host,
        );
    }
}

pub(super) enum FastDecodeOutcome {
    Fast(ParsedFastRequest),
    Slow,
}

/// Prepends previously parsed pseudo-headers ahead of any regular fields in
/// `fields` and appends any seen `host` field (used only on cold bail/decline).
#[cold]
fn materialize_partial(
    fields: &mut FieldList,
    method: Option<FastH2Method>,
    scheme_https: Option<bool>,
    authority: Option<ValRef>,
    target: Option<ValRef>,
    host: Option<ValRef>,
) {
    let mut prefix = [FieldEntry::StaticExact(1); 4];
    let mut count = 0usize;
    if let Some(m) = method {
        prefix[count] = match m {
            FastH2Method::Get => FieldEntry::StaticExact(2),
            FastH2Method::Head => {
                let (val_start, val_end) = fields.push_data_bytes(b"HEAD");
                FieldEntry::StaticName {
                    name_idx: 2,
                    val_start,
                    val_end,
                }
            }
        };
        count += 1;
    }
    if let Some(is_https) = scheme_https {
        prefix[count] = FieldEntry::StaticExact(if is_https { 7 } else { 6 });
        count += 1;
    }
    if let Some(auth) = authority {
        prefix[count] = auth.to_field_entry(1);
        count += 1;
    }
    if let Some(tgt) = target {
        prefix[count] = tgt.to_field_entry(4);
        count += 1;
    }
    fields.prepend_entries(&prefix[..count]);
    if let Some(h) = host {
        fields.push_entry(h.to_field_entry(38));
    }
}

/// Fused single-pass zero-copy HPACK decoder and RFC 9113 sections 8.2/8.3
/// fast-request validator for single-frame `HEADERS(END_HEADERS | END_STREAM)`.
///
/// Always parses the request's HPACK wire bytes from scratch, keeps the
/// connection's dynamic table in exact RFC 7541 lockstep (including on
/// oversized or malformed blocks), uses immutable pre-validated `DynamicEntry`
/// metadata to avoid re-scanning indexed dynamic headers, and avoids copying
/// static entries or pseudo-header names into `FieldList::data`.
pub(super) fn decode_fast_request(
    decoder: &mut Decoder,
    block: &[u8],
    max_list: usize,
    auth_cache: &mut CachedAuthority,
    fields: &mut FieldList,
) -> Result<FastDecodeOutcome, HpackError> {
    fields.clear();
    const HARD_LIST_FLOOR: usize = 256 * 1024;
    let hard_limit = max_list.saturating_mul(4).max(HARD_LIST_FLOOR);

    let mut pos = 0usize;
    let mut list_size = 0usize;
    let mut fields_started = false;

    let mut method: Option<FastH2Method> = None;
    let mut scheme_https: Option<bool> = None;
    let mut target: Option<(ValRef, u16)> = None;
    let mut authority: Option<ValRef> = None;
    let mut host: Option<ValRef> = None;
    let mut accept_encoding: Option<ValRef> = None;

    let mut saw_regular = false;
    let mut saw_cookie = false;
    let mut has_multi_cookie = false;
    let mut saw_cl = false;
    let mut h1_headers = 1usize; // synthesized `host` header line
    let mut regular_bytes = 0usize;

    macro_rules! finish_too_large {
        ($mark:expr) => {{
            fields.data_mut().truncate($mark);
            decoder.decode_remainder(
                block, pos, max_list, hard_limit, list_size, true, true, fields,
            )?;
            unreachable!("too_large=true always returns Err")
        }};
    }

    macro_rules! bail_with_entry {
        ($entry:expr) => {{
            materialize_partial(
                fields,
                method,
                scheme_https,
                authority,
                target.map(|(v, _)| v),
                host,
            );
            fields.push_entry($entry);
            decoder.decode_remainder(
                block, pos, max_list, hard_limit, list_size, false, true, fields,
            )?;
            return Ok(FastDecodeOutcome::Slow);
        }};
    }

    while pos < block.len() {
        let byte = block[pos];
        let mark = fields.data().len();

        if byte & 0x80 != 0 {
            // Indexed Header Field Representation (RFC 7541 section 6.1).
            let low = byte & 0x7f;
            let index = if low < 0x7f {
                pos += 1;
                usize::from(low)
            } else {
                let (v, used) = decode_int(&block[pos..], 7)?;
                pos += used;
                v as usize
            };
            if index == 0 {
                fields.clear();
                return Err(HpackError::Malformed("index out of range"));
            }
            fields_started = true;

            if index <= STATIC.len() {
                match index {
                    2 => {
                        // Static #2: `:method: GET`
                        list_size = list_size.saturating_add(7 + 3 + ENTRY_OVERHEAD);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        if saw_regular || method.is_some() {
                            bail_with_entry!(FieldEntry::StaticExact(2));
                        }
                        method = Some(FastH2Method::Get);
                    }
                    7 => {
                        // Static #7: `:scheme: https`
                        list_size = list_size.saturating_add(7 + 5 + ENTRY_OVERHEAD);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        if saw_regular || scheme_https.is_some() {
                            bail_with_entry!(FieldEntry::StaticExact(7));
                        }
                        scheme_https = Some(true);
                    }
                    6 => {
                        // Static #6: `:scheme: http`
                        list_size = list_size.saturating_add(7 + 4 + ENTRY_OVERHEAD);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        if saw_regular || scheme_https.is_some() {
                            bail_with_entry!(FieldEntry::StaticExact(6));
                        }
                        scheme_https = Some(false);
                    }
                    4 => {
                        // Static #4: `:path: /`
                        list_size = list_size.saturating_add(5 + 1 + ENTRY_OVERHEAD);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        if saw_regular || target.is_some() {
                            bail_with_entry!(FieldEntry::StaticExact(4));
                        }
                        target = Some((ValRef::Static(4), 1));
                    }
                    5 => {
                        // Static #5: `:path: /index.html`
                        list_size = list_size.saturating_add(5 + 11 + ENTRY_OVERHEAD);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        if saw_regular || target.is_some() {
                            bail_with_entry!(FieldEntry::StaticExact(5));
                        }
                        target = Some((ValRef::Static(5), 11));
                    }
                    16 => {
                        // Static #16: `accept-encoding: gzip, deflate`
                        list_size = list_size.saturating_add(15 + 13 + ENTRY_OVERHEAD);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        if accept_encoding.is_some() {
                            bail_with_entry!(FieldEntry::StaticExact(16));
                        }
                        saw_regular = true;
                        accept_encoding = Some(ValRef::Static(16));
                        h1_headers += 1;
                        regular_bytes = regular_bytes.saturating_add(15 + 4 + 13);
                        fields.push_static_exact(16);
                    }
                    _ => {
                        let (n, v) = STATIC[index - 1];
                        let entry_size = n.len() + v.len() + ENTRY_OVERHEAD;
                        list_size = list_size.saturating_add(entry_size);
                        if list_size > hard_limit {
                            fields.clear();
                            return Err(HpackError::Malformed("header list amplification"));
                        }
                        if list_size > max_list {
                            finish_too_large!(mark);
                        }
                        let meta = STATIC_META[index - 1];
                        let idx_u8 = index as u8;
                        match meta.kind {
                            FieldKind::Regular => {
                                saw_regular = true;
                                h1_headers += 1;
                                regular_bytes = regular_bytes.saturating_add(n.len() + 4 + v.len());
                                fields.push_static_exact(idx_u8);
                            }
                            FieldKind::Cookie => {
                                saw_regular = true;
                                if !saw_cookie {
                                    saw_cookie = true;
                                    h1_headers += 1;
                                    regular_bytes = regular_bytes.saturating_add(6 + 4 + v.len());
                                } else {
                                    has_multi_cookie = true;
                                    regular_bytes = regular_bytes.saturating_add(2 + v.len());
                                }
                                fields.push_static_exact(idx_u8);
                            }
                            _ => {
                                bail_with_entry!(FieldEntry::StaticExact(idx_u8));
                            }
                        }
                    }
                }
                continue;
            }

            // Indexed Dynamic Table entry (index >= 62): consume immutable
            // pre-validated `EntryMeta` computed once at insertion time.
            let Some((n, v, meta)) = decoder.table().get_with_meta(index - STATIC.len() - 1) else {
                fields.clear();
                return Err(HpackError::Malformed("index out of range"));
            };
            let n_len = n.len();
            let v_len = v.len();
            list_size = list_size.saturating_add(n_len + v_len + ENTRY_OVERHEAD);
            if list_size > hard_limit {
                fields.clear();
                return Err(HpackError::Malformed("header list amplification"));
            }
            if list_size > max_list {
                finish_too_large!(mark);
            }

            match meta.kind {
                FieldKind::PseudoAuthority => {
                    if saw_regular || authority.is_some() || (meta.flags & FLAG_VALID_HOST) == 0 {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 1,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    let (s, e) = fields.push_data_bytes(v);
                    authority = Some(ValRef::Data(s, e));
                }
                FieldKind::AcceptEncoding => {
                    if (meta.flags & FLAG_VALID_VALUE) == 0 || accept_encoding.is_some() {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 16,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    saw_regular = true;
                    let (s, e) = fields.push_static_name_bytes(16, v);
                    accept_encoding = Some(ValRef::Data(s, e));
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(15 + 4 + v_len);
                }
                FieldKind::Regular => {
                    if (meta.flags & FLAG_VALID_VALUE) == 0 {
                        materialize_partial(
                            fields,
                            method,
                            scheme_https,
                            authority,
                            target.map(|(v, _)| v),
                            host,
                        );
                        fields.push_dynamic_bytes(n, v, meta.static_name_idx);
                        decoder.decode_remainder(
                            block, pos, max_list, hard_limit, list_size, false, true, fields,
                        )?;
                        return Ok(FastDecodeOutcome::Slow);
                    }
                    saw_regular = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(n_len + 4 + v_len);
                    fields.push_dynamic_bytes(n, v, meta.static_name_idx);
                }
                FieldKind::PseudoMethod => {
                    let parsed = if (meta.flags & FLAG_METHOD_GET) != 0 {
                        Some(FastH2Method::Get)
                    } else if (meta.flags & FLAG_METHOD_HEAD) != 0 {
                        Some(FastH2Method::Head)
                    } else {
                        None
                    };
                    let Some(m) = parsed.filter(|_| !saw_regular && method.is_none()) else {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 2,
                            val_start: s,
                            val_end: e,
                        });
                    };
                    method = Some(m);
                }
                FieldKind::PseudoScheme => {
                    if saw_regular || scheme_https.is_some() || (meta.flags & FLAG_SCHEME_OK) == 0 {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 6,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    scheme_https = Some(v_len == 5);
                }
                FieldKind::PseudoPath => {
                    if saw_regular || target.is_some() || (meta.flags & FLAG_CANONICAL_PATH) == 0 {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 4,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    let (s, e) = fields.push_data_bytes(v);
                    target = Some((ValRef::Data(s, e), meta.path_len));
                }
                FieldKind::Host => {
                    if host.is_some() || (meta.flags & FLAG_VALID_HOST) == 0 {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 38,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    saw_regular = true;
                    let (s, e) = fields.push_data_bytes(v);
                    host = Some(ValRef::Data(s, e));
                }
                FieldKind::Te => {
                    if (meta.flags & FLAG_TE_TRAILERS) == 0 {
                        materialize_partial(
                            fields,
                            method,
                            scheme_https,
                            authority,
                            target.map(|(v, _)| v),
                            host,
                        );
                        fields.push(n, v);
                        decoder.decode_remainder(
                            block, pos, max_list, hard_limit, list_size, false, true, fields,
                        )?;
                        return Ok(FastDecodeOutcome::Slow);
                    }
                    saw_regular = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(2 + 4 + v_len);
                    fields.push(n, v);
                }
                FieldKind::Cookie => {
                    if (meta.flags & FLAG_VALID_VALUE) == 0 {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 32,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    saw_regular = true;
                    if !saw_cookie {
                        saw_cookie = true;
                        h1_headers += 1;
                        regular_bytes = regular_bytes.saturating_add(6 + 4 + v_len);
                    } else {
                        has_multi_cookie = true;
                        regular_bytes = regular_bytes.saturating_add(2 + v_len);
                    }
                    let _ = fields.push_static_name_bytes(32, v);
                }
                FieldKind::ContentLength => {
                    if (meta.flags & FLAG_CL_ZERO) == 0 {
                        let (s, e) = fields.push_data_bytes(v);
                        bail_with_entry!(FieldEntry::StaticName {
                            name_idx: 28,
                            val_start: s,
                            val_end: e,
                        });
                    }
                    saw_regular = true;
                    if !saw_cl {
                        saw_cl = true;
                        h1_headers += 1;
                        regular_bytes = regular_bytes.saturating_add(14 + 4 + v_len);
                    }
                    let _ = fields.push_static_name_bytes(28, v);
                }
                FieldKind::PseudoOther | FieldKind::FastDisallowed => {
                    materialize_partial(
                        fields,
                        method,
                        scheme_https,
                        authority,
                        target.map(|(v, _)| v),
                        host,
                    );
                    fields.push_dynamic_bytes(n, v, meta.static_name_idx);
                    decoder.decode_remainder(
                        block, pos, max_list, hard_limit, list_size, false, true, fields,
                    )?;
                    return Ok(FastDecodeOutcome::Slow);
                }
            }
            continue;
        }

        if byte & 0xe0 == 0x20 {
            // Dynamic Table Size Update (RFC 7541 section 6.3).
            if fields_started {
                return Err(HpackError::Malformed("table size update after a field"));
            }
            let (size, used) = decode_int(&block[pos..], 5)?;
            pos += used;
            if size as usize > decoder.max_allowed() {
                return Err(HpackError::Malformed(
                    "table size above the advertised limit",
                ));
            }
            decoder.table_mut().set_max(size as usize);
            continue;
        }

        // Literal Header Field (sections 6.2.1-6.2.3).
        let (index, index_it) = if byte & 0xc0 == 0x40 {
            let low = byte & 0x3f;
            if low < 0x3f {
                pos += 1;
                (usize::from(low), true)
            } else {
                let (v, used) = decode_int(&block[pos..], 6)?;
                pos += used;
                (v as usize, true)
            }
        } else {
            let low = byte & 0x0f;
            if low < 0x0f {
                pos += 1;
                (usize::from(low), false)
            } else {
                let (v, used) = decode_int(&block[pos..], 4)?;
                pos += used;
                (v as usize, false)
            }
        };

        // Dedicated ultra-hot fast path for literal without indexing, static
        // name #4 (`:path`, wire byte `0x04`): h2load's steady-state encoding.
        if !index_it && index == 4 {
            let val_start = fields.data().len();
            pos += decode_str(&block[pos..], 7, fields.data_mut())?;
            let val_end = fields.data().len();
            let val_len = val_end - val_start;
            fields_started = true;
            list_size = list_size.saturating_add(5 + val_len + ENTRY_OVERHEAD);
            if list_size > hard_limit {
                fields.clear();
                return Err(HpackError::Malformed("header list amplification"));
            }
            if list_size > max_list {
                finish_too_large!(mark);
            }
            if !saw_regular && target.is_none() && val_len <= MAX_FAST_TARGET_BYTES {
                let val = &fields.data()[val_start..val_end];
                if let Some((split_path, _)) = crate::uri::split_canonical_origin(val) {
                    target = Some((
                        ValRef::Data(val_start as u32, val_end as u32),
                        split_path.len() as u16,
                    ));
                    continue;
                }
            }
            bail_with_entry!(FieldEntry::StaticName {
                name_idx: 4,
                val_start: val_start as u32,
                val_end: val_end as u32,
            });
        }

        // General literal field: resolve name (new literal, static, or dynamic).
        let (kind, static_name_idx, name_range, name_len) = if index == 0 {
            let start = fields.data().len();
            pos += decode_str(&block[pos..], 7, fields.data_mut())?;
            let end = fields.data().len();
            let name_bytes = &fields.data()[start..end];
            let k = classify_name(name_bytes);
            let s_idx = if index_it {
                find_static(name_bytes, b"").1.unwrap_or(0) as u8
            } else {
                0
            };
            (k, s_idx, start..end, end - start)
        } else if index <= STATIC.len() {
            let meta = STATIC_META[index - 1];
            (
                meta.kind,
                meta.static_name_idx,
                mark..mark,
                STATIC[index - 1].0.len(),
            )
        } else {
            let Some((n, k, s_idx)) = decoder.table().get_name_meta(index - STATIC.len() - 1)
            else {
                fields.clear();
                return Err(HpackError::Malformed("index out of range"));
            };
            let len = n.len();
            if s_idx != 0 {
                (k, s_idx, mark..mark, len)
            } else {
                let start = fields.data().len();
                fields.data_mut().extend_from_slice(n);
                let end = fields.data().len();
                (k, 0, start..end, len)
            }
        };

        let val_start = fields.data().len();
        pos += decode_str(&block[pos..], 7, fields.data_mut())?;
        let val_end = fields.data().len();
        let val_len = val_end - val_start;
        fields_started = true;

        list_size = list_size.saturating_add(name_len + val_len + ENTRY_OVERHEAD);
        if list_size > hard_limit {
            fields.clear();
            return Err(HpackError::Malformed("header list amplification"));
        }

        let entry_for_fields = if static_name_idx != 0 {
            FieldEntry::StaticName {
                name_idx: static_name_idx,
                val_start: val_start as u32,
                val_end: val_end as u32,
            }
        } else {
            FieldEntry::Owned {
                name_start: name_range.start as u32,
                name_end: name_range.end as u32,
                val_start: val_start as u32,
                val_end: val_end as u32,
            }
        };

        // Pre-compute `EntryMeta` once when inserting into the dynamic table,
        // reusing `auth_cache` on `:authority` so valid_host runs once and
        // `cached_authority` stays warm.
        let inserted_meta = if index_it {
            let val = &fields.data()[val_start..val_end];
            let meta = if kind == FieldKind::PseudoAuthority && auth_cache.validate(val) {
                EntryMeta {
                    kind,
                    flags: FLAG_VALID_VALUE | FLAG_VALID_HOST,
                    static_name_idx,
                    path_len: 0,
                }
            } else {
                classify_value_for_kind(kind, static_name_idx, val)
            };
            if static_name_idx != 0 {
                let n = STATIC[usize::from(static_name_idx) - 1].0.as_bytes();
                decoder.table_mut().insert_with_meta(n, val, meta);
            } else {
                let n = &fields.data()[name_range.clone()];
                decoder.table_mut().insert_with_meta(n, val, meta);
            }
            Some(meta)
        } else {
            None
        };

        if list_size > max_list {
            finish_too_large!(mark);
        }

        let val = &fields.data()[val_start..val_end];
        match kind {
            FieldKind::PseudoPath => {
                if saw_regular || target.is_some() || val_len > MAX_FAST_TARGET_BYTES {
                    bail_with_entry!(entry_for_fields);
                }
                let path_len = if let Some(m) = inserted_meta {
                    if (m.flags & FLAG_CANONICAL_PATH) == 0 {
                        bail_with_entry!(entry_for_fields);
                    }
                    m.path_len
                } else {
                    let Some((split_path, _)) = crate::uri::split_canonical_origin(val) else {
                        bail_with_entry!(entry_for_fields);
                    };
                    split_path.len() as u16
                };
                target = Some((ValRef::Data(val_start as u32, val_end as u32), path_len));
            }
            FieldKind::PseudoMethod => {
                let parsed = if let Some(m) = inserted_meta {
                    if (m.flags & FLAG_METHOD_GET) != 0 {
                        Some(FastH2Method::Get)
                    } else if (m.flags & FLAG_METHOD_HEAD) != 0 {
                        Some(FastH2Method::Head)
                    } else {
                        None
                    }
                } else if val == b"GET" {
                    Some(FastH2Method::Get)
                } else if val == b"HEAD" {
                    Some(FastH2Method::Head)
                } else {
                    None
                };
                let Some(m) = parsed.filter(|_| !saw_regular && method.is_none()) else {
                    bail_with_entry!(entry_for_fields);
                };
                method = Some(m);
            }
            FieldKind::PseudoScheme => {
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_SCHEME_OK) != 0
                } else {
                    val == b"https" || val == b"http"
                };
                if !ok || saw_regular || scheme_https.is_some() {
                    bail_with_entry!(entry_for_fields);
                }
                scheme_https = Some(val_len == 5);
            }
            FieldKind::PseudoAuthority => {
                if saw_regular || authority.is_some() {
                    bail_with_entry!(entry_for_fields);
                }
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_VALID_HOST) != 0
                } else {
                    auth_cache.validate(val)
                };
                if !ok {
                    bail_with_entry!(entry_for_fields);
                }
                authority = Some(ValRef::Data(val_start as u32, val_end as u32));
            }
            FieldKind::Host => {
                if host.is_some() {
                    bail_with_entry!(entry_for_fields);
                }
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_VALID_HOST) != 0
                } else {
                    match authority {
                        Some(auth_ref) if val == auth_ref.slice(fields.data()) => true,
                        Some(_) => crate::h1::head::valid_host(val),
                        None => auth_cache.validate(val),
                    }
                };
                if !ok {
                    bail_with_entry!(entry_for_fields);
                }
                saw_regular = true;
                host = Some(ValRef::Data(val_start as u32, val_end as u32));
            }
            FieldKind::Te => {
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_TE_TRAILERS) != 0
                } else {
                    val.eq_ignore_ascii_case(b"trailers")
                };
                if !ok {
                    bail_with_entry!(entry_for_fields);
                }
                saw_regular = true;
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(2 + 4 + val_len);
                fields.push_entry(entry_for_fields);
            }
            FieldKind::Cookie => {
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_VALID_VALUE) != 0
                } else {
                    valid_field_value(val)
                };
                if !ok {
                    bail_with_entry!(entry_for_fields);
                }
                saw_regular = true;
                if !saw_cookie {
                    saw_cookie = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(6 + 4 + val_len);
                } else {
                    has_multi_cookie = true;
                    regular_bytes = regular_bytes.saturating_add(2 + val_len);
                }
                fields.push_entry(entry_for_fields);
            }
            FieldKind::ContentLength => {
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_CL_ZERO) != 0
                } else {
                    crate::h1::head::parse_decimal(val) == Some(0)
                };
                if !ok {
                    bail_with_entry!(entry_for_fields);
                }
                saw_regular = true;
                if !saw_cl {
                    saw_cl = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(14 + 4 + val_len);
                }
                fields.push_entry(entry_for_fields);
            }
            FieldKind::AcceptEncoding => {
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_VALID_VALUE) != 0
                } else {
                    valid_field_value(val)
                };
                if !ok || accept_encoding.is_some() {
                    bail_with_entry!(entry_for_fields);
                }
                saw_regular = true;
                accept_encoding = Some(ValRef::Data(val_start as u32, val_end as u32));
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(15 + 4 + val_len);
                fields.push_entry(entry_for_fields);
            }
            FieldKind::Regular => {
                let ok = if let Some(m) = inserted_meta {
                    (m.flags & FLAG_VALID_VALUE) != 0
                } else {
                    valid_field_value(val)
                };
                if !ok {
                    bail_with_entry!(entry_for_fields);
                }
                saw_regular = true;
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(name_len + 4 + val_len);
                fields.push_entry(entry_for_fields);
            }
            FieldKind::PseudoOther | FieldKind::FastDisallowed => {
                bail_with_entry!(entry_for_fields);
            }
        }
    }

    // End of HPACK block: verify required pseudo-headers, authority/host match,
    // and HTTP/1.1 head limits.
    let (Some(method), Some(scheme_https), Some((target_ref, path_len))) =
        (method, scheme_https, target)
    else {
        materialize_partial(
            fields,
            method,
            scheme_https,
            authority,
            target.map(|(v, _)| v),
            host,
        );
        return Ok(FastDecodeOutcome::Slow);
    };

    if !saw_regular {
        let Some(auth_ref) = authority else {
            materialize_partial(
                fields,
                Some(method),
                Some(scheme_https),
                None,
                Some(target_ref),
                None,
            );
            return Ok(FastDecodeOutcome::Slow);
        };
        return Ok(FastDecodeOutcome::Fast(ParsedFastRequest {
            method,
            scheme_https,
            target: target_ref,
            path_len,
            authority: auth_ref,
            raw_authority: Some(auth_ref),
            raw_host: None,
            accept_encoding: None,
            has_multi_cookie: false,
        }));
    }

    let scheme_bytes: &'static [u8] = if scheme_https { b"https" } else { b"http" };
    let final_authority = match (authority, host) {
        (Some(auth_ref), Some(host_ref)) => {
            let auth_slice = auth_ref.slice(fields.data());
            let host_slice = host_ref.slice(fields.data());
            if host_slice != auth_slice
                && !crate::h1::head::same_authority(host_slice, auth_slice, Some(scheme_bytes))
            {
                materialize_partial(
                    fields,
                    Some(method),
                    Some(scheme_https),
                    authority,
                    Some(target_ref),
                    host,
                );
                return Ok(FastDecodeOutcome::Slow);
            }
            auth_ref
        }
        (Some(auth_ref), None) => auth_ref,
        (None, Some(host_ref)) => host_ref,
        (None, None) => {
            materialize_partial(
                fields,
                Some(method),
                Some(scheme_https),
                None,
                Some(target_ref),
                None,
            );
            return Ok(FastDecodeOutcome::Slow);
        }
    };

    if h1_headers > MAX_FAST_HEADERS {
        materialize_partial(
            fields,
            Some(method),
            Some(scheme_https),
            authority,
            Some(target_ref),
            host,
        );
        return Ok(FastDecodeOutcome::Slow);
    }

    let head_bytes = method
        .as_bytes()
        .len()
        .saturating_add(1)
        .saturating_add(target_ref.len())
        .saturating_add(11)
        .saturating_add(8)
        .saturating_add(final_authority.len())
        .saturating_add(regular_bytes)
        .saturating_add(2);
    if head_bytes >= MAX_FAST_HEAD_BYTES {
        materialize_partial(
            fields,
            Some(method),
            Some(scheme_https),
            authority,
            Some(target_ref),
            host,
        );
        return Ok(FastDecodeOutcome::Slow);
    }

    Ok(FastDecodeOutcome::Fast(ParsedFastRequest {
        method,
        scheme_https,
        target: target_ref,
        path_len,
        authority: final_authority,
        raw_authority: authority,
        raw_host: host,
        accept_encoding,
        has_multi_cookie,
    }))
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
    let mut first_regular: Option<(Option<u8>, &'a [u8], &'a [u8])> = None;

    let mut iter = fields.iter_classified();

    // Phase 1: Pseudo-header prefix (RFC 9113 section 8.3: all pseudo-headers
    // MUST appear before any regular field). Every accepted pseudo-header value
    // below is a strict subset of `valid_value` (`GET`/`HEAD`, `http`/`https`,
    // `valid_host`, or `split_canonical_origin`), avoiding redundant scans.
    for (static_idx, name, value) in &mut iter {
        if let Some(idx) = static_idx {
            match idx {
                1 => {
                    if authority.is_some() || !validate_host_with_cache(value, &mut auth_cache) {
                        return None;
                    }
                    authority = Some(value);
                    continue;
                }
                2 | 3 => {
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
                    continue;
                }
                4 | 5 => {
                    if target.is_some() || value.len() > MAX_FAST_TARGET_BYTES {
                        return None;
                    }
                    let (split_path, split_query) = crate::uri::split_canonical_origin(value)?;
                    target = Some((value, split_path, split_query));
                    continue;
                }
                6 | 7 => {
                    if !(value == b"https" || value == b"http") || scheme.replace(value).is_some() {
                        return None;
                    }
                    continue;
                }
                8..=14 => return None,
                _ => {
                    first_regular = Some((Some(idx), name, value));
                    break;
                }
            }
        }
        let Some((&b':', rest)) = name.split_first() else {
            first_regular = Some((None, name, value));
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
    while let Some((static_idx, name, value)) = next_regular {
        if let Some(idx) = static_idx {
            let meta = STATIC_META[usize::from(idx) - 1];
            match meta.kind {
                FieldKind::Host => {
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
                FieldKind::Cookie => {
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
                FieldKind::ContentLength => {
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
                FieldKind::AcceptEncoding => {
                    if !valid_value(value) || accept_encoding.replace(value).is_some() {
                        return None;
                    }
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(15 + 4 + value.len());
                }
                FieldKind::Regular => {
                    if !valid_value(value) {
                        return None;
                    }
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(name.len() + 4 + value.len());
                }
                _ => return None,
            }
            next_regular = iter.next();
            continue;
        }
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
        // Because `fill_to >= INTAKE_PAUSE_WATER`, `recv_with_fast_path`
        // proactively pauses before decoding the incoming HEADERS frame
        // (zero HPACK mutation, zero output bytes added).
        let mut called_when_paused = false;
        assert_eq!(
            conn.recv_with_fast_path(&w_tight, now, |_req, _resp| {
                called_when_paused = true;
            }),
            0,
            "proactive HEADERS intake pause must stop before decoding above 192 KiB"
        );
        assert!(!called_when_paused);
        assert_eq!(conn.pending_output_len(), fill_to);

        // Also directly exercise `send_dynamic_shared_with_date_hint_bound`'s
        // internal `OUTPUT_HIGH_WATER` safety net on the exact tight boundary:
        // must decline with zero bytes written and zero encoder mutation.
        let tight_block = &w_tight[frame::HEADER_LEN..];
        let mut accepted = true;
        conn.field_block(
            9,
            true,
            false,
            tight_block,
            now,
            &mut WithFastPath(|_req: &FastH2Request<'_>, resp: &mut FastH2Responder<'_>| {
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

    #[test]
    fn fused_decode_fast_request_matches_standard_decoder_and_to_http1_across_wire_encodings() {
        use std::time::Instant;

        use crate::{
            fields::to_http1,
            h2::{Config, ErrorCode, Event, PREFACE, frame::FrameHeader},
            hpack::{Decoder, Encoder, FieldList, encode_int, encode_str},
        };

        let now = Instant::now();
        let mut conn_fast = Connection::new(Config::default());
        let mut dec_ref = Decoder::new(4096);
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        assert_eq!(conn_fast.recv(&init, now), init.len());
        conn_fast.advance_output(conn_fast.pending_output_len());

        let mut scratch_ref = Vec::new();
        let mut auth_cache_ref = CachedAuthority::default();

        // Build raw HPACK blocks exercising static indexed, dynamic indexed,
        // literal with/without indexing, Huffman :path (0x04), intra-block
        // dynamic eviction, table size updates, and both accepted/declined/
        // malformed cases.
        let mut b1 = Vec::new();
        b1.push(0x82); // :method GET (static 2)
        b1.push(0x87); // :scheme https (static 7)
        b1.push(0x41); // literal incremental index static name 1 (:authority)
        encode_str(&mut b1, 0, 7, b"bench.local:8443");
        b1.push(0x04); // literal without indexing static name 4 (:path)
        encode_str(&mut b1, 0, 7, b"/baseline2");
        b1.push(0x50); // literal incremental index static name 16 (accept-encoding)
        encode_str(&mut b1, 0, 7, b"br, gzip");
        b1.push(0x40); // literal incremental index new custom header
        encode_str(&mut b1, 0, 7, b"x-custom");
        encode_str(&mut b1, 0, 7, b"val-1");

        // Request 2: steady-state indexed dynamic :authority (64), accept-encoding (63),
        // x-custom (62), static :method/:scheme, literal Huffman :path.
        let mut b2 = Vec::new();
        b2.extend_from_slice(&[0x82, 0x87, 0x04]);
        encode_str(&mut b2, 0, 7, b"/static/vendor.js.br?v=42");
        b2.push(0x80 | 64); // dynamic :authority
        b2.push(0x80 | 63); // dynamic accept-encoding
        b2.push(0x80 | 62); // dynamic x-custom

        // Request 3: intra-block eviction! Reference dynamic :authority (64)
        // first, then incrementally index a ~3.9 KiB header that evicts :authority!
        let mut b3 = Vec::new();
        b3.extend_from_slice(&[0x82, 0x87, 0x84, 0x80 | 64]); // GET https / dynamic :authority
        b3.push(0x40);
        encode_str(&mut b3, 0, 7, b"x-big-evict");
        let big_val = vec![b'E'; 3900];
        encode_str(&mut b3, 0, 7, &big_val);

        // Request 4: table size update + HEAD + http + host-only + te: Trailers +
        // duplicate cookie + duplicate content-length: 0.
        let mut b4 = Vec::new();
        encode_int(&mut b4, 0x20, 5, 2048); // shrink table to 2048
        b4.push(0x42); // :method HEAD (incremental)
        encode_str(&mut b4, 0, 7, b"HEAD");
        b4.push(0x86); // :scheme http
        b4.push(0x85); // :path /index.html
        b4.push(0x40 | 38); // host (incremental)
        encode_str(&mut b4, 0, 7, b"host-only.test:80");
        b4.push(0x40); // te: Trailers (incremental)
        encode_str(&mut b4, 0, 7, b"te");
        encode_str(&mut b4, 0, 7, b"Trailers");
        b4.push(0x40 | 32); // cookie (incremental)
        encode_str(&mut b4, 0, 7, b"a=1");
        b4.push(0x0f); // literal without indexing static name 32 (cookie): 15 + 17
        b4.push(32 - 15);
        encode_str(&mut b4, 0, 7, b"b=2");
        b4.push(0x40 | 28); // content-length: 0 (incremental)
        encode_str(&mut b4, 0, 7, b"0");
        b4.push(0x80 | 62); // dynamic content-length: 0 again

        // Request 5: reuses dynamic HEAD (66), host (65), te (64), cookie (63), cl (62)!
        let b5 = vec![
            0x80 | 66,
            0x86,
            0x84,
            0x80 | 65,
            0x80 | 64,
            0x80 | 63,
            0x80 | 62,
        ];

        // Request 6: mid-block bail with trailing incremental indexing (`x-after-bail`)
        // to prove dynamic table stays in 100% RFC lockstep across mid-block bail!
        let mut b6 = Vec::new();
        b6.extend_from_slice(&[0x82, 0x87, 0x84]); // GET https /
        b6.push(0x01); // :authority
        encode_str(&mut b6, 0, 7, b"bail.test");
        b6.push(0x00); // connection: close (triggers mid-block bail!)
        encode_str(&mut b6, 0, 7, b"connection");
        encode_str(&mut b6, 0, 7, b"close");
        b6.push(0x40); // trailing incremental indexing after bail!
        encode_str(&mut b6, 0, 7, b"x-after-bail");
        encode_str(&mut b6, 0, 7, b"kept-in-sync");

        // Request 7: uses dynamic `x-after-bail` (index 62) to prove lockstep!
        let mut b7 = Vec::new();
        b7.extend_from_slice(&[0x82, 0x87, 0x84]);
        b7.push(0x01);
        encode_str(&mut b7, 0, 7, b"sync.test");
        b7.push(0x80 | 62); // x-after-bail: kept-in-sync

        // Request 8: valid request (indices shifted +1 after b6 inserted x-after-bail)
        // where fast hook DECLINES -> materializes full FieldList and produces
        // bit-identical RequestHead via to_http1!
        let b8 = vec![
            0x80 | 67, // :method HEAD
            0x86,      // :scheme http
            0x84,      // :path /
            0x80 | 66, // host: host-only.test:80
            0x80 | 65, // te: Trailers
            0x80 | 64, // cookie: a=1
            0x80 | 63, // content-length: 0
            0x80 | 62, // x-after-bail: kept-in-sync
        ];

        let blocks: &[(&str, &[u8], bool)] = &[
            ("warmup incremental", &b1, true),
            ("steady dynamic + huffman path", &b2, true),
            ("intra-block eviction", &b3, true),
            ("size update + HEAD + host + te + cookies + cl0", &b4, true),
            ("all-dynamic reuse", &b5, true),
            ("mid-block bail + trailing dynamic insert", &b6, true),
            ("post-bail dynamic lockstep check", &b7, true),
            ("fast hook decline materialization", &b8, false),
        ];

        for (i, &(label, blk, accept_fast)) in blocks.iter().enumerate() {
            let sid = 1 + (i as u32) * 2;
            let mut ref_fields = FieldList::default();
            dec_ref.decode(blk, 64 * 1024, &mut ref_fields).unwrap();
            let ref_fast =
                validate_fast_request_cached(sid, &ref_fields, Some(&mut auth_cache_ref));

            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, blk, true, 16_384);

            #[derive(Debug)]
            struct CapturedFast {
                method: FastH2Method,
                raw_target: Vec<u8>,
                path: Vec<u8>,
                query: Vec<u8>,
                authority: Vec<u8>,
                scheme: Vec<u8>,
                accept_encoding: Option<Vec<u8>>,
                has_multi_cookie: bool,
                regular: Vec<(Vec<u8>, Vec<u8>)>,
            }
            let mut got_fast: Option<CapturedFast> = None;
            assert_eq!(
                conn_fast.recv_with_fast_path(&wire, now, |req, resp| {
                    let regular: Vec<(Vec<u8>, Vec<u8>)> = req
                        .fields
                        .iter()
                        .filter(|(n, _)| !n.starts_with(b":") && *n != b"host")
                        .map(|(n, v)| (n.to_vec(), v.to_vec()))
                        .collect();
                    got_fast = Some(CapturedFast {
                        method: req.method,
                        raw_target: req.raw_target.to_vec(),
                        path: req.path.to_vec(),
                        query: req.query.to_vec(),
                        authority: req.authority.to_vec(),
                        scheme: req.scheme.to_vec(),
                        accept_encoding: req.accept_encoding.map(|v| v.to_vec()),
                        has_multi_cookie: req.has_multi_cookie,
                        regular,
                    });
                    if accept_fast {
                        assert!(resp.send_dynamic_headers(200, &[], Some(b"ok")));
                    }
                }),
                wire.len(),
                "case {label}"
            );

            assert_eq!(
                got_fast.is_some(),
                ref_fast.is_some(),
                "fast eligibility mismatch on {label}"
            );
            if let (Some(g), Some(r)) = (got_fast, ref_fast) {
                assert_eq!(g.method, r.method, "{label}");
                assert_eq!(g.raw_target, r.raw_target, "{label}");
                assert_eq!(g.path, r.path, "{label}");
                assert_eq!(g.query, r.query, "{label}");
                assert_eq!(g.authority, r.authority, "{label}");
                assert_eq!(g.scheme, r.scheme, "{label}");
                assert_eq!(g.accept_encoding.as_deref(), r.accept_encoding, "{label}");
                assert_eq!(g.has_multi_cookie, r.has_multi_cookie, "{label}");
                let ref_regular: Vec<(Vec<u8>, Vec<u8>)> = r
                    .fields
                    .iter()
                    .filter(|(n, _)| !n.starts_with(b":") && *n != b"host")
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .collect();
                assert_eq!(g.regular, ref_regular, "regular fields mismatch on {label}");
            }

            if !accept_fast {
                // Declined fast request MUST emit Event::Request identical to ref to_http1!
                let ev = conn_fast.poll_event().expect("expected Event::Request");
                let Event::Request {
                    stream, request, ..
                } = ev
                else {
                    panic!("expected Event::Request on {label}, got {ev:?}");
                };
                assert_eq!(stream, sid);
                let ref_req = to_http1(&ref_fields, true, true, &mut scratch_ref).unwrap();
                assert_eq!(request.head.method(), ref_req.head.method(), "{label}");
                assert_eq!(request.head.target(), ref_req.head.target(), "{label}");
                assert_eq!(request.head.host(), ref_req.head.host(), "{label}");
                assert_eq!(
                    request.head.headers().collect::<Vec<_>>(),
                    ref_req.head.headers().collect::<Vec<_>>(),
                    "materialized slow headers mismatch on {label}"
                );
                assert!(conn_fast.send_response(sid, 200, std::iter::empty(), true));
                conn_fast.app_done(sid);
            } else if ref_fast.is_none() {
                // Malformed case (b6: connection: close) must RST_STREAM(Protocol).
                let out = conn_fast.output_slice();
                let hdr = FrameHeader::parse(out[..frame::HEADER_LEN].try_into().unwrap());
                assert_eq!(hdr.kind, frame::RST_STREAM, "{label}");
                let code = ErrorCode::from_u32(u32::from_be_bytes(
                    out[frame::HEADER_LEN..frame::HEADER_LEN + 4]
                        .try_into()
                        .unwrap(),
                ));
                assert_eq!(code, ErrorCode::Protocol, "{label}");
            }

            // Dynamic table MUST remain in exact lockstep with reference Decoder!
            assert_eq!(
                conn_fast.decoder.table().size(),
                dec_ref.table().size(),
                "dynamic table size drift on {label}"
            );
            assert_eq!(
                conn_fast.decoder.table().iter().collect::<Vec<_>>(),
                dec_ref.table().iter().collect::<Vec<_>>(),
                "dynamic table contents drift on {label}"
            );
            conn_fast.advance_output(conn_fast.pending_output_len());
        }

        // Verify Encoder-generated standard requests also hit fast path cleanly.
        let mut std_enc = Encoder::new();
        let mut blk = Vec::new();
        std_enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"enc.test"),
                (b":path", b"/ok"),
            ]
            .into_iter(),
            &mut blk,
        );
        let mut w = Vec::new();
        frame::headers(&mut w, 19, &blk, true, 16_384);
        let mut hit = false;
        assert_eq!(
            conn_fast.recv_with_fast_path(&w, now, |req, resp| {
                assert_eq!(req.authority, b"enc.test");
                hit = resp.send_dynamic_headers(200, &[], Some(b"ok"));
            }),
            w.len()
        );
        assert!(hit);
    }
}
