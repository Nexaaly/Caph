//! The application's side of the connection: response heads, queued body
//! data and its flushing under the peer's flow-control windows, releasing
//! request body window, resets, and graceful shutdown.

use std::sync::Arc;

use super::{
    ChunkBytes, ClosedBy, Connection, End, Event, FLUSH_TARGET_BYTES, MAX_FLUSH_ROUNDS,
    MAX_STREAM_BURST, OUTPUT_HIGH_WATER, PendingChunk, Phase, SINGLE_STREAM_FLUSH_BUDGET, Stream,
    TLS_RECORD_CHUNK,
    fast::{IndexedFieldPlan, MAX_INDEXED_PLAN_BYTES},
};
use crate::{
    h2::{ErrorCode, frame},
    hpack::FieldList,
};

impl Connection {
    fn sendable(&mut self, id: u32) -> Option<&mut Stream> {
        if self.phase == Phase::Failed {
            return None;
        }
        self.streams
            .get_mut(&id)
            .filter(|s| s.send_open && s.closed_by.is_none())
    }

    /// Encodes a response head (`:status` plus `fields`, connection-specific
    /// fields removed). Returns false if the stream is gone.
    pub fn send_response<'f>(
        &mut self,
        id: u32,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        end_stream: bool,
    ) -> bool {
        let interim = status < 200;
        let Some(stream) = self.sendable(id) else {
            return false;
        };
        if stream.responded || (interim && end_stream) {
            return false;
        }
        if !interim {
            stream.responded = true;
        }
        let mut status_buf = [0u8; 5];
        let status_bytes = format_status(status, &mut status_buf);
        let fields = [(&b":status"[..], status_bytes)].into_iter().chain(
            fields.filter(|(name, _)| !connection_specific(name)).map(
                |(name, value)| -> (&[u8], &[u8]) {
                    // RFC 9113 section 8.2.1: field values must not begin or
                    // end with SP/HTAB.
                    (name, crate::h1::head::trim_ows(value))
                },
            ),
        );
        self.block.clear();
        self.encoder.encode(fields, &mut self.block);
        let max_frame = self.peer_max_frame;
        let wire = self.headers_wire_from_block_bound(self.block.len());
        let block = &self.block;
        self.out.inline_write_hint(wire, |out| {
            frame::headers(out, id, block, end_stream, max_frame)
        });
        self.trace.record(
            "tx HEADERS stream={a} status={b}",
            u64::from(id),
            u64::from(status),
        );
        if end_stream {
            self.ended(id);
        }
        true
    }

    /// Sends a pre-encoded stateless HPACK response head (`blocks` concatenated)
    /// on `id`, flushing any pending encoder dynamic table size updates
    /// (RFC 7541 sections 4.2 and 6.3) at offset 0 of the `HEADERS` field block
    /// before `blocks`.
    ///
    /// Performs the same stream-state validation and close accounting as
    /// [`Connection::send_response`]. Returns `false` if the connection failed,
    /// the stream is gone or closed for sending, or a final response was
    /// already sent.
    ///
    /// Caller invariant: `blocks` must contain only stateless HPACK instructions
    /// (static indexed `1..=61`, literal without indexing, or literal never
    /// indexed; never incremental indexing `0x40` and never dynamic indices
    /// `>= 62`).
    pub fn send_preencoded_response(
        &mut self,
        id: u32,
        blocks: &[&[u8]],
        end_stream: bool,
    ) -> bool {
        let Some(stream) = self.sendable(id) else {
            return false;
        };
        if stream.responded {
            return false;
        }
        stream.responded = true;
        self.write_preencoded_headers(id, blocks, end_stream);
        if end_stream {
            self.ended(id);
        }
        true
    }

    /// Attempts to send a complete pre-encoded stateless HPACK response
    /// (`blocks` concatenated) and borrowed `body` inline on open stream
    /// `stream_id` with zero `Arc` or `Vec` allocations.
    ///
    /// Return values:
    /// - `Ok(Some(data_bytes))`: the full response (`HEADERS` with pending
    ///   HPACK dynamic table size updates flushed at byte 0, plus any `DATA`
    ///   frames split by `peer_max_frame` with `END_STREAM` on the final frame)
    ///   was written straight to the connection output buffer, `data_bytes` was
    ///   deducted from both the stream and connection send windows, and
    ///   RFC 9113 stream-close accounting ran. `data_bytes` is `0` when
    ///   `head_only || body.is_empty()`, and `body.len()` otherwise (matching
    ///   [`super::FastH2Responder::direct_data_bytes`]).
    /// - `Ok(None)`: the stream is open and valid, but cannot be written inline
    ///   right now because `body.len()` exceeds either the stream or connection
    ///   send window, or writing the frames would exceed `OUTPUT_HIGH_WATER`.
    ///   No bytes were written and no stream, window, or HPACK table state was
    ///   mutated, so the caller can fall back cleanly to
    ///   [`Connection::send_preencoded_response`] + queued body data.
    /// - `Err(ErrorCode::StreamClosed)`: the connection has failed, or
    ///   `stream_id` is unknown, reset, or closed for sending.
    /// - `Err(ErrorCode::Protocol)`: a final response was already sent on
    ///   `stream_id`.
    ///
    /// Caller invariant: `blocks` must contain only stateless HPACK
    /// instructions (see [`Connection::send_preencoded_response`]).
    pub fn send_preencoded_inline(
        &mut self,
        stream_id: u32,
        blocks: &[&[u8]],
        body: &[u8],
        head_only: bool,
    ) -> Result<Option<usize>, ErrorCode> {
        let Some(stream) = self.sendable(stream_id) else {
            return Err(ErrorCode::StreamClosed);
        };
        if stream.responded {
            return Err(ErrorCode::Protocol);
        }
        let stream_window = stream.send_window;

        let payload: &[u8] = if head_only { &[] } else { body };
        let headers_wire = self.preencoded_headers_wire_len(blocks);
        let data_wire = self.data_wire_len(payload.len());
        let total_wire = headers_wire.saturating_add(data_wire);

        if self.pending_output_len().saturating_add(total_wire) > OUTPUT_HIGH_WATER {
            if self.pending_output_len() > OUTPUT_HIGH_WATER / 2 {
                self.output_paused = true;
            }
            return Ok(None);
        }

        if payload.is_empty() {
            self.streams
                .get_mut(&stream_id)
                .expect("checked sendable")
                .responded = true;
            self.write_preencoded_headers(stream_id, blocks, true);
            self.ended(stream_id);
            return Ok(Some(0));
        }

        let Ok(body_len) = i64::try_from(payload.len()) else {
            return Ok(None);
        };
        if !self.ready.is_empty() || body_len > stream_window || body_len > self.send_window {
            return Ok(None);
        }

        let stream = self.streams.get_mut(&stream_id).expect("checked sendable");
        stream.responded = true;
        stream.send_window -= body_len;
        self.send_window -= body_len;
        self.write_preencoded_headers_and_data_inline(stream_id, blocks, payload);
        self.record_direct_drained(payload.len());
        self.ended(stream_id);
        Ok(Some(payload.len()))
    }

    pub(super) fn preencoded_headers_wire_len(&self, blocks: &[&[u8]]) -> usize {
        let max_frame = self.peer_max_frame.max(1);
        // Up to 6 bytes for two 5-bit HPACK dynamic table size updates (<= 4096).
        let header_bytes = blocks
            .iter()
            .fold(6usize, |acc, b| acc.saturating_add(b.len()));
        let header_frames = header_bytes.max(1).div_ceil(max_frame);
        header_bytes.saturating_add(header_frames.saturating_mul(frame::HEADER_LEN))
    }

    pub(super) fn dynamic_headers_wire_upper_bound<'f>(
        &self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        has_date: bool,
    ) -> usize {
        let max_frame = self.peer_max_frame.max(1);
        let header_bytes = self
            .encoder
            .estimate_response_block_len(status, fields, has_date);
        let header_frames = header_bytes.max(1).div_ceil(max_frame);
        header_bytes.saturating_add(header_frames.saturating_mul(frame::HEADER_LEN))
    }

    pub(super) fn dynamic_headers_wire_tight_bound<'f>(
        &self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
    ) -> usize {
        let max_frame = self.peer_max_frame.max(1);
        let header_bytes = self
            .encoder
            .estimate_response_block_len_tight(status, fields, date_epoch);
        let header_frames = header_bytes.max(1).div_ceil(max_frame);
        header_bytes.saturating_add(header_frames.saturating_mul(frame::HEADER_LEN))
    }

    /// Computes total `HEADERS` + `CONTINUATION` wire byte upper bound in O(1)
    /// from a caller-precomputed conservative HPACK block upper bound.
    #[inline]
    pub(super) fn headers_wire_from_block_bound(&self, header_block_upper_bound: usize) -> usize {
        let max_frame = self.peer_max_frame.max(1);
        let header_frames = header_block_upper_bound.max(1).div_ceil(max_frame);
        header_block_upper_bound.saturating_add(header_frames.saturating_mul(frame::HEADER_LEN))
    }

    pub(super) fn data_wire_len(&self, payload_len: usize) -> usize {
        if payload_len == 0 {
            return 0;
        }
        let max_frame = self.peer_max_frame.max(1);
        let data_frames = payload_len.div_ceil(max_frame);
        payload_len.saturating_add(data_frames.saturating_mul(frame::HEADER_LEN))
    }

    pub(super) fn write_data_frames_end_stream(&mut self, stream_id: u32, payload: &[u8]) {
        let max_frame = self.peer_max_frame.max(1);
        let wire = self.data_wire_len(payload.len());
        self.out.inline_write_hint(wire, |out| {
            let mut chunks = payload.chunks(max_frame).peekable();
            while let Some(chunk) = chunks.next() {
                frame::data(out, stream_id, chunk, chunks.peek().is_none());
            }
        });
    }

    /// Writes `DATA` frames covering all of `payload` (ending with `END_STREAM`)
    /// without copying payload bytes or cloning `Arc` per frame: pushes a
    /// single [`super::OutputSegment::SharedDataRun`] that lazily emits 9-byte
    /// frame headers and zero-copy payload slices in `fill_output_slices_capped`.
    pub(super) fn write_data_frames_end_stream_shared(
        &mut self,
        stream_id: u32,
        payload: Arc<[u8]>,
    ) {
        let total = payload.len();
        if total == 0 {
            return;
        }
        let max_frame = self.peer_max_frame.max(1);
        self.out
            .push_shared_data_run(stream_id, payload, 0, total, max_frame, true);
    }

    pub(super) fn write_dynamic_headers<'f>(
        &mut self,
        id: u32,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        end_stream: bool,
    ) {
        let _ =
            self.write_dynamic_headers_tracked(id, status, fields, date_epoch, false, end_stream);
    }

    pub(super) fn write_dynamic_headers_tracked<'f>(
        &mut self,
        id: u32,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        stable_representation: bool,
        end_stream: bool,
    ) -> Option<IndexedFieldPlan> {
        self.block.clear();
        let all_indexed = self.encoder.encode_response_tracked(
            status,
            fields,
            date_epoch,
            stable_representation,
            &mut self.block,
        );
        let plan = if all_indexed && self.block.len() <= MAX_INDEXED_PLAN_BYTES {
            IndexedFieldPlan::from_encoded(
                self.encoder.encoder_id(),
                self.encoder.table_epoch(),
                date_epoch,
                &self.block,
            )
        } else {
            None
        };
        let max_frame = self.peer_max_frame;
        let wire = self.headers_wire_from_block_bound(self.block.len());
        let block = &self.block;
        self.out.inline_write_hint(wire, |out| {
            frame::headers(out, id, block, end_stream, max_frame)
        });
        self.trace.record(
            "tx HEADERS stream={a} status={b}",
            u64::from(id),
            u64::from(status),
        );
        plan
    }

    pub(super) fn write_dynamic_headers_and_data_inline_tracked<'f>(
        &mut self,
        id: u32,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        stable_representation: bool,
        payload: &[u8],
    ) -> Option<IndexedFieldPlan> {
        self.block.clear();
        let all_indexed = self.encoder.encode_response_tracked(
            status,
            fields,
            date_epoch,
            stable_representation,
            &mut self.block,
        );
        let plan = if all_indexed && self.block.len() <= MAX_INDEXED_PLAN_BYTES {
            IndexedFieldPlan::from_encoded(
                self.encoder.encoder_id(),
                self.encoder.table_epoch(),
                date_epoch,
                &self.block,
            )
        } else {
            None
        };
        let max_frame = self.peer_max_frame.max(1);
        if self.block.len() <= max_frame && payload.len() <= max_frame {
            let header_wire = frame::HEADER_LEN + self.block.len();
            let block = &self.block;
            self.out
                .append_terminal_response(id, header_wire, payload, |out| {
                    frame::write_header(out, block.len(), frame::HEADERS, frame::END_HEADERS, id);
                    out.extend_from_slice(block);
                });
        } else {
            let wire = self.headers_wire_from_block_bound(self.block.len());
            let block = &self.block;
            self.out
                .inline_write_hint(wire, |out| frame::headers(out, id, block, false, max_frame));
            self.write_data_frames_end_stream(id, payload);
        }
        self.trace.record(
            "tx HEADERS stream={a} status={b}",
            u64::from(id),
            u64::from(status),
        );
        plan
    }

    pub(super) fn write_indexed_plan_headers(
        &mut self,
        id: u32,
        plan: &IndexedFieldPlan,
        end_stream: bool,
    ) {
        let block = plan.as_bytes();
        let max_frame = self.peer_max_frame;
        let wire = self.headers_wire_from_block_bound(block.len());
        self.out.inline_write_hint(wire, |out| {
            frame::headers(out, id, block, end_stream, max_frame)
        });
        self.trace.record(
            "tx HEADERS stream={a} plan={b}",
            u64::from(id),
            block.len() as u64,
        );
    }

    /// Queues an RFC 7838 section 4 `ALTSVC` frame (`0x0a`) on stream 0 for
    /// `origin` and `alt_svc` when the connection is open and the payload fits
    /// within `peer_max_frame`.
    pub fn send_altsvc(&mut self, origin: &[u8], alt_svc: &[u8]) -> bool {
        if self.phase != Phase::Open {
            return false;
        }
        let max_frame = self.peer_max_frame;
        let wire = frame::HEADER_LEN + 2 + origin.len() + alt_svc.len();
        let mut queued = false;
        self.out.inline_write_hint(wire, |out| {
            queued = frame::altsvc(out, origin, alt_svc, max_frame);
        });
        if queued {
            self.trace.record(
                "tx ALTSVC origin_len={a} val_len={b}",
                origin.len() as u64,
                alt_svc.len() as u64,
            );
        }
        queued
    }

    /// Writes preencoded stateless HPACK `HEADERS` (flushing any pending
    /// encoder dynamic table size updates at offset 0) followed by
    /// `DATA(END_STREAM)` straight into `OutputQueue::inline`. When both the
    /// header block and `payload` fit inside `peer_max_frame`, emits both
    /// frames in one contiguous `inline_write` call (zero `Arc::clone`, zero
    /// `OutputSegment::Shared`, single iovec).
    pub(super) fn write_preencoded_headers_and_data_inline(
        &mut self,
        id: u32,
        blocks: &[&[u8]],
        payload: &[u8],
    ) {
        self.block.clear();
        // RFC 7541 sections 4.2 and 6.3: emit any pending table size updates
        // at offset 0 before the first header field.
        self.encoder.flush_table_size_updates(&mut self.block);
        let update_len = self.block.len();
        let blocks_len = blocks
            .iter()
            .fold(0usize, |acc, b| acc.saturating_add(b.len()));
        let total_len = update_len.saturating_add(blocks_len);
        let max_frame = self.peer_max_frame.max(1);
        if total_len <= max_frame && payload.len() <= max_frame {
            let header_wire = frame::HEADER_LEN + total_len;
            let update_slice = &self.block;
            self.out
                .append_terminal_response(id, header_wire, payload, |out| {
                    frame::write_header(out, total_len, frame::HEADERS, frame::END_HEADERS, id);
                    if update_len > 0 {
                        out.extend_from_slice(update_slice);
                    }
                    for block in blocks {
                        out.extend_from_slice(block);
                    }
                });
        } else {
            if total_len <= max_frame {
                let header_wire = frame::HEADER_LEN + total_len;
                let update_slice = &self.block;
                self.out.inline_write_hint(header_wire, |out| {
                    frame::write_header(out, total_len, frame::HEADERS, frame::END_HEADERS, id);
                    if update_len > 0 {
                        out.extend_from_slice(update_slice);
                    }
                    for block in blocks {
                        out.extend_from_slice(block);
                    }
                });
            } else {
                self.block.reserve(blocks_len);
                for block in blocks {
                    self.block.extend_from_slice(block);
                }
                let wire = self.headers_wire_from_block_bound(self.block.len());
                let block = &self.block;
                self.out.inline_write_hint(wire, |out| {
                    frame::headers(out, id, block, false, max_frame)
                });
            }
            self.write_data_frames_end_stream(id, payload);
        }
        self.trace.record(
            "tx HEADERS stream={a} preencoded={b}",
            u64::from(id),
            total_len as u64,
        );
    }

    pub(super) fn write_preencoded_headers(&mut self, id: u32, blocks: &[&[u8]], end_stream: bool) {
        self.block.clear();
        // RFC 7541 sections 4.2 and 6.3: emit any pending table size updates
        // at offset 0 before the first header field.
        self.encoder.flush_table_size_updates(&mut self.block);
        let update_len = self.block.len();
        let blocks_len = blocks
            .iter()
            .fold(0usize, |acc, b| acc.saturating_add(b.len()));
        let total_len = update_len.saturating_add(blocks_len);
        let max_frame = self.peer_max_frame;
        if total_len <= max_frame {
            let flags = frame::END_HEADERS | if end_stream { frame::END_STREAM } else { 0 };
            let header_wire = frame::HEADER_LEN + total_len;
            let update_slice = &self.block;
            self.out.inline_write_hint(header_wire, |out| {
                frame::write_header(out, total_len, frame::HEADERS, flags, id);
                if update_len > 0 {
                    out.extend_from_slice(update_slice);
                }
                for block in blocks {
                    out.extend_from_slice(block);
                }
            });
        } else {
            self.block.reserve(blocks_len);
            for block in blocks {
                self.block.extend_from_slice(block);
            }
            let wire = self.headers_wire_from_block_bound(self.block.len());
            let block = &self.block;
            self.out.inline_write_hint(wire, |out| {
                frame::headers(out, id, block, end_stream, max_frame)
            });
        }
        self.trace.record(
            "tx HEADERS stream={a} preencoded={b}",
            u64::from(id),
            total_len as u64,
        );
    }

    /// Queues response body bytes; [`Connection::flush`] sends them.
    pub fn queue_data(&mut self, id: u32, data: Vec<u8>) -> bool {
        self.queue_data_at(id, data, 0)
    }

    /// Queues response body bytes starting at `offset` within `data` without
    /// copying the payload; [`Connection::flush`] sends `&data[offset..]`.
    /// Returns `false` if `offset > data.len()` or the stream cannot accept data.
    pub fn queue_data_at(&mut self, id: u32, data: Vec<u8>, offset: usize) -> bool {
        self.queue_pending(id, ChunkBytes::Owned(data), offset)
    }

    /// Queues shared immutable response body bytes starting at `offset` within
    /// `data` without copying the payload; [`Connection::flush`] sends
    /// `&data[offset..]`. Returns `false` if `offset > data.len()` or the
    /// stream cannot accept data.
    pub fn queue_data_shared(&mut self, id: u32, data: Arc<[u8]>, offset: usize) -> bool {
        self.queue_pending(id, ChunkBytes::Shared(data), offset)
    }

    fn queue_pending(&mut self, id: u32, data: ChunkBytes, offset: usize) -> bool {
        let len = data.len();
        if offset > len {
            return false;
        }
        let conn_window = self.send_window;
        let Some(stream) = self.sendable(id) else {
            return false;
        };
        if !stream.responded || stream.end.is_some() {
            return false;
        }
        if offset < len {
            stream.pending.push_back(PendingChunk {
                data,
                start: offset,
            });
            if !stream.scheduled {
                if stream.is_runnable(conn_window) {
                    stream.scheduled = true;
                    self.ready.push_back(id);
                } else if !stream.in_blocked {
                    stream.in_blocked = true;
                    self.blocked.push_back(id);
                }
            }
        }
        true
    }

    /// Ends the response after the queued data, with trailer fields if any.
    pub fn queue_end<'f>(
        &mut self,
        id: u32,
        trailers: impl Iterator<Item = (&'f [u8], &'f [u8])>,
    ) -> bool {
        let conn_window = self.send_window;
        let Some(stream) = self.sendable(id) else {
            return false;
        };
        if !stream.responded || stream.end.is_some() {
            return false;
        }
        let mut packed = FieldList::default();
        for (name, value) in trailers {
            if !connection_specific(name) {
                packed.push(name, crate::h1::head::trim_ows(value));
            }
        }
        stream.end = Some(if packed.is_empty() {
            End::Plain
        } else {
            End::Trailers(packed)
        });
        if !stream.scheduled {
            if stream.is_runnable(conn_window) {
                stream.scheduled = true;
                self.ready.push_back(id);
            } else if !stream.in_blocked {
                stream.in_blocked = true;
                self.blocked.push_back(id);
            }
        }
        true
    }

    /// The handler consumed `n` request body bytes: their window returns.
    pub fn release(&mut self, id: u32, n: usize) {
        if self.phase == Phase::Failed {
            return;
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let n = n.min(stream.unreleased);
        stream.unreleased -= n;
        stream.recv_credit += n as u32;
        self.recv_credit += n as u32;
        self.return_stream_credit(id);
        self.return_connection_credit();
    }

    /// The handler gave up on the stream (for example its upstream failed).
    pub fn reset(&mut self, id: u32, code: ErrorCode) {
        if self.phase == Phase::Failed {
            return;
        }
        if self.streams.get(&id).is_some_and(|s| !s.closed()) {
            // Our own decision, not the peer's doing: no reset token spent.
            self.out
                .inline_write(|out| frame::rst_stream(out, id, code));
            let stream = self.streams.get_mut(&id).expect("present");
            stream.closed_by = Some(ClosedBy::Us);
            stream.recv_open = false;
            stream.send_open = false;
            stream.pending.clear();
            stream.end = None;
            self.after_close(id);
        }
    }

    /// The handler for `id` finished. A response it left unfinished is
    /// reset; a request body still arriving is stopped with NO_ERROR
    /// (section 8.1), which tells the client its complete response stands.
    pub fn app_done(&mut self, id: u32) {
        if self.phase == Phase::Failed {
            if let Some(stream) = self.streams.remove(&id) {
                self.finish_removed_stream(id, stream);
            }
            return;
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.app_done = true;
        if !stream.closed() {
            if !stream.responded || (stream.send_open && stream.end.is_none()) {
                self.reset(id, ErrorCode::Internal);
                return;
            }
            if !stream.send_open && stream.recv_open {
                self.stop_request_body(id);
                return;
            }
        }
        self.after_close(id);
    }

    fn stop_request_body(&mut self, id: u32) {
        if self.phase == Phase::Failed {
            return;
        }
        self.out
            .inline_write(|out| frame::rst_stream(out, id, ErrorCode::NoError));
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.recv_open = false;
            stream.closed_by = Some(ClosedBy::Us);
        }
        self.after_close(id);
    }

    /// We sent END_STREAM on `id`.
    fn ended(&mut self, id: u32) {
        let std::collections::hash_map::Entry::Occupied(mut entry) = self.streams.entry(id) else {
            return;
        };
        let stream = entry.get_mut();
        stream.send_open = false;
        if stream.recv_open && stream.app_done {
            self.stop_request_body(id);
        } else if stream.closed() && stream.app_done {
            let stream = entry.remove();
            self.finish_removed_stream(id, stream);
        }
    }

    /// Writes queued body data as far as flow control and the output budget
    /// allow, one quantum per stream in turn. Emits [`Event::Drained`] for
    /// every drained stream (preserving compatibility with existing drivers).
    pub fn flush(&mut self) {
        self.flush_inner(false);
    }

    /// Like [`Connection::flush`], except streams whose handler is already
    /// complete (`app_done == true`, such as flow-controlled fast-path static
    /// or module responses) aggregate their drained byte count into
    /// [`Connection::take_direct_drained`] instead of emitting per-stream
    /// [`Event::Drained`] events.
    pub fn flush_batched(&mut self) {
        self.flush_inner(true);
    }

    fn flush_inner(&mut self, batch_app_done: bool) {
        if self.phase == Phase::Failed {
            return;
        }
        if self.ready.is_empty() {
            self.reset_bypass_if_idle();
            return;
        }
        self.out.seal_terminal();
        let solo_stream = self.ready.len() == 1;
        let pass_target = if solo_stream {
            SINGLE_STREAM_FLUSH_BUDGET
        } else {
            FLUSH_TARGET_BYTES
        };
        let max_rounds = if solo_stream { 1 } else { MAX_FLUSH_ROUNDS };
        let mut flushed_payload = 0usize;
        // Stream that spent the final connection flow-control credit during
        // this flush pass. Deferring its push to `self.blocked` until after
        // remaining streams that received 0 bytes enter `self.blocked`
        // preserves strict round-robin fairness across connection WINDOW_UPDATEs.
        let mut conn_exhausted_spender: Option<u32> = None;
        let mut rounds = 0usize;
        let mut hit_output_cap = false;

        while rounds < max_rounds
            && !self.ready.is_empty()
            && flushed_payload < pass_target
            && !hit_output_cap
            && self.pending_output_len() < OUTPUT_HIGH_WATER
        {
            rounds += 1;
            let mut turns = self.ready.len();
            let mut round_progress = false;
            while turns > 0
                && flushed_payload < pass_target
                && !hit_output_cap
                && self.pending_output_len() < OUTPUT_HIGH_WATER
            {
                // Once a multi stream flush pass has already queued data, stop
                // before starting another turn when less than one full record
                // chunk fits under `OUTPUT_HIGH_WATER`.
                if !solo_stream
                    && flushed_payload > 0
                    && self
                        .pending_output_len()
                        .saturating_add(TLS_RECORD_CHUNK + frame::HEADER_LEN)
                        > OUTPUT_HIGH_WATER
                {
                    hit_output_cap = true;
                    break;
                }
                turns -= 1;
                let Some(id) = self.ready.pop_front() else {
                    break;
                };
                let max_frame = self.peer_max_frame.max(1);
                let stream_budget = if solo_stream {
                    SINGLE_STREAM_FLUSH_BUDGET
                } else {
                    MAX_STREAM_BURST
                };
                let Some(stream) = self.streams.get_mut(&id) else {
                    continue;
                };
                stream.scheduled = false;
                if !stream.send_open || stream.closed_by.is_some() {
                    continue;
                }
                let stream_app_done = stream.app_done;
                let mut sent = 0usize;
                let mut finished = false;
                let mut reset_oversized_trailers = false;
                loop {
                    if let Some(front) = stream.pending.front() {
                        let available = stream.send_window.min(self.send_window);
                        if available <= 0 || sent >= stream_budget {
                            break;
                        }
                        let wire_headroom =
                            OUTPUT_HIGH_WATER.saturating_sub(self.out.pending_len());
                        if wire_headroom < frame::HEADER_LEN + 1 {
                            hit_output_cap = true;
                            break;
                        }
                        let slice_len = front.data.len();
                        let seg_start = front.start;
                        let remaining = slice_len - seg_start;
                        let min_full = max_frame.min(TLS_RECORD_CHUNK);
                        if !solo_stream
                            && sent > 0
                            && remaining >= min_full
                            && wire_headroom < min_full + frame::HEADER_LEN
                        {
                            hit_output_cap = true;
                            break;
                        }
                        match &front.data {
                            ChunkBytes::Owned(buf) => {
                                let max_payload_for_out = wire_headroom - frame::HEADER_LEN;
                                let n = remaining
                                    .min(available as usize)
                                    .min(max_frame)
                                    .min(stream_budget - sent)
                                    .min(max_payload_for_out);
                                let seg_end = seg_start + n;
                                let chunk_done = seg_end == slice_len;
                                let last = chunk_done && stream.pending.len() == 1;
                                let end_here = last && matches!(stream.end, Some(End::Plain));
                                self.out.inline_write_hint(frame::HEADER_LEN + n, |out| {
                                    frame::data(out, id, &buf[seg_start..seg_end], end_here);
                                });
                                if chunk_done {
                                    stream.pending.pop_front();
                                } else if let Some(front) = stream.pending.front_mut() {
                                    front.start = seg_end;
                                }
                                stream.send_window -= n as i64;
                                self.send_window -= n as i64;
                                sent += n;
                                if end_here {
                                    stream.end = None;
                                    finished = true;
                                    break;
                                }
                            }
                            ChunkBytes::Shared(arc) => {
                                let full_wire = max_frame.saturating_add(frame::HEADER_LEN);
                                let full_frames = wire_headroom / full_wire;
                                let rem_wire = wire_headroom % full_wire;
                                let rem_payload = rem_wire.saturating_sub(frame::HEADER_LEN);
                                let full_payload = full_frames.saturating_mul(max_frame);
                                let max_payload_for_out = if !solo_stream
                                    && full_frames > 0
                                    && remaining.saturating_sub(full_payload) >= min_full
                                    && rem_payload < min_full
                                {
                                    full_payload
                                } else {
                                    full_payload.saturating_add(rem_payload)
                                };
                                let n = remaining
                                    .min(available as usize)
                                    .min(stream_budget - sent)
                                    .min(max_payload_for_out);
                                let seg_end = seg_start + n;
                                let chunk_done = seg_end == slice_len;
                                let last = chunk_done && stream.pending.len() == 1;
                                let end_here = last && matches!(stream.end, Some(End::Plain));
                                if chunk_done {
                                    let popped = stream.pending.pop_front().expect("checked front");
                                    if let ChunkBytes::Shared(owned_arc) = popped.data {
                                        self.out.push_shared_data_run(
                                            id, owned_arc, seg_start, seg_end, max_frame, end_here,
                                        );
                                    }
                                } else {
                                    let arc_clone = Arc::clone(arc);
                                    self.out.push_shared_data_run(
                                        id, arc_clone, seg_start, seg_end, max_frame, end_here,
                                    );
                                    if let Some(front) = stream.pending.front_mut() {
                                        front.start = seg_end;
                                    }
                                }
                                stream.send_window -= n as i64;
                                self.send_window -= n as i64;
                                sent += n;
                                if end_here {
                                    stream.end = None;
                                    finished = true;
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                    // All data is out: END_STREAM needs no window (section 6.9.1),
                    // while terminal DATA and trailer HEADERS still respect
                    // OUTPUT_HIGH_WATER before mutating encoder or output state.
                    match &stream.end {
                        Some(End::Plain) => {
                            let wire_headroom =
                                OUTPUT_HIGH_WATER.saturating_sub(self.out.pending_len());
                            if wire_headroom < frame::HEADER_LEN {
                                hit_output_cap = true;
                                break;
                            }
                            stream.end = None;
                            self.out.inline_write(|out| frame::data(out, id, &[], true));
                            finished = true;
                        }
                        Some(End::Trailers(fields)) => {
                            let wire_headroom =
                                OUTPUT_HIGH_WATER.saturating_sub(self.out.pending_len());
                            let block_bound = self
                                .encoder
                                .estimate_response_block_len(200, fields.iter(), false)
                                .saturating_sub(1);
                            let trailer_frames = block_bound.max(1).div_ceil(max_frame);
                            let trailer_wire_len = block_bound
                                .saturating_add(trailer_frames.saturating_mul(frame::HEADER_LEN));
                            if trailer_wire_len > OUTPUT_HIGH_WATER {
                                const RST_STREAM_WIRE_LEN: usize = frame::HEADER_LEN + 4;
                                let credit_threshold = (self.config.connection_window / 4).max(1);
                                let needed_headroom = if stream.app_done
                                    && self.phase != Phase::Failed
                                    && self.recv_credit.saturating_add(stream.unreleased as u32)
                                        >= credit_threshold
                                {
                                    RST_STREAM_WIRE_LEN * 2
                                } else {
                                    RST_STREAM_WIRE_LEN
                                };
                                if wire_headroom < needed_headroom {
                                    hit_output_cap = true;
                                    break;
                                }
                                stream.end = None;
                                reset_oversized_trailers = true;
                            } else {
                                if wire_headroom < trailer_wire_len {
                                    hit_output_cap = true;
                                    break;
                                }
                                if let Some(End::Trailers(fields)) = stream.end.take() {
                                    self.block.clear();
                                    self.encoder.encode(fields.iter(), &mut self.block);
                                    let wire = self.block.len().saturating_add(
                                        self.block
                                            .len()
                                            .max(1)
                                            .div_ceil(max_frame)
                                            .saturating_mul(frame::HEADER_LEN),
                                    );
                                    let block = &self.block;
                                    self.out.inline_write_hint(wire, |out| {
                                        frame::headers(out, id, block, true, max_frame)
                                    });
                                    finished = true;
                                }
                            }
                        }
                        None => {}
                    }
                    break;
                }
                if !finished && !reset_oversized_trailers {
                    if stream.is_runnable(self.send_window) {
                        stream.scheduled = true;
                        if hit_output_cap && sent == 0 {
                            self.ready.push_front(id);
                        } else {
                            self.ready.push_back(id);
                        }
                    } else if stream.has_output() && !stream.in_blocked {
                        stream.in_blocked = true;
                        if sent > 0 && self.send_window <= 0 {
                            debug_assert!(conn_exhausted_spender.is_none());
                            conn_exhausted_spender = Some(id);
                        } else {
                            self.blocked.push_back(id);
                        }
                    }
                }
                if sent > 0 || finished || reset_oversized_trailers {
                    flushed_payload = flushed_payload.saturating_add(sent);
                    round_progress = true;
                    self.record_queued_serviced(sent);
                }
                if sent > 0 {
                    if batch_app_done && stream_app_done {
                        self.record_direct_drained(sent);
                    } else {
                        self.events.push_back(Event::Drained {
                            stream: id,
                            bytes: sent,
                        });
                    }
                }
                if reset_oversized_trailers {
                    self.trace.record(
                        "tx RST_STREAM stream={a} code={b:x}",
                        u64::from(id),
                        u64::from(ErrorCode::Internal.to_u32()),
                    );
                    self.out
                        .inline_write(|out| frame::rst_stream(out, id, ErrorCode::Internal));
                    if let Some(stream) = self.streams.get_mut(&id) {
                        let was_open = !stream.closed();
                        stream.closed_by = Some(ClosedBy::Us);
                        stream.recv_open = false;
                        stream.send_open = false;
                        stream.pending.clear();
                        stream.end = None;
                        if was_open && !stream.app_done {
                            self.events.push_back(Event::Reset {
                                stream: id,
                                code: ErrorCode::Internal,
                            });
                        }
                    }
                    self.after_close(id);
                } else if finished {
                    self.ended(id);
                }
            }
            if !round_progress {
                break;
            }
        }
        if self.send_window <= 0 {
            // Move any remaining connection-window-blocked streams out of
            // `ready` in exact FIFO order BEFORE placing the spender at the
            // tail of `blocked`, keeping 0-window END_STREAM/trailer streams
            // runnable in `ready`.
            let remaining = self.ready.len();
            for _ in 0..remaining {
                let Some(rid) = self.ready.pop_front() else {
                    break;
                };
                let Some(stream) = self.streams.get_mut(&rid) else {
                    continue;
                };
                if stream.is_runnable(self.send_window) {
                    self.ready.push_back(rid);
                } else {
                    stream.scheduled = false;
                    if stream.send_open
                        && stream.closed_by.is_none()
                        && stream.has_output()
                        && !stream.in_blocked
                    {
                        stream.in_blocked = true;
                        self.blocked.push_back(rid);
                    }
                }
            }
        }
        if let Some(spender) = conn_exhausted_spender {
            self.blocked.push_back(spender);
        }
        self.reset_bypass_if_idle();
    }

    /// Starts a graceful shutdown (section 6.8): GOAWAY naming the highest
    /// possible stream, and a PING whose ACK proves the client saw it; the
    /// ACK then triggers the GOAWAY naming the real last stream.
    pub fn shutdown(&mut self) {
        if self.phase == Phase::Failed || self.goaway.is_some() || self.shutdown_ping.is_some() {
            return;
        }
        let marker = *b"nxgshut\0";
        self.out.inline_write(|out| {
            frame::goaway(out, 0x7fff_ffff, ErrorCode::NoError);
            frame::ping(out, marker, false);
        });
        self.shutdown_ping = Some(marker);
    }

    /// Ends a graceful shutdown now (the client did not answer the PING).
    pub fn shutdown_now(&mut self) {
        if self.phase == Phase::Failed || self.goaway.is_some() {
            return;
        }
        self.shutdown_ping = None;
        self.goaway = Some(self.highest);
        let highest = self.highest;
        self.out
            .inline_write(|out| frame::goaway(out, highest, ErrorCode::NoError));
    }
}

/// Formats an HTTP status code into a stack buffer (3 digits for normal
/// 100..=999 codes, up to 5 digits for arbitrary `u16`).
fn format_status(mut status: u16, buf: &mut [u8; 5]) -> &[u8] {
    if (100..=999).contains(&status) {
        buf[0] = b'0' + (status / 100) as u8;
        buf[1] = b'0' + ((status / 10) % 10) as u8;
        buf[2] = b'0' + (status % 10) as u8;
        return &buf[..3];
    }
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (status % 10) as u8;
        status /= 10;
        if status == 0 {
            return &buf[i..];
        }
    }
}

/// RFC 9113 section 8.2.2 and section 3.2: connection-specific fields that
/// never appear in HTTP/2 responses or trailers (including `te`, which is
/// forbidden in responses and trailers, and `http2-settings`).
fn connection_specific(name: &[u8]) -> bool {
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::{
        h2::{Config, PREFACE, frame::FrameHeader},
        hpack::{Decoder, Encoder},
    };

    #[test]
    fn format_status_matches_to_string() {
        for status in [0u16, 1, 99, 100, 200, 204, 304, 404, 503, 999, 1000, 65535] {
            let mut buf = [0u8; 5];
            assert_eq!(
                format_status(status, &mut buf),
                status.to_string().as_bytes()
            );
        }
    }

    #[test]
    fn queue_data_at_packed_trailers_and_output_cursor_round_trip() {
        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut client_dec = Decoder::new(4096);
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        let mut req_block = Vec::new();
        client_enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"app.test"),
                (b":path", b"/chunked"),
            ]
            .into_iter(),
            &mut req_block,
        );
        frame::headers(&mut init, 1, &req_block, true, 16_384);
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        // Consume server preface + SETTINGS ACK via cursor API in tiny steps.
        while !conn.output_slice().is_empty() {
            let step = conn.output_slice().len().min(7);
            conn.advance_output(step);
        }
        assert!(conn.output().is_empty());

        assert!(
            conn.send_response(
                1,
                200,
                [
                    (&b"content-type"[..], &b" application/octet-stream \t"[..]),
                    (b"connection", b"close"),
                    (b"te", b"trailers"),
                    (b"TE", b"gzip"),
                    (b"HTTP2-Settings", b"AAMAAABkAAQCAAAAAAIAAAAA"),
                ]
                .into_iter(),
                false,
            )
        );
        // Out-of-bounds offset fails closed; empty slice at `offset == len` is accepted.
        assert!(!conn.queue_data_at(1, vec![0xaa; 4], 5));
        assert!(conn.queue_data_at(1, vec![0xaa; 4], 4));

        // Queue two chunks with 9-byte leading headroom that must never leak.
        let mut first = vec![0xde; 9];
        let payload_a: Vec<u8> = (0..10_000).map(|i| (i * 13 % 251) as u8).collect();
        first.extend_from_slice(&payload_a);
        assert!(conn.queue_data_at(1, first, 9));

        let mut second = vec![0xad; 9];
        let payload_b: Vec<u8> = (0..12_000).map(|i| (i * 29 % 251) as u8).collect();
        second.extend_from_slice(&payload_b);
        assert!(conn.queue_data_at(1, second, 9));

        assert!(
            conn.queue_end(
                1,
                [
                    (&b"Grpc-Status"[..], &b" 0 "[..]),
                    (b"Transfer-Encoding", b"chunked"),
                    (b"TE", b"trailers"),
                    (b"HTTP2-Settings", b"AAMAAABkAAQCAAAAAAIAAAAA"),
                    (b"x-digest", b"sha256=ok"),
                ]
                .into_iter(),
            )
        );

        let mut wire = Vec::new();
        for _ in 0..8 {
            conn.flush();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len().min(1024);
                wire.extend_from_slice(&conn.output_slice()[..n]);
                conn.advance_output(n);
            }
        }
        assert!(conn.output_slice().is_empty());
        assert!(!conn.has_pending_output());

        let mut rest = wire.as_slice();
        let mut headers = Vec::new();
        let mut trailers = Vec::new();
        let mut body = Vec::new();
        let mut saw_end = false;
        while rest.len() >= frame::HEADER_LEN {
            let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + hdr.length as usize;
            let payload = &rest[frame::HEADER_LEN..end];
            rest = &rest[end..];
            match hdr.kind {
                frame::HEADERS => {
                    let mut list = FieldList::default();
                    client_dec.decode(payload, 64 * 1024, &mut list).unwrap();
                    let pairs: Vec<(Vec<u8>, Vec<u8>)> =
                        list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                    if hdr.has(frame::END_STREAM) {
                        trailers = pairs;
                        saw_end = true;
                    } else {
                        headers = pairs;
                    }
                }
                frame::DATA => body.extend_from_slice(payload),
                _ => {}
            }
        }
        assert!(rest.is_empty());
        assert!(saw_end);
        assert_eq!(
            headers,
            [
                (b":status".to_vec(), b"200".to_vec()),
                (
                    b"content-type".to_vec(),
                    b"application/octet-stream".to_vec()
                ),
            ]
        );
        let mut expected_body = payload_a;
        expected_body.extend_from_slice(&payload_b);
        assert_eq!(body, expected_body);
        assert_eq!(
            trailers,
            [
                (b"grpc-status".to_vec(), b"0".to_vec()),
                (b"x-digest".to_vec(), b"sha256=ok".to_vec()),
            ]
        );
    }

    #[test]
    fn queue_data_shared_streams_without_copy_and_validates_offset() {
        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        let mut req_block = Vec::new();
        client_enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"app.test"),
                (b":path", b"/shared"),
            ]
            .into_iter(),
            &mut req_block,
        );
        frame::headers(&mut init, 1, &req_block, true, 16_384);
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        conn.advance_output(conn.output_slice().len());

        assert!(conn.send_response(1, 200, std::iter::empty(), false));
        let shared: Arc<[u8]> = Arc::from(
            (0..24_000)
                .map(|i| (i * 17 % 251) as u8)
                .collect::<Vec<_>>(),
        );
        assert!(!conn.queue_data_shared(1, Arc::clone(&shared), shared.len() + 1));
        assert!(conn.queue_data_shared(1, Arc::clone(&shared), shared.len()));
        assert!(conn.queue_data_shared(1, Arc::clone(&shared), 100));
        assert!(conn.queue_end(1, std::iter::empty()));

        let mut wire = Vec::new();
        for _ in 0..8 {
            conn.flush();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
        }
        let mut rest = wire.as_slice();
        let mut body = Vec::new();
        let mut saw_end = false;
        while rest.len() >= frame::HEADER_LEN {
            let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + hdr.length as usize;
            let payload = &rest[frame::HEADER_LEN..end];
            rest = &rest[end..];
            if hdr.kind == frame::DATA {
                body.extend_from_slice(payload);
                saw_end |= hdr.has(frame::END_STREAM);
            }
        }
        assert!(rest.is_empty());
        assert!(saw_end);
        assert_eq!(body, &shared[100..]);
    }

    #[test]
    fn queue_data_shared_flow_control_window_update_interleaving_and_mid_body_reset() {
        use std::collections::HashMap;

        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut init = PREFACE.to_vec();
        frame::settings(&mut init, &[]);
        for &(id, path) in &[(1u32, "/s1"), (3, "/s3"), (5, "/s5")] {
            let mut req_block = Vec::new();
            client_enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", path.as_bytes()),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init, id, &req_block, true, 16_384);
        }
        assert_eq!(conn.recv(&init, Instant::now()), init.len());
        conn.advance_output(conn.output_slice().len());
        while conn.poll_event().is_some() {}

        // Three large shared responses, each exceeding the initial 65,535-byte
        // HTTP/2 flow-control window.
        let shared1: Arc<[u8]> = Arc::from(
            (0..90_000usize)
                .map(|i| ((i.wrapping_mul(13) + 1) % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let shared3: Arc<[u8]> = Arc::from(
            (0..80_000usize)
                .map(|i| ((i.wrapping_mul(29) + 3) % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let shared5: Arc<[u8]> = Arc::from(
            (0..75_000usize)
                .map(|i| ((i.wrapping_mul(41) + 7) % 251) as u8)
                .collect::<Vec<_>>(),
        );

        for id in [1u32, 3, 5] {
            assert!(conn.send_response(id, 200, std::iter::empty(), false));
        }
        assert!(conn.queue_data_shared(1, Arc::clone(&shared1), 123));
        assert!(conn.queue_data_shared(3, Arc::clone(&shared3), 0));
        assert!(conn.queue_data_shared(5, Arc::clone(&shared5), 50));
        for id in [1u32, 3, 5] {
            assert!(conn.queue_end(id, std::iter::empty()));
        }

        let mut bodies: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut ended: HashMap<u32, bool> = HashMap::new();
        let mut drained: HashMap<u32, usize> = HashMap::new();
        let mut frame_order: Vec<u32> = Vec::new();
        let mut saw_reset3 = false;

        let drain_step = |conn: &mut Connection,
                          bodies: &mut HashMap<u32, Vec<u8>>,
                          ended: &mut HashMap<u32, bool>,
                          drained: &mut HashMap<u32, usize>,
                          frame_order: &mut Vec<u32>,
                          saw_reset3: &mut bool| {
            conn.flush();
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
                let payload = &rest[frame::HEADER_LEN..end];
                rest = &rest[end..];
                if hdr.kind == frame::DATA {
                    frame_order.push(hdr.stream);
                    bodies
                        .entry(hdr.stream)
                        .or_default()
                        .extend_from_slice(payload);
                    if hdr.has(frame::END_STREAM) {
                        ended.insert(hdr.stream, true);
                    }
                }
            }
            assert!(rest.is_empty());
            while let Some(ev) = conn.poll_event() {
                match ev {
                    Event::Drained { stream, bytes } => {
                        *drained.entry(stream).or_insert(0) += bytes;
                    }
                    Event::Reset { stream: 3, .. } => *saw_reset3 = true,
                    _ => {}
                }
            }
        };

        // Phase 1a: Flush until initial 65,535-byte connection window is exhausted.
        for _ in 0..8 {
            drain_step(
                &mut conn,
                &mut bodies,
                &mut ended,
                &mut drained,
                &mut frame_order,
                &mut saw_reset3,
            );
        }
        let phase1_total: usize = bodies.values().map(Vec::len).sum();
        assert_eq!(
            phase1_total, 65_535,
            "must stop cleanly at initial 65,535-byte flow-control window"
        );
        assert!(ended.is_empty(), "no stream may end before full body fits");

        // Phase 1b: Grant 40,000 bytes of connection window so blocked stream 3
        // advances ahead of stream 1, verifying fair interleaving across bursts.
        let mut wu_phase1 = Vec::new();
        frame::window_update(&mut wu_phase1, 0, 40_000);
        assert_eq!(conn.recv(&wu_phase1, Instant::now()), wu_phase1.len());
        drain_step(
            &mut conn,
            &mut bodies,
            &mut ended,
            &mut drained,
            &mut frame_order,
            &mut saw_reset3,
        );
        assert!(
            frame_order.windows(2).any(|w| w[0] != w[1]),
            "streams must interleave across bursts/windows: {frame_order:?}"
        );
        for (&s, body) in &bodies {
            assert_eq!(drained.get(&s).copied().unwrap_or(0), body.len());
        }

        // Phase 2: Peer resets stream 3 mid-body.
        let s3_before_reset = bodies.get(&3).map_or(0, Vec::len);
        assert!(s3_before_reset > 0 && s3_before_reset < shared3.len());
        let mut rst = Vec::new();
        frame::rst_stream(&mut rst, 3, ErrorCode::Cancel);
        assert_eq!(conn.recv(&rst, Instant::now()), rst.len());
        drain_step(
            &mut conn,
            &mut bodies,
            &mut ended,
            &mut drained,
            &mut frame_order,
            &mut saw_reset3,
        );
        assert!(saw_reset3, "must report Reset event for stream 3");
        assert!(
            !conn.queue_data_shared(3, Arc::clone(&shared3), 0),
            "reset stream must reject further shared data"
        );
        conn.app_done(3);

        // Phase 3: Feed incremental WINDOW_UPDATEs for connection + streams 1 & 5
        // and verify seamless resumption to completion with zero bytes on stream 3.
        for &(conn_inc, s1_inc, s5_inc) in &[
            (40_000u32, 32_768u32, 32_768u32),
            (65_536, 40_000, 40_000),
            (131_072, 65_536, 65_536),
        ] {
            let mut updates = Vec::new();
            frame::window_update(&mut updates, 0, conn_inc);
            frame::window_update(&mut updates, 1, s1_inc);
            frame::window_update(&mut updates, 5, s5_inc);
            assert_eq!(conn.recv(&updates, Instant::now()), updates.len());
            for _ in 0..16 {
                drain_step(
                    &mut conn,
                    &mut bodies,
                    &mut ended,
                    &mut drained,
                    &mut frame_order,
                    &mut saw_reset3,
                );
            }
        }

        assert!(conn.failure().is_none());
        assert_eq!(ended.get(&1), Some(&true));
        assert_eq!(ended.get(&5), Some(&true));
        assert_ne!(ended.get(&3), Some(&true));
        assert_eq!(
            bodies.get(&3).map_or(0, Vec::len),
            s3_before_reset,
            "reset stream 3 must emit zero further DATA frames"
        );
        assert_eq!(bodies.get(&1).unwrap().as_slice(), &shared1[123..]);
        assert_eq!(bodies.get(&5).unwrap().as_slice(), &shared5[50..]);
        assert_eq!(drained.get(&1).copied(), Some(shared1.len() - 123));
        assert_eq!(drained.get(&5).copied(), Some(shared5.len() - 50));

        conn.app_done(1);
        conn.app_done(5);
        assert_eq!(conn.active_streams(), 0);
    }

    #[test]
    fn connection_window_updates_preserve_round_robin_fairness_without_starvation() {
        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let now = Instant::now();
        let mut init = PREFACE.to_vec();
        // Give each stream a large 1 MiB stream window so ONLY the connection
        // window limits throughput.
        frame::settings(
            &mut init,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
        );
        for &(id, path) in &[(1u32, "/a"), (3, "/b")] {
            let mut req_block = Vec::new();
            client_enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", path.as_bytes()),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init, id, &req_block, true, 16_384);
        }
        assert_eq!(conn.recv(&init, now), init.len());
        conn.advance_output(conn.pending_output_len());
        while conn.poll_event().is_some() {}

        let body_a = vec![b'A'; 128 * 1024];
        let body_b = vec![b'B'; 128 * 1024];
        assert!(conn.send_response(1, 200, std::iter::empty(), false));
        assert!(conn.send_response(3, 200, std::iter::empty(), false));
        assert!(conn.queue_data(1, body_a));
        assert!(conn.queue_data(3, body_b));
        assert!(conn.queue_end(1, std::iter::empty()));
        assert!(conn.queue_end(3, std::iter::empty()));

        // Drain initial 65,535-byte connection window completely.
        for _ in 0..4 {
            conn.flush();
            conn.advance_output(conn.pending_output_len());
            while conn.poll_event().is_some() {}
        }
        assert!(
            !conn.has_runnable_output(),
            "both streams must be blocked once connection window hits 0"
        );

        // Now grant eight consecutive 16 KiB connection WINDOW_UPDATEs.
        // Without fairness preservation, stream 1 would starve stream 3 for all 8 updates!
        let mut winners = Vec::new();
        for _ in 0..8 {
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 0, TLS_RECORD_CHUNK as u32);
            assert_eq!(conn.recv(&wu, now), wu.len());
            conn.flush();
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
                rest = &rest[end..];
                if hdr.kind == frame::DATA && hdr.length > 0 {
                    winners.push(hdr.stream);
                }
            }
            assert!(rest.is_empty());
            while conn.poll_event().is_some() {}
        }
        assert_eq!(
            winners,
            vec![3, 1, 3, 1, 3, 1, 3, 1],
            "repeated 16 KiB connection WINDOW_UPDATEs must alternate streams 3 and 1 fairly after stream 1 spent the initial 65,535 B window"
        );

        // Also check 3 streams with 24 KiB (1.5 * QUANTUM) updates: every stream
        // must make balanced progress with zero starvation.
        let mut conn3 = Connection::new(Config::default());
        let mut enc3 = Encoder::new();
        let mut init3 = PREFACE.to_vec();
        frame::settings(
            &mut init3,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
        );
        for &(id, path) in &[(1u32, "/1"), (3, "/3"), (5, "/5")] {
            let mut req_block = Vec::new();
            enc3.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", path.as_bytes()),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init3, id, &req_block, true, 16_384);
        }
        assert_eq!(conn3.recv(&init3, now), init3.len());
        conn3.advance_output(conn3.pending_output_len());
        for id in [1u32, 3, 5] {
            assert!(conn3.send_response(id, 200, std::iter::empty(), false));
            assert!(conn3.queue_data(id, vec![b'X'; 128 * 1024]));
            assert!(conn3.queue_end(id, std::iter::empty()));
        }
        for _ in 0..4 {
            conn3.flush();
            conn3.advance_output(conn3.pending_output_len());
        }
        let mut per_stream = [0usize; 3];
        for _ in 0..6 {
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 0, 24 * 1024);
            assert_eq!(conn3.recv(&wu, now), wu.len());
            conn3.flush();
            let mut wire = Vec::new();
            while !conn3.output_slice().is_empty() {
                let n = conn3.output_slice().len();
                wire.extend_from_slice(conn3.output_slice());
                conn3.advance_output(n);
            }
            let mut rest = wire.as_slice();
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                rest = &rest[end..];
                if hdr.kind == frame::DATA {
                    let idx = ((hdr.stream - 1) / 2) as usize;
                    per_stream[idx] += hdr.length as usize;
                }
            }
        }
        assert_eq!(
            per_stream,
            [48 * 1024, 48 * 1024, 48 * 1024],
            "3 streams under 24 KiB updates must split 144 KiB identically"
        );
    }

    #[test]
    fn multi_round_scheduler_eliminates_tail_fragmentation_and_interleaves_fairly() {
        let now = Instant::now();
        let make_conn = |ids: &[u32]| {
            let mut conn = Connection::new(Config::default());
            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(
                &mut init,
                &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
            );
            frame::window_update(&mut init, 0, 2 * 1024 * 1024);
            for &id in ids {
                let path = format!("/s{id}");
                let mut req_block = Vec::new();
                enc.encode(
                    [
                        (&b":method"[..], &b"GET"[..]),
                        (b":scheme", b"https"),
                        (b":authority", b"app.test"),
                        (b":path", path.as_bytes()),
                    ]
                    .into_iter(),
                    &mut req_block,
                );
                frame::headers(&mut init, id, &req_block, true, 16_384);
            }
            assert_eq!(conn.recv(&init, now), init.len());
            conn.advance_output(conn.pending_output_len());
            while conn.poll_event().is_some() {}
            conn
        };

        let parse_data_frames = |conn: &mut Connection| -> Vec<(u32, usize, bool)> {
            let mut wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            let mut out = Vec::new();
            let mut rest = wire.as_slice();
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                rest = &rest[end..];
                if hdr.kind == frame::DATA {
                    out.push((hdr.stream, hdr.length as usize, hdr.has(frame::END_STREAM)));
                }
            }
            assert!(rest.is_empty());
            out
        };

        // (a1) Three 17 KiB streams (51 KiB total): with finish-oriented 80 KiB
        // MAX_STREAM_BURST, each 17 KiB stream completes in one visit and all
        // three finish in a single flush pass.
        let mut conn = make_conn(&[1, 3, 5]);
        for id in [1u32, 3, 5] {
            assert!(conn.send_response(id, 200, std::iter::empty(), false));
            assert!(conn.queue_data(id, vec![b'a'; 17 * 1024]));
            assert!(conn.queue_end(id, std::iter::empty()));
        }
        conn.advance_output(conn.pending_output_len());
        conn.flush();
        let frames = parse_data_frames(&mut conn);
        assert_eq!(
            frames,
            vec![
                (1, 16 * 1024, false),
                (1, 1024, true),
                (3, 16 * 1024, false),
                (3, 1024, true),
                (5, 16 * 1024, false),
                (5, 1024, true),
            ],
            "3 x 17 KiB streams must each finish in one burst within one flush pass"
        );
        assert!(!conn.has_runnable_output());

        // (a2) One small stream (2 KiB) + one large stream (256 KiB): multi round
        // fills 242 KiB (2 KiB + 15 full 16 KiB frames) in one flush call before
        // stopping ahead of OUTPUT_HIGH_WATER without a tiny trailing fragment,
        // leaving 16 KiB on stream 3 still runnable.
        let mut conn2 = make_conn(&[1, 3]);
        assert!(conn2.send_response(1, 200, std::iter::empty(), false));
        assert!(conn2.send_response(3, 200, std::iter::empty(), false));
        assert!(conn2.queue_data(1, vec![b'S'; 2 * 1024]));
        assert!(conn2.queue_end(1, std::iter::empty()));
        assert!(conn2.queue_data(3, vec![b'L'; 256 * 1024]));
        assert!(conn2.queue_end(3, std::iter::empty()));
        conn2.advance_output(conn2.pending_output_len());
        conn2.flush();
        let frames2 = parse_data_frames(&mut conn2);
        let total2: usize = frames2.iter().map(|&(_, len, _)| len).sum();
        assert_eq!(total2, 2 * 1024 + 15 * TLS_RECORD_CHUNK);
        let mut expected_frames2 = vec![(1, 2 * 1024, true)];
        expected_frames2.extend(std::iter::repeat_n((3, 16 * 1024, false), 15));
        assert_eq!(frames2, expected_frames2);
        assert!(conn2.has_runnable_output());

        // (b) Six 48 KiB streams (288 KiB total): with finish-oriented 80 KiB
        // MAX_STREAM_BURST, first flush finishes streams 1, 3, 5, 7, 9 cleanly
        // (240 KiB, stopping ahead of OUTPUT_HIGH_WATER), and second pass
        // completes stream 11 with zero starvation.
        let ids6 = [1u32, 3, 5, 7, 9, 11];
        let mut conn6 = make_conn(&ids6);
        for id in ids6 {
            assert!(conn6.send_response(id, 200, std::iter::empty(), false));
            assert!(conn6.queue_data(id, vec![b'R'; 48 * 1024]));
            assert!(conn6.queue_end(id, std::iter::empty()));
        }
        conn6.advance_output(conn6.pending_output_len());

        conn6.flush();
        assert_eq!(
            parse_data_frames(&mut conn6),
            vec![
                (1, 16 * 1024, false),
                (1, 16 * 1024, false),
                (1, 16 * 1024, true),
                (3, 16 * 1024, false),
                (3, 16 * 1024, false),
                (3, 16 * 1024, true),
                (5, 16 * 1024, false),
                (5, 16 * 1024, false),
                (5, 16 * 1024, true),
                (7, 16 * 1024, false),
                (7, 16 * 1024, false),
                (7, 16 * 1024, true),
                (9, 16 * 1024, false),
                (9, 16 * 1024, false),
                (9, 16 * 1024, true),
            ]
        );
        conn6.flush();
        assert_eq!(
            parse_data_frames(&mut conn6),
            vec![
                (11, 16 * 1024, false),
                (11, 16 * 1024, false),
                (11, 16 * 1024, true),
            ]
        );
        assert!(!conn6.has_runnable_output());

        // (c) OUTPUT_HIGH_WATER cap and zero-window blocking/wakeup never overflow or loop.
        let mut conn_cap = make_conn(&[1, 3]);
        assert!(conn_cap.send_response(1, 200, std::iter::empty(), false));
        assert!(conn_cap.send_response(3, 200, std::iter::empty(), false));
        conn_cap.advance_output(conn_cap.pending_output_len());
        // Pre-fill output queue to leave room for exactly two 16 KiB frames (36 KiB headroom).
        let prefill_len = OUTPUT_HIGH_WATER - (36 * 1024);
        conn_cap
            .out
            .inline_write(|buf| buf.resize(buf.len() + prefill_len, 0));
        assert_eq!(conn_cap.pending_output_len(), prefill_len);
        assert!(conn_cap.queue_data(1, vec![b'C'; 48 * 1024]));
        assert!(conn_cap.queue_end(1, std::iter::empty()));
        assert!(conn_cap.queue_data(3, vec![b'D'; 48 * 1024]));
        assert!(conn_cap.queue_end(3, std::iter::empty()));
        conn_cap.flush();
        assert_eq!(
            conn_cap.pending_output_len(),
            prefill_len + 2 * (TLS_RECORD_CHUNK + frame::HEADER_LEN),
            "multi-round flush must stop before a third full frame crosses OUTPUT_HIGH_WATER"
        );
        assert!(conn_cap.pending_output_len() <= OUTPUT_HIGH_WATER);
        // Pre-fill to exact OUTPUT_HIGH_WATER: flush must emit 0 bytes with zero spin.
        let pad = OUTPUT_HIGH_WATER - conn_cap.pending_output_len();
        conn_cap
            .out
            .inline_write(|buf| buf.resize(buf.len() + pad, 0));
        assert_eq!(conn_cap.pending_output_len(), OUTPUT_HIGH_WATER);
        conn_cap.flush();
        assert_eq!(conn_cap.pending_output_len(), OUTPUT_HIGH_WATER);

        // Zero stream window + zero connection window with a 0-window END_STREAM stream behind.
        let mut conn_zero = Connection::new(Config::default());
        let mut enc_z = Encoder::new();
        let mut init_z = PREFACE.to_vec();
        // Peer initial stream window = 0!
        frame::settings(&mut init_z, &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 0)]);
        for &(id, path) in &[(1u32, "/z1"), (3, "/z3")] {
            let mut req_block = Vec::new();
            enc_z.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", path.as_bytes()),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init_z, id, &req_block, true, 16_384);
        }
        assert_eq!(conn_zero.recv(&init_z, now), init_z.len());
        conn_zero.advance_output(conn_zero.pending_output_len());
        assert!(conn_zero.send_response(1, 200, std::iter::empty(), false));
        assert!(conn_zero.queue_data(1, vec![b'Z'; 1024]));
        assert!(conn_zero.queue_end(1, std::iter::empty()));
        // Stream 3 has only empty END_STREAM (0-window runnable).
        assert!(conn_zero.send_response(3, 200, std::iter::empty(), false));
        assert!(conn_zero.queue_end(3, std::iter::empty()));
        conn_zero.advance_output(conn_zero.pending_output_len());

        conn_zero.flush();
        // Stream 1 moved directly to blocked; stream 3 finished with 0-byte END_STREAM.
        let z_frames = parse_data_frames(&mut conn_zero);
        assert_eq!(z_frames, vec![(3, 0, true)]);
        assert!(!conn_zero.has_runnable_output());
        assert!(conn_zero.has_pending_output());

        // Waking stream 1 with a stream WINDOW_UPDATE delivers all 1024 bytes + END_STREAM.
        let mut wu = Vec::new();
        frame::window_update(&mut wu, 1, 1024);
        assert_eq!(conn_zero.recv(&wu, now), wu.len());
        assert!(conn_zero.has_runnable_output());
        conn_zero.flush();
        assert_eq!(parse_data_frames(&mut conn_zero), vec![(1, 1024, true)]);
        assert!(!conn_zero.has_pending_output());
    }

    #[test]
    fn flush_strictly_enforces_output_high_water_boundaries() {
        let now = Instant::now();
        let make_conn = |ids: &[u32]| {
            let mut conn = Connection::new(Config::default());
            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(
                &mut init,
                &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
            );
            frame::window_update(&mut init, 0, 2 << 20);
            for &id in ids {
                let path = format!("/hw{id}");
                let mut req_block = Vec::new();
                enc.encode(
                    [
                        (&b":method"[..], &b"GET"[..]),
                        (b":scheme", b"https"),
                        (b":authority", b"app.test"),
                        (b":path", path.as_bytes()),
                    ]
                    .into_iter(),
                    &mut req_block,
                );
                frame::headers(&mut init, id, &req_block, true, 16_384);
            }
            assert_eq!(conn.recv(&init, now), init.len());
            conn.advance_output(conn.pending_output_len());
            while conn.poll_event().is_some() {}
            conn
        };

        let drain_wire = |conn: &mut Connection| -> Vec<u8> {
            let mut wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            wire
        };

        // 1. Prefilled to OUTPUT_HIGH_WATER - 1 (1 byte headroom) and
        //    OUTPUT_HIGH_WATER - HEADER_LEN (9 bytes headroom): flushing a
        //    16 KiB stream (owned and shared) emits 0 bytes and keeps the
        //    stream runnable in `ready`.
        for use_shared in [false, true] {
            for headroom in [1usize, frame::HEADER_LEN] {
                let mut conn = make_conn(&[1]);
                assert!(conn.send_response(1, 200, std::iter::empty(), false));
                conn.advance_output(conn.pending_output_len());
                let prefill = OUTPUT_HIGH_WATER - headroom;
                conn.out
                    .inline_write(|buf| buf.resize(buf.len() + prefill, 0));
                let body: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
                if use_shared {
                    assert!(conn.queue_data_shared(1, Arc::from(body.as_slice()), 0));
                } else {
                    assert!(conn.queue_data(1, body.clone()));
                }
                assert!(conn.queue_end(1, std::iter::empty()));

                conn.flush();
                assert_eq!(
                    conn.pending_output_len(),
                    prefill,
                    "headroom={headroom} shared={use_shared}: flush must emit 0 bytes"
                );
                assert!(conn.pending_output_len() <= OUTPUT_HIGH_WATER);
                assert!(conn.has_runnable_output());

                // Draining prefill allows full 16 KiB + END_STREAM to flush intact.
                conn.advance_output(prefill);
                conn.flush();
                let wire = drain_wire(&mut conn);
                let hdr = FrameHeader::parse(wire[..frame::HEADER_LEN].try_into().unwrap());
                assert_eq!(hdr.kind, frame::DATA);
                assert_eq!(hdr.length as usize, body.len());
                assert!(hdr.has(frame::END_STREAM));
                assert_eq!(&wire[frame::HEADER_LEN..], body.as_slice());
                assert!(!conn.has_pending_output());
            }
        }

        // 2. Prefilled to exact OUTPUT_HIGH_WATER - (HEADER_LEN + 100):
        //    emits at most 100 payload bytes (exact OUTPUT_HIGH_WATER total).
        for use_shared in [false, true] {
            let mut conn = make_conn(&[1]);
            assert!(conn.send_response(1, 200, std::iter::empty(), false));
            conn.advance_output(conn.pending_output_len());
            let prefill = OUTPUT_HIGH_WATER - (frame::HEADER_LEN + 100);
            conn.out
                .inline_write(|buf| buf.resize(buf.len() + prefill, 0));
            let body: Vec<u8> = (0..16 * 1024).map(|i| ((i * 7) % 251) as u8).collect();
            if use_shared {
                assert!(conn.queue_data_shared(1, Arc::from(body.as_slice()), 0));
            } else {
                assert!(conn.queue_data(1, body.clone()));
            }
            assert!(conn.queue_end(1, std::iter::empty()));

            conn.flush();
            assert_eq!(
                conn.pending_output_len(),
                OUTPUT_HIGH_WATER,
                "shared={use_shared}: must clamp payload to 100 bytes at exact watermark"
            );
            assert!(conn.has_runnable_output());
            conn.advance_output(prefill);
            let part1 = drain_wire(&mut conn);
            let hdr1 = FrameHeader::parse(part1[..frame::HEADER_LEN].try_into().unwrap());
            assert_eq!(hdr1.kind, frame::DATA);
            assert_eq!(hdr1.length, 100);
            assert!(!hdr1.has(frame::END_STREAM));
            let mut received = part1[frame::HEADER_LEN..].to_vec();

            conn.flush();
            let part2 = drain_wire(&mut conn);
            let hdr2 = FrameHeader::parse(part2[..frame::HEADER_LEN].try_into().unwrap());
            assert_eq!(hdr2.kind, frame::DATA);
            assert_eq!(hdr2.length as usize, body.len() - 100);
            assert!(hdr2.has(frame::END_STREAM));
            received.extend_from_slice(&part2[frame::HEADER_LEN..]);
            assert_eq!(received, body);
            assert!(!conn.has_pending_output());
        }

        // 3. Multiple small pending chunks (two 8 KiB chunks in one turn) near
        //    OUTPUT_HIGH_WATER where two 9 byte headers would overflow if unchecked.
        for use_shared in [false, true] {
            let mut conn = make_conn(&[1, 3]);
            assert!(conn.send_response(1, 200, std::iter::empty(), false));
            assert!(conn.send_response(3, 200, std::iter::empty(), false));
            conn.advance_output(conn.pending_output_len());

            // Exact headroom for one 16 KiB frame on stream 1 plus 16,393 bytes
            // for stream 3 (fits one 16 KiB frame, NOT two 8 KiB frames with two
            // 9 byte headers!).
            let headroom = 2 * (TLS_RECORD_CHUNK + frame::HEADER_LEN);
            let prefill = OUTPUT_HIGH_WATER - headroom;
            conn.out
                .inline_write(|buf| buf.resize(buf.len() + prefill, 0));

            let s1_body = vec![b'A'; 16 * 1024];
            let s3_chunk1 = vec![b'B'; 8 * 1024];
            let s3_chunk2 = vec![b'C'; 8 * 1024];
            assert!(conn.queue_data(1, s1_body.clone()));
            assert!(conn.queue_end(1, std::iter::empty()));
            if use_shared {
                assert!(conn.queue_data_shared(3, Arc::from(s3_chunk1.as_slice()), 0));
                assert!(conn.queue_data_shared(3, Arc::from(s3_chunk2.as_slice()), 0));
            } else {
                assert!(conn.queue_data(3, s3_chunk1.clone()));
                assert!(conn.queue_data(3, s3_chunk2.clone()));
            }
            assert!(conn.queue_end(3, std::iter::empty()));

            conn.flush();
            assert_eq!(
                conn.pending_output_len(),
                OUTPUT_HIGH_WATER,
                "shared={use_shared}: fragmented two chunk turn must stay <= OUTPUT_HIGH_WATER"
            );
            assert!(conn.has_runnable_output());

            conn.advance_output(prefill);
            let mut all_wire = drain_wire(&mut conn);
            conn.flush();
            all_wire.extend_from_slice(&drain_wire(&mut conn));
            assert!(!conn.has_pending_output());

            let mut rest = all_wire.as_slice();
            let mut got1 = Vec::new();
            let mut got3 = Vec::new();
            let mut end1 = false;
            let mut end3 = false;
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                let payload = &rest[frame::HEADER_LEN..end];
                rest = &rest[end..];
                if hdr.kind == frame::DATA {
                    if hdr.stream == 1 {
                        got1.extend_from_slice(payload);
                        end1 |= hdr.has(frame::END_STREAM);
                    } else if hdr.stream == 3 {
                        got3.extend_from_slice(payload);
                        end3 |= hdr.has(frame::END_STREAM);
                    }
                }
            }
            assert!(rest.is_empty());
            assert!(end1 && end3);
            assert_eq!(got1, s1_body);
            let mut expected3 = s3_chunk1;
            expected3.extend_from_slice(&s3_chunk2);
            assert_eq!(got3, expected3);
        }

        // 4. Terminal empty DATA frame with END_STREAM respects OUTPUT_HIGH_WATER.
        {
            let mut conn = make_conn(&[1]);
            assert!(conn.send_response(1, 200, std::iter::empty(), false));
            conn.advance_output(conn.pending_output_len());
            assert!(conn.queue_end(1, std::iter::empty()));

            let prefill = OUTPUT_HIGH_WATER - (frame::HEADER_LEN - 1);
            conn.out
                .inline_write(|buf| buf.resize(buf.len() + prefill, 0));
            conn.flush();
            assert_eq!(
                conn.pending_output_len(),
                prefill,
                "8 bytes headroom must block 9 byte empty END_STREAM DATA frame"
            );
            assert!(conn.has_runnable_output());

            // Free 1 byte so exact 9 byte header fits.
            conn.advance_output(1);
            conn.flush();
            assert_eq!(conn.pending_output_len(), OUTPUT_HIGH_WATER);
            assert!(!conn.has_pending_output());
            conn.advance_output(prefill - 1);
            let wire = drain_wire(&mut conn);
            assert_eq!(wire.len(), frame::HEADER_LEN);
            let hdr = FrameHeader::parse(wire[..frame::HEADER_LEN].try_into().unwrap());
            assert_eq!(hdr.kind, frame::DATA);
            assert_eq!(hdr.length, 0);
            assert!(hdr.has(frame::END_STREAM));
        }

        // 5. Trailer HEADERS respect OUTPUT_HIGH_WATER without mutating HPACK
        //    dynamic table state when deferred.
        {
            let mut conn = make_conn(&[1]);
            let mut client_dec = Decoder::new(4096);
            assert!(conn.send_response(1, 200, std::iter::empty(), false));
            let hdr_wire = drain_wire(&mut conn);
            let hdr_frame = FrameHeader::parse(hdr_wire[..frame::HEADER_LEN].try_into().unwrap());
            let mut dec_list = FieldList::default();
            client_dec
                .decode(
                    &hdr_wire[frame::HEADER_LEN..frame::HEADER_LEN + hdr_frame.length as usize],
                    64 * 1024,
                    &mut dec_list,
                )
                .unwrap();

            assert!(conn.queue_data(1, vec![b'T'; 64]));
            assert!(
                conn.queue_end(
                    1,
                    [
                        (&b"grpc-status"[..], &b"0"[..]),
                        (b"x-checksum", b"sha256=abcdef0123456789"),
                    ]
                    .into_iter(),
                )
            );

            // Prefill so the 64 byte DATA frame fills right up to OUTPUT_HIGH_WATER,
            // leaving 0 bytes headroom for trailers.
            let prefill = OUTPUT_HIGH_WATER - (frame::HEADER_LEN + 64);
            conn.out
                .inline_write(|buf| buf.resize(buf.len() + prefill, 0));
            conn.flush();
            assert_eq!(
                conn.pending_output_len(),
                OUTPUT_HIGH_WATER,
                "DATA frame may fill to watermark while trailers stay deferred"
            );
            assert!(conn.has_runnable_output());

            // Drain prefill + DATA, then prefill to leave only 12 bytes headroom
            // (too small for trailer HEADERS). Flush must emit 0 bytes and keep
            // HPACK encoder table completely untouched.
            conn.advance_output(prefill);
            let data_wire = drain_wire(&mut conn);
            let data_hdr = FrameHeader::parse(data_wire[..frame::HEADER_LEN].try_into().unwrap());
            assert_eq!(data_hdr.kind, frame::DATA);
            assert_eq!(data_hdr.length, 64);
            assert!(!data_hdr.has(frame::END_STREAM));

            let tight_prefill = OUTPUT_HIGH_WATER - 12;
            conn.out
                .inline_write(|buf| buf.resize(buf.len() + tight_prefill, 0));
            conn.flush();
            assert_eq!(
                conn.pending_output_len(),
                tight_prefill,
                "deferred trailers must not overflow OUTPUT_HIGH_WATER"
            );
            assert!(conn.has_runnable_output());

            // Drain completely and flush trailers: client decoder must decode them
            // cleanly with zero HPACK desync.
            conn.advance_output(tight_prefill);
            conn.flush();
            assert!(!conn.has_pending_output());
            let trailer_wire = drain_wire(&mut conn);
            let thdr = FrameHeader::parse(trailer_wire[..frame::HEADER_LEN].try_into().unwrap());
            assert_eq!(thdr.kind, frame::HEADERS);
            assert!(thdr.has(frame::END_STREAM));
            assert!(thdr.has(frame::END_HEADERS));
            let mut tr_list = FieldList::default();
            client_dec
                .decode(
                    &trailer_wire[frame::HEADER_LEN..frame::HEADER_LEN + thdr.length as usize],
                    64 * 1024,
                    &mut tr_list,
                )
                .unwrap();
            let tr_pairs: Vec<(Vec<u8>, Vec<u8>)> = tr_list
                .iter()
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect();
            assert_eq!(
                tr_pairs,
                [
                    (b"grpc-status".to_vec(), b"0".to_vec()),
                    (b"x-checksum".to_vec(), b"sha256=abcdef0123456789".to_vec()),
                ]
            );
        }
    }

    #[test]
    fn solo_stream_flush_uses_full_128k_budget_across_peer_max_frame_sizes() {
        let now = Instant::now();
        for peer_max_frame in [16_384u32, 65_536, 262_144, 16_777_215] {
            let mut conn = Connection::new(Config::default());
            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(
                &mut init,
                &[
                    (crate::h2::setting::MAX_FRAME_SIZE, peer_max_frame),
                    (crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20),
                ],
            );
            frame::window_update(&mut init, 0, 2 << 20);
            let mut req_block = Vec::new();
            enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", b"/solo-large"),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init, 1, &req_block, true, 16_384);
            assert_eq!(conn.recv(&init, now), init.len());
            conn.advance_output(conn.pending_output_len());
            while conn.poll_event().is_some() {}

            let body: Vec<u8> = (0..256 * 1024).map(|i| ((i * 31) % 251) as u8).collect();
            assert!(conn.send_response(1, 200, std::iter::empty(), false));
            conn.advance_output(conn.pending_output_len());
            assert!(conn.queue_data_shared(1, Arc::from(body.as_slice()), 0));
            assert!(conn.queue_end(1, std::iter::empty()));

            // Pass 1: solo flush must emit a full SINGLE_STREAM_FLUSH_BUDGET (128 KiB).
            conn.flush();
            assert!(conn.pending_output_len() <= OUTPUT_HIGH_WATER);
            assert!(conn.has_runnable_output());

            let mut wire1 = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire1.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            let mut pass1_frames = Vec::new();
            let mut received = Vec::new();
            let mut rest = wire1.as_slice();
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                let payload = &rest[frame::HEADER_LEN..end];
                rest = &rest[end..];
                assert_eq!(hdr.kind, frame::DATA);
                assert!((hdr.length as usize) <= peer_max_frame as usize);
                assert!(!hdr.has(frame::END_STREAM));
                pass1_frames.push(hdr.length as usize);
                received.extend_from_slice(payload);
            }
            assert!(rest.is_empty());
            assert_eq!(
                received.len(),
                SINGLE_STREAM_FLUSH_BUDGET,
                "peer_max_frame={peer_max_frame}: solo flush must emit full 128 KiB budget"
            );
            if peer_max_frame as usize >= SINGLE_STREAM_FLUSH_BUDGET {
                assert_eq!(
                    pass1_frames,
                    vec![SINGLE_STREAM_FLUSH_BUDGET],
                    "peer_max_frame={peer_max_frame}: expected single 128 KiB DATA frame"
                );
            }

            // Pass 2: emits remaining 128 KiB + END_STREAM cleanly.
            conn.flush();
            assert!(conn.pending_output_len() <= OUTPUT_HIGH_WATER);
            assert!(!conn.has_pending_output());
            let mut wire2 = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire2.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            let mut rest2 = wire2.as_slice();
            let mut saw_end = false;
            while rest2.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest2[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                let payload = &rest2[frame::HEADER_LEN..end];
                rest2 = &rest2[end..];
                assert_eq!(hdr.kind, frame::DATA);
                assert!((hdr.length as usize) <= peer_max_frame as usize);
                saw_end |= hdr.has(frame::END_STREAM);
                received.extend_from_slice(payload);
            }
            assert!(rest2.is_empty());
            assert!(saw_end);
            assert_eq!(received, body);
        }
    }

    #[test]
    fn oversized_trailers_respect_output_high_water_reset_cleanly_and_preserve_hpack() {
        let now = Instant::now();
        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();
        let mut client_dec = Decoder::new(4096);

        let mut init = PREFACE.to_vec();
        frame::settings(
            &mut init,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
        );
        frame::window_update(&mut init, 0, 2 << 20);
        for id in [1u32, 3, 5] {
            let path = format!("/tr{id}");
            let mut req_block = Vec::new();
            client_enc.encode(
                [
                    (&b":method"[..], &b"GET"[..]),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", path.as_bytes()),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init, id, &req_block, true, 16_384);
        }
        assert_eq!(conn.recv(&init, now), init.len());
        conn.advance_output(conn.pending_output_len());
        while conn.poll_event().is_some() {}

        let drain_wire = |conn: &mut Connection| -> Vec<u8> {
            let mut wire = Vec::new();
            while !conn.output_slice().is_empty() {
                let n = conn.output_slice().len();
                wire.extend_from_slice(conn.output_slice());
                conn.advance_output(n);
            }
            wire
        };

        let decode_response_headers = |wire: &[u8], dec: &mut Decoder| -> Vec<(Vec<u8>, Vec<u8>)> {
            let mut block = Vec::new();
            let mut rest = wire;
            while rest.len() >= frame::HEADER_LEN {
                let hdr = FrameHeader::parse(rest[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                let payload = &rest[frame::HEADER_LEN..end];
                rest = &rest[end..];
                if hdr.kind == frame::HEADERS || hdr.kind == frame::CONTINUATION {
                    block.extend_from_slice(payload);
                }
            }
            assert!(rest.is_empty());
            let mut list = FieldList::default();
            dec.decode(&block, 64 * 1024, &mut list).unwrap();
            list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect()
        };

        // Build >256 KiB of distinct trailer fields so the trailer wire size
        // strictly exceeds OUTPUT_HIGH_WATER even on an empty output buffer.
        let huge_trailers: Vec<(Vec<u8>, Vec<u8>)> = (0..70)
            .map(|i| {
                let name = format!("x-huge-trailer-{i:03}").into_bytes();
                let val = vec![b'a' + (i % 26) as u8; 4096];
                (name, val)
            })
            .collect();

        // Case 1: Partially full output buffer (12 bytes headroom, 1 byte shy
        // of the 13 byte RST_STREAM frame). Stream 1 queues >256 KiB trailers.
        assert!(conn.send_response(1, 200, [(&b"x-stream"[..], &b"one"[..])].into_iter(), false));
        let h1_wire = drain_wire(&mut conn);
        let h1 = decode_response_headers(&h1_wire, &mut client_dec);
        assert!(h1.contains(&(b":status".to_vec(), b"200".to_vec())));

        let epoch_before_s1 = conn.encoder.table_epoch();
        assert!(
            conn.queue_end(
                1,
                huge_trailers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
        );

        let tight_prefill = OUTPUT_HIGH_WATER - (frame::HEADER_LEN + 3);
        conn.out
            .inline_write(|buf| buf.resize(buf.len() + tight_prefill, 0));
        conn.flush();
        assert_eq!(
            conn.pending_output_len(),
            tight_prefill,
            "12 bytes headroom must defer 13 byte RST_STREAM without crossing watermark"
        );
        assert!(conn.pending_output_len() <= OUTPUT_HIGH_WATER);
        assert!(conn.has_runnable_output());
        assert_eq!(
            conn.encoder.table_epoch(),
            epoch_before_s1,
            "deferred oversized trailer must not mutate HPACK encoder state"
        );

        // Free 1 byte so exact 13 byte RST_STREAM fits right at OUTPUT_HIGH_WATER.
        conn.advance_output(1);
        conn.flush();
        assert_eq!(
            conn.pending_output_len(),
            OUTPUT_HIGH_WATER,
            "13 byte RST_STREAM must fit cleanly at exact OUTPUT_HIGH_WATER"
        );
        assert_eq!(
            conn.encoder.table_epoch(),
            epoch_before_s1,
            "rejected oversized trailer must not mutate HPACK encoder state"
        );
        assert!(!conn.has_runnable_output());
        assert!(!conn.has_pending_output());

        conn.advance_output(tight_prefill - 1);
        let rst1_wire = drain_wire(&mut conn);
        assert_eq!(rst1_wire.len(), frame::HEADER_LEN + 4);
        let rst1_hdr = FrameHeader::parse(rst1_wire[..frame::HEADER_LEN].try_into().unwrap());
        assert_eq!(rst1_hdr.kind, frame::RST_STREAM);
        assert_eq!(rst1_hdr.stream, 1);
        assert_eq!(rst1_hdr.length, 4);
        assert_eq!(
            u32::from_be_bytes(rst1_wire[frame::HEADER_LEN..].try_into().unwrap()),
            ErrorCode::Internal.to_u32()
        );
        assert!(matches!(
            conn.poll_event(),
            Some(Event::Reset {
                stream: 1,
                code: ErrorCode::Internal
            })
        ));
        conn.app_done(1);

        // Case 2: Empty output buffer (`pending_output_len() == 0`).
        // Stream 3 queues body data followed by >256 KiB trailers.
        assert!(conn.send_response(
            3,
            200,
            [(&b"x-stream"[..], &b"three"[..])].into_iter(),
            false
        ));
        let h3_wire = drain_wire(&mut conn);
        let h3 = decode_response_headers(&h3_wire, &mut client_dec);
        assert!(h3.contains(&(b":status".to_vec(), b"200".to_vec())));
        assert_eq!(conn.pending_output_len(), 0);

        let epoch_before_s3 = conn.encoder.table_epoch();
        assert!(conn.queue_data(3, vec![b'P'; 64]));
        assert!(
            conn.queue_end(
                3,
                huge_trailers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
        );
        conn.flush();
        assert!(
            conn.pending_output_len() <= OUTPUT_HIGH_WATER,
            "empty buffer oversized trailer must never exceed OUTPUT_HIGH_WATER"
        );
        assert_eq!(
            conn.encoder.table_epoch(),
            epoch_before_s3,
            "oversized trailer on empty buffer must not mutate HPACK encoder state"
        );
        assert!(!conn.has_runnable_output());
        assert!(!conn.has_pending_output());

        let wire3 = drain_wire(&mut conn);
        let mut rest3 = wire3.as_slice();
        let mut saw_data3 = false;
        let mut saw_rst3 = false;
        while rest3.len() >= frame::HEADER_LEN {
            let hdr = FrameHeader::parse(rest3[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + hdr.length as usize;
            let payload = &rest3[frame::HEADER_LEN..end];
            rest3 = &rest3[end..];
            match hdr.kind {
                frame::DATA => {
                    assert_eq!(hdr.stream, 3);
                    assert_eq!(payload, &[b'P'; 64]);
                    assert!(!hdr.has(frame::END_STREAM));
                    saw_data3 = true;
                }
                frame::RST_STREAM => {
                    assert_eq!(hdr.stream, 3);
                    assert_eq!(
                        u32::from_be_bytes(payload.try_into().unwrap()),
                        ErrorCode::Internal.to_u32()
                    );
                    saw_rst3 = true;
                }
                other => panic!("unexpected frame kind {other} on stream 3"),
            }
        }
        assert!(rest3.is_empty());
        assert!(saw_data3 && saw_rst3);
        let mut saw_reset_ev3 = false;
        while let Some(ev) = conn.poll_event() {
            if matches!(
                ev,
                Event::Reset {
                    stream: 3,
                    code: ErrorCode::Internal
                }
            ) {
                saw_reset_ev3 = true;
            }
        }
        assert!(saw_reset_ev3);
        conn.app_done(3);

        // Case 3: Subsequent stream 5 encodes valid HPACK response headers and
        // normal trailers with zero encoder/decoder desync.
        assert!(
            conn.send_response(
                5,
                200,
                [
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (b"x-stream", b"five"),
                ]
                .into_iter(),
                false,
            )
        );
        let h5_wire = drain_wire(&mut conn);
        let h5 = decode_response_headers(&h5_wire, &mut client_dec);
        assert!(h5.contains(&(b":status".to_vec(), b"200".to_vec())));
        assert!(h5.contains(&(b"x-stream".to_vec(), b"five".to_vec())));

        assert!(conn.queue_data(5, b"clean".to_vec()));
        assert!(conn.queue_end(
            5,
            [(&b"grpc-status"[..], &b"0"[..]), (b"x-after", b"ok")].into_iter(),
        ));
        conn.flush();
        assert!(conn.pending_output_len() <= OUTPUT_HIGH_WATER);
        let wire5 = drain_wire(&mut conn);
        let mut rest5 = wire5.as_slice();
        let mut body5 = Vec::new();
        let mut trailer5_block = Vec::new();
        let mut end5 = false;
        while rest5.len() >= frame::HEADER_LEN {
            let hdr = FrameHeader::parse(rest5[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + hdr.length as usize;
            let payload = &rest5[frame::HEADER_LEN..end];
            rest5 = &rest5[end..];
            assert_eq!(hdr.stream, 5);
            match hdr.kind {
                frame::DATA => body5.extend_from_slice(payload),
                frame::HEADERS | frame::CONTINUATION => {
                    trailer5_block.extend_from_slice(payload);
                    end5 |= hdr.has(frame::END_STREAM);
                }
                other => panic!("unexpected frame kind {other} on stream 5"),
            }
        }
        assert!(rest5.is_empty());
        assert_eq!(body5, b"clean");
        assert!(end5);
        let mut tr5 = FieldList::default();
        client_dec
            .decode(&trailer5_block, 64 * 1024, &mut tr5)
            .unwrap();
        let tr5_pairs: Vec<(Vec<u8>, Vec<u8>)> =
            tr5.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
        assert_eq!(
            tr5_pairs,
            [
                (b"grpc-status".to_vec(), b"0".to_vec()),
                (b"x-after".to_vec(), b"ok".to_vec()),
            ]
        );
        conn.app_done(5);
        assert!(!conn.is_finished());
        assert!(conn.failure().is_none());
    }

    #[test]
    fn oversized_trailers_respect_26_byte_credit_headroom_and_data_drain() {
        let now = Instant::now();
        let mut conn = Connection::new(Config::default());
        let mut client_enc = Encoder::new();

        let mut init = PREFACE.to_vec();
        frame::settings(
            &mut init,
            &[(crate::h2::setting::INITIAL_WINDOW_SIZE, 1 << 20)],
        );
        frame::window_update(&mut init, 0, 2 << 20);
        let huge_trailers: Vec<(Vec<u8>, Vec<u8>)> = (0..70)
            .map(|i| {
                let name = format!("x-huge-credit-{i:03}").into_bytes();
                let val = vec![b'z'; 4096];
                (name, val)
            })
            .collect();

        // Threshold for connection WINDOW_UPDATE is (connection_window / 4).max(1).
        let threshold = (conn.config.connection_window / 4).max(1) as usize;
        // Stream 1: app_done == true with unreleased request body >= threshold
        // (triggers 26 byte headroom: 13 B RST_STREAM + 13 B conn WINDOW_UPDATE).
        // Stream 3: app_done == true with unreleased request body < threshold
        // (requires only 13 byte headroom).
        // Stream 5: DATA emitted in the same turn consumes headroom right before
        // oversized trailers on Stream 5.
        for (id, body_len) in [(1u32, threshold), (3u32, 16usize), (5u32, 0usize)] {
            let mut req_block = Vec::new();
            client_enc.encode(
                [
                    (
                        &b":method"[..],
                        if body_len > 0 {
                            &b"POST"[..]
                        } else {
                            &b"GET"[..]
                        },
                    ),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", format!("/c{id}").as_bytes()),
                ]
                .into_iter(),
                &mut req_block,
            );
            frame::headers(&mut init, id, &req_block, body_len == 0, 16_384);
            let mut remaining = body_len;
            while remaining > 0 {
                let chunk = remaining.min(16_384);
                remaining -= chunk;
                frame::data(&mut init, id, &vec![b'x'; chunk], remaining == 0);
            }
        }
        assert_eq!(conn.recv(&init, now), init.len());
        conn.advance_output(conn.pending_output_len());
        while conn.poll_event().is_some() {}

        // Case A: Stream 1 has app_done == true and unreleased credit >= threshold.
        assert!(conn.send_response(1, 200, std::iter::empty(), false));
        conn.advance_output(conn.pending_output_len());
        let epoch_s1 = conn.encoder.table_epoch();
        assert!(
            conn.queue_end(
                1,
                huge_trailers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
        );
        conn.app_done(1);

        // Prefill to 25 bytes remaining (< 26 B): MUST defer cleanly!
        let prefill_25 = OUTPUT_HIGH_WATER - 25;
        conn.out
            .inline_write(|buf| buf.resize(buf.len() + prefill_25, 0));
        conn.flush();
        assert_eq!(
            conn.pending_output_len(),
            prefill_25,
            "25 B headroom must defer 26 B reset + conn WINDOW_UPDATE"
        );
        assert!(conn.has_runnable_output());
        assert_eq!(conn.encoder.table_epoch(), epoch_s1);

        // Free 1 byte -> exact 26 B headroom: emits 13 B RST_STREAM + 13 B WINDOW_UPDATE!
        conn.advance_output(1);
        conn.flush();
        assert_eq!(conn.pending_output_len(), OUTPUT_HIGH_WATER);
        assert_eq!(conn.encoder.table_epoch(), epoch_s1);
        assert!(
            conn.poll_event().is_none(),
            "app_done stream must not emit Event::Reset"
        );
        conn.advance_output(prefill_25 - 1);
        let mut wire1 = Vec::new();
        while !conn.output_slice().is_empty() {
            let n = conn.output_slice().len();
            wire1.extend_from_slice(conn.output_slice());
            conn.advance_output(n);
        }
        assert_eq!(wire1.len(), 26);
        let h_rst = FrameHeader::parse(wire1[..9].try_into().unwrap());
        let h_wu = FrameHeader::parse(wire1[13..22].try_into().unwrap());
        assert_eq!(h_rst.kind, frame::RST_STREAM);
        assert_eq!(h_rst.stream, 1);
        assert_eq!(h_wu.kind, frame::WINDOW_UPDATE);
        assert_eq!(h_wu.stream, 0);

        // Case B: Stream 3 has app_done == true and unreleased credit (16) < threshold:
        // exact 13 B headroom suffices (no conn WINDOW_UPDATE triggered).
        assert!(conn.send_response(3, 200, std::iter::empty(), false));
        conn.advance_output(conn.pending_output_len());
        assert!(
            conn.queue_end(
                3,
                huge_trailers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
        );
        conn.app_done(3);
        let prefill_13 = OUTPUT_HIGH_WATER - 13;
        conn.out
            .inline_write(|buf| buf.resize(buf.len() + prefill_13, 0));
        conn.flush();
        assert_eq!(conn.pending_output_len(), OUTPUT_HIGH_WATER);
        assert!(conn.poll_event().is_none());
        conn.advance_output(conn.pending_output_len());

        // Case C: Stream 5 emits DATA in the same flush turn that leaves 12 B
        // headroom, then defers oversized trailer RST_STREAM without overflow.
        assert!(conn.send_response(5, 200, std::iter::empty(), false));
        conn.advance_output(conn.pending_output_len());
        assert!(conn.queue_data(5, vec![b'd'; 100]));
        assert!(
            conn.queue_end(
                5,
                huge_trailers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
        );
        let prefill_data = OUTPUT_HIGH_WATER - (frame::HEADER_LEN + 100 + 12);
        conn.out
            .inline_write(|buf| buf.resize(buf.len() + prefill_data, 0));
        conn.flush();
        assert_eq!(
            conn.pending_output_len(),
            OUTPUT_HIGH_WATER - 12,
            "DATA drains leaving 12 B headroom; 13 B oversized trailer RST_STREAM defers"
        );
        assert!(conn.has_runnable_output());
        conn.advance_output(1);
        conn.flush();
        assert_eq!(conn.pending_output_len(), OUTPUT_HIGH_WATER);
        conn.app_done(5);
    }

    #[test]
    fn pending_chunks_inline_first_zero_alloc_overflow_advance_fifo_and_clear() {
        use super::super::PendingChunks;

        let owned = |bytes: &[u8], start: usize| PendingChunk {
            data: ChunkBytes::Owned(bytes.to_vec()),
            start,
        };
        let shared = |bytes: &[u8], start: usize| PendingChunk {
            data: ChunkBytes::Shared(Arc::from(bytes)),
            start,
        };

        // 1. Empty queue has zero rest capacity.
        let mut empty = PendingChunks::new();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.rest_capacity(), 0);
        assert!(empty.front().is_none());
        assert!(empty.front_mut().is_none());
        assert!(empty.pop_front().is_none());

        // 2. Single chunk via `from_single` stays inline with zero `rest` heap allocation.
        let mut single = PendingChunks::from_single(shared(b"hello world", 0));
        assert!(!single.is_empty());
        assert_eq!(single.len(), 1);
        assert_eq!(single.rest_capacity(), 0);
        assert_eq!(single.front().unwrap().data.as_slice(), b"hello world");
        assert_eq!(single.front().unwrap().start, 0);

        // Partial front offset advance via `front_mut`.
        single.front_mut().unwrap().start += 6;
        assert_eq!(single.front().unwrap().start, 6);
        assert_eq!(
            &single.front().unwrap().data.as_slice()[single.front().unwrap().start..],
            b"world"
        );
        assert_eq!(single.rest_capacity(), 0);

        let popped = single.pop_front().expect("pop single");
        assert_eq!(popped.start, 6);
        assert!(single.is_empty());
        assert_eq!(single.len(), 0);
        assert_eq!(single.rest_capacity(), 0);

        // 3. Single `push_back` on empty stays inline; 2nd+ chunks overflow into `rest`
        //    and promote in strict FIFO order on `pop_front`.
        let mut q = PendingChunks::new();
        q.push_back(owned(b"chunk-1", 1));
        assert_eq!(q.len(), 1);
        assert_eq!(q.rest_capacity(), 0);

        q.push_back(shared(b"chunk-2", 2));
        q.push_back(owned(b"chunk-3", 0));
        q.push_back(shared(b"chunk-4", 3));
        assert_eq!(q.len(), 4);
        assert!(q.rest_capacity() > 0);
        assert_eq!(q.front().unwrap().data.as_slice(), b"chunk-1");
        assert_eq!(q.front().unwrap().start, 1);

        // Advance front, pop, and verify promotion of chunk-2 into `first`.
        q.front_mut().unwrap().start = 5;
        let c1 = q.pop_front().unwrap();
        assert_eq!(c1.data.as_slice(), b"chunk-1");
        assert_eq!(c1.start, 5);
        assert_eq!(q.len(), 3);
        assert_eq!(q.front().unwrap().data.as_slice(), b"chunk-2");
        assert_eq!(q.front().unwrap().start, 2);

        let c2 = q.pop_front().unwrap();
        assert_eq!(c2.data.as_slice(), b"chunk-2");
        assert_eq!(c2.start, 2);
        assert_eq!(q.len(), 2);
        assert_eq!(q.front().unwrap().data.as_slice(), b"chunk-3");

        // 4. `clear()` empties both inline `first` and `rest` cleanly; queue is reusable.
        q.clear();
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert!(q.front().is_none());
        assert!(q.pop_front().is_none());

        q.push_back(owned(b"after-clear", 0));
        assert_eq!(q.len(), 1);
        assert_eq!(q.front().unwrap().data.as_slice(), b"after-clear");
        let after = q.pop_front().unwrap();
        assert_eq!(after.data.as_slice(), b"after-clear");
        assert!(q.is_empty());
    }
}
