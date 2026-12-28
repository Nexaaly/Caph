//! Frames from the client, one handler per frame type (RFC 9113 section 6),
//! with the stream-state rules of section 5.1 applied as they arrive.

use std::time::Instant;

use super::{
    CLOSED_MEMORY, ClosedBy, Connection, Continuation, Event, MAX_CONTINUATION_FRAMES,
    PendingChunks, Phase, Stream,
    fast::{
        FastDecodeOutcome, FastH2Responder, FastHook, decode_fast_request,
        validate_fast_request_cached,
    },
};
use crate::{
    fields as request,
    h2::{
        ErrorCode, MAX_FRAME_SIZE, MAX_WINDOW, MIN_FRAME_SIZE,
        frame::{self, FrameHeader},
        setting,
    },
    hpack::{FieldList, HpackError},
};

impl Connection {
    pub(super) fn on_data(&mut self, header: FrameHeader, payload: &[u8], now: Instant) {
        self.out.seal_terminal();
        let id = header.stream;
        if id == 0 {
            return self.connection_error(ErrorCode::Protocol);
        }
        let (start, end) = match frame::padded_range(&header, payload) {
            Ok(range) => range,
            Err(code) => return self.connection_error(code),
        };
        // Section 6.9: every DATA frame counts against the connection window,
        // whatever becomes of it, padding included.
        let len = payload.len();
        if len as i64 > self.recv_window {
            return self.connection_error(ErrorCode::FlowControl);
        }
        self.recv_window -= len as i64;
        // Section 5.1: server never opens streams (ENABLE_PUSH = 0), so even
        // stream identifiers are always idle.
        if id.is_multiple_of(2) {
            return self.connection_error(ErrorCode::Protocol);
        }
        // Section 6.8: streams above our GOAWAY last_stream_id are ignored
        // after connection flow-control accounting.
        if self.goaway.is_some_and(|last| id > last) {
            self.recv_credit += len as u32;
            return;
        }
        if id > self.highest {
            // Section 5.1: DATA on an idle stream.
            return self.connection_error(ErrorCode::Protocol);
        }
        let data = &payload[start..end];
        let padding = (len - data.len()) as u32;
        let end_stream = header.has(frame::END_STREAM);
        let Some(stream) = self.streams.get_mut(&id).filter(|s| !s.closed()) else {
            self.recv_credit += len as u32;
            return self.frame_on_closed(id, now);
        };
        if !stream.recv_open {
            // Half-closed (remote): section 5.1 says STREAM_CLOSED.
            self.recv_credit += len as u32;
            return self.stream_error(id, ErrorCode::StreamClosed, now);
        }
        if len as i64 > stream.recv_window {
            self.recv_credit += len as u32;
            return self.stream_error(id, ErrorCode::FlowControl, now);
        }
        stream.recv_window -= len as i64;
        stream.received += data.len() as u64;
        // Section 8.1.1: the DATA frames must add up to content-length.
        let overrun = stream.content_length.is_some_and(|n| stream.received > n);
        let short = end_stream && stream.content_length.is_some_and(|n| stream.received != n);
        if overrun || short {
            self.recv_credit += len as u32;
            return self.stream_error(id, ErrorCode::Protocol, now);
        }
        // Padding is never handed to the handler, so its credit comes back now.
        stream.recv_credit += padding;
        self.recv_credit += padding;
        if !data.is_empty() {
            stream.unreleased += data.len();
            self.events.push_back(Event::Data {
                stream: id,
                data: data.to_vec(),
            });
        }
        if end_stream {
            stream.recv_open = false;
            self.events.push_back(Event::End {
                stream: id,
                trailers: Vec::new(),
            });
            self.after_close(id);
        } else {
            if data.is_empty() {
                self.spend_junk(now);
            }
            self.return_stream_credit(id);
        }
    }

    pub(super) fn on_headers<H: FastHook>(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        now: Instant,
        fast_path: &mut H,
    ) {
        let id = header.stream;
        if id == 0 {
            return self.connection_error(ErrorCode::Protocol);
        }
        let (mut start, end) = match frame::padded_range(&header, payload) {
            Ok(range) => range,
            Err(code) => return self.connection_error(code),
        };
        let mut self_dependent = false;
        if header.has(frame::PRIORITY_FLAG) {
            if end - start < 5 {
                return self.connection_error(ErrorCode::FrameSize);
            }
            let dependency =
                u32::from_be_bytes(payload[start..start + 4].try_into().expect("4 bytes"));
            // Section 5.3.1 of RFC 7540, kept by RFC 9113: no self-dependency.
            self_dependent = dependency & 0x7fff_ffff == id;
            start += 5;
        }
        let fragment = &payload[start..end];
        if header.has(frame::END_HEADERS) {
            self.field_block(
                id,
                header.has(frame::END_STREAM),
                self_dependent,
                fragment,
                now,
                fast_path,
            );
        } else {
            self.out.seal_terminal();
            if fragment.len() > self.config.max_field_block {
                return self.connection_error(ErrorCode::EnhanceYourCalm);
            }
            self.continuation = Some(Continuation {
                stream: id,
                end_stream: header.has(frame::END_STREAM),
                self_dependent,
                frames: 0,
                started: now,
                block: fragment.to_vec(),
            });
        }
    }

    pub(super) fn on_continuation<H: FastHook>(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        now: Instant,
        fast_path: &mut H,
    ) {
        self.out.seal_terminal();
        let Some(mut pending) = self.continuation.take() else {
            // Section 6.10: CONTINUATION must follow HEADERS without END_HEADERS.
            return self.connection_error(ErrorCode::Protocol);
        };
        pending.frames = pending.frames.saturating_add(1);
        if pending.frames > MAX_CONTINUATION_FRAMES {
            return self.connection_error(ErrorCode::EnhanceYourCalm);
        }
        if payload.is_empty() {
            self.spend_junk(now);
            if self.phase == Phase::Failed {
                return;
            }
        }
        if pending.block.len() + payload.len() > self.config.max_field_block {
            return self.connection_error(ErrorCode::EnhanceYourCalm);
        }
        pending.block.extend_from_slice(payload);
        if header.has(frame::END_HEADERS) {
            self.field_block(
                pending.stream,
                pending.end_stream,
                pending.self_dependent,
                &pending.block,
                now,
                fast_path,
            );
        } else {
            self.continuation = Some(pending);
        }
    }

    /// A complete field block: decoded first in every case, since HPACK
    /// state is shared by the whole connection (section 4.3).
    pub(super) fn field_block<H: FastHook>(
        &mut self,
        id: u32,
        end_stream: bool,
        self_dependent: bool,
        block: &[u8],
        now: Instant,
        fast_path: &mut H,
    ) {
        let mut fields = std::mem::take(&mut self.fields);
        if H::ENABLED
            && end_stream
            && !self_dependent
            && !id.is_multiple_of(2)
            && !self.goaway.is_some_and(|last| id > last)
            && id > self.highest
            && !self.peer_gone
            && self.streams.len() < self.config.max_concurrent_streams as usize
        {
            let decoded = decode_fast_request(
                &mut self.decoder,
                block,
                self.config.max_header_list,
                &mut self.cached_authority,
                &mut fields,
            );
            match decoded {
                Err(HpackError::Malformed(_) | HpackError::Huffman(_)) => {
                    self.connection_error(ErrorCode::Compression);
                }
                Err(HpackError::TooLarge) => self.headers_too_large(id, end_stream, now),
                Ok(FastDecodeOutcome::Fast(parsed)) => {
                    self.highest = id;
                    let req = parsed.as_request(id, &fields);
                    let mut responder = FastH2Responder::new(self, id, req.method);
                    fast_path.call(&req, &mut responder);
                    if !responder.is_handled() {
                        parsed.materialize_into(&mut fields);
                        self.open_slow_stream(id, end_stream, &fields, now);
                    }
                }
                Ok(FastDecodeOutcome::Slow) => {
                    self.highest = id;
                    self.open_slow_stream(id, end_stream, &fields, now);
                }
            }
            self.fields = fields;
            return;
        }
        let decoded = self
            .decoder
            .decode(block, self.config.max_header_list, &mut fields);
        match decoded {
            Err(HpackError::Malformed(_) | HpackError::Huffman(_)) => {
                self.connection_error(ErrorCode::Compression)
            }
            Err(HpackError::TooLarge) => self.headers_too_large(id, end_stream, now),
            Ok(()) if self_dependent => self.stream_error(id, ErrorCode::Protocol, now),
            Ok(()) => self.headers(id, end_stream, &fields, now, fast_path),
        }
        self.fields = fields;
    }

    pub(super) fn headers<H: FastHook>(
        &mut self,
        id: u32,
        end_stream: bool,
        fields: &FieldList,
        now: Instant,
        fast_path: &mut H,
    ) {
        if id.is_multiple_of(2) {
            return self.connection_error(ErrorCode::Protocol);
        }
        // Section 6.8: ignore new or trailing HEADERS on streams above our
        // GOAWAY last_stream_id without raising `highest`.
        if self.goaway.is_some_and(|last| id > last) {
            return;
        }
        if id > self.highest {
            return self.new_stream(id, end_stream, fields, now, fast_path);
        }
        let Some(stream) = self.streams.get_mut(&id).filter(|s| !s.closed()) else {
            return self.headers_on_closed(id);
        };
        if !stream.recv_open {
            return self.stream_error(id, ErrorCode::StreamClosed, now);
        }
        // Trailers: section 8.1 requires END_STREAM, and no pseudo-headers.
        let mut trailers = Vec::new();
        if !end_stream || request::trailers(fields, &mut trailers).is_err() {
            return self.stream_error(id, ErrorCode::Protocol, now);
        }
        if stream.content_length.is_some_and(|n| n != stream.received) {
            return self.stream_error(id, ErrorCode::Protocol, now);
        }
        stream.recv_open = false;
        self.events.push_back(Event::End {
            stream: id,
            trailers,
        });
        self.after_close(id);
    }

    pub(super) fn new_stream<H: FastHook>(
        &mut self,
        id: u32,
        end_stream: bool,
        fields: &FieldList,
        now: Instant,
        fast_path: &mut H,
    ) {
        // Section 5.1.1: clients use odd identifiers.
        if id.is_multiple_of(2) {
            return self.connection_error(ErrorCode::Protocol);
        }
        // Section 6.8: after our GOAWAY, newer streams are ignored without
        // advancing `highest`.
        if self.goaway.is_some_and(|last| id > last) {
            return;
        }
        self.highest = id;
        if self.peer_gone {
            return;
        }
        // Section 5.1.2: over the limit is REFUSED_STREAM, which clients retry.
        if self.streams.len() >= self.config.max_concurrent_streams as usize {
            return self.stream_error(id, ErrorCode::RefusedStream, now);
        }
        if H::ENABLED
            && end_stream
            && let Some(req) =
                validate_fast_request_cached(id, fields, Some(&mut self.cached_authority))
        {
            let mut responder = FastH2Responder::new(self, id, req.method);
            fast_path.call(&req, &mut responder);
            if responder.is_handled() {
                return;
            }
        }
        self.open_slow_stream(id, end_stream, fields, now);
    }

    fn open_slow_stream(&mut self, id: u32, end_stream: bool, fields: &FieldList, now: Instant) {
        self.out.seal_terminal();
        match request::to_http1(fields, end_stream, true, &mut self.scratch) {
            Err(_) => self.stream_error(id, ErrorCode::Protocol, now),
            Ok(request) => {
                self.streams.insert(
                    id,
                    Stream {
                        recv_open: !end_stream,
                        send_open: true,
                        closed_by: None,
                        app_done: false,
                        responded: false,
                        send_window: self.peer_window,
                        recv_window: i64::from(self.config.stream_window),
                        recv_credit: 0,
                        unreleased: 0,
                        content_length: request.content_length,
                        received: 0,
                        pending: PendingChunks::new(),
                        end: None,
                        scheduled: false,
                        in_blocked: false,
                    },
                );
                self.events.push_back(Event::Request {
                    stream: id,
                    request: Box::new(request),
                    end_stream,
                });
            }
        }
    }

    /// Section 10.5.1: the block was decoded to keep HPACK in step; answer
    /// the request with 431, or fail the stream if it was a trailer section.
    pub(super) fn headers_too_large(&mut self, id: u32, end_stream: bool, now: Instant) {
        if id.is_multiple_of(2) {
            return self.connection_error(ErrorCode::Protocol);
        }
        if self.goaway.is_some_and(|last| id > last) {
            return;
        }
        if id <= self.highest {
            return match self.streams.get(&id).filter(|s| !s.closed() && s.recv_open) {
                Some(_) => self.stream_error(id, ErrorCode::Protocol, now),
                None => self.headers_on_closed(id),
            };
        }
        self.highest = id;
        if self.peer_gone {
            return;
        }
        if !self.resets.take(now) {
            return self.connection_error(ErrorCode::EnhanceYourCalm);
        }
        self.scratch.clear();
        self.encoder.encode(
            [(&b":status"[..], &b"431"[..])].into_iter(),
            &mut self.scratch,
        );
        let max_frame = self.peer_max_frame;
        let block = &self.scratch;
        self.out.inline_write(|out| {
            frame::headers(out, id, block, true, max_frame);
            if !end_stream {
                frame::rst_stream(out, id, ErrorCode::NoError);
            }
        });
        self.remember_closed(id, ClosedBy::Us);
    }

    pub(super) fn headers_on_closed(&mut self, id: u32) {
        match self.closed_by(id) {
            Some(ClosedBy::Us) => {}
            // Reopening a finished stream: section 5.1 lets this end the
            // connection with STREAM_CLOSED, and a client doing it is broken.
            Some(ClosedBy::Other) => self.connection_error(ErrorCode::StreamClosed),
            // Never opened (a skipped identifier) or long forgotten:
            // section 5.1.1's "unexpected stream identifier".
            None => self.connection_error(ErrorCode::Protocol),
        }
    }

    /// A DATA frame on a stream that is closed or unknown below `highest`.
    pub(super) fn frame_on_closed(&mut self, id: u32, now: Instant) {
        if self.closed_by(id) != Some(ClosedBy::Us) {
            self.stream_error(id, ErrorCode::StreamClosed, now);
        }
    }

    pub(super) fn closed_by(&self, id: u32) -> Option<ClosedBy> {
        if let Some(stream) = self.streams.get(&id) {
            return Some(stream.closed_by.unwrap_or(ClosedBy::Other));
        }
        self.closed
            .iter()
            .rev()
            .find(|(s, _)| *s == id)
            .map(|&(_, by)| by)
    }

    pub(super) fn remember_closed(&mut self, id: u32, by: ClosedBy) {
        if self.closed.len() == CLOSED_MEMORY {
            self.closed.pop_front();
        }
        self.closed.push_back((id, by));
    }

    pub(super) fn on_priority(&mut self, header: FrameHeader, payload: &[u8], now: Instant) {
        if header.stream == 0 {
            return self.connection_error(ErrorCode::Protocol);
        }
        if payload.len() != 5 {
            // Section 6.3: a stream error, not a connection error.
            return self.stream_error(header.stream, ErrorCode::FrameSize, now);
        }
        let dependency =
            u32::from_be_bytes(payload[..4].try_into().expect("4 bytes")) & 0x7fff_ffff;
        if dependency == header.stream {
            return self.stream_error(header.stream, ErrorCode::Protocol, now);
        }
        // Section 5.3.2: priority signals are deprecated and ignored.
        self.spend_junk(now);
    }

    pub(super) fn on_rst_stream(&mut self, header: FrameHeader, payload: &[u8], now: Instant) {
        self.out.seal_terminal();
        let id = header.stream;
        if payload.len() != 4 {
            return self.connection_error(ErrorCode::FrameSize);
        }
        if id == 0 || id.is_multiple_of(2) {
            // Section 6.4: stream 0 or an idle even stream.
            return self.connection_error(ErrorCode::Protocol);
        }
        if self.goaway.is_some_and(|last| id > last) {
            return;
        }
        if id > self.highest {
            // Section 6.4: an idle stream.
            return self.connection_error(ErrorCode::Protocol);
        }
        let code = ErrorCode::from_u32(u32::from_be_bytes(payload.try_into().expect("4 bytes")));
        match self.streams.get_mut(&id) {
            Some(stream) if !stream.closed() => {
                if !self.resets.take(now) {
                    return self.connection_error(ErrorCode::EnhanceYourCalm);
                }
                stream.closed_by = Some(ClosedBy::Other);
                stream.recv_open = false;
                stream.send_open = false;
                stream.pending.clear();
                stream.end = None;
                if !stream.app_done {
                    self.events.push_back(Event::Reset { stream: id, code });
                }
                self.after_close(id);
            }
            _ => self.spend_junk(now),
        }
    }

    pub(super) fn on_settings(&mut self, header: FrameHeader, payload: &[u8], now: Instant) {
        self.out.seal_terminal();
        if header.stream != 0 {
            return self.connection_error(ErrorCode::Protocol);
        }
        if header.has(frame::ACK) {
            if !payload.is_empty() {
                return self.connection_error(ErrorCode::FrameSize);
            }
            return;
        }
        if !payload.len().is_multiple_of(6) {
            return self.connection_error(ErrorCode::FrameSize);
        }
        if self.phase == Phase::Settings {
            self.phase = Phase::Open;
        } else {
            self.spend_junk(now);
            if self.phase == Phase::Failed {
                return;
            }
        }
        for entry in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([entry[0], entry[1]]);
            let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            match id {
                setting::HEADER_TABLE_SIZE => self.encoder.set_peer_max(value as usize),
                setting::ENABLE_PUSH if value > 1 => {
                    return self.connection_error(ErrorCode::Protocol);
                }
                setting::INITIAL_WINDOW_SIZE => {
                    if i64::from(value) > MAX_WINDOW {
                        return self.connection_error(ErrorCode::FlowControl);
                    }
                    // Section 6.9.2: every open or half-closed (remote) stream's
                    // window moves by the difference; closed streams awaiting
                    // app_done are skipped.
                    let delta = i64::from(value) - self.peer_window;
                    if self
                        .streams
                        .values()
                        .filter(|s| !s.closed())
                        .any(|s| s.send_window + delta > MAX_WINDOW)
                    {
                        return self.connection_error(ErrorCode::FlowControl);
                    }
                    self.peer_window = i64::from(value);
                    for stream in self.streams.values_mut().filter(|s| !s.closed()) {
                        stream.send_window += delta;
                    }
                    if delta > 0 {
                        self.schedule_blocked();
                    }
                }
                setting::MAX_FRAME_SIZE => {
                    if !(MIN_FRAME_SIZE..=MAX_FRAME_SIZE).contains(&value) {
                        return self.connection_error(ErrorCode::Protocol);
                    }
                    self.peer_max_frame = value as usize;
                }
                // MAX_CONCURRENT_STREAMS limits streams we open (never);
                // MAX_HEADER_LIST_SIZE is advisory; unknown ids are ignored.
                _ => {}
            }
        }
        self.out.inline_write(frame::settings_ack);
    }

    pub(super) fn on_ping(&mut self, header: FrameHeader, payload: &[u8], now: Instant) {
        self.out.seal_terminal();
        if header.stream != 0 {
            return self.connection_error(ErrorCode::Protocol);
        }
        let Ok(opaque) = <[u8; 8]>::try_from(payload) else {
            return self.connection_error(ErrorCode::FrameSize);
        };
        if header.has(frame::ACK) {
            if self.shutdown_ping == Some(opaque) {
                // A round trip since the first GOAWAY: name the last stream.
                self.shutdown_ping = None;
                self.goaway = Some(self.highest);
                let highest = self.highest;
                self.out
                    .inline_write(|out| frame::goaway(out, highest, ErrorCode::NoError));
            }
            return;
        }
        self.spend_junk(now);
        if self.phase == Phase::Failed {
            return;
        }
        self.out.inline_write(|out| frame::ping(out, opaque, true));
    }

    pub(super) fn on_goaway(&mut self, header: FrameHeader, payload: &[u8]) {
        self.out.seal_terminal();
        if header.stream != 0 {
            return self.connection_error(ErrorCode::Protocol);
        }
        if payload.len() < 8 {
            return self.connection_error(ErrorCode::FrameSize);
        }
        let code = ErrorCode::from_u32(u32::from_be_bytes(
            payload[4..8].try_into().expect("4 bytes"),
        ));
        self.peer_gone = true;
        self.events.push_back(Event::GoAway { code });
    }

    pub(super) fn on_window_update(&mut self, header: FrameHeader, payload: &[u8], now: Instant) {
        self.out.seal_terminal();
        let Ok(bytes) = <[u8; 4]>::try_from(payload) else {
            return self.connection_error(ErrorCode::FrameSize);
        };
        let increment = i64::from(u32::from_be_bytes(bytes) & 0x7fff_ffff);
        let id = header.stream;
        if id == 0 {
            if increment == 0 {
                return self.connection_error(ErrorCode::Protocol);
            }
            let was_blocked = self.send_window <= 0;
            self.send_window += increment;
            if self.send_window > MAX_WINDOW {
                return self.connection_error(ErrorCode::FlowControl);
            }
            if was_blocked && self.send_window > 0 {
                self.schedule_blocked();
            }
            return;
        }
        if id.is_multiple_of(2) {
            return self.connection_error(ErrorCode::Protocol);
        }
        if self.goaway.is_some_and(|last| id > last) {
            return;
        }
        if id > self.highest {
            return self.connection_error(ErrorCode::Protocol);
        }
        let conn_window = self.send_window;
        match self.streams.get_mut(&id).filter(|s| !s.closed()) {
            Some(stream) => {
                if increment == 0 {
                    return self.stream_error(id, ErrorCode::Protocol, now);
                }
                stream.send_window += increment;
                if stream.send_window > MAX_WINDOW {
                    return self.stream_error(id, ErrorCode::FlowControl, now);
                }
                if !stream.scheduled && stream.is_runnable(conn_window) {
                    if stream.in_blocked {
                        stream.in_blocked = false;
                        if let Some(pos) = self.blocked.iter().position(|&queued| queued == id) {
                            self.blocked.remove(pos);
                        }
                    }
                    stream.scheduled = true;
                    self.ready.push_back(id);
                }
            }
            // Section 6.9: a zero increment is an error even on a stream we
            // just closed; otherwise late updates are expected and ignored.
            None if increment == 0 => self.stream_error(id, ErrorCode::Protocol, now),
            None => self.spend_junk(now),
        }
    }
}
