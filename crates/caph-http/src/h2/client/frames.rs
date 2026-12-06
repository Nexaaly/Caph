//! Frames from the upstream server. Enforces RFC 9113 stream states, field
//! rules, flow control, settings, and bounds before application events exist.

use std::time::Instant;

use super::{
    Connection, ConnectionError, Continuation, Event,
    validation::{validate_response, validate_trailers},
};
use crate::{
    h2::{
        ErrorCode, MAX_FRAME_SIZE, MAX_WINDOW, MIN_FRAME_SIZE,
        frame::{self, FrameHeader},
        setting,
    },
    hpack::{FieldList, HpackError},
};

impl Connection {
    pub(super) fn handle_frame(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        match h.kind {
            frame::DATA => self.on_data(h, payload, now),
            frame::HEADERS => self.on_headers(h, payload, now),
            frame::CONTINUATION => self.on_continuation(h, payload, now),
            frame::SETTINGS => self.on_settings(h, payload, now),
            frame::PING => self.on_ping(h, payload, now),
            frame::WINDOW_UPDATE => self.on_window_update(h, payload, now),
            frame::RST_STREAM => self.on_rst(h, payload, now),
            frame::GOAWAY => self.on_goaway(h, payload, now),
            // RFC 9113 section 8.4: we advertise ENABLE_PUSH=0.
            frame::PUSH_PROMISE => Err(Self::error(
                ErrorCode::Protocol,
                "PUSH_PROMISE despite disabled push",
            )),
            frame::PRIORITY => self.on_priority(h, payload, now),
            // RFC 9113 section 5.5: ignore unknown types, subject to abuse limit.
            _ => self.spend_junk(now),
        }
    }

    fn known(&self, id: u32) -> bool {
        id != 0 && id & 1 == 1 && id < self.next_id
    }

    fn on_data(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        let id = h.stream;
        if !self.known(id) {
            return Err(Self::error(
                ErrorCode::Protocol,
                "DATA on idle or server stream",
            ));
        }
        let (start, end) =
            frame::padded_range(&h, payload).map_err(|c| Self::error(c, "invalid DATA padding"))?;
        let len = payload.len();
        // RFC 9113 section 6.9: padding consumes the flow-control window.
        if len as i64 > self.recv_window {
            return Err(Self::error(
                ErrorCode::FlowControl,
                "connection receive window exceeded",
            ));
        }
        self.recv_window -= len as i64;
        let data = &payload[start..end];
        let Some(stream) = self.streams.get_mut(&id) else {
            self.recv_credit += len as u32;
            if self
                .closed
                .iter()
                .any(|&(closed, ours)| closed == id && ours)
            {
                return Ok(());
            }
            return self.stream_error(id, ErrorCode::StreamClosed, now);
        };
        if !stream.recv_open {
            self.recv_credit += len as u32;
            // RFC 9113 section 5.1: ignore in-flight frames after we sent RST_STREAM.
            if stream.closed_by_us {
                return Ok(());
            }
            return self.stream_error(id, ErrorCode::StreamClosed, now);
        }
        if len as i64 > stream.recv_window {
            self.recv_credit += len as u32;
            return self.stream_error(id, ErrorCode::FlowControl, now);
        }
        if !stream.responded {
            self.recv_credit += len as u32;
            return self.stream_error(id, ErrorCode::Protocol, now);
        }
        stream.recv_window -= len as i64;
        stream.received += data.len() as u64;
        // RFC 9113 section 8.1.1: DATA must match content-length at END_STREAM.
        let bad_length = stream.content_length.is_some_and(|n| {
            stream.received > n || (h.has(frame::END_STREAM) && stream.received != n)
        });
        if bad_length {
            self.recv_credit += len as u32;
            return self.stream_error(id, ErrorCode::Protocol, now);
        }
        let padding = (len - data.len()) as u32;
        stream.recv_credit += padding;
        self.recv_credit += padding;
        if !data.is_empty() {
            stream.unreleased += data.len();
            self.events.push_back(Event::Data {
                stream: id,
                data: data.to_vec(),
            });
        }
        if h.has(frame::END_STREAM) {
            stream.recv_open = false;
            self.events.push_back(Event::End {
                stream: id,
                trailers: Vec::new(),
            });
            self.after_close(id);
        } else {
            if data.is_empty() {
                self.spend_junk(now)?;
            }
            self.return_stream_credit(id);
        }
        Ok(())
    }

    fn on_headers(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        if !self.known(h.stream) {
            return Err(Self::error(
                ErrorCode::Protocol,
                "HEADERS on idle or server stream",
            ));
        }
        let (mut start, end) = frame::padded_range(&h, payload)
            .map_err(|c| Self::error(c, "invalid HEADERS padding"))?;
        let mut self_dependent = false;
        if h.has(frame::PRIORITY_FLAG) {
            if end - start < 5 {
                return Err(Self::error(ErrorCode::FrameSize, "short HEADERS priority"));
            }
            let dep = u32::from_be_bytes(payload[start..start + 4].try_into().expect("4 bytes"))
                & 0x7fff_ffff;
            self_dependent = dep == h.stream;
            start += 5;
        }
        let fragment = &payload[start..end];
        if fragment.len() > self.config.max_field_block {
            return Err(Self::error(
                ErrorCode::EnhanceYourCalm,
                "field block too large",
            ));
        }
        if h.has(frame::END_HEADERS) {
            self.field_block(
                h.stream,
                h.has(frame::END_STREAM),
                self_dependent,
                fragment,
                now,
            )
        } else {
            self.continuation = Some(Continuation {
                stream: h.stream,
                end_stream: h.has(frame::END_STREAM),
                self_dependent,
                frames: 0,
                block: fragment.to_vec(),
            });
            Ok(())
        }
    }

    fn on_continuation(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        let Some(mut pending) = self.continuation.take() else {
            return Err(Self::error(ErrorCode::Protocol, "unsolicited CONTINUATION"));
        };
        pending.frames = pending.frames.saturating_add(1);
        if pending.frames > super::MAX_CONTINUATION_FRAMES {
            return Err(Self::error(
                ErrorCode::EnhanceYourCalm,
                "too many CONTINUATION frames",
            ));
        }
        if payload.is_empty() {
            self.spend_junk(now)?;
        }
        if pending.block.len().saturating_add(payload.len()) > self.config.max_field_block {
            return Err(Self::error(
                ErrorCode::EnhanceYourCalm,
                "field block too large",
            ));
        }
        pending.block.extend_from_slice(payload);
        if h.has(frame::END_HEADERS) {
            self.field_block(
                h.stream,
                pending.end_stream,
                pending.self_dependent,
                &pending.block,
                now,
            )
        } else {
            self.continuation = Some(pending);
            Ok(())
        }
    }

    fn field_block(
        &mut self,
        id: u32,
        end: bool,
        self_dependent: bool,
        block: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        let mut fields = std::mem::take(&mut self.fields);
        // RFC 9113 section 4.3: decode even a bad stream's block to keep the
        // connection's HPACK table synchronized.
        let decoded = self
            .decoder
            .decode(block, self.config.max_header_list, &mut fields);
        let closed_by_us = self
            .streams
            .get(&id)
            .map(|s| !s.recv_open && s.closed_by_us)
            .unwrap_or_else(|| {
                self.closed
                    .iter()
                    .any(|&(closed, ours)| closed == id && ours)
            });
        let result = match decoded {
            Err(HpackError::Malformed(_) | HpackError::Huffman(_)) => {
                Err(Self::error(ErrorCode::Compression, "invalid HPACK block"))
            }
            // RFC 9113 section 5.1: once HPACK stays synchronized, silently drop
            // in-flight HEADERS for a stream we already reset locally.
            _ if closed_by_us => Ok(()),
            Err(HpackError::TooLarge) => self.stream_error(id, ErrorCode::Protocol, now),
            Ok(()) if self_dependent => self.stream_error(id, ErrorCode::Protocol, now),
            Ok(()) => self.response_fields(id, end, &fields, now),
        };
        self.fields = fields;
        result
    }

    fn response_fields(
        &mut self,
        id: u32,
        end: bool,
        fields: &FieldList,
        now: Instant,
    ) -> Result<(), ConnectionError> {
        let Some(stream) = self.streams.get(&id) else {
            if self
                .closed
                .iter()
                .any(|&(closed, ours)| closed == id && ours)
            {
                return Ok(());
            }
            return self.stream_error(id, ErrorCode::StreamClosed, now);
        };
        if !stream.recv_open {
            // RFC 9113 section 5.1: ignore in-flight frames after we sent RST_STREAM.
            if stream.closed_by_us {
                return Ok(());
            }
            return self.stream_error(id, ErrorCode::StreamClosed, now);
        }
        if stream.responded {
            // RFC 9113 section 8.1: trailers end the response and contain no
            // pseudo-header fields.
            if !end || validate_trailers(fields).is_err() {
                return self.stream_error(id, ErrorCode::Protocol, now);
            }
            if stream.content_length.is_some_and(|n| stream.received != n) {
                return self.stream_error(id, ErrorCode::Protocol, now);
            }
            let trailers = fields
                .iter()
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect();
            self.streams.get_mut(&id).expect("present").recv_open = false;
            self.events.push_back(Event::End {
                stream: id,
                trailers,
            });
            self.after_close(id);
            return Ok(());
        }
        let Ok((status, content_length)) = validate_response(fields) else {
            return self.stream_error(id, ErrorCode::Protocol, now);
        };
        if status < 200 {
            // RFC 9113 section 8.1: informational responses cannot end the stream.
            if end {
                return self.stream_error(id, ErrorCode::Protocol, now);
            }
            self.events.push_back(Event::Interim {
                stream: id,
                status,
                fields: fields
                    .iter()
                    .filter(|(n, _)| !n.starts_with(b":"))
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .collect(),
            });
            return Ok(());
        }
        // RFC 9113 section 8.1.1: content-length must match the DATA unless
        // the response has no content: a 304, a 204, or any response to
        // HEAD, whose content-length describes the representation instead.
        let content_length = if stream.head_request || status == 204 || status == 304 {
            Some(0)
        } else {
            content_length
        };
        if end && content_length.is_some_and(|n| n != 0) {
            return self.stream_error(id, ErrorCode::Protocol, now);
        }
        let stream = self.streams.get_mut(&id).expect("present");
        stream.responded = true;
        stream.content_length = content_length;
        if end {
            stream.recv_open = false;
        }
        self.events.push_back(Event::Response {
            stream: id,
            status,
            fields: fields
                .iter()
                .filter(|(n, _)| !n.starts_with(b":"))
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect(),
            end_stream: end,
        });
        if end {
            self.after_close(id);
        }
        Ok(())
    }

    fn on_settings(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        if h.stream != 0 {
            return Err(Self::error(ErrorCode::Protocol, "SETTINGS on stream"));
        }
        if h.has(frame::ACK) {
            if !payload.is_empty() {
                return Err(Self::error(
                    ErrorCode::FrameSize,
                    "SETTINGS ACK with payload",
                ));
            }
            return Ok(());
        }
        if !payload.len().is_multiple_of(6) {
            return Err(Self::error(ErrorCode::FrameSize, "invalid SETTINGS length"));
        }
        if self.first_settings {
            self.spend_junk(now)?;
        }
        self.first_settings = true;
        for setting in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let v = u32::from_be_bytes(setting[2..6].try_into().expect("4 bytes"));
            match id {
                setting::HEADER_TABLE_SIZE => self.encoder.set_peer_max(v as usize),
                // RFC 9113 section 6.5.2: a server may omit it or send 0;
                // 1 (and any other value) is a PROTOCOL_ERROR.
                setting::ENABLE_PUSH if v != 0 => {
                    return Err(Self::error(ErrorCode::Protocol, "server enabled push"));
                }
                setting::ENABLE_PUSH => {}
                setting::MAX_CONCURRENT_STREAMS => self.peer_max_streams = v,
                setting::INITIAL_WINDOW_SIZE => {
                    if i64::from(v) > MAX_WINDOW {
                        return Err(Self::error(
                            ErrorCode::FlowControl,
                            "invalid initial window",
                        ));
                    }
                    let delta = i64::from(v) - self.peer_window;
                    if self
                        .streams
                        .values()
                        .any(|s| !s.closed() && s.send_window + delta > MAX_WINDOW)
                    {
                        return Err(Self::error(
                            ErrorCode::FlowControl,
                            "stream window overflow",
                        ));
                    }
                    for stream in self.streams.values_mut() {
                        if !stream.closed() {
                            stream.send_window += delta;
                        }
                    }
                    self.peer_window = i64::from(v);
                    if delta > 0 {
                        self.schedule_blocked();
                    }
                }
                setting::MAX_FRAME_SIZE => {
                    if !(MIN_FRAME_SIZE..=MAX_FRAME_SIZE).contains(&v) {
                        return Err(Self::error(ErrorCode::Protocol, "invalid max frame size"));
                    }
                    self.peer_max_frame = v as usize;
                }
                setting::MAX_HEADER_LIST_SIZE => self.peer_max_header_list = Some(v),
                _ => {}
            }
        }
        frame::settings_ack(&mut self.out);
        Ok(())
    }

    fn on_ping(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        if h.stream != 0 {
            return Err(Self::error(ErrorCode::Protocol, "PING on stream"));
        }
        let opaque: [u8; 8] = payload
            .try_into()
            .map_err(|_| Self::error(ErrorCode::FrameSize, "invalid PING length"))?;
        if h.has(frame::ACK) {
            return Ok(());
        }
        self.spend_junk(now)?;
        frame::ping(&mut self.out, opaque, true);
        Ok(())
    }

    fn on_window_update(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        let bytes: [u8; 4] = payload
            .try_into()
            .map_err(|_| Self::error(ErrorCode::FrameSize, "invalid WINDOW_UPDATE length"))?;
        let n = i64::from(u32::from_be_bytes(bytes) & 0x7fff_ffff);
        if h.stream == 0 {
            if n == 0 {
                return Err(Self::error(
                    ErrorCode::Protocol,
                    "zero connection window increment",
                ));
            }
            if self.send_window + n > MAX_WINDOW {
                return Err(Self::error(
                    ErrorCode::FlowControl,
                    "connection window overflow",
                ));
            }
            let blocked = self.send_window <= 0;
            self.send_window += n;
            if blocked {
                self.schedule_blocked();
            }
            return Ok(());
        }
        if !self.known(h.stream) {
            return Err(Self::error(
                ErrorCode::Protocol,
                "WINDOW_UPDATE on idle stream",
            ));
        }
        let Some(stream) = self.streams.get_mut(&h.stream) else {
            if n == 0 {
                return self.stream_error(h.stream, ErrorCode::Protocol, now);
            }
            return self.spend_junk(now);
        };
        if n == 0 {
            return self.stream_error(h.stream, ErrorCode::Protocol, now);
        }
        if stream.send_window + n > MAX_WINDOW {
            return self.stream_error(h.stream, ErrorCode::FlowControl, now);
        }
        stream.send_window += n;
        if stream.has_output() && !stream.scheduled {
            stream.scheduled = true;
            self.ready.push_back(h.stream);
        }
        Ok(())
    }

    fn on_rst(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        let bytes: [u8; 4] = payload
            .try_into()
            .map_err(|_| Self::error(ErrorCode::FrameSize, "invalid RST_STREAM length"))?;
        if !self.known(h.stream) {
            return Err(Self::error(
                ErrorCode::Protocol,
                "RST_STREAM on idle stream",
            ));
        }
        if !self.resets.take(now) {
            return Err(Self::error(ErrorCode::EnhanceYourCalm, "reset budget"));
        }
        let code = ErrorCode::from_u32(u32::from_be_bytes(bytes));
        if let Some(stream) = self.streams.get_mut(&h.stream) {
            if !stream.closed() {
                stream.send_open = false;
                stream.recv_open = false;
                stream.pending.clear();
                stream.end = None;
                if !stream.app_done {
                    self.events.push_back(Event::Reset {
                        stream: h.stream,
                        code,
                    });
                }
                self.after_close(h.stream);
            } else {
                self.spend_junk(now)?;
            }
        } else {
            self.spend_junk(now)?;
        }
        Ok(())
    }

    fn on_goaway(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        if h.stream != 0 {
            return Err(Self::error(ErrorCode::Protocol, "GOAWAY on stream"));
        }
        if payload.len() < 8 {
            return Err(Self::error(ErrorCode::FrameSize, "short GOAWAY"));
        }
        // A graceful shutdown sends two GOAWAYs (RFC 9113 section 6.8); more
        // cost work without progress.
        if self.peer_goaway.is_some() {
            self.spend_junk(now)?;
        }
        let last = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes")) & 0x7fff_ffff;
        let code = ErrorCode::from_u32(u32::from_be_bytes(
            payload[4..8].try_into().expect("4 bytes"),
        ));
        if self.peer_goaway.is_some_and(|old| last > old) {
            return Err(Self::error(
                ErrorCode::Protocol,
                "GOAWAY last stream increased",
            ));
        }
        self.peer_goaway = Some(last);
        self.events.push_back(Event::GoAway {
            last_stream: last,
            code,
        });
        // RFC 9113 section 6.8: streams above last were not processed and
        // may be retried on another connection.
        let refused: Vec<u32> = self
            .streams
            .keys()
            .copied()
            .filter(|&id| id > last)
            .collect();
        for id in refused {
            if let Some(stream) = self.streams.get_mut(&id) {
                if stream.closed() {
                    continue;
                }
                stream.send_open = false;
                stream.recv_open = false;
                stream.pending.clear();
                stream.end = None;
                if !stream.app_done {
                    self.events.push_back(Event::Reset {
                        stream: id,
                        code: ErrorCode::RefusedStream,
                    });
                }
            }
            self.after_close(id);
        }
        Ok(())
    }

    fn on_priority(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), ConnectionError> {
        if h.stream == 0 {
            return Err(Self::error(ErrorCode::Protocol, "PRIORITY on connection"));
        }
        if payload.len() != 5 {
            return self.stream_error(h.stream, ErrorCode::FrameSize, now);
        }
        let dep = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes")) & 0x7fff_ffff;
        if dep == h.stream {
            return self.stream_error(h.stream, ErrorCode::Protocol, now);
        }
        self.spend_junk(now)
    }
}
