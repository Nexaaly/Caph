//! The application's side of the connection: response heads, queued body
//! data and its flushing under the peer's flow-control windows, releasing
//! request body window, resets, and graceful shutdown.

use std::sync::Arc;

use super::{
    ChunkBytes, ClosedBy, Connection, End, Event, OUTPUT_HIGH_WATER, PendingChunk, Phase, QUANTUM,
    Stream,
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
        frame::headers(
            &mut self.out,
            id,
            &self.block,
            end_stream,
            self.peer_max_frame,
        );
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
                stream.scheduled = true;
                self.ready.push_back(id);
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
            stream.scheduled = true;
            self.ready.push_back(id);
        }
        true
    }

    /// The handler consumed `n` request body bytes: their window returns.
    pub fn release(&mut self, id: u32, n: usize) {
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
        if self.streams.get(&id).is_some_and(|s| !s.closed()) {
            // Our own decision, not the peer's doing: no reset token spent.
            frame::rst_stream(&mut self.out, id, code);
            let stream = self.streams.get_mut(&id).expect("present");
            stream.closed_by = Some(ClosedBy::Us);
            stream.recv_open = false;
            stream.send_open = false;
            stream.pending.clear();
            stream.offset = 0;
            stream.end = None;
            self.after_close(id);
        }
    }

    /// The handler for `id` finished. A response it left unfinished is
    /// reset; a request body still arriving is stopped with NO_ERROR
    /// (section 8.1), which tells the client its complete response stands.
    pub fn app_done(&mut self, id: u32) {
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
        frame::rst_stream(&mut self.out, id, ErrorCode::NoError);
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.recv_open = false;
            stream.closed_by = Some(ClosedBy::Us);
        }
        self.after_close(id);
    }

    /// We sent END_STREAM on `id`.
    fn ended(&mut self, id: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.send_open = false;
        if stream.recv_open && stream.app_done {
            self.stop_request_body(id);
        } else {
            self.after_close(id);
        }
    }

    /// Writes queued body data as far as flow control and the output budget
    /// allow, one quantum per stream in turn.
    pub fn flush(&mut self) {
        let mut turns = self.ready.len();
        while turns > 0 && self.pending_output_len() < OUTPUT_HIGH_WATER {
            turns -= 1;
            let Some(id) = self.ready.pop_front() else {
                break;
            };
            let max_frame = self.peer_max_frame;
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            stream.scheduled = false;
            if !stream.send_open || stream.closed_by.is_some() {
                continue;
            }
            let mut sent = 0;
            let mut finished = false;
            loop {
                if let Some(front) = stream.pending.front() {
                    let available = stream.send_window.min(self.send_window);
                    if available <= 0 || sent >= QUANTUM {
                        break;
                    }
                    let slice = front.data.as_slice();
                    let rest = &slice[front.start + stream.offset..];
                    let n = rest
                        .len()
                        .min(available as usize)
                        .min(max_frame)
                        .min(QUANTUM - sent);
                    let last = n == rest.len() && stream.pending.len() == 1;
                    let end_here = last && matches!(stream.end, Some(End::Plain));
                    frame::data(&mut self.out, id, &rest[..n], end_here);
                    stream.send_window -= n as i64;
                    self.send_window -= n as i64;
                    sent += n;
                    stream.offset += n;
                    if front.start + stream.offset == slice.len() {
                        stream.pending.pop_front();
                        stream.offset = 0;
                    }
                    if end_here {
                        stream.end = None;
                        finished = true;
                        break;
                    }
                    continue;
                }
                // All data is out: END_STREAM needs no window (section 6.9.1).
                match stream.end.take() {
                    Some(End::Plain) => {
                        frame::data(&mut self.out, id, &[], true);
                        finished = true;
                    }
                    Some(End::Trailers(fields)) => {
                        self.block.clear();
                        self.encoder.encode(fields.iter(), &mut self.block);
                        frame::headers(&mut self.out, id, &self.block, true, max_frame);
                        finished = true;
                    }
                    None => {}
                }
                break;
            }
            let more = stream.has_output() && !finished;
            let unblocked = stream.send_window > 0 && self.send_window > 0;
            if more && unblocked {
                stream.scheduled = true;
                self.ready.push_back(id);
            }
            if sent > 0 {
                self.events.push_back(Event::Drained {
                    stream: id,
                    bytes: sent,
                });
            }
            if finished {
                self.ended(id);
            }
        }
    }

    /// Starts a graceful shutdown (section 6.8): GOAWAY naming the highest
    /// possible stream, and a PING whose ACK proves the client saw it; the
    /// ACK then triggers the GOAWAY naming the real last stream.
    pub fn shutdown(&mut self) {
        if self.phase == Phase::Failed || self.goaway.is_some() || self.shutdown_ping.is_some() {
            return;
        }
        frame::goaway(&mut self.out, 0x7fff_ffff, ErrorCode::NoError);
        let marker = *b"nxgshut\0";
        frame::ping(&mut self.out, marker, false);
        self.shutdown_ping = Some(marker);
    }

    /// Ends a graceful shutdown now (the client did not answer the PING).
    pub fn shutdown_now(&mut self) {
        if self.phase == Phase::Failed || self.goaway.is_some() {
            return;
        }
        self.shutdown_ping = None;
        self.goaway = Some(self.highest);
        frame::goaway(&mut self.out, self.highest, ErrorCode::NoError);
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
            wire.extend_from_slice(conn.output_slice());
            conn.advance_output(conn.output_slice().len());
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
}
