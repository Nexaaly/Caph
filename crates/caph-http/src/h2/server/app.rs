//! The application's side of the connection: response heads, queued body
//! data and its flushing under the peer's flow-control windows, releasing
//! request body window, resets, and graceful shutdown.

use super::{ClosedBy, Connection, End, Event, OUTPUT_HIGH_WATER, Phase, QUANTUM, Stream};
use crate::h2::{ErrorCode, frame};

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
        let status_text = status.to_string();
        let fields = [(&b":status"[..], status_text.as_bytes())]
            .into_iter()
            .chain(
                fields
                    .filter(|(name, _)| !connection_specific(name))
                    .map(|(name, value)| -> (&[u8], &[u8]) { (name, value) }),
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
        let Some(stream) = self.sendable(id) else {
            return false;
        };
        if !stream.responded || stream.end.is_some() {
            return false;
        }
        if !data.is_empty() {
            stream.pending.push_back(data);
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
        let trailers: Vec<(Vec<u8>, Vec<u8>)> = trailers
            .filter(|(name, _)| !connection_specific(name))
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect();
        stream.end = Some(if trailers.is_empty() {
            End::Plain
        } else {
            End::Trailers(trailers)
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
        while turns > 0 && self.out.len() < OUTPUT_HIGH_WATER {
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
                    let rest = &front[stream.offset..];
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
                    if stream.offset == front.len() {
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
                        let fields = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
                        self.encoder.encode(fields, &mut self.block);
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

/// Section 8.2.2: fields that never appear in HTTP/2.
fn connection_specific(name: &[u8]) -> bool {
    [
        &b"connection"[..],
        b"proxy-connection",
        b"keep-alive",
        b"transfer-encoding",
        b"upgrade",
    ]
    .iter()
    .any(|c| name.eq_ignore_ascii_case(c))
}
