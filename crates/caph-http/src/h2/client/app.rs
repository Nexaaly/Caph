//! Application commands: validate and open requests, queue bodies, return
//! receive credit, and close streams only after the application is done.

use super::{Connection, End, Event, OUTPUT_HIGH_WATER, OpenError, QUANTUM, Stream};
use crate::{
    h2::{ErrorCode, frame},
    hpack::FieldList,
};
use std::collections::VecDeque;

impl Connection {
    /// Opens the next odd stream. Invalid or refused opens leave all state,
    /// including the HPACK encoder and next stream ID, untouched.
    pub fn open(&mut self, fields: &FieldList, end_stream: bool) -> Result<u32, OpenError> {
        if self.failed.is_some() {
            return Err(OpenError::Failed);
        }
        if self.shutdown || self.peer_goaway.is_some() {
            return Err(OpenError::GoAway);
        }
        if self.next_id > 0x7fff_ffff {
            return Err(OpenError::Exhausted);
        }
        if self.streams.len()
            >= self
                .peer_max_streams
                .min(self.config.max_concurrent_streams_we_allow) as usize
        {
            return Err(OpenError::ConcurrentLimit);
        }
        let (out_length, head_request) =
            validate_request(fields, end_stream).map_err(OpenError::InvalidFields)?;
        let id = self.next_id;
        self.next_id += 2;
        self.block.clear();
        self.encoder.encode(fields.iter(), &mut self.block);
        frame::headers(
            &mut self.out,
            id,
            &self.block,
            end_stream,
            self.peer_max_frame,
        );
        self.trace.record(
            "tx HEADERS stream={a} len={b}",
            u64::from(id),
            self.block.len() as u64,
        );
        self.streams.insert(
            id,
            Stream {
                send_open: !end_stream,
                recv_open: true,
                responded: false,
                app_done: false,
                closed_by_us: false,
                send_window: self.peer_window,
                recv_window: i64::from(self.config.stream_window),
                recv_credit: 0,
                unreleased: 0,
                head_request,
                content_length: None,
                received: 0,
                out_length,
                out_queued: 0,
                pending: VecDeque::new(),
                offset: 0,
                end: None,
                scheduled: false,
            },
        );
        Ok(id)
    }

    pub fn queue_data(&mut self, id: u32, data: Vec<u8>) -> bool {
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        if !stream.send_open || stream.end.is_some() || self.failed.is_some() {
            return false;
        }
        let Some(total) = stream.out_queued.checked_add(data.len() as u64) else {
            return false;
        };
        if stream.out_length.is_some_and(|length| total > length) {
            return false;
        }
        stream.out_queued = total;
        if !data.is_empty() {
            stream.pending.push_back(data);
            if !stream.scheduled {
                stream.scheduled = true;
                self.ready.push_back(id);
            }
        }
        true
    }

    /// Empty trailers end with an empty DATA frame; nonempty trailers are
    /// HPACK-encoded only when flushed, preserving wire order (RFC 7541 §2.2).
    pub fn queue_end(&mut self, id: u32, trailers: Option<&FieldList>) -> bool {
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        if !stream.send_open || stream.end.is_some() || self.failed.is_some() {
            return false;
        }
        if stream
            .out_length
            .is_some_and(|length| stream.out_queued != length)
        {
            return false;
        }
        let end = match trailers {
            Some(fields) if !fields.is_empty() => {
                if validate_trailers(fields).is_err() {
                    return false;
                }
                End::Trailers(
                    fields
                        .iter()
                        .map(|(n, v)| (n.to_vec(), v.to_vec()))
                        .collect(),
                )
            }
            _ => End::Plain,
        };
        stream.end = Some(end);
        if !stream.scheduled {
            stream.scheduled = true;
            self.ready.push_back(id);
        }
        true
    }

    /// Moves queued body into output while both peer windows permit it.
    pub fn flush(&mut self) {
        if self.failed.is_some() {
            return;
        }
        let mut turns = self.ready.len();
        while turns > 0 && self.out.len() < OUTPUT_HIGH_WATER {
            turns -= 1;
            let Some(id) = self.ready.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            stream.scheduled = false;
            if !stream.send_open {
                continue;
            }
            let mut sent = 0;
            let mut ended = false;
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
                        .min(self.peer_max_frame)
                        .min(QUANTUM - sent);
                    let last = n == rest.len() && stream.pending.len() == 1;
                    let end_here = last && matches!(stream.end, Some(End::Plain));
                    frame::data(&mut self.out, id, &rest[..n], end_here);
                    self.trace
                        .record("tx DATA stream={a} len={b}", u64::from(id), n as u64);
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
                        ended = true;
                        break;
                    }
                } else {
                    match stream.end.take() {
                        Some(End::Plain) => {
                            frame::data(&mut self.out, id, &[], true);
                            ended = true;
                        }
                        Some(End::Trailers(fields)) => {
                            self.block.clear();
                            self.encoder.encode(
                                fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
                                &mut self.block,
                            );
                            frame::headers(
                                &mut self.out,
                                id,
                                &self.block,
                                true,
                                self.peer_max_frame,
                            );
                            self.trace.record(
                                "tx HEADERS stream={a} len={b} END_STREAM",
                                u64::from(id),
                                self.block.len() as u64,
                            );
                            ended = true;
                        }
                        None => {}
                    }
                    break;
                }
            }
            let more = stream.has_output() && !ended;
            if more && stream.send_window > 0 && self.send_window > 0 {
                stream.scheduled = true;
                self.ready.push_back(id);
            }
            if sent > 0 {
                self.events.push_back(Event::Drained {
                    stream: id,
                    bytes: sent,
                });
            }
            if ended {
                stream.send_open = false;
                self.after_close(id);
            }
        }
    }

    /// Returns DATA credit after the application consumes it. A closed
    /// response still returns connection credit; no stream update is needed.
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

    pub fn reset(&mut self, id: u32, code: ErrorCode) {
        if self.failed.is_some() {
            return;
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.closed() {
            return;
        }
        frame::rst_stream(&mut self.out, id, code);
        self.trace.record(
            "tx RST_STREAM stream={a} code={b:x}",
            u64::from(id),
            u64::from(code.to_u32()),
        );
        stream.send_open = false;
        stream.recv_open = false;
        stream.closed_by_us = true;
        stream.pending.clear();
        stream.end = None;
        self.after_close(id);
    }

    /// The application releases its stream slot. An unfinished stream is
    /// cancelled, so a stalled server cannot keep it in the pool forever.
    pub fn app_done(&mut self, id: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.app_done = true;
        if !stream.closed() {
            self.reset(id, ErrorCode::Cancel);
        }
        self.after_close(id);
    }

    pub fn shutdown(&mut self) {
        if self.shutdown || self.failed.is_some() {
            return;
        }
        self.shutdown = true;
        // RFC 9113 section 6.8: clients accept no server-initiated streams.
        frame::goaway(&mut self.out, 0, ErrorCode::NoError);
    }

    pub fn ping(&mut self, opaque: [u8; 8]) {
        if self.failed.is_none() {
            frame::ping(&mut self.out, opaque, false);
        }
    }
}

fn valid_name(name: &[u8], pseudo: bool) -> bool {
    let body = if pseudo {
        name.strip_prefix(b":").unwrap_or_default()
    } else {
        name
    };
    !body.is_empty()
        && body
            .iter()
            .all(|&b| crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase())
}

fn valid_value(value: &[u8]) -> bool {
    value.iter().all(|&b| crate::h1::head::is_field_vchar(b))
        && !value.first().is_some_and(|&b| b == b' ' || b == b'\t')
        && !value.last().is_some_and(|&b| b == b' ' || b == b'\t')
}

fn forbidden(name: &[u8]) -> bool {
    [
        b"connection".as_slice(),
        b"proxy-connection",
        b"keep-alive",
        b"transfer-encoding",
        b"upgrade",
    ]
    .contains(&name)
}

/// Returns the request's content-length and whether it is a HEAD.
fn validate_request(
    fields: &FieldList,
    end_stream: bool,
) -> Result<(Option<u64>, bool), &'static str> {
    let (mut method, mut scheme, mut authority, mut path) = (None, None, None, None);
    let mut regular = false;
    let mut content_length = None;
    for (name, value) in fields.iter() {
        if name.starts_with(b":") {
            if regular || !valid_name(name, true) || !valid_value(value) {
                return Err("invalid pseudo-header order, name, or value");
            }
            let slot = match name {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                b":path" => &mut path,
                _ => return Err("unknown request pseudo-header"),
            };
            if slot.replace(value).is_some() {
                return Err("duplicate request pseudo-header");
            }
        } else {
            regular = true;
            if !valid_name(name, false) || !valid_value(value) || forbidden(name) {
                return Err("invalid request field");
            }
            if name == b"te" && !value.eq_ignore_ascii_case(b"trailers") {
                return Err("invalid te field");
            }
            if name == b"host" {
                return Err("host must be expressed as :authority");
            }
            if name == b"content-length" {
                let n = crate::h1::head::parse_decimal(value).ok_or("invalid content-length")?;
                if content_length.replace(n).is_some_and(|old| old != n) {
                    return Err("conflicting content-length");
                }
            }
        }
    }
    if method.is_none()
        || scheme.is_none()
        || authority.is_none()
        || path.is_none_or(|p: &[u8]| p.is_empty())
    {
        return Err("missing request pseudo-header");
    }
    if end_stream && content_length.is_some_and(|n| n != 0) {
        return Err("content-length without body");
    }
    if scheme.is_some_and(|s| s != b"http" && s != b"https") {
        return Err("invalid scheme");
    }
    if method.is_some_and(|m| m.is_empty() || !m.iter().all(|&b| crate::h1::head::is_tchar(b))) {
        return Err("invalid method");
    }
    let path = path.expect("checked");
    if !(path.starts_with(b"/") || method == Some(b"OPTIONS".as_slice()) && path == b"*")
        || path.contains(&b'#')
    {
        return Err("invalid :path");
    }
    let authority = authority.expect("checked");
    if authority.is_empty()
        || authority.contains(&b'@')
        || authority
            .iter()
            .any(|&b| b <= b' ' || b == b'/' || b == b'\\')
    {
        return Err("invalid authority");
    }
    Ok((content_length, method == Some(b"HEAD".as_slice())))
}

fn validate_trailers(fields: &FieldList) -> Result<(), &'static str> {
    for (name, value) in fields.iter() {
        if !valid_name(name, false)
            || !valid_value(value)
            || forbidden(name)
            || name == b"content-length"
            || name == b"te"
        {
            return Err("invalid trailer");
        }
    }
    Ok(())
}
