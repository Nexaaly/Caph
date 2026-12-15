//! One request on an HTTP/2 upstream connection: its body going up
//! ([`Upload`], a `BodySink` that waits while too much is queued), its
//! response head ([`H2Stream::head`]) and body coming down ([`Download`], a
//! `BodySource` returning flow-control credit as it is consumed). Upload
//! and download borrow the stream separately, so a gRPC stream can flow
//! both ways at once.
//!
//! Dropping the [`H2Stream`] ends the request on the connection: an
//! unfinished stream is reset (CANCEL), which is how a cancelled client
//! request stops its upstream work.

use std::{io, sync::Arc, time::Duration};

use caph_http::{h2::ErrorCode, hpack::FieldList};

use super::{Ending, FieldVec, H2Conn, Head, Slot, Wake};
use crate::downstream::{BodyFailure, BodySink, BodySource, Next};

/// Request bytes a stream may have queued in the connection before
/// [`Upload::data`] waits (as `mux::QUEUE_LIMIT` for responses).
const QUEUE_LIMIT: usize = 128 * 1024;

pub struct H2Stream {
    conn: Arc<H2Conn>,
    id: u32,
    wake: Arc<Wake>,
}

/// What [`H2Stream::head`] found.
pub enum Answer {
    /// An informational response (1xx); a final one follows.
    Interim(u16, FieldVec),
    Final(Head),
}

impl H2Stream {
    pub(super) fn new(conn: Arc<H2Conn>, id: u32, wake: Arc<Wake>) -> H2Stream {
        H2Stream { conn, id, wake }
    }

    /// Runs `f` on this stream's slot; `None` once the connection forgot it.
    fn with<T>(&self, f: impl FnOnce(&mut Slot) -> T) -> Option<T> {
        let mut inner = self.conn.lock();
        inner.streams.get_mut(&self.id).map(f)
    }

    /// Waits until `deadline` for the next response head: interim ones
    /// first, then the final one. `Err(None)` is the deadline.
    pub async fn head(&self, deadline: tokio::time::Instant) -> Result<Answer, Option<Ending>> {
        loop {
            let expired = tokio::time::Instant::now() >= deadline;
            let notified = self.wake.ready.notified();
            let found = self.with(|slot| {
                if let Some(head) = slot.head.take() {
                    if !expired && let Some((status, fields)) = slot.interim.pop_front() {
                        slot.head = Some(head);
                        return Some(Ok(Answer::Interim(status, fields)));
                    }
                    return Some(Ok(Answer::Final(head)));
                }
                if expired {
                    return Some(Err(None));
                }
                if let Some((status, fields)) = slot.interim.pop_front() {
                    return Some(Ok(Answer::Interim(status, fields)));
                }
                slot.ending.map(|ending| Err(Some(ending)))
            });
            match found {
                Some(Some(answer)) => return answer,
                Some(None) => {}
                None => return Err(Some(Ending::Lost)),
            }
            // A notify_one permit left meanwhile makes this return at once.
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(None);
            }
        }
    }

    /// Stops the stream at once (RST_STREAM with `code`), for example when
    /// the client's request body turned out malformed.
    pub fn abort(&self, code: ErrorCode) {
        let mut inner = self.conn.lock();
        inner.conn.reset(self.id, code);
        if let Some(slot) = inner.streams.get_mut(&self.id) {
            slot.ending.get_or_insert(Ending::Reset(code));
            slot.wake.ready.notify_one();
            slot.wake.drained.notify_one();
        }
        inner.changed();
    }

    pub fn upload(&self) -> Upload<'_> {
        Upload { stream: self }
    }

    pub fn download(&self) -> Download<'_> {
        Download {
            stream: self,
            current: Vec::new(),
            trailers: Vec::new(),
        }
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        let mut inner = self.conn.lock();
        inner.conn.app_done(self.id);
        inner.streams.remove(&self.id);
        inner.changed();
    }
}

fn ended(ending: Ending) -> io::Error {
    match ending {
        Ending::Reset(code) => io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("upstream reset the stream ({code})"),
        ),
        Ending::Lost => {
            io::Error::new(io::ErrorKind::ConnectionAborted, "upstream connection lost")
        }
    }
}

/// The request body, as the upstream's flow control lets it go.
pub struct Upload<'a> {
    stream: &'a H2Stream,
}

impl BodySink for Upload<'_> {
    async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let stream = self.stream;
        loop {
            let notified = stream.wake.drained.notified();
            let state = stream.with(|slot| match slot.ending {
                Some(ending) => Err(ended(ending)),
                None => Ok(slot.queued < QUEUE_LIMIT),
            });
            match state {
                None => return Err(ended(Ending::Lost)),
                Some(Err(e)) => return Err(e),
                Some(Ok(true)) => break,
                Some(Ok(false)) => notified.await,
            }
        }
        let mut inner = stream.conn.lock();
        if !inner.conn.queue_data(stream.id, bytes.to_vec()) {
            // The stream stopped taking data: reset, or ended by the server.
            return Err(ended(Ending::Reset(ErrorCode::StreamClosed)));
        }
        if let Some(slot) = inner.streams.get_mut(&stream.id) {
            slot.queued += bytes.len();
        }
        inner.changed();
        Ok(())
    }

    async fn end(&mut self, trailers: &[u8]) -> io::Result<()> {
        let fields = trailer_fields(trailers);
        let mut inner = self.stream.conn.lock();
        let fields = (!fields.is_empty()).then_some(&fields);
        if !inner.conn.queue_end(self.stream.id, fields) {
            return Err(ended(Ending::Reset(ErrorCode::StreamClosed)));
        }
        inner.changed();
        Ok(())
    }
}

/// Trailer lines (`name: value\r\n`) as HTTP/2 fields, names lowercased.
fn trailer_fields(lines: &[u8]) -> FieldList {
    let mut fields = FieldList::default();
    for line in lines.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = line[..colon].trim_ascii().to_ascii_lowercase();
            fields.push(&name, line[colon + 1..].trim_ascii());
        }
    }
    fields
}

/// The response body; each chunk's credit returns once it is consumed.
pub struct Download<'a> {
    stream: &'a H2Stream,
    /// The chunk `try_next` last handed out, released on the next call.
    current: Vec<u8>,
    /// Trailer lines once the body ended.
    trailers: Vec<u8>,
}

impl BodySource for Download<'_> {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        let stream = self.stream;
        let mut inner = stream.conn.lock();
        if !self.current.is_empty() {
            inner.conn.release(stream.id, self.current.len());
            inner.changed();
            self.current.clear();
        }
        let Some(slot) = inner.streams.get_mut(&stream.id) else {
            return Err(BodyFailure::new("upstream connection lost"));
        };
        if let Some(chunk) = slot.chunks.pop_front() {
            drop(inner);
            self.current = chunk;
            return Ok(Next::Data(&self.current));
        }
        if slot.ended {
            for (name, value) in &slot.trailers {
                self.trailers.extend_from_slice(name);
                self.trailers.extend_from_slice(b": ");
                self.trailers.extend_from_slice(value);
                self.trailers.extend_from_slice(b"\r\n");
            }
            return Ok(Next::End);
        }
        match slot.ending {
            Some(ending) => Err(BodyFailure::new(ended(ending))),
            None => Ok(Next::Wait),
        }
    }

    async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
        let stream = self.stream;
        loop {
            let notified = stream.wake.ready.notified();
            let ready = stream
                .with(|slot| !slot.chunks.is_empty() || slot.ended || slot.ending.is_some())
                .unwrap_or(true);
            if ready {
                return Ok(()); // try_next reports what arrived
            }
            // Dropping this future loses nothing (BodySource::fill).
            tokio::time::timeout(idle, notified)
                .await
                .map_err(|_| BodyFailure::timeout())?;
        }
    }

    fn trailers(&self) -> &[u8] {
        &self.trailers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailer_lines_become_lowercase_fields() {
        let fields = trailer_fields(b"Grpc-Status: 0\r\nx-sum:abc\r\n");
        let pairs: Vec<_> = fields.iter().collect();
        assert_eq!(
            pairs,
            [
                (&b"grpc-status"[..], &b"0"[..]),
                (&b"x-sum"[..], &b"abc"[..])
            ]
        );
        assert!(trailer_fields(b"").is_empty());
    }
}
