//! The sending half of a stream (RFC 9000 sections 2.2, 3.1, 4): bytes the
//! application wrote stay buffered until acknowledged, lost ranges are sent
//! again, and new data waits for the peer's MAX_STREAM_DATA.

use std::{collections::VecDeque, fmt, sync::Arc};

use crate::{buf::WriteBuf, ranges::RangeSet, varint};

/// Maximum owned bytes stored inline inside a single [`Segment`] without
/// allocating a `Vec<u8>`.
const INLINE_CAP: usize = 30;

/// Why [`SendStream::write_shared`] (or [`crate::streams::Streams::write_shared`] /
/// [`crate::conn::Connection::write_shared`]) could not queue data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Stream ID is unknown or already closed.
    UnknownStream,
    /// Stream's send half was already finished or reset.
    Finished,
    /// Connection is closing, draining, or closed.
    ConnectionClosed,
    /// Write would exceed the QUIC maximum stream offset (`2^62 - 1`).
    OffsetLimit,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::UnknownStream => f.write_str("unknown or closed stream"),
            WriteError::Finished => f.write_str("stream send half already finished or reset"),
            WriteError::ConnectionClosed => f.write_str("connection is closing or closed"),
            WriteError::OffsetLimit => f.write_str("stream offset limit exceeded"),
        }
    }
}

impl std::error::Error for WriteError {}

/// A stream frame's worth of data to send next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub len: usize,
    pub fin: bool,
}

#[derive(Debug)]
pub struct Reset {
    pub error: u64,
    pub final_size: u64,
    pub sent: bool,
    pub acked: bool,
}

#[derive(Debug)]
enum SegmentData {
    Inline { buf: [u8; INLINE_CAP], len: u8 },
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}

#[derive(Debug)]
struct Segment {
    start: usize,
    data: SegmentData,
}

impl Segment {
    fn from_slice(data: &[u8]) -> Segment {
        if data.len() <= INLINE_CAP {
            let mut buf = [0u8; INLINE_CAP];
            buf[..data.len()].copy_from_slice(data);
            Segment {
                start: 0,
                data: SegmentData::Inline {
                    buf,
                    len: data.len() as u8,
                },
            }
        } else {
            Segment {
                start: 0,
                data: SegmentData::Owned(data.to_vec()),
            }
        }
    }

    fn from_shared(data: Arc<[u8]>) -> Segment {
        Segment {
            start: 0,
            data: SegmentData::Shared(data),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match &self.data {
            SegmentData::Inline { buf, len } => &buf[self.start..usize::from(*len)],
            SegmentData::Owned(v) => &v[self.start..],
            SegmentData::Shared(arc) => &arc[self.start..],
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Appends `incoming` if this segment owns its storage; returns `false`
    /// for shared `Arc<[u8]>` segments.
    fn try_append(&mut self, incoming: &[u8]) -> bool {
        match &mut self.data {
            SegmentData::Inline { buf, len } => {
                let end = usize::from(*len);
                if end + incoming.len() <= INLINE_CAP {
                    buf[end..end + incoming.len()].copy_from_slice(incoming);
                    *len = (end + incoming.len()) as u8;
                    return true;
                }
                let live = end - self.start;
                if self.start > 0 && live + incoming.len() <= INLINE_CAP {
                    buf.copy_within(self.start..end, 0);
                    buf[live..live + incoming.len()].copy_from_slice(incoming);
                    self.start = 0;
                    *len = (live + incoming.len()) as u8;
                    return true;
                }
                let mut vec = Vec::with_capacity(live + incoming.len());
                vec.extend_from_slice(&buf[self.start..end]);
                vec.extend_from_slice(incoming);
                self.start = 0;
                self.data = SegmentData::Owned(vec);
                true
            }
            SegmentData::Owned(v) => {
                if self.start > 0 && v.len() + incoming.len() > v.capacity() {
                    let live = v.len() - self.start;
                    v.copy_within(self.start.., 0);
                    v.truncate(live);
                    self.start = 0;
                }
                v.extend_from_slice(incoming);
                true
            }
            SegmentData::Shared(_) => false,
        }
    }

    /// Advances the front of this segment by `n` bytes (`n < self.len()`).
    fn advance(&mut self, n: usize) {
        self.start += n;
        if let SegmentData::Owned(v) = &mut self.data
            && self.start >= 64 * 1024
            && self.start * 2 >= v.len()
        {
            let live = v.len() - self.start;
            v.copy_within(self.start.., 0);
            v.truncate(live);
            self.start = 0;
        }
    }
}

/// Queue of buffered segments storing up to 2 segments inline without heap
/// allocation (covering single `write` and `write_shared(prefix, body, fin)`).
///
/// Invariant: `inline[0]` is `Some` iff non-empty; `inline[1]` is `Some` iff
/// len >= 2; `overflow` is non-empty only when both inline slots are `Some`.
#[derive(Debug, Default)]
struct SegmentDeque {
    inline: [Option<Segment>; 2],
    overflow: VecDeque<Segment>,
}

impl SegmentDeque {
    fn push_back(&mut self, seg: Segment) {
        if self.inline[0].is_none() {
            self.inline[0] = Some(seg);
        } else if self.inline[1].is_none() {
            self.inline[1] = Some(seg);
        } else {
            self.overflow.push_back(seg);
        }
    }

    fn back_mut(&mut self) -> Option<&mut Segment> {
        if let Some(seg) = self.overflow.back_mut() {
            return Some(seg);
        }
        match &mut self.inline {
            [_, Some(seg)] => Some(seg),
            [Some(seg), None] => Some(seg),
            _ => None,
        }
    }

    fn front_mut(&mut self) -> Option<&mut Segment> {
        self.inline[0].as_mut()
    }

    fn pop_front(&mut self) -> Option<Segment> {
        let first = self.inline[0].take()?;
        self.inline[0] = self.inline[1].take();
        if self.inline[0].is_some() {
            self.inline[1] = self.overflow.pop_front();
        }
        Some(first)
    }

    fn push_owned(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(back) = self.back_mut()
            && back.try_append(data)
        {
            return;
        }
        self.push_back(Segment::from_slice(data));
    }

    fn push_shared(&mut self, data: Arc<[u8]>) {
        if data.is_empty() {
            return;
        }
        self.push_back(Segment::from_shared(data));
    }

    fn drain_front(&mut self, mut n: usize) {
        while n > 0 {
            let front = self.front_mut().expect("drain within buffered length");
            let avail = front.len();
            if n >= avail {
                n -= avail;
                let _ = self.pop_front();
            } else {
                front.advance(n);
                break;
            }
        }
    }

    fn clear(&mut self) {
        self.inline = [None, None];
        self.overflow.clear();
    }

    fn iter(&self) -> impl Iterator<Item = &Segment> {
        self.inline.iter().flatten().chain(self.overflow.iter())
    }
}

#[derive(Debug)]
pub struct SendStream {
    /// Offsets `base..base + buffered`: written and not yet acknowledged from
    /// the front, stored as inline/owned segments and zero-copy `Arc<[u8]>`.
    segments: SegmentDeque,
    buffered: usize,
    base: u64,
    /// The lowest offset never sent.
    next: u64,
    retransmit: RangeSet,
    acked: RangeSet,
    /// The peer's MAX_STREAM_DATA.
    max_data: u64,
    /// The application finished; the final size is the end of buffered data.
    fin: bool,
    fin_sent: bool,
    fin_acked: bool,
    reset: Option<Reset>,
    /// The limit we last reported blocked at, so it is sent once.
    blocked_at: Option<u64>,
    /// In the connection's send queue.
    pub(super) queued: bool,
}

impl SendStream {
    pub fn new(max_data: u64) -> SendStream {
        SendStream {
            segments: SegmentDeque::default(),
            buffered: 0,
            base: 0,
            next: 0,
            retransmit: RangeSet::new(),
            acked: RangeSet::new(),
            max_data,
            fin: false,
            fin_sent: false,
            fin_acked: false,
            reset: None,
            blocked_at: None,
            queued: false,
        }
    }

    fn end(&self) -> u64 {
        self.base + self.buffered as u64
    }

    /// Bytes buffered (unacknowledged or unsent).
    pub fn buffered(&self) -> usize {
        self.buffered
    }

    pub fn is_finished(&self) -> bool {
        self.fin || self.reset.is_some()
    }

    pub fn write(&mut self, data: &[u8]) {
        debug_assert!(!self.is_finished());
        let new_buffered = self
            .buffered
            .checked_add(data.len())
            .expect("send stream buffered length overflow");
        self.segments.push_owned(data);
        self.buffered = new_buffered;
    }

    /// Buffers `prefix` followed by zero-copy shared `body`, optionally
    /// marking the stream finished (`fin`). Returns total bytes queued.
    pub fn write_shared(
        &mut self,
        prefix: &[u8],
        body: Arc<[u8]>,
        fin: bool,
    ) -> Result<usize, WriteError> {
        if self.is_finished() {
            return Err(WriteError::Finished);
        }
        let total = prefix
            .len()
            .checked_add(body.len())
            .ok_or(WriteError::OffsetLimit)?;
        let new_buffered = self
            .buffered
            .checked_add(total)
            .ok_or(WriteError::OffsetLimit)?;
        let new_end = self
            .end()
            .checked_add(total as u64)
            .ok_or(WriteError::OffsetLimit)?;
        if new_end > varint::MAX {
            return Err(WriteError::OffsetLimit);
        }
        self.segments.push_owned(prefix);
        self.segments.push_shared(body);
        self.buffered = new_buffered;
        if fin {
            self.fin = true;
        }
        Ok(total)
    }

    pub fn finish(&mut self) {
        self.fin = true;
    }

    /// Section 3.1: abandon the stream. The final size is what was sent.
    pub fn reset(&mut self, error: u64) {
        if self.reset.is_some() || self.fin_acked {
            return;
        }
        self.reset = Some(Reset {
            error,
            final_size: self.next,
            sent: false,
            acked: false,
        });
        self.segments.clear();
        self.buffered = 0;
        self.retransmit = RangeSet::new();
    }

    pub fn reset_state(&mut self) -> Option<&mut Reset> {
        self.reset.as_mut()
    }

    pub fn set_max_data(&mut self, max: u64) {
        self.max_data = self.max_data.max(max);
    }

    /// The exact stream offset that [`SendStream::next_chunk`] will emit next
    /// (lost range first, otherwise `next`), or `None` if reset.
    pub fn next_offset(&self) -> Option<u64> {
        if self.reset.is_some() {
            return None;
        }
        Some(self.retransmit.first().map_or(self.next, |r| r.start))
    }

    /// Whether [`SendStream::next_chunk`] could produce something given
    /// connection credit.
    pub fn has_data(&self, conn_credit: u64) -> bool {
        self.next_chunk(usize::MAX, conn_credit).is_some()
    }

    /// Lost data first, then new data within the stream and connection
    /// limits. `max_len` bounds the chunk's data length.
    pub fn next_chunk(&self, max_len: usize, conn_credit: u64) -> Option<Chunk> {
        if self.reset.is_some() {
            return None;
        }
        let final_size = self.fin.then(|| self.end());
        if let Some(lost) = self.retransmit.first() {
            let len = (lost.end - lost.start).min(max_len as u64);
            let fin = final_size == Some(lost.start + len) && !self.fin_acked;
            return Some(Chunk {
                offset: lost.start,
                len: len as usize,
                fin,
            });
        }
        let limit = self
            .end()
            .min(self.max_data)
            .min(self.next.saturating_add(conn_credit));
        let len = limit.saturating_sub(self.next).min(max_len as u64);
        let fin = final_size == Some(self.next + len) && !self.fin_sent && !self.fin_acked;
        (len > 0 || fin).then_some(Chunk {
            offset: self.next,
            len: len as usize,
            fin,
        })
    }

    /// Records a chunk as sent; returns the new bytes it carried (which
    /// consume connection flow control credit).
    pub fn on_sent(&mut self, chunk: Chunk) -> u64 {
        let end = chunk.offset + chunk.len as u64;
        self.retransmit.remove(chunk.offset..end);
        if chunk.fin {
            self.fin_sent = true;
        }
        let new = end.saturating_sub(self.next);
        self.next = self.next.max(end);
        new
    }

    /// Appends the chunk's bytes to `out`.
    pub fn copy(&self, chunk: Chunk, out: &mut Vec<u8>) {
        self.copy_to(chunk, out);
    }

    pub(crate) fn copy_to(&self, chunk: Chunk, out: &mut impl WriteBuf) {
        if chunk.len == 0 {
            return;
        }
        let mut skip = (chunk.offset - self.base) as usize;
        let mut remaining = chunk.len;
        for seg in self.segments.iter() {
            let slice = seg.as_slice();
            if skip >= slice.len() {
                skip -= slice.len();
                continue;
            }
            let avail = &slice[skip..];
            let take = avail.len().min(remaining);
            out.extend_from_slice(&avail[..take]);
            remaining -= take;
            skip = 0;
            if remaining == 0 {
                break;
            }
        }
        debug_assert_eq!(remaining, 0, "chunk within buffered range");
    }

    pub fn on_acked(&mut self, offset: u64, len: u64, fin: bool) {
        if fin {
            self.fin_acked = true;
        }
        let end = offset.saturating_add(len).min(self.end());
        if end <= self.base || self.reset.is_some() {
            return;
        }
        self.acked.insert(offset.max(self.base)..end);
        if let Some(first) = self.acked.first()
            && first.start == self.base
        {
            let n = (first.end - self.base) as usize;
            self.segments.drain_front(n);
            self.buffered -= n;
            self.base = first.end;
            self.acked.remove_below(self.base);
            self.retransmit.remove_below(self.base);
        }
    }

    pub fn on_lost(&mut self, offset: u64, len: u64, fin: bool) {
        if self.reset.is_some() {
            return;
        }
        if fin && !self.fin_acked {
            self.fin_sent = false;
        }
        let mut start = offset.max(self.base);
        let end = offset + len;
        // Only ranges not acknowledged since.
        for acked in self.acked.iter() {
            if acked.start >= end {
                break;
            }
            if acked.end <= start {
                continue;
            }
            if acked.start > start {
                self.retransmit.insert(start..acked.start);
            }
            start = start.max(acked.end);
        }
        if start < end {
            self.retransmit.insert(start..end);
        }
    }

    /// Section 19.13: blocked by the peer's limit with data waiting; returns
    /// the limit once per limit value.
    pub fn take_blocked(&mut self) -> Option<u64> {
        let blocked = self.reset.is_none() && self.next == self.max_data && self.end() > self.next;
        if blocked && self.blocked_at != Some(self.max_data) {
            self.blocked_at = Some(self.max_data);
            return Some(self.max_data);
        }
        None
    }

    /// Every byte and the FIN acknowledged, or the reset acknowledged.
    pub fn is_done(&self) -> bool {
        match &self.reset {
            Some(reset) => reset.acked,
            None => self.fin_acked && self.buffered == 0,
        }
    }

    /// Whether a `RESET_STREAM` is still awaiting transmission or acknowledgment.
    pub fn is_reset_unacked(&self) -> bool {
        self.reset.as_ref().is_some_and(|reset| !reset.acked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(s: &mut SendStream, max: usize, credit: u64) -> (Chunk, Vec<u8>) {
        let chunk = s.next_chunk(max, credit).expect("chunk");
        let mut out = Vec::new();
        s.copy(chunk, &mut out);
        s.on_sent(chunk);
        (chunk, out)
    }

    #[test]
    fn sends_within_both_limits_then_fin() {
        let mut s = SendStream::new(10);
        s.write(b"hello world!");
        let (c, data) = send(&mut s, 100, 6);
        assert_eq!(
            (c, &data[..]),
            (
                Chunk {
                    offset: 0,
                    len: 6,
                    fin: false
                },
                &b"hello "[..]
            )
        );
        let (c, _) = send(&mut s, 100, 100);
        assert_eq!(
            c,
            Chunk {
                offset: 6,
                len: 4,
                fin: false
            },
            "stream limit 10"
        );
        assert_eq!(s.take_blocked(), Some(10));
        assert_eq!(s.take_blocked(), None, "once per limit");
        s.set_max_data(100);
        s.finish();
        let (c, data) = send(&mut s, 100, 100);
        assert_eq!(
            (c, &data[..]),
            (
                Chunk {
                    offset: 10,
                    len: 2,
                    fin: true
                },
                &b"d!"[..]
            )
        );
        assert_eq!(s.next_chunk(100, 100), None);
    }

    #[test]
    fn lost_ranges_resend_except_what_was_acked() {
        let mut s = SendStream::new(100);
        s.write(&[7; 30]);
        s.finish();
        send(&mut s, 10, 100);
        send(&mut s, 10, 100);
        send(&mut s, 10, 100); // carries the FIN
        s.on_acked(10, 10, false);
        s.on_lost(0, 30, true);
        assert_eq!(
            s.next_chunk(100, 0),
            Some(Chunk {
                offset: 0,
                len: 10,
                fin: false
            }),
            "no credit needed to resend"
        );
        send(&mut s, 100, 0);
        assert_eq!(
            s.next_chunk(100, 0),
            Some(Chunk {
                offset: 20,
                len: 10,
                fin: true
            })
        );
        send(&mut s, 100, 0);
        s.on_acked(0, 10, false);
        assert_eq!(s.buffered(), 10, "0..20 released");
        s.on_acked(20, 10, true);
        assert!(s.is_done());
    }

    #[test]
    fn a_lost_bare_fin_is_resent() {
        let mut s = SendStream::new(100);
        s.write(b"abc");
        send(&mut s, 100, 100);
        s.finish();
        let (c, _) = send(&mut s, 100, 100);
        assert_eq!(
            c,
            Chunk {
                offset: 3,
                len: 0,
                fin: true
            }
        );
        s.on_lost(3, 0, true);
        assert_eq!(
            s.next_chunk(100, 100),
            Some(Chunk {
                offset: 3,
                len: 0,
                fin: true
            })
        );
    }

    #[test]
    fn reset_uses_the_sent_size() {
        let mut s = SendStream::new(100);
        s.write(&[1; 50]);
        send(&mut s, 20, 100);
        s.reset(9);
        let reset = s.reset_state().unwrap();
        assert_eq!((reset.error, reset.final_size), (9, 20));
        assert_eq!(s.next_chunk(100, 100), None);
        s.reset_state().unwrap().acked = true;
        assert!(s.is_done());
    }

    #[test]
    fn copies_across_the_ring_buffer_seam() {
        let mut s = SendStream::new(1000);
        s.write(&[1; 8]);
        send(&mut s, 8, 1000);
        s.on_acked(0, 6, false);
        s.write(&[2; 8]);
        let (c, data) = send(&mut s, 100, 1000);
        assert_eq!((c.offset, c.len), (8, 8));
        assert_eq!(data, [2; 8]);
    }

    #[test]
    fn write_shared_streams_prefix_and_large_arc_splits_retransmits_and_drops_on_ack() {
        let prefix: Vec<u8> = (0..180u8).collect();
        let body_vec: Vec<u8> = (0..20_000usize)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let body: Arc<[u8]> = Arc::from(body_vec.as_slice());
        assert_eq!(Arc::strong_count(&body), 1);

        let mut expected = Vec::with_capacity(prefix.len() + body.len());
        expected.extend_from_slice(&prefix);
        expected.extend_from_slice(&body);

        let mut s = SendStream::new(100_000);
        let queued = s
            .write_shared(&prefix, Arc::clone(&body), true)
            .expect("write_shared succeeds");
        assert_eq!(queued, expected.len());
        assert_eq!(s.buffered(), expected.len());
        assert_eq!(Arc::strong_count(&body), 2, "stream retains shared Arc");
        // Writing after fin must fail cleanly with WriteError::Finished.
        assert_eq!(
            s.write_shared(b"late", Arc::clone(&body), false),
            Err(WriteError::Finished)
        );
        assert_eq!(Arc::strong_count(&body), 2);

        // 1. Partial read splitting right inside prefix (100 B), then straddling
        //    prefix+body seam (200 B = 80 B prefix + 120 B body), then body packets.
        let (c0, d0) = send(&mut s, 100, 100_000);
        assert_eq!((c0.offset, c0.len, c0.fin), (0, 100, false));
        assert_eq!(d0, expected[0..100]);

        let (c1, d1) = send(&mut s, 200, 100_000);
        assert_eq!((c1.offset, c1.len, c1.fin), (100, 200, false));
        assert_eq!(d1, expected[100..300]);

        // Send remainder in 1150 B packets.
        let mut chunks = vec![c0, c1];
        let mut received = Vec::new();
        received.extend_from_slice(&d0);
        received.extend_from_slice(&d1);
        while let Some(chunk) = s.next_chunk(1150, 100_000) {
            let mut pkt = Vec::new();
            s.copy(chunk, &mut pkt);
            s.on_sent(chunk);
            assert_eq!(
                pkt,
                expected[chunk.offset as usize..chunk.offset as usize + chunk.len]
            );
            received.extend_from_slice(&pkt);
            chunks.push(chunk);
        }
        assert_eq!(received, expected);
        assert!(chunks.last().unwrap().fin);

        // 2. ACK middle packet (c1) out of order; lose c0 and a body chunk (chunks[5]).
        s.on_acked(c1.offset, c1.len as u64, c1.fin);
        assert_eq!(Arc::strong_count(&body), 2, "prefix and body still unacked");
        let lost_body = chunks[5];
        s.on_lost(c0.offset, c0.len as u64, c0.fin);
        s.on_lost(lost_body.offset, lost_body.len as u64, lost_body.fin);

        // Retransmit both lost ranges without needing connection credit.
        let (rc0, rd0) = send(&mut s, 1000, 0);
        assert_eq!(rc0, c0);
        assert_eq!(
            rd0,
            expected[c0.offset as usize..c0.offset as usize + c0.len]
        );

        // Split the lost shared-body range across two smaller retransmit packets!
        let (rb1, rbd1) = send(&mut s, 400, 0);
        assert_eq!(rb1.offset, lost_body.offset);
        assert_eq!(rb1.len, 400);
        assert_eq!(
            rbd1,
            expected[rb1.offset as usize..rb1.offset as usize + rb1.len]
        );
        let (rb2, rbd2) = send(&mut s, 1000, 0);
        assert_eq!(rb2.offset, lost_body.offset + 400);
        assert_eq!(rb2.len, lost_body.len - 400);
        assert_eq!(
            rbd2,
            expected[rb2.offset as usize..rb2.offset as usize + rb2.len]
        );

        // 3. ACK everything up to the last chunk: Arc stays alive until final byte acked.
        for chunk in &chunks[..chunks.len() - 1] {
            s.on_acked(chunk.offset, chunk.len as u64, chunk.fin);
        }
        assert_eq!(Arc::strong_count(&body), 2, "final chunk still unacked");
        assert!(!s.is_done());

        let last = chunks.last().unwrap();
        s.on_acked(last.offset, last.len as u64, last.fin);
        assert_eq!(s.buffered(), 0);
        assert!(s.is_done());
        assert_eq!(
            Arc::strong_count(&body),
            1,
            "on_acked must drop the Arc immediately once fully acknowledged"
        );
    }

    #[test]
    fn write_shared_reset_releases_arc_immediately() {
        let body: Arc<[u8]> = Arc::from(vec![0x5a; 32_768]);
        let mut s = SendStream::new(100_000);
        s.write_shared(b"H3HDR", Arc::clone(&body), false).unwrap();
        // Queue a second shared chunk to exercise >2 segments (overflow deque).
        let body2: Arc<[u8]> = Arc::from(vec![0xa5; 16_384]);
        s.write_shared(b"DATA2", Arc::clone(&body2), true).unwrap();
        assert_eq!(Arc::strong_count(&body), 2);
        assert_eq!(Arc::strong_count(&body2), 2);

        // Partially send into the first shared body, then RESET_STREAM.
        let (c, _) = send(&mut s, 4096, 100_000);
        assert_eq!(c.len, 4096);
        s.reset(0x10c);
        assert_eq!(s.buffered(), 0);
        assert_eq!(s.reset_state().unwrap().final_size, 4096);
        assert_eq!(
            Arc::strong_count(&body),
            1,
            "reset must release first Arc immediately"
        );
        assert_eq!(
            Arc::strong_count(&body2),
            1,
            "reset must release overflow Arc immediately"
        );
        assert_eq!(
            s.write_shared(b"after-reset", Arc::clone(&body), false),
            Err(WriteError::Finished)
        );
    }
}
