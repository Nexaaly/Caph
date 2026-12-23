//! The sending half of a stream (RFC 9000 sections 2.2, 3.1, 4): bytes the
//! application wrote stay buffered until acknowledged, lost ranges are sent
//! again, and new data waits for the peer's MAX_STREAM_DATA.

use std::{collections::VecDeque, fmt, sync::Arc};

use crate::{buf::WriteBuf, ranges::RangeSet, varint};

/// Maximum owned bytes stored inline inside a single [`Segment`] without
/// allocating a `Vec<u8>`.
const INLINE_CAP: usize = 30;

/// Maximum owned bytes stored inline inside a single-write [`SendStream`]
/// buffer without allocating a `Vec<u8>` (covers small HTTP/3 responses such
/// as HEADERS + DATA frames up to 128 bytes).
pub const INLINE_SEND_CAP: usize = 128;

/// Maximum owned prefix bytes stored inline alongside a zero-copy `Arc<[u8]>`
/// body in [`SendStream::write_shared`] without allocating a `Vec<u8>`.
const INLINE_SHARED_PREFIX_CAP: usize = 128;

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

    fn from_shared_at(data: Arc<[u8]>, start: usize) -> Segment {
        Segment {
            start,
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

    fn is_empty(&self) -> bool {
        self.inline[0].is_none()
    }

    fn iter(&self) -> impl Iterator<Item = &Segment> {
        self.inline.iter().flatten().chain(self.overflow.iter())
    }
}

/// Outbound stream payload storage avoiding heap allocations for both small
/// owned responses (up to [`INLINE_SEND_CAP`] = 128 bytes) and single-shot
/// `write_shared(prefix, body, fin)` static responses (prefix up to
/// [`INLINE_SHARED_PREFIX_CAP`] = 128 bytes + zero-copy `Arc<[u8]>`).
#[derive(Debug, Default)]
enum SendBuf {
    #[default]
    Empty,
    Inline {
        buf: [u8; INLINE_SEND_CAP],
        start: u8,
        end: u8,
    },
    InlineShared {
        prefix: [u8; INLINE_SHARED_PREFIX_CAP],
        prefix_start: u8,
        prefix_end: u8,
        body: Arc<[u8]>,
        body_start: usize,
    },
    Segments(SegmentDeque),
}

impl SendBuf {
    fn is_inline(&self) -> bool {
        !matches!(self, SendBuf::Segments(_))
    }

    fn promote_to_segments(&mut self) -> &mut SegmentDeque {
        if !matches!(self, SendBuf::Segments(_)) {
            let prev = std::mem::take(self);
            let mut dq = SegmentDeque::default();
            match prev {
                SendBuf::Empty => {}
                SendBuf::Inline { buf, start, end } => {
                    let s = usize::from(start);
                    let e = usize::from(end);
                    if s < e {
                        dq.push_owned(&buf[s..e]);
                    }
                }
                SendBuf::InlineShared {
                    prefix,
                    prefix_start,
                    prefix_end,
                    body,
                    body_start,
                } => {
                    let ps = usize::from(prefix_start);
                    let pe = usize::from(prefix_end);
                    if ps < pe {
                        dq.push_owned(&prefix[ps..pe]);
                    }
                    if body_start < body.len() {
                        dq.push_back(Segment::from_shared_at(body, body_start));
                    }
                }
                SendBuf::Segments(_) => unreachable!(),
            }
            *self = SendBuf::Segments(dq);
        }
        match self {
            SendBuf::Segments(dq) => dq,
            _ => unreachable!(),
        }
    }

    fn push_owned(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        match self {
            SendBuf::Empty => {
                if data.len() <= INLINE_SEND_CAP {
                    let mut buf = [0u8; INLINE_SEND_CAP];
                    buf[..data.len()].copy_from_slice(data);
                    *self = SendBuf::Inline {
                        buf,
                        start: 0,
                        end: data.len() as u8,
                    };
                } else {
                    let mut dq = SegmentDeque::default();
                    dq.push_back(Segment {
                        start: 0,
                        data: SegmentData::Owned(data.to_vec()),
                    });
                    *self = SendBuf::Segments(dq);
                }
            }
            SendBuf::Inline { buf, start, end } => {
                let s = usize::from(*start);
                let e = usize::from(*end);
                if e + data.len() <= INLINE_SEND_CAP {
                    buf[e..e + data.len()].copy_from_slice(data);
                    *end = (e + data.len()) as u8;
                    return;
                }
                let live = e - s;
                if s > 0 && live + data.len() <= INLINE_SEND_CAP {
                    buf.copy_within(s..e, 0);
                    buf[live..live + data.len()].copy_from_slice(data);
                    *start = 0;
                    *end = (live + data.len()) as u8;
                    return;
                }
                let mut vec = Vec::with_capacity(live + data.len());
                vec.extend_from_slice(&buf[s..e]);
                vec.extend_from_slice(data);
                let mut dq = SegmentDeque::default();
                dq.push_back(Segment {
                    start: 0,
                    data: SegmentData::Owned(vec),
                });
                *self = SendBuf::Segments(dq);
            }
            SendBuf::InlineShared { .. } => {
                self.promote_to_segments().push_owned(data);
            }
            SendBuf::Segments(dq) => dq.push_owned(data),
        }
    }

    fn push_shared(&mut self, prefix: &[u8], body: Arc<[u8]>) {
        if body.is_empty() {
            self.push_owned(prefix);
            return;
        }
        if matches!(self, SendBuf::Empty) && prefix.len() <= INLINE_SHARED_PREFIX_CAP {
            let mut buf = [0u8; INLINE_SHARED_PREFIX_CAP];
            buf[..prefix.len()].copy_from_slice(prefix);
            *self = SendBuf::InlineShared {
                prefix: buf,
                prefix_start: 0,
                prefix_end: prefix.len() as u8,
                body,
                body_start: 0,
            };
            return;
        }
        let dq = self.promote_to_segments();
        dq.push_owned(prefix);
        dq.push_shared(body);
    }

    fn copy_to(&self, skip: usize, len: usize, out: &mut impl WriteBuf) {
        if len == 0 {
            return;
        }
        match self {
            SendBuf::Empty => debug_assert_eq!(len, 0, "copy from empty send buffer"),
            SendBuf::Inline { buf, start, end } => {
                let slice = &buf[usize::from(*start)..usize::from(*end)];
                out.extend_from_slice(&slice[skip..skip + len]);
            }
            SendBuf::InlineShared {
                prefix,
                prefix_start,
                prefix_end,
                body,
                body_start,
            } => {
                let p = &prefix[usize::from(*prefix_start)..usize::from(*prefix_end)];
                let b = &body[*body_start..];
                if skip < p.len() {
                    let p_avail = &p[skip..];
                    let take = p_avail.len().min(len);
                    out.extend_from_slice(&p_avail[..take]);
                    let rem = len - take;
                    if rem > 0 {
                        out.extend_from_slice(&b[..rem]);
                    }
                } else {
                    let b_skip = skip - p.len();
                    out.extend_from_slice(&b[b_skip..b_skip + len]);
                }
            }
            SendBuf::Segments(dq) => {
                let mut skip = skip;
                let mut remaining = len;
                for seg in dq.iter() {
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
        }
    }

    fn drain_front(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        match self {
            SendBuf::Empty => panic!("drain within buffered length"),
            SendBuf::Inline { start, end, .. } => {
                let new_start = usize::from(*start) + n;
                let e = usize::from(*end);
                debug_assert!(new_start <= e);
                if new_start >= e {
                    *self = SendBuf::Empty;
                } else {
                    *start = new_start as u8;
                }
            }
            SendBuf::InlineShared {
                prefix_start,
                prefix_end,
                body,
                body_start,
                ..
            } => {
                let ps = usize::from(*prefix_start);
                let pe = usize::from(*prefix_end);
                let p_len = pe - ps;
                if n < p_len {
                    *prefix_start = (ps + n) as u8;
                } else {
                    *prefix_start = *prefix_end;
                    *body_start += n - p_len;
                    debug_assert!(*body_start <= body.len());
                    if *body_start >= body.len() {
                        *self = SendBuf::Empty;
                    }
                }
            }
            SendBuf::Segments(dq) => {
                dq.drain_front(n);
                if dq.is_empty() {
                    *self = SendBuf::Empty;
                }
            }
        }
    }

    fn clear(&mut self) {
        *self = SendBuf::Empty;
    }
}

#[derive(Debug)]
pub struct SendStream {
    /// Offsets `base..base + buffered`: written and not yet acknowledged from
    /// the front, stored inline for small responses or zero-copy `Arc<[u8]>`.
    buf: SendBuf,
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
            buf: SendBuf::Empty,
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

    /// Whether outbound payload storage is currently heap-allocation-free
    /// (`Empty`, `Inline` up to [`INLINE_SEND_CAP`], or `InlineShared`).
    #[inline]
    pub fn is_inline(&self) -> bool {
        self.buf.is_inline()
    }

    pub fn is_finished(&self) -> bool {
        self.fin || self.reset.is_some()
    }

    /// Whether this send stream has been reset (abandoned).
    #[inline]
    pub fn is_reset(&self) -> bool {
        self.reset.is_some()
    }

    pub fn write(&mut self, data: &[u8]) {
        debug_assert!(!self.is_finished());
        let new_buffered = self
            .buffered
            .checked_add(data.len())
            .expect("send stream buffered length overflow");
        self.buf.push_owned(data);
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
        self.buf.push_shared(prefix, body);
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
        if self.reset.is_some() || self.is_done() {
            return;
        }
        self.reset = Some(Reset {
            error,
            final_size: self.next,
            sent: false,
            acked: false,
        });
        self.buf.clear();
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
        let skip = (chunk.offset - self.base) as usize;
        self.buf.copy_to(skip, chunk.len, out);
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
            self.buf.drain_front(n);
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

    /// Whether a `STREAM_DATA_BLOCKED` frame is pending for the current limit.
    pub fn has_blocked(&self) -> bool {
        self.reset.is_none()
            && self.next == self.max_data
            && self.end() > self.next
            && self.blocked_at != Some(self.max_data)
    }

    /// Section 19.13: blocked by the peer's limit with data waiting; returns
    /// the limit once per limit value.
    pub fn take_blocked(&mut self) -> Option<u64> {
        if self.has_blocked() {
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

    #[test]
    fn inline_storage_handles_small_h3_responses_up_to_128_bytes_without_spilling() {
        for len in [1usize, 30, 31, 48, 96, INLINE_SEND_CAP] {
            let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(13)).collect();
            let mut s = SendStream::new(4096);
            s.write(&payload);
            s.finish();
            assert!(
                s.is_inline(),
                "single write of {len} bytes must stay inline"
            );
            let (c, got) = send(&mut s, 4096, 4096);
            assert_eq!(c.len, len);
            assert!(c.fin);
            assert_eq!(got, payload);
            // Retransmission from inline storage after loss.
            s.on_lost(0, len as u64, true);
            let (rc, rgot) = send(&mut s, 4096, 0);
            assert_eq!(rc, c);
            assert_eq!(rgot, payload);
            s.on_acked(0, len as u64, true);
            assert!(s.is_done());
            assert!(s.is_inline());
        }

        // Compaction within inline storage after partial front ACK + second write.
        let mut s = SendStream::new(4096);
        s.write(&[0xaa; 90]);
        assert!(s.is_inline());
        let (c0, _) = send(&mut s, 90, 4096);
        assert_eq!(c0.len, 90);
        s.on_acked(0, 60, false);
        assert!(s.is_inline());
        s.write(&[0xbb; 90]); // 30 live + 90 new = 120 <= 128 -> compacts inline!
        assert!(
            s.is_inline(),
            "compacted live+new <= 128 B must remain inline"
        );
        let (_, got1) = send(&mut s, 4096, 4096);
        assert_eq!(got1, [0xbb; 90]);
        // Spilling past 128 B promotes cleanly to SegmentDeque preserving all bytes.
        s.write(&[0xcc; 40]); // 120 + 40 = 160 > 128 -> spills
        assert!(!s.is_inline());
        s.finish();
        let (c2, got2) = send(&mut s, 4096, 4096);
        assert!(c2.fin);
        assert_eq!(got2, [0xcc; 40]);
        s.on_acked(60, 160, true);
        assert!(s.is_done());
        assert!(s.is_inline(), "empty buffer returns to Empty");
    }

    #[test]
    fn inline_shared_stores_prefix_up_to_128_bytes_with_zero_vec_allocation() {
        let prefix: Vec<u8> = (0..112u8).collect();
        let body: Arc<[u8]> =
            Arc::from((0..2000usize).map(|i| (i & 0xff) as u8).collect::<Vec<_>>());
        let mut s = SendStream::new(10_000);
        s.write_shared(&prefix, Arc::clone(&body), true).unwrap();
        assert!(
            s.is_inline(),
            "write_shared with <= 128 B prefix must use InlineShared"
        );
        assert_eq!(Arc::strong_count(&body), 2);

        // Split across prefix-only, straddling prefix+body, and body-only chunks.
        let (c0, d0) = send(&mut s, 60, 10_000);
        assert_eq!(d0, &prefix[..60]);
        let (c1, d1) = send(&mut s, 100, 10_000);
        assert_eq!(&d1[..52], &prefix[60..112]);
        assert_eq!(&d1[52..], &body[..48]);

        // Partially ACK prefix + start of body, then lose and retransmit remainder.
        s.on_acked(c0.offset, c0.len as u64, false);
        assert!(s.is_inline());
        assert_eq!(Arc::strong_count(&body), 2);
        s.on_acked(c1.offset, c1.len as u64, false);
        assert!(s.is_inline());
        assert_eq!(Arc::strong_count(&body), 2);

        let (c2, d2) = send(&mut s, 10_000, 10_000);
        assert!(c2.fin);
        assert_eq!(d2, &body[48..]);
        s.on_acked(c2.offset, c2.len as u64, true);
        assert!(s.is_done());
        assert_eq!(Arc::strong_count(&body), 1);
    }

    #[test]
    fn reset_after_out_of_order_fin_ack_still_emits_reset_stream_while_data_unacked() {
        let mut s = SendStream::new(100);
        s.write(&[0x42; 20]);
        s.finish();
        let (c0, _) = send(&mut s, 10, 100);
        let (c1, _) = send(&mut s, 10, 100);
        assert_eq!((c0.offset, c0.len, c0.fin), (0, 10, false));
        assert_eq!((c1.offset, c1.len, c1.fin), (10, 10, true));

        // Out of order ACK retires FIN packet first while bytes 0..10 remain unacked.
        s.on_acked(10, 10, true);
        assert!(!s.is_done());
        assert_eq!(s.buffered(), 20);

        // RFC 9000 sections 3.1 and 3.5: stream is still in Data Sent, so reset
        // must transition to Reset Sent and emit RESET_STREAM with final_size 20.
        s.reset(0x10c);
        let reset = s
            .reset_state()
            .expect("reset must emit RESET_STREAM while earlier bytes remain unacked");
        assert_eq!(
            (reset.error, reset.final_size, reset.acked),
            (0x10c, 20, false)
        );
        assert_eq!(s.buffered(), 0);
        assert!(!s.is_done());

        // Subsequent loss of the earlier packet must not retransmit data.
        s.on_lost(0, 10, false);
        assert_eq!(s.next_chunk(100, 100), None);
        s.reset_state().unwrap().acked = true;
        assert!(s.is_done());

        // Once every byte and the FIN are acknowledged (Data Recvd), reset is a no op.
        let mut done = SendStream::new(100);
        done.write(b"done");
        done.finish();
        send(&mut done, 100, 100);
        done.on_acked(0, 4, true);
        assert!(done.is_done());
        done.reset(0x10c);
        assert!(done.reset_state().is_none());
    }
}
