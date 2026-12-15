//! The sending half of a stream (RFC 9000 sections 2.2, 3.1, 4): bytes the
//! application wrote stay buffered until acknowledged, lost ranges are sent
//! again, and new data waits for the peer's MAX_STREAM_DATA.

use std::collections::VecDeque;

use crate::ranges::RangeSet;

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
pub struct SendStream {
    /// Offsets `base..base + buf.len()`: written and not yet acknowledged
    /// from the front.
    buf: VecDeque<u8>,
    base: u64,
    /// The lowest offset never sent.
    next: u64,
    retransmit: RangeSet,
    acked: RangeSet,
    /// The peer's MAX_STREAM_DATA.
    max_data: u64,
    /// The application finished; the final size is the end of `buf`.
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
            buf: VecDeque::new(),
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
        self.base + self.buf.len() as u64
    }

    /// Bytes buffered (unacknowledged or unsent).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    pub fn is_finished(&self) -> bool {
        self.fin || self.reset.is_some()
    }

    pub fn write(&mut self, data: &[u8]) {
        debug_assert!(!self.is_finished());
        self.buf.extend(data);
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
        self.buf.clear();
        self.retransmit = RangeSet::new();
    }

    pub fn reset_state(&mut self) -> Option<&mut Reset> {
        self.reset.as_mut()
    }

    pub fn set_max_data(&mut self, max: u64) {
        self.max_data = self.max_data.max(max);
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
        let start = (chunk.offset - self.base) as usize;
        let (a, b) = self.buf.as_slices();
        let end = start + chunk.len;
        if end <= a.len() {
            out.extend_from_slice(&a[start..end]);
        } else if start >= a.len() {
            out.extend_from_slice(&b[start - a.len()..end - a.len()]);
        } else {
            out.extend_from_slice(&a[start..]);
            out.extend_from_slice(&b[..end - a.len()]);
        }
    }

    pub fn on_acked(&mut self, offset: u64, len: u64, fin: bool) {
        if fin {
            self.fin_acked = true;
        }
        let end = offset + len;
        if end <= self.base || self.reset.is_some() {
            return;
        }
        self.acked.insert(offset.max(self.base)..end);
        if let Some(first) = self.acked.first()
            && first.start == self.base
        {
            let n = (first.end - self.base) as usize;
            self.buf.drain(..n);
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
            None => self.fin_acked && self.buf.is_empty(),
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
}
