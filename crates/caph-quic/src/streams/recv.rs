//! The receiving half of a stream (RFC 9000 sections 2.2, 3.2, 4): data
//! arriving at any offset is reassembled and handed out in order, within
//! the flow control limit we advertised and the final size once known.
//! [`Reassembly`] alone also serves CRYPTO frames.

use crate::{
    error::{TransportError, code},
    ranges::RangeSet,
};

/// Bytes arriving at arbitrary offsets, read back in order.
#[derive(Debug, Default)]
pub struct Reassembly {
    /// `buf[head..]` holds offsets `offset..`; unfilled holes read as zero
    /// until `received` says otherwise.
    buf: Vec<u8>,
    head: usize,
    /// The absolute offset of `buf[head]`: everything before was read.
    offset: u64,
    received: RangeSet,
}

impl Reassembly {
    /// How far data was read.
    pub fn read_offset(&self) -> u64 {
        self.offset
    }

    /// One past the highest offset received.
    pub fn highest(&self) -> u64 {
        self.received.max().map_or(self.offset, |max| max + 1)
    }

    /// Stores `data` at `offset`. The caller has bounded `offset +
    /// data.len()` by a flow control or buffer limit.
    pub fn insert(&mut self, offset: u64, data: &[u8]) {
        let end = offset + data.len() as u64;
        if end <= self.offset {
            return;
        }
        let skip = self.offset.saturating_sub(offset) as usize;
        let start = offset.max(self.offset);
        let at = self.head + (start - self.offset) as usize;
        let needed = self.head + (end - self.offset) as usize;
        if self.buf.len() < needed {
            self.buf.resize(needed, 0);
        }
        // Retransmitted bytes are identical, so overwriting is harmless.
        self.buf[at..needed].copy_from_slice(&data[skip..]);
        self.received.insert(start..end);
    }

    /// Contiguous bytes ready to read.
    pub fn readable(&self) -> usize {
        match self.received.first() {
            Some(first) if first.start <= self.offset => (first.end - self.offset) as usize,
            _ => 0,
        }
    }

    /// The contiguous readable bytes, without consuming them.
    pub fn peek(&self) -> &[u8] {
        &self.buf[self.head..self.head + self.readable()]
    }

    /// Marks `n` readable bytes consumed.
    pub fn consume(&mut self, n: usize) {
        debug_assert!(n <= self.readable());
        self.head += n;
        self.offset += n as u64;
        self.received.remove_below(self.offset);
        if self.head == self.buf.len() {
            self.buf.clear();
            self.head = 0;
        } else if self.head > 4096 && self.head * 2 > self.buf.len() {
            self.buf.drain(..self.head);
            self.head = 0;
        }
    }

    /// Copies readable bytes into `out`; returns how many.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let n = self.readable().min(out.len());
        out[..n].copy_from_slice(&self.buf[self.head..self.head + n]);
        self.consume(n);
        n
    }
}

/// What a read produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    Data(usize),
    /// All data up to the final size has been read.
    Finished,
    /// The peer reset the stream with this application error code.
    Reset(u64),
    /// Nothing to read yet.
    Blocked,
}

/// What a read that reports end-of-stream alongside the final bytes produced.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadChunk {
    /// `len` bytes were copied into `out`; `fin` is true if those bytes
    /// reached the stream's final size (or for a bare 0-byte FIN).
    Data { len: usize, fin: bool },
    /// The peer reset the stream with this application error code.
    Reset(u64),
    /// Nothing to read yet.
    Blocked,
}

/// Zero-copy view of contiguous unread bytes in a [`RecvStream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeekChunk<'a> {
    /// Contiguous bytes borrowed directly from the reassembly buffer; `fin` is
    /// true iff consuming all of `data` reaches the stream's final size (or
    /// `data` is empty for a bare 0-byte FIN).
    Data { data: &'a [u8], fin: bool },
    /// The peer reset the stream with this application error code (not yet consumed).
    Reset(u64),
    /// Nothing readable yet (or FIN / reset already delivered).
    Blocked,
}

#[derive(Debug)]
pub struct RecvStream {
    data: Reassembly,
    /// The MAX_STREAM_DATA we advertised.
    max_data: u64,
    window: u64,
    final_size: Option<u64>,
    /// The FIN was delivered to the application (either via `Read::Finished`
    /// or `ReadChunk::Data { fin: true, .. }`).
    fin_read: bool,
    /// One past the highest offset received, for flow control.
    highest: u64,
    reset: Option<u64>,
    /// The Reset was read by the application.
    reset_read: bool,
    /// We sent STOP_SENDING: data is counted but discarded.
    stopped: bool,
}

impl RecvStream {
    pub fn new(window: u64) -> RecvStream {
        RecvStream {
            data: Reassembly::default(),
            max_data: window,
            window,
            final_size: None,
            fin_read: false,
            highest: 0,
            reset: None,
            reset_read: false,
            stopped: false,
        }
    }

    /// Checks `end` against flow control and the final size (sections 4.1
    /// and 4.5), and records a FIN. Returns the new bytes of flow control
    /// credit consumed (the growth of the highest offset).
    fn account(&mut self, end: u64, fin: bool) -> Result<u64, TransportError> {
        if end > self.max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "stream data beyond MAX_STREAM_DATA",
            ));
        }
        let highest = self.highest;
        if let Some(final_size) = self.final_size {
            if end > final_size || (fin && end != final_size) {
                return Err(TransportError::new(
                    code::FINAL_SIZE_ERROR,
                    "final size changed",
                ));
            }
        } else if fin {
            if end < highest {
                return Err(TransportError::new(
                    code::FINAL_SIZE_ERROR,
                    "final size below data received",
                ));
            }
            self.final_size = Some(end);
        }
        self.highest = highest.max(end);
        Ok(end.saturating_sub(highest))
    }

    /// A STREAM frame (section 19.8).
    pub fn on_data(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<u64, TransportError> {
        let end = offset + data.len() as u64;
        let credit = self.account(end, fin)?;
        if self.reset.is_none() && !self.stopped {
            self.data.insert(offset, data);
        }
        Ok(credit)
    }

    /// A RESET_STREAM frame (section 19.4): returns new flow control
    /// credit up to the final size.
    pub fn on_reset(&mut self, error: u64, final_size: u64) -> Result<u64, TransportError> {
        let credit = self.account(final_size, true)?;
        // RFC 9000 section 3.2: once all data up to FIN has been read
        // (Data Read), a late RESET_STREAM validates final_size above but
        // does not override the already-delivered FIN.
        if self.reset.is_none() && !self.fin_read {
            self.reset = Some(error);
            // Unread data will never be delivered (section 3.2).
            self.data = Reassembly::default();
        }
        Ok(credit)
    }

    /// Consumes and returns a peer `RESET_STREAM` error code if one arrived
    /// and has not been reported to the application yet.
    pub fn take_reset(&mut self) -> Option<u64> {
        if !self.stopped
            && !self.reset_read
            && let Some(error) = self.reset
        {
            self.reset_read = true;
            return Some(error);
        }
        None
    }

    /// Section 3.5: stop reading; later data and buffered out-of-order chunks
    /// are discarded.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.data = Reassembly::default();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    pub fn read(&mut self, out: &mut [u8]) -> Read {
        if let Some(error) = self.reset {
            self.reset_read = true;
            return Read::Reset(error);
        }
        let n = self.data.read(out);
        if n > 0 {
            return Read::Data(n);
        }
        if self.final_size == Some(self.data.read_offset()) {
            self.fin_read = true;
            return Read::Finished;
        }
        Read::Blocked
    }

    /// Reads available bytes into `out` and reports `fin` alongside the final
    /// bytes (or with `len == 0` for a bare FIN), so upper protocols such as
    /// HTTP/3 know whether a stream ended with its `HEADERS` frame (RFC 9114
    /// section 4.1).
    pub fn read_chunk(&mut self, out: &mut [u8]) -> ReadChunk {
        if let Some(error) = self.reset {
            if self.reset_read {
                return ReadChunk::Blocked;
            }
            self.reset_read = true;
            return ReadChunk::Reset(error);
        }
        let len = self.data.read(out);
        let fin = !self.fin_read && self.final_size == Some(self.data.read_offset());
        if fin {
            self.fin_read = true;
        }
        if len > 0 || fin {
            ReadChunk::Data { len, fin }
        } else {
            ReadChunk::Blocked
        }
    }

    /// Borrows the contiguous readable bytes directly from the reassembly
    /// buffer without copying.
    #[inline]
    pub fn peek(&self) -> &[u8] {
        if self.reset.is_some() || self.stopped {
            return &[];
        }
        self.data.peek()
    }

    /// Borrows the contiguous readable bytes together with `fin` / `Reset`
    /// state without copying into an intermediate buffer. Follow with
    /// [`RecvStream::consume`] (for `Data`) or [`RecvStream::take_reset`]
    /// (for `Reset`).
    #[inline]
    pub fn peek_chunk(&self) -> PeekChunk<'_> {
        if self.stopped {
            return PeekChunk::Blocked;
        }
        if let Some(error) = self.reset {
            if self.reset_read {
                return PeekChunk::Blocked;
            }
            return PeekChunk::Reset(error);
        }
        let data = self.data.peek();
        let end_after = self.data.read_offset() + data.len() as u64;
        let fin = !self.fin_read && self.final_size == Some(end_after);
        if !data.is_empty() || fin {
            PeekChunk::Data { data, fin }
        } else {
            PeekChunk::Blocked
        }
    }

    /// Marks `n` previously peeked bytes consumed and records FIN delivery
    /// once consumption reaches `final_size` (including `n == 0` for a bare
    /// 0-byte FIN).
    #[inline]
    pub fn consume(&mut self, n: usize) {
        if self.reset.is_some() || self.stopped {
            return;
        }
        let n = n.min(self.data.readable());
        if n > 0 {
            self.data.consume(n);
        }
        if !self.fin_read && self.final_size == Some(self.data.read_offset()) {
            self.fin_read = true;
        }
    }

    /// Whether a read would return something other than `Blocked`.
    pub fn is_readable(&self) -> bool {
        if self.stopped {
            return false;
        }
        if self.reset.is_some() {
            return !self.reset_read;
        }
        self.data.readable() > 0
            || (!self.fin_read && self.final_size == Some(self.data.read_offset()))
    }

    /// Bytes read so far, or the whole final size once reset or stopped
    /// (their data will never be read, so its credit is returned).
    pub fn consumed(&self) -> u64 {
        if self.reset.is_some() || self.stopped {
            self.final_size.unwrap_or(self.highest)
        } else {
            self.data.read_offset()
        }
    }

    /// Section 4.2: a larger MAX_STREAM_DATA once half the window is read,
    /// unless no more data can come.
    pub fn next_max_data(&self) -> Option<u64> {
        if self.final_size.is_some() || self.reset.is_some() || self.stopped {
            return None;
        }
        let read = self.data.read_offset();
        (self.max_data - read < self.window / 2).then_some(read + self.window)
    }

    pub fn set_max_data(&mut self, max: u64) {
        self.max_data = self.max_data.max(max);
    }

    pub fn max_data(&self) -> u64 {
        self.max_data
    }

    /// The application has seen the end: the FIN was delivered, or the reset
    /// was reported, or reading was stopped and the peer's final size is known.
    pub fn is_done(&self) -> bool {
        match (self.reset, self.final_size) {
            (Some(_), _) => self.stopped || self.reset_read,
            (None, Some(_)) => self.stopped || self.fin_read,
            (None, None) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_out_of_order_and_overlapping_data() {
        let mut r = Reassembly::default();
        r.insert(5, b"world");
        assert_eq!(r.readable(), 0);
        r.insert(0, b"hello");
        r.insert(3, b"loWo"); // overlap: same offsets rewritten
        assert_eq!(r.readable(), 10);
        let mut out = [0; 4];
        assert_eq!(r.read(&mut out), 4);
        assert_eq!(&out, b"hell");
        r.insert(0, b"hello"); // only its last byte is still unread
        assert_eq!(r.peek(), b"oWorld");
        r.consume(6);
        assert_eq!((r.read_offset(), r.readable(), r.highest()), (10, 0, 10));
    }

    #[test]
    fn flow_control_and_final_size_rules() {
        let mut s = RecvStream::new(100);
        assert_eq!(s.on_data(0, &[1; 50], false), Ok(50));
        assert_eq!(
            s.on_data(20, &[1; 10], false),
            Ok(0),
            "no new credit for old bytes"
        );
        let err = s.on_data(90, &[1; 11], false).unwrap_err();
        assert_eq!(err.code, code::FLOW_CONTROL_ERROR);
        assert_eq!(s.on_data(50, &[2; 10], true), Ok(10));
        let err = s.on_data(55, &[2; 10], false).unwrap_err();
        assert_eq!(err.code, code::FINAL_SIZE_ERROR, "data past the final size");
        let err = s.on_reset(0, 59).unwrap_err();
        assert_eq!(
            err.code,
            code::FINAL_SIZE_ERROR,
            "reset with another final size"
        );
        let mut out = [0; 100];
        assert_eq!(s.read(&mut out), Read::Data(60));
        assert_eq!(s.read(&mut out), Read::Finished);
        assert!(s.is_done());
    }

    #[test]
    fn fin_below_received_data_is_an_error() {
        let mut s = RecvStream::new(100);
        s.on_data(0, &[0; 30], false).unwrap();
        assert_eq!(
            s.on_data(0, &[0; 10], true).unwrap_err().code,
            code::FINAL_SIZE_ERROR
        );
    }

    #[test]
    fn window_updates_after_half_is_read() {
        let mut s = RecvStream::new(100);
        s.on_data(0, &[0; 60], false).unwrap();
        assert_eq!(s.next_max_data(), None);
        let mut out = [0; 60];
        s.read(&mut out);
        assert_eq!(s.next_max_data(), Some(160));
        s.set_max_data(160);
        assert_eq!(s.next_max_data(), None);
    }

    #[test]
    fn resets_and_stops_return_credit() {
        let mut s = RecvStream::new(100);
        s.on_data(0, &[0; 10], false).unwrap();
        assert_eq!(s.on_reset(7, 40), Ok(30));
        let mut out = [0; 8];
        assert_eq!(s.read(&mut out), Read::Reset(7));
        assert_eq!(s.consumed(), 40);
        assert!(s.is_done());

        let mut s = RecvStream::new(100);
        s.on_data(0, &[0; 10], false).unwrap();
        s.stop();
        assert_eq!(s.on_data(10, &[0; 20], false), Ok(20));
        assert_eq!(s.consumed(), 30);
        assert!(!s.is_done(), "final size unknown");
        s.on_reset(0, 30).unwrap();
        s.read(&mut out);
        assert!(s.is_done());
    }

    #[test]
    fn read_chunk_delivers_fin_with_final_bytes_and_guards_is_done() {
        // Data + FIN in one frame: read() must not mark done until Finished is
        // observed; read_chunk() delivers fin alongside the final bytes.
        let mut s = RecvStream::new(100);
        s.on_data(0, b"hello", true).unwrap();
        assert!(!s.is_done());
        let mut out = [0; 3];
        assert_eq!(
            s.read_chunk(&mut out),
            ReadChunk::Data { len: 3, fin: false }
        );
        assert_eq!(&out, b"hel");
        assert!(!s.is_done());
        assert_eq!(
            s.read_chunk(&mut out),
            ReadChunk::Data { len: 2, fin: true }
        );
        assert_eq!(&out[..2], b"lo");
        assert!(s.is_done());
        assert!(!s.is_readable());
        assert_eq!(s.read_chunk(&mut out), ReadChunk::Blocked);
        // Late RESET_STREAM with matching final size does not override FIN.
        assert_eq!(s.on_reset(0x10c, 5), Ok(0));
        assert!(s.is_done());
        assert!(!s.is_readable());

        // Bare 0-byte FIN after earlier data.
        let mut s = RecvStream::new(100);
        s.on_data(0, b"abc", false).unwrap();
        assert_eq!(
            s.read_chunk(&mut out),
            ReadChunk::Data { len: 3, fin: false }
        );
        s.on_data(3, b"", true).unwrap();
        assert!(!s.is_done());
        assert!(s.is_readable());
        assert_eq!(
            s.read_chunk(&mut out),
            ReadChunk::Data { len: 0, fin: true }
        );
        assert!(s.is_done());
        assert!(!s.is_readable());
    }

    #[test]
    fn take_reset_consumes_peer_reset_once() {
        let mut s = RecvStream::new(100);
        s.on_data(0, b"queued", false).unwrap();
        assert_eq!(s.take_reset(), None);
        s.on_reset(0x10c, 6).unwrap();
        assert!(!s.is_done());
        assert_eq!(s.take_reset(), Some(0x10c));
        assert!(s.is_done());
        assert!(!s.is_readable());
        assert_eq!(s.take_reset(), None);

        // A 0-length RESET_STREAM leaves final_size == Some(0) == read_offset();
        // after take_reset(), is_readable() must be false (not fooled by fin_read == false).
        let mut s = RecvStream::new(100);
        s.on_reset(0x10c, 0).unwrap();
        assert!(s.is_readable());
        assert_eq!(s.take_reset(), Some(0x10c));
        assert!(s.is_done());
        assert!(!s.is_readable());
        let mut out = [0u8; 8];
        assert_eq!(s.read_chunk(&mut out), ReadChunk::Blocked);
    }

    #[test]
    fn peek_and_consume_zero_copy_handles_partial_fin_bare_fin_and_reset() {
        // Out-of-order reassembly then partial + final zero-copy peek/consume.
        let mut s = RecvStream::new(100);
        s.on_data(5, b"world", true).unwrap();
        assert_eq!(s.peek(), b"");
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);

        s.on_data(0, b"hello", false).unwrap();
        assert_eq!(s.peek(), b"helloworld");
        assert_eq!(
            s.peek_chunk(),
            PeekChunk::Data {
                data: b"helloworld",
                fin: true
            }
        );

        // Partial consume: FIN must not be delivered until all 10 bytes consumed.
        s.consume(4);
        assert_eq!(s.consumed(), 4);
        assert!(!s.is_done());
        assert_eq!(
            s.peek_chunk(),
            PeekChunk::Data {
                data: b"oworld",
                fin: true
            }
        );

        // Final consume reaches final_size -> marks FIN delivered & stream done.
        s.consume(6);
        assert_eq!(s.consumed(), 10);
        assert!(s.is_done());
        assert!(!s.is_readable());
        assert_eq!(s.peek(), b"");
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);

        // Bare 0-byte FIN after earlier data.
        let mut s = RecvStream::new(100);
        s.on_data(0, b"abc", false).unwrap();
        assert_eq!(
            s.peek_chunk(),
            PeekChunk::Data {
                data: b"abc",
                fin: false
            }
        );
        s.consume(3);
        assert!(!s.is_done());
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);
        s.on_data(3, b"", true).unwrap();
        assert_eq!(
            s.peek_chunk(),
            PeekChunk::Data {
                data: b"",
                fin: true
            }
        );
        s.consume(0);
        assert!(s.is_done());
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);

        // Peer RESET_STREAM surfaces via peek_chunk until consumed via take_reset.
        let mut s = RecvStream::new(100);
        s.on_data(0, b"queued", false).unwrap();
        s.on_reset(0x10c, 6).unwrap();
        assert_eq!(s.peek(), b"");
        assert_eq!(s.peek_chunk(), PeekChunk::Reset(0x10c));
        assert_eq!(s.take_reset(), Some(0x10c));
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);
        assert!(s.is_done());
    }

    #[test]
    fn stopped_stream_is_never_readable_and_peek_chunk_returns_blocked() {
        // Stopped stream with 0-byte FIN (final_size == Some(0)) must stay Blocked / !is_readable.
        let mut s = RecvStream::new(100);
        s.on_data(0, b"", true).unwrap();
        assert!(s.is_readable());
        assert_eq!(
            s.peek_chunk(),
            PeekChunk::Data {
                data: b"",
                fin: true
            }
        );
        s.stop();
        assert!(!s.is_readable());
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);

        // Stopped stream with peer RESET_STREAM must also stay Blocked / !is_readable.
        let mut s = RecvStream::new(100);
        s.on_data(0, b"abc", false).unwrap();
        s.stop();
        s.on_reset(0x10c, 3).unwrap();
        assert!(!s.is_readable());
        assert_eq!(s.peek_chunk(), PeekChunk::Blocked);
    }
}
