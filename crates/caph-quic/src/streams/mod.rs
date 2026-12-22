//! All streams of a connection (RFC 9000 sections 2 to 4): stream IDs and
//! who may open what, stream count limits, connection-level flow control,
//! and turning pending stream state into frames.
//!
//! Stream ID bits (section 2.1): bit 0 is the initiator (0 client, 1
//! server), bit 1 the direction (0 bidirectional, 1 unidirectional). We are
//! always the server. Client-initiated streams open implicitly, lower IDs
//! first (section 3.2); a frame for an ID below the opened count whose
//! state is gone refers to a closed stream and is ignored.

mod recv;
mod send;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};

pub use recv::{Read, ReadChunk, Reassembly, RecvStream};
pub use send::{Chunk, SendStream, WriteError};

use crate::{
    buf::WriteBuf,
    error::{TransportError, code},
    frame,
    params::TransportParams,
    recovery::{SentFrame, SentFrames},
    varint,
};

pub(crate) trait FrameSink {
    fn push(&mut self, frame: SentFrame);
}

impl FrameSink for Vec<SentFrame> {
    #[inline]
    fn push(&mut self, frame: SentFrame) {
        Vec::push(self, frame);
    }
}

impl FrameSink for SentFrames {
    #[inline]
    fn push(&mut self, frame: SentFrame) {
        SentFrames::push(self, frame);
    }
}

/// Largest STREAM payload `len` such that
/// `frame::stream_overhead(id, offset, len) + len <= avail`, or `None` if not
/// even a 0-byte frame (bare FIN) fits.
#[inline]
fn max_stream_payload(avail: usize, id: u64, offset: u64) -> Option<usize> {
    let fixed = 1 + varint::size(id) + if offset > 0 { varint::size(offset) } else { 0 };
    let rem = avail.checked_sub(fixed)?;
    if rem == 0 {
        return None;
    }
    let len = if rem <= 64 {
        rem - 1
    } else if rem == 65 {
        63
    } else if rem <= 16_385 {
        rem - 2
    } else if rem <= 16_387 {
        16_383
    } else {
        (rem - 4).min(1_073_741_823)
    };
    debug_assert!(frame::stream_overhead(id, offset, len) + len <= avail);
    Some(len)
}

pub fn is_client_initiated(id: u64) -> bool {
    id & 1 == 0
}

pub fn is_bidi(id: u64) -> bool {
    id & 2 == 0
}

/// The index of a stream among those of its type.
fn index(id: u64) -> u64 {
    id >> 2
}

/// What we allow the client (sent as our transport parameters).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_bidi: u64,
    pub max_uni: u64,
    pub bidi_window: u64,
    pub uni_window: u64,
    pub connection_window: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_bidi: 128,
            max_uni: 16,
            bidi_window: 1 << 20,
            uni_window: 64 << 10,
            connection_window: 8 << 20,
        }
    }
}

impl Limits {
    pub fn apply(&self, params: &mut TransportParams) {
        params.initial_max_streams_bidi = self.max_bidi;
        params.initial_max_streams_uni = self.max_uni;
        params.initial_max_stream_data_bidi_remote = self.bidi_window;
        params.initial_max_stream_data_uni = self.uni_window;
        params.initial_max_data = self.connection_window;
    }
}

/// Peer-initiated streams of one direction.
#[derive(Debug)]
struct Remote {
    /// The MAX_STREAMS value we advertised.
    max: u64,
    opened: u64,
    /// `max` grew and a MAX_STREAMS frame is due.
    update: bool,
}

#[derive(Debug)]
pub struct Streams {
    limits: Limits,
    recv: HashMap<u64, RecvStream>,
    send: HashMap<u64, SendStream>,
    remote_bidi: Remote,
    remote_uni: Remote,
    local_uni_opened: u64,
    /// The peer's limit on our unidirectional streams.
    peer_max_uni: u64,
    /// The peer's initial MAX_STREAM_DATA for the streams we send on.
    peer_bidi_window: u64,
    peer_uni_window: u64,

    /// Connection flow control for receiving (section 4.1).
    recv_max_data: u64,
    recv_highest: u64,
    recv_consumed: u64,
    max_data_update: bool,
    /// Connection flow control for sending.
    send_max_data: u64,
    send_used: u64,
    data_blocked_at: Option<u64>,

    /// Peer-initiated streams the application has not accepted yet.
    opened_bidi: VecDeque<u64>,
    opened_uni: VecDeque<u64>,
    /// Streams with data to send, round robin.
    queue: VecDeque<u64>,
    /// Streams that became readable or writable, for the application.
    readable: HashSet<u64>,
    writable: HashSet<u64>,
    /// Streams freed since the application last asked.
    closed: Vec<u64>,
    /// Control frames due, by stream.
    max_stream_data: HashSet<u64>,
    stop_sending: HashMap<u64, u64>,
    resets: HashSet<u64>,
    /// Peer streams the application is still working on (a running request
    /// handler): their slot is not returned to the peer until unpinned.
    pinned: HashSet<u64>,
    /// Pinned streams already finished at the transport level, whose slot
    /// is returned when the application unpins them.
    held: HashSet<u64>,
    /// STOP_SENDING frames from the peer, for the application.
    peer_stopped: Vec<(u64, u64)>,
}

impl Streams {
    pub fn new(limits: Limits) -> Streams {
        Streams {
            limits,
            recv: HashMap::new(),
            send: HashMap::new(),
            remote_bidi: Remote {
                max: limits.max_bidi,
                opened: 0,
                update: false,
            },
            remote_uni: Remote {
                max: limits.max_uni,
                opened: 0,
                update: false,
            },
            local_uni_opened: 0,
            peer_max_uni: 0,
            peer_bidi_window: 0,
            peer_uni_window: 0,
            recv_max_data: limits.connection_window,
            recv_highest: 0,
            recv_consumed: 0,
            max_data_update: false,
            send_max_data: 0,
            send_used: 0,
            data_blocked_at: None,
            opened_bidi: VecDeque::new(),
            opened_uni: VecDeque::new(),
            queue: VecDeque::new(),
            readable: HashSet::new(),
            writable: HashSet::new(),
            closed: Vec::new(),
            max_stream_data: HashSet::new(),
            stop_sending: HashMap::new(),
            resets: HashSet::new(),
            pinned: HashSet::new(),
            held: HashSet::new(),
            peer_stopped: Vec::new(),
        }
    }

    /// The client's transport parameters set our sending limits.
    pub fn set_peer_params(&mut self, params: &TransportParams) {
        self.peer_max_uni = params.initial_max_streams_uni;
        self.peer_bidi_window = params.initial_max_stream_data_bidi_local;
        self.peer_uni_window = params.initial_max_stream_data_uni;
        self.send_max_data = params.initial_max_data;
    }

    // ---- Application side ----

    pub fn accept_bidi(&mut self) -> Option<u64> {
        self.opened_bidi.pop_front()
    }

    pub fn accept_uni(&mut self) -> Option<u64> {
        self.opened_uni.pop_front()
    }

    /// Opens one of our unidirectional streams, if the peer allows another.
    pub fn open_uni(&mut self) -> Option<u64> {
        if self.local_uni_opened >= self.peer_max_uni {
            return None;
        }
        let id = self.local_uni_opened << 2 | 0x3;
        self.local_uni_opened += 1;
        self.send.insert(id, SendStream::new(self.peer_uni_window));
        Some(id)
    }

    /// Streams that became readable since the last call.
    pub fn take_readable(&mut self) -> impl Iterator<Item = u64> + '_ {
        self.readable.drain()
    }

    /// Streams that gained send room since the last call.
    pub fn take_writable(&mut self) -> impl Iterator<Item = u64> + '_ {
        self.writable.drain()
    }

    /// Streams whose both halves finished since the last call: their state
    /// is gone, and frames for them are ignored from now on.
    pub fn take_closed(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.closed)
    }

    /// Keeps a peer stream's slot while the application works on it. The
    /// transport alone would return the slot (MAX_STREAMS) once both halves
    /// are done, which a peer can force at once by cancelling: with a slow
    /// handler behind each stream, one connection could then run unbounded
    /// handlers (the "rapid reset" pattern, over QUIC).
    pub fn pin(&mut self, id: u64) {
        if is_client_initiated(id) {
            self.pinned.insert(id);
        }
    }

    /// The application is done with the stream: return its slot now if the
    /// transport has finished with it, or when it does.
    pub fn unpin(&mut self, id: u64) {
        self.pinned.remove(&id);
        if self.held.remove(&id) {
            self.grant_slot(id);
        }
    }

    /// STOP_SENDING frames received since the last call, as (stream, code).
    pub fn take_peer_stopped(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.peer_stopped)
    }

    pub fn read(&mut self, id: u64, out: &mut [u8]) -> Option<Read> {
        let stream = self.recv.get_mut(&id)?;
        let before = stream.consumed();
        let read = stream.read(out);
        let after = stream.consumed();
        if let Some(max) = stream.next_max_data() {
            stream.set_max_data(max);
            self.max_stream_data.insert(id);
        }
        self.on_consumed(after - before);
        self.maybe_close(id);
        Some(read)
    }

    /// Like [`Streams::read`], but delivers `fin` alongside the final bytes
    /// (or with `len == 0` for a bare FIN) before retiring the stream.
    pub fn read_chunk(&mut self, id: u64, out: &mut [u8]) -> Option<ReadChunk> {
        let stream = self.recv.get_mut(&id)?;
        let before = stream.consumed();
        let read = stream.read_chunk(out);
        let after = stream.consumed();
        if let Some(max) = stream.next_max_data() {
            stream.set_max_data(max);
            self.max_stream_data.insert(id);
        }
        self.on_consumed(after - before);
        self.maybe_close(id);
        Some(read)
    }

    /// Consumes and returns a peer `RESET_STREAM` error on `id` without
    /// reading body bytes, so backpressured streams observe cancellation at once.
    pub fn take_reset(&mut self, id: u64) -> Option<u64> {
        let error = self.recv.get_mut(&id)?.take_reset()?;
        self.maybe_close(id);
        Some(error)
    }

    pub fn is_readable(&self, id: u64) -> bool {
        self.recv.get(&id).is_some_and(RecvStream::is_readable)
    }

    /// Room left in the stream's send buffer (`buffer` bounds unacked data).
    pub fn send_room(&self, id: u64, buffer: usize) -> Option<usize> {
        let stream = self.send.get(&id)?;
        (!stream.is_finished()).then(|| buffer.saturating_sub(stream.buffered()))
    }

    /// Unacknowledged and unsent bytes currently buffered on `id` (including
    /// after `finish()`, until QUIC retires the stream on final ACK).
    pub fn send_buffered(&self, id: u64) -> Option<usize> {
        self.send.get(&id).map(SendStream::buffered)
    }

    /// Buffers `data`; the caller checked [`Streams::send_room`].
    pub fn write(&mut self, id: u64, data: &[u8]) -> bool {
        let Some(stream) = self.send.get_mut(&id).filter(|s| !s.is_finished()) else {
            return false;
        };
        stream.write(data);
        self.enqueue(id);
        true
    }

    /// Buffers `prefix` followed by zero-copy shared `body`, optionally
    /// finishing the stream's send half (`fin`). Returns total bytes queued.
    pub fn write_shared(
        &mut self,
        id: u64,
        prefix: &[u8],
        body: Arc<[u8]>,
        fin: bool,
    ) -> Result<usize, WriteError> {
        let Some(stream) = self.send.get_mut(&id) else {
            return Err(WriteError::UnknownStream);
        };
        let written = stream.write_shared(prefix, body, fin)?;
        self.enqueue(id);
        Ok(written)
    }

    pub fn finish(&mut self, id: u64) {
        if let Some(stream) = self.send.get_mut(&id).filter(|s| !s.is_finished()) {
            stream.finish();
            self.enqueue(id);
        }
    }

    /// Abandons sending (RESET_STREAM).
    pub fn reset(&mut self, id: u64, error: u64) {
        if let Some(stream) = self.send.get_mut(&id) {
            stream.reset(error);
            if stream.reset_state().is_some() {
                self.resets.insert(id);
            }
        }
    }

    /// Abandons receiving (STOP_SENDING, section 3.5).
    pub fn stop(&mut self, id: u64, error: u64) {
        if let Some(stream) = self.recv.get_mut(&id) {
            let before = stream.consumed();
            stream.stop();
            let after = stream.consumed();
            if !stream.is_done() {
                self.stop_sending.insert(id, error);
            }
            self.on_consumed(after - before);
            self.maybe_close(id);
        }
    }

    fn enqueue(&mut self, id: u64) {
        if let Some(stream) = self.send.get_mut(&id)
            && !stream.queued
        {
            stream.queued = true;
            self.queue.push_back(id);
        }
    }

    fn on_consumed(&mut self, n: u64) {
        self.recv_consumed += n;
        let window = self.limits.connection_window;
        if self.recv_max_data - self.recv_consumed < window / 2 {
            self.recv_max_data = self.recv_consumed + window;
            self.max_data_update = true;
        }
    }

    /// Frees a stream whose halves are both done, returning its slot to the
    /// peer (section 4.6).
    fn maybe_close(&mut self, id: u64) {
        let recv_done = self.recv.get(&id).is_none_or(RecvStream::is_done);
        let send_done = self.send.get(&id).is_none_or(SendStream::is_done);
        if !(recv_done && send_done) {
            return;
        }
        let existed = self.recv.remove(&id).is_some() | self.send.remove(&id).is_some();
        self.readable.remove(&id);
        self.writable.remove(&id);
        self.stop_sending.remove(&id);
        self.max_stream_data.remove(&id);
        self.resets.remove(&id);
        if existed {
            self.closed.push(id);
        }
        if existed && is_client_initiated(id) {
            if self.pinned.contains(&id) {
                self.held.insert(id);
            } else {
                self.grant_slot(id);
            }
        }
    }

    /// Lets the peer open one more stream of `id`'s kind (section 4.6).
    fn grant_slot(&mut self, id: u64) {
        let remote = if is_bidi(id) {
            &mut self.remote_bidi
        } else {
            &mut self.remote_uni
        };
        remote.max += 1;
        remote.update = true;
    }

    // ---- Frames from the peer ----

    /// Finds or implicitly opens the stream a receive-side frame addresses.
    /// `Ok(false)` means a closed stream: ignore the frame.
    fn receiving(&mut self, id: u64) -> Result<bool, TransportError> {
        if !is_client_initiated(id) {
            if !is_bidi(id) {
                return Err(TransportError::new(
                    code::STREAM_STATE_ERROR,
                    "frame for our send-only stream",
                ));
            }
            // We never open bidirectional streams.
            return Err(TransportError::new(
                code::STREAM_STATE_ERROR,
                "frame for a stream we did not open",
            ));
        }
        self.open_remote(id)
    }

    /// The same for send-side frames (MAX_STREAM_DATA, STOP_SENDING).
    fn sending(&mut self, id: u64) -> Result<bool, TransportError> {
        if is_client_initiated(id) {
            if !is_bidi(id) {
                return Err(TransportError::new(
                    code::STREAM_STATE_ERROR,
                    "frame for the peer's send-only stream",
                ));
            }
            return self.open_remote(id);
        }
        let opened = if is_bidi(id) {
            0
        } else {
            self.local_uni_opened
        };
        if index(id) >= opened {
            return Err(TransportError::new(
                code::STREAM_STATE_ERROR,
                "frame for a stream we did not open",
            ));
        }
        Ok(self.send.contains_key(&id))
    }

    fn open_remote(&mut self, id: u64) -> Result<bool, TransportError> {
        let bidi = is_bidi(id);
        let remote = if bidi {
            &mut self.remote_bidi
        } else {
            &mut self.remote_uni
        };
        let n = index(id);
        if n >= remote.max {
            return Err(TransportError::new(
                code::STREAM_LIMIT_ERROR,
                "stream beyond MAX_STREAMS",
            ));
        }
        if n < remote.opened {
            return Ok(self.recv.contains_key(&id));
        }
        let first = remote.opened;
        remote.opened = n + 1;
        for i in first..=n {
            let new = i << 2 | (id & 3);
            if bidi {
                self.recv
                    .insert(new, RecvStream::new(self.limits.bidi_window));
                self.send
                    .insert(new, SendStream::new(self.peer_bidi_window));
                self.opened_bidi.push_back(new);
            } else {
                self.recv
                    .insert(new, RecvStream::new(self.limits.uni_window));
                self.opened_uni.push_back(new);
            }
        }
        Ok(true)
    }

    fn on_credit(&mut self, credit: u64) -> Result<(), TransportError> {
        self.recv_highest += credit;
        if self.recv_highest > self.recv_max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "data beyond MAX_DATA",
            ));
        }
        Ok(())
    }

    pub fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), TransportError> {
        if !self.receiving(id)? {
            return Ok(());
        }
        let stream = self.recv.get_mut(&id).expect("open");
        let before = stream.consumed();
        let credit = stream.on_data(offset, data, fin)?;
        // Data discarded after STOP_SENDING counts as consumed at once.
        let after = stream.consumed();
        let readable = stream.is_readable() && !stream.is_stopped();
        self.on_credit(credit)?;
        self.on_consumed(after - before);
        if readable {
            self.readable.insert(id);
        }
        self.maybe_close(id);
        Ok(())
    }

    pub fn on_reset_stream(
        &mut self,
        id: u64,
        error: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        if !self.receiving(id)? {
            return Ok(());
        }
        let stream = self.recv.get_mut(&id).expect("open");
        let before = stream.consumed();
        let credit = stream.on_reset(error, final_size)?;
        let after = stream.consumed();
        let readable = !stream.is_stopped() && stream.is_readable();
        self.on_credit(credit)?;
        self.on_consumed(after - before);
        self.stop_sending.remove(&id);
        if readable {
            self.readable.insert(id);
        }
        self.maybe_close(id);
        Ok(())
    }

    pub fn on_stop_sending(&mut self, id: u64, error: u64) -> Result<(), TransportError> {
        if !self.sending(id)? {
            return Ok(());
        }
        // Section 3.5: answer with RESET_STREAM carrying the same code.
        self.reset(id, error);
        self.writable.insert(id);
        self.peer_stopped.push((id, error));
        Ok(())
    }

    pub fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), TransportError> {
        if !self.sending(id)? {
            return Ok(());
        }
        self.send.get_mut(&id).expect("open").set_max_data(max);
        self.enqueue(id);
        self.writable.insert(id);
        Ok(())
    }

    pub fn on_stream_data_blocked(&mut self, id: u64) -> Result<(), TransportError> {
        self.receiving(id).map(|_| ())
    }

    pub fn on_max_data(&mut self, max: u64) {
        if max <= self.send_max_data {
            return;
        }
        self.send_max_data = max;
        // Re-schedule streams that were dropped from `queue` when connection
        // credit hit zero (RFC 9000 section 4.1).
        let credit = self.credit();
        for (&id, stream) in &mut self.send {
            if !stream.queued && stream.has_data(credit) {
                stream.queued = true;
                self.queue.push_back(id);
                self.writable.insert(id);
            }
        }
    }

    pub fn on_max_streams(&mut self, bidi: bool, max: u64) {
        if !bidi {
            self.peer_max_uni = self.peer_max_uni.max(max);
        }
    }

    // ---- Acknowledgment and loss of what we sent ----

    pub fn on_frame_acked(&mut self, frame: &SentFrame) {
        match *frame {
            SentFrame::Stream {
                id,
                offset,
                len,
                fin,
            } => {
                if let Some(stream) = self.send.get_mut(&id) {
                    stream.on_acked(offset, len, fin);
                    if !stream.is_finished() {
                        self.writable.insert(id);
                    }
                    self.maybe_close(id);
                }
            }
            SentFrame::ResetStream { id } => {
                if let Some(reset) = self.send.get_mut(&id).and_then(SendStream::reset_state) {
                    reset.acked = true;
                    self.maybe_close(id);
                }
            }
            _ => {}
        }
    }

    pub fn on_frame_lost(&mut self, frame: &SentFrame) {
        match *frame {
            SentFrame::Stream {
                id,
                offset,
                len,
                fin,
            } => {
                if let Some(stream) = self.send.get_mut(&id) {
                    stream.on_lost(offset, len, fin);
                    self.enqueue(id);
                }
            }
            SentFrame::ResetStream { id } => {
                if let Some(reset) = self.send.get_mut(&id).and_then(SendStream::reset_state)
                    && !reset.acked
                {
                    reset.sent = false;
                    self.resets.insert(id);
                }
            }
            SentFrame::StopSending { id, error } => {
                if let Some(stream) = self.recv.get(&id)
                    && !stream.is_done()
                {
                    self.stop_sending.entry(id).or_insert(error);
                }
            }
            SentFrame::MaxStreamData { id } if self.recv.contains_key(&id) => {
                self.max_stream_data.insert(id);
            }
            SentFrame::MaxData => self.max_data_update = true,
            SentFrame::MaxStreams { bidi } => {
                if bidi {
                    self.remote_bidi.update = true;
                } else {
                    self.remote_uni.update = true;
                }
            }
            _ => {}
        }
    }

    // ---- Frames to send ----

    /// Whether anything is waiting to be sent.
    pub fn wants_to_send(&self) -> bool {
        self.max_data_update
            || self.remote_bidi.update
            || self.remote_uni.update
            || !self.max_stream_data.is_empty()
            || !self.stop_sending.is_empty()
            || !self.resets.is_empty()
            || self
                .queue
                .iter()
                .any(|id| self.send.get(id).is_some_and(|s| s.has_data(self.credit())))
    }

    /// Whether any outbound control frame, stream data, FIN, or reset is still
    /// unsent or unacknowledged (used to drain `GOAWAY` and in-flight responses
    /// before `CONNECTION_CLOSE` on graceful shutdown).
    pub fn has_pending_send(&self) -> bool {
        if self.wants_to_send() {
            return true;
        }
        self.send.iter().any(|(&id, stream)| {
            if is_bidi(id) {
                !stream.is_done()
            } else {
                stream.buffered() > 0 || stream.is_reset_unacked()
            }
        })
    }

    fn credit(&self) -> u64 {
        self.send_max_data.saturating_sub(self.send_used)
    }

    /// Appends control frames, then stream data round robin, while they fit
    /// in `limit` bytes of `out`. Records what was written in `sent`.
    pub fn write_frames(&mut self, out: &mut Vec<u8>, limit: usize, sent: &mut Vec<SentFrame>) {
        self.write_frames_to(out, limit, sent);
    }

    /// Like [`Streams::write_frames`], recording sent frames into an inline
    /// [`SentFrames`] without per-packet heap allocation.
    pub fn write_frames_inline(&mut self, out: &mut Vec<u8>, limit: usize, sent: &mut SentFrames) {
        self.write_frames_to(out, limit, sent);
    }

    pub(crate) fn write_frames_to(
        &mut self,
        out: &mut impl WriteBuf,
        limit: usize,
        sent: &mut impl FrameSink,
    ) {
        let fits = |len: usize, n: usize| len + n <= limit;
        if self.max_data_update && fits(out.len(), 9) {
            frame::write_max_data_to(out, self.recv_max_data);
            sent.push(SentFrame::MaxData);
            self.max_data_update = false;
        }
        for (bidi, remote) in [(true, &mut self.remote_bidi), (false, &mut self.remote_uni)] {
            if remote.update && fits(out.len(), 9) {
                frame::write_max_streams_to(out, bidi, remote.max);
                sent.push(SentFrame::MaxStreams { bidi });
                remote.update = false;
            }
        }
        if !self.max_stream_data.is_empty() {
            for id in self.max_stream_data.clone() {
                if !fits(out.len(), 17) {
                    break;
                }
                self.max_stream_data.remove(&id);
                if let Some(stream) = self.recv.get(&id) {
                    frame::write_max_stream_data_to(out, id, stream.max_data());
                    sent.push(SentFrame::MaxStreamData { id });
                }
            }
        }
        if !self.stop_sending.is_empty() {
            for (id, error) in self.stop_sending.clone() {
                if !fits(out.len(), 17) {
                    break;
                }
                self.stop_sending.remove(&id);
                frame::write_stop_sending_to(out, id, error);
                sent.push(SentFrame::StopSending { id, error });
            }
        }
        if !self.resets.is_empty() {
            for id in self.resets.clone() {
                if !fits(out.len(), 25) {
                    break;
                }
                self.resets.remove(&id);
                if let Some(reset) = self.send.get_mut(&id).and_then(SendStream::reset_state) {
                    frame::write_reset_stream_to(out, id, reset.error, reset.final_size);
                    reset.sent = true;
                    sent.push(SentFrame::ResetStream { id });
                }
            }
        }
        self.write_stream_data(out, limit, sent);
    }

    fn write_stream_data(
        &mut self,
        out: &mut impl WriteBuf,
        limit: usize,
        sent: &mut impl FrameSink,
    ) {
        let mut rounds = self.queue.len();
        while rounds > 0 {
            rounds -= 1;
            let Some(id) = self.queue.pop_front() else {
                break;
            };
            let credit = self.credit();
            let Some(stream) = self.send.get_mut(&id) else {
                continue;
            };
            if let Some(max) = stream.take_blocked()
                && out.len() + 17 <= limit
            {
                frame::write_stream_data_blocked_to(out, id, max);
            }
            let avail = limit.saturating_sub(out.len());
            let Some(offset) = stream.next_offset() else {
                stream.queued = false;
                continue;
            };
            let Some(room) = max_stream_payload(avail, id, offset) else {
                if stream.has_data(credit) {
                    stream.queued = true;
                    self.queue.push_front(id);
                    break;
                }
                stream.queued = false;
                continue;
            };
            let chunk = stream.next_chunk(room, credit);
            let Some(chunk) = chunk.filter(|c| c.len > 0 || c.fin) else {
                stream.queued = false;
                if stream.has_data(credit) {
                    // Blocked by packet space only: try again next packet.
                    stream.queued = true;
                    self.queue.push_front(id);
                    break;
                }
                continue;
            };
            let exact = frame::stream_overhead(id, chunk.offset, chunk.len) + chunk.len;
            if out.len() + exact > limit {
                stream.queued = true;
                self.queue.push_front(id);
                break;
            }
            frame::write_stream_header_to(out, id, chunk.offset, chunk.len, chunk.fin);
            stream.copy_to(chunk, out);
            let new = stream.on_sent(chunk);
            self.send_used += new;
            sent.push(SentFrame::Stream {
                id,
                offset: chunk.offset,
                len: chunk.len as u64,
                fin: chunk.fin,
            });
            if stream.has_data(self.send_max_data.saturating_sub(self.send_used)) {
                self.queue.push_back(id);
            } else {
                stream.queued = false;
            }
        }
        if self.credit() == 0
            && self.send.values().any(|s| s.has_data(1))
            && self.data_blocked_at != Some(self.send_max_data)
            && out.len() + 9 <= limit
        {
            self.data_blocked_at = Some(self.send_max_data);
            frame::write_data_blocked_to(out, self.send_max_data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{frame::Frame, varint::Reader};

    fn streams() -> Streams {
        let mut s = Streams::new(Limits {
            max_bidi: 2,
            max_uni: 1,
            bidi_window: 100,
            uni_window: 50,
            connection_window: 120,
        });
        s.set_peer_params(&TransportParams {
            initial_max_streams_uni: 1,
            initial_max_stream_data_bidi_local: 1000,
            initial_max_stream_data_uni: 1000,
            initial_max_data: 1000,
            ..TransportParams::default()
        });
        s
    }

    fn frames(out: &[u8]) -> Vec<Frame<'_>> {
        let mut r = Reader::new(out);
        let mut v = Vec::new();
        while !r.is_empty() {
            v.push(frame::parse(&mut r).unwrap());
        }
        v
    }

    #[test]
    fn client_streams_open_implicitly_and_within_limits() {
        let mut s = streams();
        s.on_stream(4, 0, b"second", false).unwrap();
        assert_eq!(
            (s.accept_bidi(), s.accept_bidi(), s.accept_bidi()),
            (Some(0), Some(4), None)
        );
        assert_eq!(
            s.on_stream(8, 0, b"x", false).unwrap_err().code,
            code::STREAM_LIMIT_ERROR
        );
        assert_eq!(
            s.on_stream(3, 0, b"x", false).unwrap_err().code,
            code::STREAM_STATE_ERROR,
            "our uni stream"
        );
        assert_eq!(
            s.on_stream(1, 0, b"x", false).unwrap_err().code,
            code::STREAM_STATE_ERROR,
            "server bidi"
        );
        assert_eq!(
            s.on_stop_sending(2, 0).unwrap_err().code,
            code::STREAM_STATE_ERROR,
            "client uni is receive-only"
        );
        assert_eq!(
            s.on_max_stream_data(7, 10).unwrap_err().code,
            code::STREAM_STATE_ERROR,
            "not opened yet"
        );
        let mut buf = [0; 16];
        assert_eq!(s.read(4, &mut buf), Some(Read::Data(6)));
    }

    #[test]
    fn connection_flow_control_counts_every_stream() {
        let mut s = streams();
        s.on_stream(0, 0, &[0; 70], false).unwrap();
        let err = s.on_stream(4, 0, &[0; 51], false).unwrap_err();
        assert_eq!(err.code, code::FLOW_CONTROL_ERROR);
        // Reading returns connection credit once half the window is used.
        let mut s = streams();
        s.on_stream(0, 0, &[0; 70], false).unwrap();
        let mut buf = [0; 70];
        s.read(0, &mut buf);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(frames(&out).contains(&Frame::MaxData(190)));
        assert!(frames(&out).contains(&Frame::MaxStreamData { id: 0, max: 170 }));
    }

    #[test]
    fn finished_streams_return_their_slot() {
        let mut s = streams();
        s.on_stream(0, 0, b"GET", true).unwrap();
        s.accept_bidi();
        let mut buf = [0; 8];
        assert_eq!(s.read(0, &mut buf), Some(Read::Data(3)));
        assert_eq!(s.read(0, &mut buf), Some(Read::Finished));
        s.write(0, b"200");
        s.finish(0);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(
            frames(&out),
            [Frame::Stream {
                id: 0,
                offset: 0,
                data: b"200",
                fin: true
            }]
        );
        for frame in &sent {
            s.on_frame_acked(frame);
        }
        assert_eq!(s.take_closed(), [0]);
        let mut out = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(frames(&out), [Frame::MaxStreams { bidi: true, max: 3 }]);
    }

    #[test]
    fn a_cancelled_pinned_stream_keeps_its_slot_until_unpinned() {
        // Rapid reset over QUIC: the client finishes its request and stops
        // our response at once; the transport is then done with the stream,
        // but its handler may still be running.
        let mut s = streams();
        s.on_stream(0, 0, b"GET", true).unwrap();
        s.accept_bidi();
        s.pin(0);
        let mut buf = [0; 8];
        s.read(0, &mut buf);
        s.read(0, &mut buf);
        s.on_stop_sending(0, 0x10c).unwrap();
        assert_eq!(s.take_peer_stopped(), [(0, 0x10c)]);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        for frame in &sent {
            s.on_frame_acked(frame); // our RESET_STREAM is acknowledged
        }
        assert_eq!(s.take_closed(), [0], "the transport is done");
        let mut out = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(
            !frames(&out)
                .iter()
                .any(|f| matches!(f, Frame::MaxStreams { .. })),
            "no new slot while the handler runs"
        );
        s.unpin(0);
        let mut out = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(frames(&out), [Frame::MaxStreams { bidi: true, max: 3 }]);
        s.unpin(0);
        let mut out = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(frames(&out).is_empty(), "unpinning twice grants nothing");
    }

    #[test]
    fn a_stream_unpinned_before_it_closes_returns_its_slot_on_close() {
        let mut s = streams();
        s.on_stream(0, 0, b"GET", true).unwrap();
        s.accept_bidi();
        s.pin(0);
        s.unpin(0); // the handler finished first
        let mut buf = [0; 8];
        s.read(0, &mut buf);
        s.read(0, &mut buf);
        s.finish(0);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        for frame in &sent {
            s.on_frame_acked(frame);
        }
        let mut out = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(frames(&out), [Frame::MaxStreams { bidi: true, max: 3 }]);
    }

    #[test]
    fn stop_sending_is_answered_with_a_reset() {
        let mut s = streams();
        s.on_stream(0, 0, b"GET", false).unwrap();
        s.write(0, &[1; 10]);
        s.on_stop_sending(0, 0x10c).unwrap();
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(
            frames(&out),
            [Frame::ResetStream {
                id: 0,
                error: 0x10c,
                final_size: 0
            }]
        );
    }

    #[test]
    fn stream_data_is_split_to_fit_and_round_robined() {
        let mut s = streams();
        let uni = s.open_uni().unwrap();
        assert_eq!((uni, s.open_uni()), (3, None));
        s.on_stream(0, 0, b"GET", false).unwrap();
        s.write(0, &[1; 400]);
        s.write(uni, &[2; 400]);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 300, &mut sent);
        assert!(out.len() <= 300);
        let first: Vec<_> = frames(&out).into_iter().collect();
        assert_eq!(first.len(), 1, "the first stream fills the packet");
        let mut out = Vec::new();
        s.write_frames(&mut out, 300, &mut sent);
        let Frame::Stream { id, .. } = frames(&out)[0] else {
            panic!()
        };
        assert_eq!(id, uni, "the other stream goes next");
    }

    #[test]
    fn max_data_resumes_streams_and_emits_data_blocked() {
        let mut s = Streams::new(Limits::default());
        s.set_peer_params(&TransportParams {
            initial_max_streams_uni: 4,
            initial_max_stream_data_bidi_local: 1000,
            initial_max_stream_data_uni: 1000,
            initial_max_data: 10,
            ..TransportParams::default()
        });
        s.on_stream(0, 0, b"GET", true).unwrap();
        s.write(0, &[b'x'; 25]);
        s.finish(0);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        let parsed = frames(&out);
        assert!(
            parsed.iter().any(|f| matches!(f, Frame::DataBlocked(10))),
            "must emit DATA_BLOCKED when credit hits zero: {parsed:?}"
        );
        assert!(!s.wants_to_send());
        // Peer grants more connection credit: stream 0 must resume without a new write().
        s.on_max_data(100);
        assert!(
            s.wants_to_send(),
            "on_max_data must re-enqueue blocked streams"
        );
        out.clear();
        sent.clear();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(
            frames(&out)
                .iter()
                .any(|f| matches!(f, Frame::Stream { id: 0, offset: 10, data, fin: true } if data.len() == 15))
        );
    }

    #[test]
    fn bare_fin_does_not_overflow_packet_limit() {
        let mut s = streams();
        s.on_stream(0, 0, b"GET", true).unwrap();
        s.finish(0);
        let mut out = vec![0u8; 10];
        let mut sent = Vec::new();
        // Only 1 byte left before `limit`: bare FIN needs >= 3 bytes and must wait.
        s.write_frames(&mut out, 11, &mut sent);
        assert_eq!(out.len(), 10);
        assert!(s.wants_to_send());
        s.write_frames(&mut out, 64, &mut sent);
        assert!(out.len() <= 64);
        assert!(frames(&out[10..]).iter().any(|f| matches!(
            f,
            Frame::Stream {
                id: 0,
                fin: true,
                ..
            }
        )));
    }

    #[test]
    fn stopped_stream_closes_on_peer_reset_and_lost_stop_sending_keeps_error_code() {
        let mut s = streams();
        s.on_stream(0, 0, b"GET", false).unwrap();
        s.stop(0, 0x10c);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(
            frames(&out),
            [Frame::StopSending {
                id: 0,
                error: 0x10c
            }]
        );
        // Losing STOP_SENDING must preserve the original error code on resend.
        s.on_frame_lost(&sent[0]);
        out.clear();
        sent.clear();
        s.write_frames(&mut out, 1200, &mut sent);
        assert_eq!(
            frames(&out),
            [Frame::StopSending {
                id: 0,
                error: 0x10c
            }]
        );
        // Peer resets receive side and we close send side: stream must close without needing read().
        s.on_reset_stream(0, 0x10c, 3).unwrap();
        s.reset(0, 0x10c);
        out.clear();
        sent.clear();
        s.write_frames(&mut out, 1200, &mut sent);
        for frame in &sent {
            s.on_frame_acked(frame);
        }
        assert!(s.take_closed().contains(&0));
    }

    #[test]
    fn uni_stream_fin_is_delivered_before_maybe_close() {
        // Case 1: uni stream (e.g. HTTP/3 control stream) receives data, then a 0-byte FIN.
        let mut s = streams();
        s.on_stream(2, 0, &[0x00, 0x04, 0x00], false).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            s.read_chunk(2, &mut buf),
            Some(ReadChunk::Data { len: 3, fin: false })
        );
        assert!(s.take_closed().is_empty());
        // 0-byte FIN must NOT retire stream 2 in on_stream() before the app reads it.
        s.on_stream(2, 3, &[], true).unwrap();
        assert!(s.take_closed().is_empty());
        assert!(s.take_readable().any(|id| id == 2));
        assert_eq!(
            s.read_chunk(2, &mut buf),
            Some(ReadChunk::Data { len: 0, fin: true })
        );
        assert_eq!(s.take_closed(), [2]);

        // Case 2: uni stream receives data + FIN in one frame, read via read() AND read_chunk().
        let mut s = streams();
        s.on_stream(2, 0, &[0x00, 0x04, 0x00], true).unwrap();
        assert!(s.take_closed().is_empty());
        assert_eq!(s.read(2, &mut buf), Some(Read::Data(3)));
        assert!(
            s.take_closed().is_empty(),
            "read() must not close uni stream before Finished is delivered"
        );
        assert_eq!(s.read(2, &mut buf), Some(Read::Finished));
        assert_eq!(s.take_closed(), [2]);

        // Same via read_chunk(): delivers data + fin atomically, then closes.
        let mut s = streams();
        s.on_stream(2, 0, &[0x00, 0x04, 0x00], true).unwrap();
        assert_eq!(
            s.read_chunk(2, &mut buf),
            Some(ReadChunk::Data { len: 3, fin: true })
        );
        assert_eq!(s.take_closed(), [2]);
    }

    #[test]
    fn bidi_stream_with_finished_send_half_still_delivers_fin() {
        let mut s = streams();
        s.on_stream(0, 0, b"HEAD", false).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            s.read_chunk(0, &mut buf),
            Some(ReadChunk::Data { len: 4, fin: false })
        );
        // Server finishes and gets ACK on its send half while client hasn't sent FIN.
        s.write(0, b"200");
        s.finish(0);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        for frame in &sent {
            s.on_frame_acked(frame);
        }
        assert!(s.take_closed().is_empty());
        // Client now sends 0-byte FIN: must stay open until delivered.
        s.on_stream(0, 4, &[], true).unwrap();
        assert!(s.take_closed().is_empty());
        assert_eq!(
            s.read_chunk(0, &mut buf),
            Some(ReadChunk::Data { len: 0, fin: true })
        );
        assert_eq!(s.take_closed(), [0]);
    }

    #[test]
    fn take_reset_reports_reset_without_reading_and_ignores_retransmits() {
        let mut s = streams();
        s.on_stream(0, 0, b"body", false).unwrap();
        assert_eq!(s.take_reset(0), None);
        s.on_reset_stream(0, 0x10c, 4).unwrap();
        assert!(s.take_readable().any(|id| id == 0));
        assert_eq!(s.take_reset(0), Some(0x10c));
        assert_eq!(s.take_reset(0), None);
        // Retransmitted RESET_STREAM must not re-mark stream readable.
        s.on_reset_stream(0, 0x10c, 4).unwrap();
        assert!(s.take_readable().next().is_none());
    }

    #[test]
    fn has_pending_send_tracks_control_and_bidi_until_acked() {
        let mut s = streams();
        assert!(!s.has_pending_send());
        // Open our unidirectional control stream (like H3 control).
        let control = s.open_uni().unwrap();
        assert!(
            !s.has_pending_send(),
            "empty open uni stream has nothing pending"
        );
        // Write GOAWAY on control stream.
        assert!(s.write(control, b"GOAWAY"));
        assert!(s.has_pending_send());
        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(
            s.has_pending_send(),
            "sent but unacknowledged control data is still pending"
        );
        for frame in &sent {
            s.on_frame_acked(frame);
        }
        assert!(!s.has_pending_send());

        // Bidi stream response stays pending until its data and FIN are ACKed.
        s.on_stream(0, 0, b"GET", true).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            s.read_chunk(0, &mut buf),
            Some(ReadChunk::Data { len: 3, fin: true })
        );
        assert!(s.has_pending_send());
        assert!(s.write(0, b"OK"));
        s.finish(0);
        out.clear();
        sent.clear();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(
            s.has_pending_send(),
            "unacked response+FIN is still pending"
        );
        for frame in &sent {
            s.on_frame_acked(frame);
        }
        // Drain the MAX_STREAMS control frame produced when stream 0 closed.
        out.clear();
        sent.clear();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(!s.has_pending_send());
    }

    #[test]
    fn writable_set_does_not_leak_across_completed_streams() {
        let mut s = Streams::new(Limits::default());
        s.set_peer_params(&TransportParams {
            initial_max_streams_uni: 4,
            initial_max_stream_data_bidi_local: 1 << 20,
            initial_max_stream_data_uni: 1 << 20,
            initial_max_data: 1 << 24,
            ..TransportParams::default()
        });
        let mut buf = [0u8; 16];
        let mut out = Vec::new();
        let mut sent = Vec::new();
        for i in 0..1_000u64 {
            let id = i * 4;
            s.on_stream(id, 0, b"GET", true).unwrap();
            assert_eq!(
                s.read_chunk(id, &mut buf),
                Some(ReadChunk::Data { len: 3, fin: true })
            );
            assert!(s.write(id, b"resp1"));
            out.clear();
            sent.clear();
            s.write_frames(&mut out, 1200, &mut sent);
            for frame in &sent {
                s.on_frame_acked(frame);
            }
            // Write final chunk + FIN, ACK, and never call take_writable().
            assert!(s.write(id, b"resp2"));
            s.finish(id);
            out.clear();
            sent.clear();
            s.write_frames(&mut out, 1200, &mut sent);
            for frame in &sent {
                s.on_frame_acked(frame);
            }
            // Emit MAX_STREAMS so the next stream ID stays within limit.
            out.clear();
            sent.clear();
            s.write_frames(&mut out, 1200, &mut sent);
            let _ = s.take_closed();
        }
        assert!(
            s.writable.is_empty(),
            "writable leaked {} closed stream IDs",
            s.writable.len()
        );
        assert!(s.readable.is_empty());
    }

    #[test]
    fn streams_write_shared_handles_unknown_finished_flow_control_and_ack_release() {
        let mut s = streams();
        let body: Arc<[u8]> = Arc::from(vec![b'Z'; 1500]);
        assert_eq!(
            s.write_shared(0, b"hdr", Arc::clone(&body), true),
            Err(WriteError::UnknownStream)
        );
        s.on_stream(0, 0, b"GET", true).unwrap();
        let mut rbuf = [0u8; 8];
        assert_eq!(
            s.read_chunk(0, &mut rbuf),
            Some(ReadChunk::Data { len: 3, fin: true })
        );
        assert_eq!(
            s.write_shared(0, b"HDR:", Arc::clone(&body), true),
            Ok(1504)
        );
        assert_eq!(Arc::strong_count(&body), 2);
        assert_eq!(
            s.write_shared(0, b"dup", Arc::clone(&body), false),
            Err(WriteError::Finished)
        );

        // Connection and stream initial windows are 1000 B: first flight sends
        // 1000 B, emits STREAM_DATA_BLOCKED / DATA_BLOCKED, then resumes on updates.
        let mut received = Vec::new();
        let mut all_sent = Vec::new();
        let mut out = Vec::new();
        let mut sent = SentFrames::new();
        s.write_frames_inline(&mut out, 1200, &mut sent);
        for f in frames(&out) {
            if let Frame::Stream { data, .. } = f {
                received.extend_from_slice(data);
            }
        }
        all_sent.extend_from_slice(&sent);
        assert_eq!(received.len(), 1000);
        assert_eq!(Arc::strong_count(&body), 2);

        // Grant more stream and connection flow control credit.
        s.on_max_stream_data(0, 4096).unwrap();
        s.on_max_data(4096);
        out.clear();
        let mut sent2 = SentFrames::new();
        s.write_frames_inline(&mut out, 1200, &mut sent2);
        let mut got_fin = false;
        for f in frames(&out) {
            if let Frame::Stream { data, fin, .. } = f {
                received.extend_from_slice(data);
                got_fin |= fin;
            }
        }
        all_sent.extend_from_slice(&sent2);
        assert!(got_fin);
        assert_eq!(&received[..4], b"HDR:");
        assert_eq!(&received[4..], &body[..]);

        // ACK all sent frames -> stream closes and drops the shared Arc.
        for frame in &all_sent {
            s.on_frame_acked(frame);
        }
        assert_eq!(Arc::strong_count(&body), 1);
        assert_eq!(s.take_closed(), [0]);
    }
}
