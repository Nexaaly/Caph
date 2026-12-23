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

pub use recv::{PeekChunk, Read, ReadChunk, Reassembly, RecvStream};
pub use send::{Chunk, INLINE_SEND_CAP, SendStream, WriteError};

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

/// Slot index inside the stream arena.
type SlotIdx = u32;
const EMPTY_SLOT: SlotIdx = u32::MAX;

/// Power-of-two direct-mapped directory size for recent client bidirectional
/// stream ordinals (`(id >> 2) & BIDI_DIR_MASK`). Covers 256 concurrent bidi
/// streams with O(1) zero-hash lookup (2x the default `Limits::max_bidi`).
const BIDI_DIR_LEN: usize = 256;
const BIDI_DIR_MASK: usize = BIDI_DIR_LEN - 1;

/// Power-of-two direct-mapped directory size for client and server
/// unidirectional stream ordinals.
const UNI_DIR_LEN: usize = 32;
const UNI_DIR_MASK: usize = UNI_DIR_LEN - 1;

/// Inline bitset covering slots `0..256` with zero heap allocation, spilling
/// seamlessly to `overflow` when more than 256 concurrent stream slots exist.
#[derive(Debug, Default)]
struct SlotBitSet {
    inline: [u64; 4],
    overflow: Vec<u64>,
    count: usize,
}

impl SlotBitSet {
    #[inline]
    fn set(&mut self, idx: SlotIdx) -> bool {
        let word = (idx as usize) >> 6;
        let bit = 1u64 << (idx & 63);
        if word < 4 {
            let entry = &mut self.inline[word];
            if *entry & bit == 0 {
                *entry |= bit;
                self.count += 1;
                return true;
            }
            return false;
        }
        let o = word - 4;
        if self.overflow.len() <= o {
            self.overflow.resize(o + 1, 0);
        }
        let entry = &mut self.overflow[o];
        if *entry & bit == 0 {
            *entry |= bit;
            self.count += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    fn clear(&mut self, idx: SlotIdx) -> bool {
        let word = (idx as usize) >> 6;
        let bit = 1u64 << (idx & 63);
        if word < 4 {
            let entry = &mut self.inline[word];
            if *entry & bit != 0 {
                *entry &= !bit;
                self.count -= 1;
                return true;
            }
            return false;
        }
        let o = word - 4;
        if let Some(entry) = self.overflow.get_mut(o)
            && *entry & bit != 0
        {
            *entry &= !bit;
            self.count -= 1;
            return true;
        }
        false
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[cfg(test)]
    #[inline]
    fn len(&self) -> usize {
        self.count
    }

    #[inline]
    fn pop_first(&mut self) -> Option<SlotIdx> {
        if self.count == 0 {
            return None;
        }
        for (word_idx, word) in self.inline.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros();
                *word &= *word - 1;
                self.count -= 1;
                return Some(((word_idx as u32) << 6) | bit);
            }
        }
        for (o_idx, word) in self.overflow.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros();
                *word &= *word - 1;
                self.count -= 1;
                return Some((((o_idx + 4) as u32) << 6) | bit);
            }
        }
        None
    }

    #[inline]
    fn iter(&self) -> SlotBitSetIter<'_> {
        SlotBitSetIter {
            set: self,
            word_idx: 0,
            cur_word: if self.count == 0 { 0 } else { self.inline[0] },
        }
    }
}

struct SlotBitSetIter<'a> {
    set: &'a SlotBitSet,
    word_idx: usize,
    cur_word: u64,
}

impl Iterator for SlotBitSetIter<'_> {
    type Item = SlotIdx;

    #[inline]
    fn next(&mut self) -> Option<SlotIdx> {
        if self.set.count == 0 {
            return None;
        }
        let total_words = 4 + self.set.overflow.len();
        while self.cur_word == 0 {
            self.word_idx += 1;
            if self.word_idx >= total_words {
                return None;
            }
            self.cur_word = if self.word_idx < 4 {
                self.set.inline[self.word_idx]
            } else {
                self.set.overflow[self.word_idx - 4]
            };
        }
        let bit = self.cur_word.trailing_zeros();
        self.cur_word &= self.cur_word - 1;
        Some(((self.word_idx as u32) << 6) | bit)
    }
}

/// Generation-tagged arena handle queued in the fair round-robin send queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotHandle {
    idx: SlotIdx,
    generation: u32,
}

mod flags {
    pub const READABLE: u16 = 1 << 0;
    pub const WRITABLE: u16 = 1 << 1;
    pub const MAX_STREAM_DATA: u16 = 1 << 2;
    pub const STOP_SENDING: u16 = 1 << 3;
    pub const RESET: u16 = 1 << 4;
    pub const PINNED: u16 = 1 << 5;
    pub const BIDI_PROGRESS: u16 = 1 << 6;
    pub const PENDING_BIDI_SEND: u16 = 1 << 7;
}

/// Send-side progress or completion event on a client bidirectional stream
/// (`id & 3 == 0`), drained by HTTP/3 (`RateWatch` / lifecycle tracking) in
/// O(changed) instead of scanning all active streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BidiProgressEvent {
    /// Client bidirectional stream ID (`id & 3 == 0`).
    pub id: u64,
    /// Response bytes newly acknowledged on this stream since the last drain.
    pub acked_bytes: usize,
    /// Remaining unacknowledged or unsent bytes still buffered on this stream.
    pub remaining_buffered: usize,
    /// True once the send half is completely done (FIN or reset acknowledged)
    /// or the stream has been closed.
    pub send_done: bool,
}

/// Terminal event emitted when a QUIC stream closes (both halves done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedStream {
    pub id: u64,
    /// Client bidirectional send bytes acknowledged since the last
    /// [`Streams::drain_bidi_progress`] call before this stream retired.
    pub acked_bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct ClosedEntry {
    id: u64,
    acked_bytes: usize,
    bidi_reported: bool,
}

#[derive(Debug)]
struct StreamSlot {
    id: u64,
    flags: u16,
    stop_sending_error: u64,
    acked_since_drain: usize,
    recv: Option<RecvStream>,
    send: Option<SendStream>,
}

/// Draining iterator over stream IDs marked in a [`SlotBitSet`] (clears any
/// remaining bits on drop, matching `HashSet::drain` semantics).
struct DrainBitSetIds<'a> {
    bits: &'a mut SlotBitSet,
    slots: &'a mut [Option<StreamSlot>],
    flag: u16,
}

impl Iterator for DrainBitSetIds<'_> {
    type Item = u64;

    #[inline]
    fn next(&mut self) -> Option<u64> {
        while let Some(idx) = self.bits.pop_first() {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !self.flag;
                return Some(slot.id);
            }
        }
        None
    }
}

impl Drop for DrainBitSetIds<'_> {
    fn drop(&mut self) {
        while let Some(idx) = self.bits.pop_first() {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !self.flag;
            }
        }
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
    /// Generation-tagged stream arena holding recv/send state and inline flags.
    slots: Vec<Option<StreamSlot>>,
    generations: Vec<u32>,
    free_slots: Vec<SlotIdx>,
    /// Direct-mapped recent-ordinal directories for zero-hash O(1) lookup.
    bidi_dir: [SlotIdx; BIDI_DIR_LEN],
    client_uni_dir: [SlotIdx; UNI_DIR_LEN],
    server_uni_dir: [SlotIdx; UNI_DIR_LEN],
    /// Sparse collision fallback only populated when two live streams share a
    /// direct-mapped ordinal bucket.
    overflow_map: HashMap<u64, SlotIdx>,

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
    queue: VecDeque<SlotHandle>,
    /// Ready and control-frame bitsets indexed by arena slot.
    readable: SlotBitSet,
    writable: SlotBitSet,
    max_stream_data: SlotBitSet,
    stop_sending: SlotBitSet,
    resets: SlotBitSet,
    /// Live arena slots that have an active send half.
    active_send: SlotBitSet,
    /// Dirty client bidirectional slots with ACK or completion progress since
    /// the last [`Streams::drain_bidi_progress`] call.
    bidi_progress: SlotBitSet,
    /// Streams freed since the application last drained closed events.
    closed: Vec<ClosedEntry>,
    /// Aggregate newly acknowledged client bidi send bytes since last drain.
    bidi_acked_bytes: usize,
    /// Live client bidi streams with unacknowledged non-reset response data or FIN.
    pending_bidi_send: usize,
    /// Rare fallback for `pin(id)` called before `id` is opened.
    pinned_unopened: HashSet<u64>,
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
            slots: Vec::new(),
            generations: Vec::new(),
            free_slots: Vec::new(),
            bidi_dir: [EMPTY_SLOT; BIDI_DIR_LEN],
            client_uni_dir: [EMPTY_SLOT; UNI_DIR_LEN],
            server_uni_dir: [EMPTY_SLOT; UNI_DIR_LEN],
            overflow_map: HashMap::new(),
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
            readable: SlotBitSet::default(),
            writable: SlotBitSet::default(),
            max_stream_data: SlotBitSet::default(),
            stop_sending: SlotBitSet::default(),
            resets: SlotBitSet::default(),
            active_send: SlotBitSet::default(),
            bidi_progress: SlotBitSet::default(),
            closed: Vec::new(),
            bidi_acked_bytes: 0,
            pending_bidi_send: 0,
            pinned_unopened: HashSet::new(),
            held: HashSet::new(),
            peer_stopped: Vec::new(),
        }
    }

    // ---- Stream arena indexing helpers ----

    #[inline]
    fn dir_entry(&self, id: u64) -> Option<SlotIdx> {
        let ord = (id >> 2) as usize;
        match id & 3 {
            0 => Some(self.bidi_dir[ord & BIDI_DIR_MASK]),
            2 => Some(self.client_uni_dir[ord & UNI_DIR_MASK]),
            3 => Some(self.server_uni_dir[ord & UNI_DIR_MASK]),
            _ => None,
        }
    }

    #[inline]
    fn dir_entry_mut(&mut self, id: u64) -> &mut SlotIdx {
        let ord = (id >> 2) as usize;
        match id & 3 {
            0 => &mut self.bidi_dir[ord & BIDI_DIR_MASK],
            2 => &mut self.client_uni_dir[ord & UNI_DIR_MASK],
            3 => &mut self.server_uni_dir[ord & UNI_DIR_MASK],
            _ => unreachable!("server never opens bidirectional streams"),
        }
    }

    #[inline]
    fn lookup_slot(&self, id: u64) -> Option<SlotIdx> {
        let dir_idx = self.dir_entry(id)?;
        if dir_idx != EMPTY_SLOT
            && let Some(slot) = self.slots[dir_idx as usize].as_ref()
            && slot.id == id
        {
            return Some(dir_idx);
        }
        if !self.overflow_map.is_empty() {
            return self.overflow_map.get(&id).copied();
        }
        None
    }

    fn alloc_slot(
        &mut self,
        id: u64,
        recv: Option<RecvStream>,
        send: Option<SendStream>,
    ) -> SlotIdx {
        let has_send = send.is_some();
        let mut slot_flags = 0u16;
        if is_client_initiated(id)
            && !self.pinned_unopened.is_empty()
            && self.pinned_unopened.remove(&id)
        {
            slot_flags |= flags::PINNED;
        }
        let slot = StreamSlot {
            id,
            flags: slot_flags,
            stop_sending_error: 0,
            acked_since_drain: 0,
            recv,
            send,
        };
        let idx = if let Some(free) = self.free_slots.pop() {
            let gen_ref = &mut self.generations[free as usize];
            *gen_ref = gen_ref.wrapping_add(1);
            self.slots[free as usize] = Some(slot);
            free
        } else {
            let idx = self.slots.len() as SlotIdx;
            self.slots.push(Some(slot));
            self.generations.push(1);
            idx
        };
        if has_send {
            self.active_send.set(idx);
        }
        // Register in the direct-mapped recent-ordinal directory; if an older
        // live stream shares the bucket, demote the older one to overflow_map.
        let prev = *self.dir_entry_mut(id);
        *self.dir_entry_mut(id) = idx;
        if prev != EMPTY_SLOT {
            let prev_id = self.slots[prev as usize]
                .as_ref()
                .expect("occupied direct-map entry must be live")
                .id;
            self.overflow_map.insert(prev_id, prev);
        }
        idx
    }

    #[inline]
    fn remove_from_dir(&mut self, id: u64, idx: SlotIdx) {
        let entry = self.dir_entry_mut(id);
        if *entry == idx {
            *entry = EMPTY_SLOT;
        } else if !self.overflow_map.is_empty() {
            let removed = self.overflow_map.remove(&id);
            debug_assert_eq!(removed, Some(idx));
        }
    }

    #[inline]
    fn mark_readable(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::READABLE == 0
        {
            slot.flags |= flags::READABLE;
            self.readable.set(idx);
        }
    }

    #[inline]
    fn clear_readable(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::READABLE != 0
        {
            slot.flags &= !flags::READABLE;
            self.readable.clear(idx);
        }
    }

    #[inline]
    fn mark_writable(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::WRITABLE == 0
        {
            slot.flags |= flags::WRITABLE;
            self.writable.set(idx);
        }
    }

    #[inline]
    fn mark_max_stream_data(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::MAX_STREAM_DATA == 0
        {
            slot.flags |= flags::MAX_STREAM_DATA;
            self.max_stream_data.set(idx);
        }
    }

    #[inline]
    fn mark_stop_sending(&mut self, idx: SlotIdx, error: u64, overwrite: bool) {
        if let Some(slot) = self.slots[idx as usize].as_mut() {
            let was_set = slot.flags & flags::STOP_SENDING != 0;
            if overwrite || !was_set {
                slot.stop_sending_error = error;
            }
            if !was_set {
                slot.flags |= flags::STOP_SENDING;
                self.stop_sending.set(idx);
            }
        }
    }

    #[inline]
    fn clear_stop_sending(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::STOP_SENDING != 0
        {
            slot.flags &= !flags::STOP_SENDING;
            self.stop_sending.clear(idx);
        }
    }

    #[inline]
    fn mark_reset(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::RESET == 0
        {
            slot.flags |= flags::RESET;
            self.resets.set(idx);
        }
    }

    #[inline]
    fn mark_bidi_progress(&mut self, idx: SlotIdx) {
        if let Some(slot) = self.slots[idx as usize].as_mut()
            && slot.flags & flags::BIDI_PROGRESS == 0
        {
            slot.flags |= flags::BIDI_PROGRESS;
            self.bidi_progress.set(idx);
        }
    }

    #[inline]
    fn sync_pending_bidi_send(&mut self, idx: SlotIdx) {
        let Some(slot) = self.slots[idx as usize].as_mut() else {
            return;
        };
        if !is_client_initiated(slot.id) || !is_bidi(slot.id) {
            return;
        }
        let now_pending = slot.send.as_ref().is_some_and(|s| {
            !s.is_reset() && (s.buffered() > 0 || (s.is_finished() && !s.is_done()))
        });
        let was_pending = slot.flags & flags::PENDING_BIDI_SEND != 0;
        if now_pending != was_pending {
            if now_pending {
                slot.flags |= flags::PENDING_BIDI_SEND;
                self.pending_bidi_send += 1;
            } else {
                slot.flags &= !flags::PENDING_BIDI_SEND;
                self.pending_bidi_send -= 1;
            }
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
        let _ = self.alloc_slot(id, None, Some(SendStream::new(self.peer_uni_window)));
        Some(id)
    }

    /// Streams that became readable since the last call.
    pub fn take_readable(&mut self) -> impl Iterator<Item = u64> + '_ {
        DrainBitSetIds {
            bits: &mut self.readable,
            slots: &mut self.slots,
            flag: flags::READABLE,
        }
    }

    /// Appends every stream ID that became readable since the last call into
    /// `out` without allocating when `out` has capacity.
    pub fn drain_readable(&mut self, out: &mut Vec<u64>) {
        while let Some(idx) = self.readable.pop_first() {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !flags::READABLE;
                out.push(slot.id);
            }
        }
    }

    /// Streams that gained send room since the last call.
    pub fn take_writable(&mut self) -> impl Iterator<Item = u64> + '_ {
        DrainBitSetIds {
            bits: &mut self.writable,
            slots: &mut self.slots,
            flag: flags::WRITABLE,
        }
    }

    /// Appends every stream ID that gained send room since the last call into
    /// `out` without allocating when `out` has capacity.
    pub fn drain_writable(&mut self, out: &mut Vec<u64>) {
        while let Some(idx) = self.writable.pop_first() {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !flags::WRITABLE;
                out.push(slot.id);
            }
        }
    }

    /// Streams whose both halves finished since the last call: their state
    /// is gone, and frames for them are ignored from now on.
    pub fn take_closed(&mut self) -> Vec<u64> {
        let mut out = Vec::with_capacity(self.closed.len());
        self.drain_closed(&mut out);
        out
    }

    /// Appends closed stream IDs into reusable `out` without allocating when
    /// `out` has capacity.
    pub fn drain_closed(&mut self, out: &mut Vec<u64>) {
        out.extend(self.closed.drain(..).map(|e| e.id));
    }

    /// Appends closed stream terminal events (carrying any un-drained bidi
    /// acknowledged byte counts) into reusable `out`.
    pub fn drain_closed_events(&mut self, out: &mut Vec<ClosedStream>) {
        let mut drained_acked = 0usize;
        for entry in self.closed.drain(..) {
            drained_acked += entry.acked_bytes;
            out.push(ClosedStream {
                id: entry.id,
                acked_bytes: entry.acked_bytes,
            });
        }
        self.bidi_acked_bytes = self.bidi_acked_bytes.saturating_sub(drained_acked);
    }

    /// Drains dirty-slot send progress and completion events for client
    /// bidirectional streams (`id & 3 == 0`) into `out`, returning the total
    /// newly acknowledged response bytes across all drained events.
    pub fn drain_bidi_progress(&mut self, out: &mut Vec<BidiProgressEvent>) -> usize {
        let mut total_acked = 0usize;
        while let Some(idx) = self.bidi_progress.pop_first() {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !flags::BIDI_PROGRESS;
                let acked_bytes = std::mem::take(&mut slot.acked_since_drain);
                let (remaining_buffered, send_done) = match &slot.send {
                    Some(send) => (send.buffered(), send.is_done()),
                    None => (0, true),
                };
                total_acked += acked_bytes;
                out.push(BidiProgressEvent {
                    id: slot.id,
                    acked_bytes,
                    remaining_buffered,
                    send_done,
                });
            }
        }
        for entry in &mut self.closed {
            if !entry.bidi_reported {
                entry.bidi_reported = true;
                let acked_bytes = std::mem::take(&mut entry.acked_bytes);
                total_acked += acked_bytes;
                out.push(BidiProgressEvent {
                    id: entry.id,
                    acked_bytes,
                    remaining_buffered: 0,
                    send_done: true,
                });
            }
        }
        self.bidi_acked_bytes = self.bidi_acked_bytes.saturating_sub(total_acked);
        total_acked
    }

    /// Returns total newly acknowledged response bytes across all client
    /// bidirectional streams since the last call (O(1), zero scan).
    #[inline]
    pub fn take_bidi_acked_bytes(&mut self) -> usize {
        std::mem::take(&mut self.bidi_acked_bytes)
    }

    /// Whether any live client bidirectional stream currently has
    /// unacknowledged non-reset response bytes or an unacknowledged FIN (O(1)).
    #[inline]
    pub fn has_pending_bidi_send(&self) -> bool {
        self.pending_bidi_send > 0
    }

    /// Number of live client bidirectional streams with unacknowledged
    /// non-reset response bytes or an unacknowledged FIN (O(1)).
    #[inline]
    pub fn pending_bidi_send_count(&self) -> usize {
        self.pending_bidi_send
    }

    /// Keeps a peer stream's slot while the application works on it. The
    /// transport alone would return the slot (MAX_STREAMS) once both halves
    /// are done, which a peer can force at once by cancelling: with a slow
    /// handler behind each stream, one connection could then run unbounded
    /// handlers (the "rapid reset" pattern, over QUIC).
    pub fn pin(&mut self, id: u64) {
        if !is_client_initiated(id) {
            return;
        }
        if let Some(idx) = self.lookup_slot(id) {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags |= flags::PINNED;
            }
        } else {
            self.pinned_unopened.insert(id);
        }
    }

    /// The application is done with the stream: return its slot now if the
    /// transport has finished with it, or when it does.
    pub fn unpin(&mut self, id: u64) {
        if let Some(idx) = self.lookup_slot(id)
            && let Some(slot) = self.slots[idx as usize].as_mut()
        {
            slot.flags &= !flags::PINNED;
        }
        if !self.pinned_unopened.is_empty() {
            self.pinned_unopened.remove(&id);
        }
        if !self.held.is_empty() && self.held.remove(&id) {
            self.grant_slot(id);
        }
    }

    /// STOP_SENDING frames received since the last call, as (stream, code).
    pub fn take_peer_stopped(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.peer_stopped)
    }

    pub fn read(&mut self, id: u64, out: &mut [u8]) -> Option<Read> {
        let idx = self.lookup_slot(id)?;
        let (read, delta, max_update) = {
            let stream = self.slots[idx as usize].as_mut()?.recv.as_mut()?;
            let before = stream.consumed();
            let read = stream.read(out);
            let after = stream.consumed();
            let max_update = stream.next_max_data();
            if let Some(max) = max_update {
                stream.set_max_data(max);
            }
            (read, after - before, max_update.is_some())
        };
        if max_update {
            self.mark_max_stream_data(idx);
        }
        self.on_consumed(delta);
        self.maybe_close_slot(idx);
        Some(read)
    }

    /// Like [`Streams::read`], but delivers `fin` alongside the final bytes
    /// (or with `len == 0` for a bare FIN) before retiring the stream.
    pub fn read_chunk(&mut self, id: u64, out: &mut [u8]) -> Option<ReadChunk> {
        let idx = self.lookup_slot(id)?;
        let (read, delta, max_update) = {
            let stream = self.slots[idx as usize].as_mut()?.recv.as_mut()?;
            let before = stream.consumed();
            let read = stream.read_chunk(out);
            let after = stream.consumed();
            let max_update = stream.next_max_data();
            if let Some(max) = max_update {
                stream.set_max_data(max);
            }
            (read, after - before, max_update.is_some())
        };
        if max_update {
            self.mark_max_stream_data(idx);
        }
        self.on_consumed(delta);
        self.maybe_close_slot(idx);
        Some(read)
    }

    /// Borrows the contiguous unread bytes of stream `id` directly from its
    /// reassembly buffer without copying. Follow with [`Streams::consume`]
    /// (for [`PeekChunk::Data`]) or [`Streams::take_reset`] (for
    /// [`PeekChunk::Reset`]).
    #[inline]
    pub fn peek_chunk(&self, id: u64) -> Option<PeekChunk<'_>> {
        let idx = self.lookup_slot(id)?;
        self.slots[idx as usize]
            .as_ref()?
            .recv
            .as_ref()
            .map(RecvStream::peek_chunk)
    }

    /// Marks `n` previously peeked bytes on stream `id` consumed, updates
    /// stream and connection flow-control windows, and retires the stream if
    /// both halves are now done. Returns `false` if `id` has no receive half.
    pub fn consume(&mut self, id: u64, n: usize) -> bool {
        let Some(idx) = self.lookup_slot(id) else {
            return false;
        };
        let Some((delta, max_update)) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.recv.as_mut())
            .map(|stream| {
                let before = stream.consumed();
                stream.consume(n);
                let after = stream.consumed();
                let max_update = stream.next_max_data();
                if let Some(max) = max_update {
                    stream.set_max_data(max);
                }
                (after - before, max_update.is_some())
            })
        else {
            return false;
        };
        if max_update {
            self.mark_max_stream_data(idx);
        }
        self.on_consumed(delta);
        self.maybe_close_slot(idx);
        true
    }

    /// Consumes and returns a peer `RESET_STREAM` error on `id` without
    /// reading body bytes, so backpressured streams observe cancellation at once.
    pub fn take_reset(&mut self, id: u64) -> Option<u64> {
        let idx = self.lookup_slot(id)?;
        let error = self.slots[idx as usize]
            .as_mut()?
            .recv
            .as_mut()?
            .take_reset()?;
        self.maybe_close_slot(idx);
        Some(error)
    }

    pub fn is_readable(&self, id: u64) -> bool {
        self.lookup_slot(id)
            .and_then(|idx| self.slots[idx as usize].as_ref())
            .and_then(|s| s.recv.as_ref())
            .is_some_and(RecvStream::is_readable)
    }

    /// Room left in the stream's send buffer (`buffer` bounds unacked data).
    pub fn send_room(&self, id: u64, buffer: usize) -> Option<usize> {
        let idx = self.lookup_slot(id)?;
        let stream = self.slots[idx as usize].as_ref()?.send.as_ref()?;
        (!stream.is_finished()).then(|| buffer.saturating_sub(stream.buffered()))
    }

    /// Unacknowledged and unsent bytes currently buffered on `id` (including
    /// after `finish()`, until QUIC retires the stream on final ACK).
    pub fn send_buffered(&self, id: u64) -> Option<usize> {
        let idx = self.lookup_slot(id)?;
        self.slots[idx as usize]
            .as_ref()?
            .send
            .as_ref()
            .map(SendStream::buffered)
    }

    /// Buffers `data`; the caller checked [`Streams::send_room`].
    pub fn write(&mut self, id: u64, data: &[u8]) -> bool {
        let Some(idx) = self.lookup_slot(id) else {
            return false;
        };
        let Some(stream) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
            .filter(|s| !s.is_finished())
        else {
            return false;
        };
        stream.write(data);
        self.sync_pending_bidi_send(idx);
        self.enqueue_slot(idx);
        true
    }

    /// Buffers `data` and marks the send half finished (`fin = true`) in a
    /// single arena lookup and send-queue push.
    pub fn write_fin(&mut self, id: u64, data: &[u8]) -> bool {
        let Some(idx) = self.lookup_slot(id) else {
            return false;
        };
        let Some(stream) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
            .filter(|s| !s.is_finished())
        else {
            return false;
        };
        stream.write(data);
        stream.finish();
        self.sync_pending_bidi_send(idx);
        self.enqueue_slot(idx);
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
        let Some(idx) = self.lookup_slot(id) else {
            return Err(WriteError::UnknownStream);
        };
        let Some(stream) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
        else {
            return Err(WriteError::UnknownStream);
        };
        let written = stream.write_shared(prefix, body, fin)?;
        self.sync_pending_bidi_send(idx);
        self.enqueue_slot(idx);
        Ok(written)
    }

    pub fn finish(&mut self, id: u64) {
        if let Some(idx) = self.lookup_slot(id)
            && let Some(stream) = self.slots[idx as usize]
                .as_mut()
                .and_then(|s| s.send.as_mut())
                .filter(|s| !s.is_finished())
        {
            stream.finish();
            self.sync_pending_bidi_send(idx);
            self.enqueue_slot(idx);
        }
    }

    /// Abandons sending (RESET_STREAM).
    pub fn reset(&mut self, id: u64, error: u64) {
        if let Some(idx) = self.lookup_slot(id) {
            let needs_reset_frame = if let Some(stream) = self.slots[idx as usize]
                .as_mut()
                .and_then(|s| s.send.as_mut())
            {
                stream.reset(error);
                stream.reset_state().is_some_and(|r| !r.acked)
            } else {
                false
            };
            if needs_reset_frame {
                self.mark_reset(idx);
            }
            self.sync_pending_bidi_send(idx);
            if is_client_initiated(id) && is_bidi(id) {
                self.mark_bidi_progress(idx);
            }
        }
    }

    /// Abandons receiving (STOP_SENDING, section 3.5).
    pub fn stop(&mut self, id: u64, error: u64) {
        let Some(idx) = self.lookup_slot(id) else {
            return;
        };
        let Some((delta, send_stop)) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.recv.as_mut())
            .map(|stream| {
                let before = stream.consumed();
                stream.stop();
                let after = stream.consumed();
                (after - before, !stream.is_done())
            })
        else {
            return;
        };
        self.clear_readable(idx);
        if send_stop {
            self.mark_stop_sending(idx, error, true);
        }
        self.on_consumed(delta);
        self.maybe_close_slot(idx);
    }

    #[inline]
    fn enqueue_slot(&mut self, idx: SlotIdx) {
        if let Some(stream) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
            && !stream.queued
        {
            stream.queued = true;
            self.queue.push_back(SlotHandle {
                idx,
                generation: self.generations[idx as usize],
            });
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
    fn maybe_close_slot(&mut self, idx: SlotIdx) {
        let Some(slot) = self.slots[idx as usize].as_ref() else {
            return;
        };
        let recv_done = slot.recv.as_ref().is_none_or(RecvStream::is_done);
        let send_done = slot.send.as_ref().is_none_or(SendStream::is_done);
        if !(recv_done && send_done) {
            return;
        }
        let slot = self.slots[idx as usize].take().expect("checked present");
        let id = slot.id;
        if slot.flags & flags::READABLE != 0 {
            self.readable.clear(idx);
        }
        if slot.flags & flags::WRITABLE != 0 {
            self.writable.clear(idx);
        }
        if slot.flags & flags::MAX_STREAM_DATA != 0 {
            self.max_stream_data.clear(idx);
        }
        if slot.flags & flags::STOP_SENDING != 0 {
            self.stop_sending.clear(idx);
        }
        if slot.flags & flags::RESET != 0 {
            self.resets.clear(idx);
        }
        if slot.flags & flags::BIDI_PROGRESS != 0 {
            self.bidi_progress.clear(idx);
        }
        if slot.flags & flags::PENDING_BIDI_SEND != 0 {
            self.pending_bidi_send -= 1;
        }
        if slot.send.is_some() {
            self.active_send.clear(idx);
        }
        self.remove_from_dir(id, idx);
        self.free_slots.push(idx);

        let is_client_bidi = is_client_initiated(id) && is_bidi(id);
        self.closed.push(ClosedEntry {
            id,
            acked_bytes: if is_client_bidi {
                slot.acked_since_drain
            } else {
                0
            },
            bidi_reported: !is_client_bidi,
        });
        if is_client_initiated(id) {
            if slot.flags & flags::PINNED != 0 {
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
    /// `Ok(None)` means a closed stream: ignore the frame.
    fn receiving(&mut self, id: u64) -> Result<Option<SlotIdx>, TransportError> {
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
    fn sending(&mut self, id: u64) -> Result<Option<SlotIdx>, TransportError> {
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
        Ok(self.lookup_slot(id).filter(|&idx| {
            self.slots[idx as usize]
                .as_ref()
                .is_some_and(|s| s.send.is_some())
        }))
    }

    fn open_remote(&mut self, id: u64) -> Result<Option<SlotIdx>, TransportError> {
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
            return Ok(self.lookup_slot(id).filter(|&idx| {
                self.slots[idx as usize]
                    .as_ref()
                    .is_some_and(|s| s.recv.is_some())
            }));
        }
        let first = remote.opened;
        remote.opened = n + 1;
        let mut last_idx = EMPTY_SLOT;
        for i in first..=n {
            let new = i << 2 | (id & 3);
            if bidi {
                last_idx = self.alloc_slot(
                    new,
                    Some(RecvStream::new(self.limits.bidi_window)),
                    Some(SendStream::new(self.peer_bidi_window)),
                );
                self.opened_bidi.push_back(new);
            } else {
                last_idx =
                    self.alloc_slot(new, Some(RecvStream::new(self.limits.uni_window)), None);
                self.opened_uni.push_back(new);
            }
        }
        Ok(Some(last_idx))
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
        let Some(idx) = self.receiving(id)? else {
            return Ok(());
        };
        let (credit, delta, readable) = {
            let stream = self.slots[idx as usize]
                .as_mut()
                .and_then(|s| s.recv.as_mut())
                .expect("open");
            let before = stream.consumed();
            let credit = stream.on_data(offset, data, fin)?;
            // Data discarded after STOP_SENDING counts as consumed at once.
            let after = stream.consumed();
            let readable = stream.is_readable() && !stream.is_stopped();
            (credit, after - before, readable)
        };
        self.on_credit(credit)?;
        self.on_consumed(delta);
        if readable {
            self.mark_readable(idx);
        }
        self.maybe_close_slot(idx);
        Ok(())
    }

    pub fn on_reset_stream(
        &mut self,
        id: u64,
        error: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        let Some(idx) = self.receiving(id)? else {
            return Ok(());
        };
        let (credit, delta, readable) = {
            let stream = self.slots[idx as usize]
                .as_mut()
                .and_then(|s| s.recv.as_mut())
                .expect("open");
            let before = stream.consumed();
            let credit = stream.on_reset(error, final_size)?;
            let after = stream.consumed();
            let readable = !stream.is_stopped() && stream.is_readable();
            (credit, after - before, readable)
        };
        self.on_credit(credit)?;
        self.on_consumed(delta);
        self.clear_stop_sending(idx);
        if readable {
            self.mark_readable(idx);
        }
        self.maybe_close_slot(idx);
        Ok(())
    }

    pub fn on_stop_sending(&mut self, id: u64, error: u64) -> Result<(), TransportError> {
        let Some(idx) = self.sending(id)? else {
            return Ok(());
        };
        // Section 3.5: answer with RESET_STREAM carrying the same code.
        let needs_reset_frame = if let Some(stream) = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
        {
            stream.reset(error);
            stream.reset_state().is_some_and(|r| !r.acked)
        } else {
            false
        };
        if needs_reset_frame {
            self.mark_reset(idx);
        }
        self.sync_pending_bidi_send(idx);
        if is_client_initiated(id) && is_bidi(id) {
            self.mark_bidi_progress(idx);
        }
        self.mark_writable(idx);
        self.peer_stopped.push((id, error));
        Ok(())
    }

    pub fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), TransportError> {
        let Some(idx) = self.sending(id)? else {
            return Ok(());
        };
        self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
            .expect("open")
            .set_max_data(max);
        self.enqueue_slot(idx);
        self.mark_writable(idx);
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
        let mut cursor_words = self.active_send.inline;
        let overflow_len = self.active_send.overflow.len();
        for (word_idx, word) in cursor_words.iter_mut().enumerate() {
            while *word != 0 {
                let bit = word.trailing_zeros();
                *word &= *word - 1;
                let idx = ((word_idx as u32) << 6) | bit;
                self.requeue_if_data_ready(idx, credit);
            }
        }
        for o_idx in 0..overflow_len {
            let mut word = self.active_send.overflow[o_idx];
            while word != 0 {
                let bit = word.trailing_zeros();
                word &= word - 1;
                let idx = (((o_idx + 4) as u32) << 6) | bit;
                self.requeue_if_data_ready(idx, credit);
            }
        }
    }

    #[inline]
    fn requeue_if_data_ready(&mut self, idx: SlotIdx, credit: u64) {
        let should_queue = self.slots[idx as usize]
            .as_mut()
            .and_then(|s| s.send.as_mut())
            .is_some_and(|stream| {
                if !stream.queued && stream.has_data(credit) {
                    stream.queued = true;
                    true
                } else {
                    false
                }
            });
        if should_queue {
            self.queue.push_back(SlotHandle {
                idx,
                generation: self.generations[idx as usize],
            });
            self.mark_writable(idx);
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
                let Some(idx) = self.lookup_slot(id) else {
                    return;
                };
                let Some((delta, not_finished, send_done)) = self.slots[idx as usize]
                    .as_mut()
                    .and_then(|s| s.send.as_mut())
                    .map(|stream| {
                        let before = stream.buffered();
                        stream.on_acked(offset, len, fin);
                        let after = stream.buffered();
                        (before - after, !stream.is_finished(), stream.is_done())
                    })
                else {
                    return;
                };
                if is_client_initiated(id) && is_bidi(id) {
                    if delta > 0 {
                        if let Some(slot) = self.slots[idx as usize].as_mut() {
                            slot.acked_since_drain += delta;
                        }
                        self.bidi_acked_bytes += delta;
                        self.mark_bidi_progress(idx);
                    } else if send_done {
                        self.mark_bidi_progress(idx);
                    }
                }
                self.sync_pending_bidi_send(idx);
                if not_finished {
                    self.mark_writable(idx);
                }
                self.maybe_close_slot(idx);
            }
            SentFrame::ResetStream { id } => {
                let Some(idx) = self.lookup_slot(id) else {
                    return;
                };
                let acked_reset = if let Some(reset) = self.slots[idx as usize]
                    .as_mut()
                    .and_then(|s| s.send.as_mut())
                    .and_then(SendStream::reset_state)
                {
                    reset.acked = true;
                    true
                } else {
                    false
                };
                if acked_reset {
                    self.sync_pending_bidi_send(idx);
                    if is_client_initiated(id) && is_bidi(id) {
                        self.mark_bidi_progress(idx);
                    }
                    self.maybe_close_slot(idx);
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
                if let Some(idx) = self.lookup_slot(id)
                    && let Some(stream) = self.slots[idx as usize]
                        .as_mut()
                        .and_then(|s| s.send.as_mut())
                {
                    stream.on_lost(offset, len, fin);
                    self.enqueue_slot(idx);
                }
            }
            SentFrame::ResetStream { id } => {
                if let Some(idx) = self.lookup_slot(id)
                    && let Some(reset) = self.slots[idx as usize]
                        .as_mut()
                        .and_then(|s| s.send.as_mut())
                        .and_then(SendStream::reset_state)
                    && !reset.acked
                {
                    reset.sent = false;
                    self.mark_reset(idx);
                }
            }
            SentFrame::StopSending { id, error } => {
                if let Some(idx) = self.lookup_slot(id)
                    && self.slots[idx as usize]
                        .as_ref()
                        .and_then(|s| s.recv.as_ref())
                        .is_some_and(|stream| !stream.is_done())
                {
                    self.mark_stop_sending(idx, error, false);
                }
            }
            SentFrame::MaxStreamData { id } => {
                if let Some(idx) = self.lookup_slot(id)
                    && self.slots[idx as usize]
                        .as_ref()
                        .is_some_and(|s| s.recv.is_some())
                {
                    self.mark_max_stream_data(idx);
                }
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
        if self.max_data_update
            || self.remote_bidi.update
            || self.remote_uni.update
            || !self.max_stream_data.is_empty()
            || !self.stop_sending.is_empty()
            || !self.resets.is_empty()
        {
            return true;
        }
        let credit = self.credit();
        self.queue.iter().any(|&h| {
            self.generations[h.idx as usize] == h.generation
                && self.slots[h.idx as usize]
                    .as_ref()
                    .and_then(|s| s.send.as_ref())
                    .is_some_and(|s| s.has_data(credit) || s.has_blocked())
        })
    }

    /// Whether any outbound control frame, stream data, FIN, or reset is still
    /// unsent or unacknowledged (used to drain `GOAWAY` and in-flight responses
    /// before `CONNECTION_CLOSE` on graceful shutdown).
    pub fn has_pending_send(&self) -> bool {
        if self.wants_to_send() {
            return true;
        }
        self.active_send.iter().any(|idx| {
            self.slots[idx as usize].as_ref().is_some_and(|slot| {
                let Some(stream) = &slot.send else {
                    return false;
                };
                if is_bidi(slot.id) {
                    !stream.is_done()
                } else {
                    stream.buffered() > 0 || stream.is_reset_unacked()
                }
            })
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
        while fits(out.len(), 17)
            && let Some(idx) = self.max_stream_data.pop_first()
        {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !flags::MAX_STREAM_DATA;
                if let Some(stream) = &slot.recv {
                    frame::write_max_stream_data_to(out, slot.id, stream.max_data());
                    sent.push(SentFrame::MaxStreamData { id: slot.id });
                }
            }
        }
        while fits(out.len(), 17)
            && let Some(idx) = self.stop_sending.pop_first()
        {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !flags::STOP_SENDING;
                let error = slot.stop_sending_error;
                frame::write_stop_sending_to(out, slot.id, error);
                sent.push(SentFrame::StopSending { id: slot.id, error });
            }
        }
        while fits(out.len(), 25)
            && let Some(idx) = self.resets.pop_first()
        {
            if let Some(slot) = self.slots[idx as usize].as_mut() {
                slot.flags &= !flags::RESET;
                if let Some(reset) = slot.send.as_mut().and_then(SendStream::reset_state)
                    && !reset.acked
                {
                    frame::write_reset_stream_to(out, slot.id, reset.error, reset.final_size);
                    reset.sent = true;
                    sent.push(SentFrame::ResetStream { id: slot.id });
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
            let Some(handle) = self.queue.pop_front() else {
                break;
            };
            if self.generations[handle.idx as usize] != handle.generation {
                continue;
            }
            let credit = self.credit();
            let Some(slot) = self.slots[handle.idx as usize].as_mut() else {
                continue;
            };
            let id = slot.id;
            let Some(stream) = slot.send.as_mut() else {
                continue;
            };
            if out.len() + 17 <= limit
                && let Some(max) = stream.take_blocked()
            {
                frame::write_stream_data_blocked_to(out, id, max);
            }
            let avail = limit.saturating_sub(out.len());
            let Some(offset) = stream.next_offset() else {
                stream.queued = false;
                continue;
            };
            let Some(room) = max_stream_payload(avail, id, offset) else {
                if stream.has_data(credit) || stream.has_blocked() {
                    stream.queued = true;
                    self.queue.push_front(handle);
                    break;
                }
                stream.queued = false;
                continue;
            };
            let chunk = stream.next_chunk(room, credit);
            let Some(chunk) = chunk.filter(|c| c.len > 0 || c.fin) else {
                stream.queued = false;
                if stream.has_data(credit) || stream.has_blocked() {
                    // Blocked by packet space only: try again next packet.
                    stream.queued = true;
                    self.queue.push_front(handle);
                    break;
                }
                continue;
            };
            let exact = frame::stream_overhead(id, chunk.offset, chunk.len) + chunk.len;
            if out.len() + exact > limit {
                stream.queued = true;
                self.queue.push_front(handle);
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
            if stream.has_data(self.send_max_data.saturating_sub(self.send_used))
                || stream.has_blocked()
            {
                self.queue.push_back(handle);
            } else {
                stream.queued = false;
            }
        }
        if self.credit() == 0
            && self.active_send.iter().any(|idx| {
                self.slots[idx as usize]
                    .as_ref()
                    .and_then(|s| s.send.as_ref())
                    .is_some_and(|s| s.has_data(1))
            })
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

    #[test]
    fn arena_handles_direct_map_collisions_overflow_slots_and_generation_reuse() {
        let mut s = Streams::new(Limits {
            max_bidi: 600,
            max_uni: 64,
            bidi_window: 1 << 16,
            uni_window: 1 << 16,
            connection_window: 1 << 24,
        });
        s.set_peer_params(&TransportParams {
            initial_max_streams_uni: 64,
            initial_max_stream_data_bidi_local: 1 << 16,
            initial_max_stream_data_uni: 1 << 16,
            initial_max_data: 1 << 24,
            ..TransportParams::default()
        });

        // Open 520 concurrent bidi streams -> exercises > 256 inline bitset
        // overflow AND 3-way direct-map collisions (ordinal 0, 256, 512).
        s.on_stream(519 * 4, 0, b"last", true).unwrap();
        assert!(
            !s.overflow_map.is_empty(),
            "3-way direct-map collision must spill older ordinals to overflow_map"
        );
        // Send data on all 3 colliding streams (0, 256*4=1024, 512*4=2048).
        for &(id, msg) in &[(0u64, &b"zero"[..]), (1024, b"two56"), (2048, b"five12")] {
            s.on_stream(id, 0, msg, true).unwrap();
            assert_eq!(
                s.peek_chunk(id),
                Some(PeekChunk::Data {
                    data: msg,
                    fin: true
                })
            );
            assert!(s.consume(id, msg.len()));
            assert!(s.write_fin(id, msg));
        }

        // Transmit and ACK all 3 colliding streams out of order: 1024, then 2048, then 0.
        let mut out = Vec::new();
        let mut sent = Vec::new();
        while s.wants_to_send() {
            out.clear();
            s.write_frames(&mut out, 1200, &mut sent);
        }
        for target in [1024u64, 2048, 0] {
            for f in sent
                .iter()
                .filter(|f| matches!(f, SentFrame::Stream { id, .. } if *id == target))
            {
                s.on_frame_acked(f);
            }
        }
        let mut closed = Vec::new();
        s.drain_closed(&mut closed);
        assert_eq!(closed, [1024, 2048, 0]);
        assert!(s.peek_chunk(0).is_none());
        assert!(s.peek_chunk(1024).is_none());
        assert!(s.peek_chunk(2048).is_none());

        // Drain all remaining streams (including > 256 overflow bitset slots)
        // and confirm arena reuses freed slots cleanly with generation guards.
        let mut readable = Vec::new();
        s.drain_readable(&mut readable);
        assert!(readable.contains(&(519 * 4)));
        assert_eq!(
            s.peek_chunk(519 * 4),
            Some(PeekChunk::Data {
                data: b"last",
                fin: true
            })
        );
        assert!(s.consume(519 * 4, 4));
    }

    #[test]
    fn dirty_slot_bidi_progress_and_pending_count_track_partial_complete_and_reset() {
        let mut s = Streams::new(Limits::default());
        s.set_peer_params(&TransportParams {
            initial_max_streams_uni: 4,
            initial_max_stream_data_bidi_local: 1 << 20,
            initial_max_stream_data_uni: 1 << 20,
            initial_max_data: 1 << 24,
            ..TransportParams::default()
        });
        assert!(!s.has_pending_bidi_send());
        assert_eq!(s.pending_bidi_send_count(), 0);

        // Stream 0: partial ACK followed by final ACK + close.
        s.on_stream(0, 0, b"GET", true).unwrap();
        assert!(s.consume(0, 3));
        assert!(s.write_fin(0, &[b'a'; 200]));
        assert!(s.has_pending_bidi_send());
        assert_eq!(s.pending_bidi_send_count(), 1);

        // Stream 4: abandoned via reset (must clear pending count without crediting acked bytes).
        s.on_stream(4, 0, b"GET", true).unwrap();
        assert!(s.consume(4, 3));
        assert!(s.write_fin(4, &[b'b'; 100]));
        assert_eq!(s.pending_bidi_send_count(), 2);

        let mut out = Vec::new();
        let mut sent = Vec::new();
        s.write_frames(&mut out, 120, &mut sent);
        // Acknowledge first chunk of stream 0 (partial progress, stream still open).
        let first_s0 = sent
            .iter()
            .find(|f| matches!(f, SentFrame::Stream { id: 0, .. }))
            .copied()
            .expect("chunk for stream 0");
        let SentFrame::Stream { len: first_len, .. } = first_s0 else {
            unreachable!()
        };
        s.on_frame_acked(&first_s0);

        let mut events = Vec::new();
        let acked = s.drain_bidi_progress(&mut events);
        assert_eq!(acked, first_len as usize);
        assert_eq!(
            events,
            [BidiProgressEvent {
                id: 0,
                acked_bytes: first_len as usize,
                remaining_buffered: 200 - first_len as usize,
                send_done: false,
            }]
        );
        assert_eq!(s.take_bidi_acked_bytes(), 0);

        // Reset stream 4: drops pending_bidi_send_count to 1, credits 0 acked bytes.
        s.reset(4, 0x10c);
        assert_eq!(s.pending_bidi_send_count(), 1);
        events.clear();
        assert_eq!(s.drain_bidi_progress(&mut events), 0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, 4);
        assert_eq!(events[0].acked_bytes, 0);
        assert_eq!(events[0].remaining_buffered, 0);

        // Finish sending & ACKing stream 0 -> closes and reports final acked delta.
        while s.wants_to_send() {
            out.clear();
            let mut batch = Vec::new();
            s.write_frames(&mut out, 1200, &mut batch);
            for f in &batch {
                s.on_frame_acked(f);
            }
        }
        assert!(!s.has_pending_bidi_send());
        assert_eq!(s.pending_bidi_send_count(), 0);
        events.clear();
        let rem_acked = s.drain_bidi_progress(&mut events);
        assert_eq!(rem_acked, 200 - first_len as usize);
        assert!(
            events
                .iter()
                .any(|e| { e.id == 0 && e.acked_bytes == 200 - first_len as usize && e.send_done })
        );

        // Draining closed afterwards must not double-count acked bytes.
        let mut closed_ev = Vec::new();
        s.drain_closed_events(&mut closed_ev);
        assert!(closed_ev.iter().any(|c| c.id == 0 && c.acked_bytes == 0));
    }

    #[test]
    fn stop_clears_readable_flag_and_blocks_peek_chunk_when_send_half_stays_open() {
        let mut s = streams();
        // Open bidi stream 0 with 0-byte FIN while send half stays open.
        s.on_stream(0, 0, b"", true).unwrap();
        assert!(s.is_readable(0));
        assert_eq!(
            s.peek_chunk(0),
            Some(PeekChunk::Data {
                data: b"",
                fin: true
            })
        );
        // Stop reading before draining readable set: flags::READABLE must clear.
        s.stop(0, 0x10c);
        assert!(!s.is_readable(0));
        assert_eq!(s.peek_chunk(0), Some(PeekChunk::Blocked));
        let mut readable = Vec::new();
        s.drain_readable(&mut readable);
        assert!(
            readable.is_empty(),
            "stop must clear flags::READABLE, got {readable:?}"
        );
    }

    #[test]
    fn stream_data_blocked_is_not_dropped_when_packet_lacks_17_bytes() {
        let mut s = Streams::new(Limits::default());
        s.set_peer_params(&TransportParams {
            initial_max_streams_uni: 4,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_uni: 1000,
            initial_max_data: 1000,
            ..TransportParams::default()
        });
        s.on_stream(0, 0, b"GET", true).unwrap();
        assert!(s.write(0, b"blocked payload"));
        assert!(s.wants_to_send());

        // Packet with only 16 bytes free cannot fit STREAM_DATA_BLOCKED (17 B):
        // must NOT consume blocked_at or drop the stream from the queue.
        let mut out = vec![0u8; 10];
        let mut sent = Vec::new();
        s.write_frames(&mut out, 26, &mut sent);
        assert_eq!(out.len(), 10);
        assert!(s.wants_to_send());

        // Next packet with plenty of space must emit STREAM_DATA_BLOCKED(0, 0) once.
        out.clear();
        s.write_frames(&mut out, 128, &mut sent);
        assert_eq!(
            frames(&out),
            [Frame::StreamDataBlocked { id: 0, max: 0 }],
            "STREAM_DATA_BLOCKED must survive tight packet space"
        );
        assert!(!s.wants_to_send());
    }

    #[test]
    fn acked_reset_is_not_requeued_by_repeat_reset_or_stop_sending() {
        let mut s = streams();
        // Open bidi stream 0 with receive half kept open (no FIN).
        s.on_stream(0, 0, b"POST", false).unwrap();
        s.reset(0, 0x10c);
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
        for f in &sent {
            s.on_frame_acked(f);
        }
        // Receive half is still open so slot lives on, but send reset is ACKed.
        assert!(s.take_closed().is_empty());

        // Repeated reset() or peer STOP_SENDING must NOT re-queue RESET_STREAM.
        s.reset(0, 0x10c);
        s.on_stop_sending(0, 0x10c).unwrap();
        assert!(!s.wants_to_send());
        out.clear();
        sent.clear();
        s.write_frames(&mut out, 1200, &mut sent);
        assert!(frames(&out).is_empty());
    }
}
