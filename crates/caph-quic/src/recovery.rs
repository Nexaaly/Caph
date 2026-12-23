//! Loss detection and RTT estimation (RFC 9002 sections 5 and 6, Appendix
//! A), feeding the congestion controller in `cc.rs`.
//!
//! Every packet we send is recorded here with the frames it carried
//! ([`SentFrame`]), so when it is acknowledged or declared lost the
//! connection knows what to forget or send again. Packet numbers only grow
//! (section 4.2), so a sparse deque of 64-packet bitmask pages keeps them
//! ordered in L1-friendly contiguous storage for O(1) inserts, bitmask ACK
//! retirement, and monotonic loss-frontier scans without per-ACK allocations.

use std::{
    collections::VecDeque,
    ops::{Deref, RangeInclusive},
    time::{Duration, Instant},
};

use crate::{
    cc::{NewReno, PERSISTENT_CONGESTION_THRESHOLD, Pacer},
    error::TransportError,
    frame::Ack,
};

/// Section 6.1.1.
const PACKET_THRESHOLD: u64 = 3;
/// Section 6.1.2: the timer granularity.
pub const GRANULARITY: Duration = Duration::from_millis(1);
/// Section 6.2.2.
pub const INITIAL_RTT: Duration = Duration::from_millis(333);

/// A packet number space (RFC 9000 section 12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    Initial,
    Handshake,
    Data,
}

impl Space {
    pub const ALL: [Space; 3] = [Space::Initial, Space::Handshake, Space::Data];

    pub fn index(self) -> usize {
        self as usize
    }
}

/// What a sent packet carried that matters once it is acked or lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentFrame {
    /// An ACK frame; once acknowledged we can stop reporting up to here
    /// (RFC 9000 section 13.2.4).
    Ack {
        largest: u64,
    },
    Crypto {
        offset: u64,
        len: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        len: u64,
        fin: bool,
    },
    ResetStream {
        id: u64,
    },
    StopSending {
        id: u64,
        error: u64,
    },
    MaxData,
    MaxStreamData {
        id: u64,
    },
    MaxStreams {
        bidi: bool,
    },
    NewConnectionId {
        sequence: u64,
    },
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge,
    HandshakeDone,
    Ping,
}

/// Number of [`SentFrame`] entries stored inline inside [`SentFrames`]
/// before spilling to a heap `Vec`.
pub const INLINE_SENT_FRAMES: usize = 4;

#[derive(Clone, Debug)]
enum SentFramesInner {
    Inline {
        frames: [SentFrame; INLINE_SENT_FRAMES],
        len: u8,
    },
    Spilled(Vec<SentFrame>),
}

/// Compact per-packet list of [`SentFrame`]s: stores up to
/// [`INLINE_SENT_FRAMES`] frames inline without heap allocation and spills to
/// a `Vec` only for rare control-heavy packets.
#[derive(Clone, Debug)]
pub struct SentFrames(SentFramesInner);

impl SentFrames {
    #[inline]
    pub const fn new() -> SentFrames {
        SentFrames(SentFramesInner::Inline {
            frames: [SentFrame::Ping; INLINE_SENT_FRAMES],
            len: 0,
        })
    }

    #[inline]
    pub const fn from_frame(frame: SentFrame) -> SentFrames {
        SentFrames(SentFramesInner::Inline {
            frames: [frame, SentFrame::Ping, SentFrame::Ping, SentFrame::Ping],
            len: 1,
        })
    }

    #[inline]
    pub fn push(&mut self, frame: SentFrame) {
        match &mut self.0 {
            SentFramesInner::Inline { frames, len } => {
                let idx = usize::from(*len);
                if idx < INLINE_SENT_FRAMES {
                    frames[idx] = frame;
                    *len += 1;
                } else {
                    let mut vec = Vec::with_capacity(INLINE_SENT_FRAMES * 2);
                    vec.extend_from_slice(frames);
                    vec.push(frame);
                    self.0 = SentFramesInner::Spilled(vec);
                }
            }
            SentFramesInner::Spilled(vec) => vec.push(frame),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[SentFrame] {
        match &self.0 {
            SentFramesInner::Inline { frames, len } => &frames[..usize::from(*len)],
            SentFramesInner::Spilled(vec) => vec.as_slice(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, SentFrame> {
        self.as_slice().iter()
    }

    #[inline]
    pub fn is_inline(&self) -> bool {
        matches!(self.0, SentFramesInner::Inline { .. })
    }
}

impl Default for SentFrames {
    #[inline]
    fn default() -> SentFrames {
        SentFrames::new()
    }
}

impl Deref for SentFrames {
    type Target = [SentFrame];

    #[inline]
    fn deref(&self) -> &[SentFrame] {
        self.as_slice()
    }
}

impl PartialEq for SentFrames {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SentFrames {}

impl<'a> IntoIterator for &'a SentFrames {
    type Item = &'a SentFrame;
    type IntoIter = std::slice::Iter<'a, SentFrame>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl From<Vec<SentFrame>> for SentFrames {
    fn from(vec: Vec<SentFrame>) -> SentFrames {
        if vec.len() <= INLINE_SENT_FRAMES {
            let mut frames = SentFrames::new();
            for frame in vec {
                frames.push(frame);
            }
            frames
        } else {
            SentFrames(SentFramesInner::Spilled(vec))
        }
    }
}

impl FromIterator<SentFrame> for SentFrames {
    fn from_iter<T: IntoIterator<Item = SentFrame>>(iter: T) -> SentFrames {
        let mut frames = SentFrames::new();
        for frame in iter {
            frames.push(frame);
        }
        frames
    }
}

#[derive(Debug)]
pub struct SentPacket {
    pub pn: u64,
    pub time_sent: Instant,
    /// Bytes on the wire, QUIC header and AEAD tag included.
    pub size: u64,
    pub ack_eliciting: bool,
    /// Counts toward bytes in flight: ack-eliciting or padded (including
    /// RFC 9000 section 14.4 PMTU probes).
    pub in_flight: bool,
    /// True for standalone RFC 8899 DPLPMTUD probes: reserves `bytes_in_flight`
    /// and pacer tokens on send and releases them once on ACK, loss, or
    /// independent probe timeout, without arming PTO or triggering congestion
    /// window reduction on loss (RFC 9000 section 14.4).
    pub pmtu_probe: bool,
    pub frames: SentFrames,
}

/// Section 5: the RTT estimator.
#[derive(Debug)]
pub struct Rtt {
    pub latest: Duration,
    pub smoothed: Duration,
    pub var: Duration,
    pub min: Duration,
    first_sample: Option<Instant>,
}

impl Default for Rtt {
    fn default() -> Rtt {
        Rtt {
            latest: Duration::ZERO,
            smoothed: INITIAL_RTT,
            var: INITIAL_RTT / 2,
            min: Duration::ZERO,
            first_sample: None,
        }
    }
}

impl Rtt {
    /// Section 5.3 (A.7 UpdateRtt); `ack_delay` is already capped by the
    /// caller where the rules say so.
    fn update(&mut self, latest: Duration, ack_delay: Duration, now: Instant) {
        self.latest = latest;
        if self.first_sample.is_none() {
            self.min = latest;
            self.smoothed = latest;
            self.var = latest / 2;
            self.first_sample = Some(now);
            return;
        }
        self.min = self.min.min(latest);
        let adjusted = if latest >= self.min + ack_delay {
            latest - ack_delay
        } else {
            latest
        };
        let deviation = self.smoothed.abs_diff(adjusted);
        self.var = (self.var * 3 + deviation) / 4;
        self.smoothed = (self.smoothed * 7 + adjusted) / 8;
    }

    /// Section 6.2.1 without max_ack_delay.
    pub fn pto_base(&self) -> Duration {
        self.smoothed + (4 * self.var).max(GRANULARITY)
    }
}

const PAGE_BITS: u32 = 6;
const PAGE_SIZE: usize = 1 << PAGE_BITS; // 64 packets per bitmask page
const PAGE_MASK: u64 = (PAGE_SIZE as u64) - 1;
/// Inline stack capacity for newly acknowledged packet CC samples before
/// spilling to `Recovery::cc_acked_scratch`.
const INLINE_CC_ACKED: usize = 64;

struct PacketPage {
    /// Aligned base packet number (`base & 63 == 0`).
    base: u64,
    /// Bit `i` is set iff `slots[i]` holds an unacknowledged `SentPacket`.
    occupied: u64,
    /// Bit `i` is set iff `slots[i]` is occupied AND `ack_eliciting && !pmtu_probe`.
    ack_eliciting: u64,
    slots: [Option<SentPacket>; PAGE_SIZE],
}

impl PacketPage {
    fn new(base: u64) -> Box<PacketPage> {
        Box::new(PacketPage {
            base,
            occupied: 0,
            ack_eliciting: 0,
            slots: [const { None }; PAGE_SIZE],
        })
    }
}

/// Sparse deque of 64-packet bitmask pages storing unacknowledged [`SentPacket`]s
/// in ascending packet-number order.
///
/// Invariants:
/// - `pages` is strictly sorted by aligned `base` (`base & 63 == 0`).
/// - Every page in `pages` has `occupied != 0`.
/// - `spare` (if `Some`) has `occupied == 0` and every slot already `None`, so
///   recycling it for the next 64-packet page costs zero heap allocation and
///   zero slot zeroing.
#[derive(Default)]
struct PacketLedger {
    pages: VecDeque<Box<PacketPage>>,
    spare: Option<Box<PacketPage>>,
}

impl PacketLedger {
    #[inline]
    fn alloc_page(&mut self, base: u64) -> Box<PacketPage> {
        if let Some(mut page) = self.spare.take() {
            debug_assert_eq!(page.occupied, 0);
            page.base = base;
            page.occupied = 0;
            page.ack_eliciting = 0;
            page
        } else {
            PacketPage::new(base)
        }
    }

    #[inline]
    fn recycle_page(&mut self, page: Box<PacketPage>) {
        debug_assert_eq!(page.occupied, 0);
        if self.spare.is_none() {
            self.spare = Some(page);
        }
    }

    #[inline]
    fn remove_page_at(&mut self, idx: usize) {
        let page = if idx == 0 {
            self.pages.pop_front().expect("valid front page")
        } else if idx + 1 == self.pages.len() {
            self.pages.pop_back().expect("valid back page")
        } else {
            self.pages.remove(idx).expect("valid middle page")
        };
        self.recycle_page(page);
    }

    #[inline]
    fn find_page(&self, base: u64) -> Result<usize, usize> {
        if let Some(back) = self.pages.back() {
            if back.base == base {
                return Ok(self.pages.len() - 1);
            }
            if base > back.base {
                return Err(self.pages.len());
            }
        }
        self.pages.binary_search_by_key(&base, |p| p.base)
    }

    fn insert(&mut self, packet: SentPacket) {
        let pn = packet.pn;
        let base = pn & !PAGE_MASK;
        let bit_idx = (pn & PAGE_MASK) as usize;
        let bit = 1u64 << bit_idx;
        let eliciting = packet.ack_eliciting && !packet.pmtu_probe;

        // O(1) monotonic hot path: same trailing page or next page at back.
        if let Some(back) = self.pages.back_mut() {
            if back.base == base {
                back.occupied |= bit;
                if eliciting {
                    back.ack_eliciting |= bit;
                } else {
                    back.ack_eliciting &= !bit;
                }
                back.slots[bit_idx] = Some(packet);
                return;
            }
            if base > back.base {
                let mut page = self.alloc_page(base);
                page.occupied = bit;
                if eliciting {
                    page.ack_eliciting = bit;
                }
                page.slots[bit_idx] = Some(packet);
                self.pages.push_back(page);
                return;
            }
        }

        // Empty ledger or out-of-order insertion (synthetic tests).
        match self.pages.binary_search_by_key(&base, |p| p.base) {
            Ok(idx) => {
                let page = &mut self.pages[idx];
                page.occupied |= bit;
                if eliciting {
                    page.ack_eliciting |= bit;
                } else {
                    page.ack_eliciting &= !bit;
                }
                page.slots[bit_idx] = Some(packet);
            }
            Err(idx) => {
                let mut page = self.alloc_page(base);
                page.occupied = bit;
                if eliciting {
                    page.ack_eliciting = bit;
                }
                page.slots[bit_idx] = Some(packet);
                self.pages.insert(idx, page);
            }
        }
    }

    fn remove(&mut self, pn: u64) -> Option<SentPacket> {
        let base = pn & !PAGE_MASK;
        let idx = self.find_page(base).ok()?;
        let bit_idx = (pn & PAGE_MASK) as usize;
        let bit = 1u64 << bit_idx;
        let page = &mut self.pages[idx];
        if page.occupied & bit == 0 {
            return None;
        }
        page.occupied &= !bit;
        page.ack_eliciting &= !bit;
        let pkt = page.slots[bit_idx].take();
        if page.occupied == 0 {
            self.remove_page_at(idx);
        }
        pkt
    }

    #[inline]
    fn min_pn(&self) -> Option<u64> {
        let front = self.pages.front()?;
        debug_assert_ne!(front.occupied, 0);
        Some(front.base + u64::from(front.occupied.trailing_zeros()))
    }

    /// Retires every occupied packet inside `range` in strictly ascending `pn`
    /// order, invoking `on_retired` with zero heap allocation.
    fn retire_range_ascending(
        &mut self,
        range: RangeInclusive<u64>,
        mut on_retired: impl FnMut(SentPacket),
    ) {
        let (start, end) = (*range.start(), *range.end());
        if start > end {
            return;
        }
        let Some(front_base) = self.pages.front().map(|p| p.base) else {
            return;
        };
        if end < front_base {
            return;
        }
        let back_end = self.pages.back().expect("non-empty").base + PAGE_MASK;
        if start > back_end {
            return;
        }
        let start_base = start & !PAGE_MASK;
        let mut p_idx = if start_base <= front_base {
            0
        } else {
            match self.pages.binary_search_by_key(&start_base, |p| p.base) {
                Ok(i) | Err(i) => i,
            }
        };
        while p_idx < self.pages.len() {
            let base = self.pages[p_idx].base;
            if base > end {
                break;
            }
            let lo = start.saturating_sub(base);
            let hi = (end - base).min(PAGE_MASK);
            let width = (hi - lo + 1) as u32;
            let mask = if width == 64 {
                u64::MAX
            } else {
                ((1u64 << width) - 1) << lo
            };
            let page = &mut self.pages[p_idx];
            let mut hits = page.occupied & mask;
            if hits != 0 {
                page.occupied &= !hits;
                page.ack_eliciting &= !hits;
                while hits != 0 {
                    let b = hits.trailing_zeros() as usize;
                    hits &= hits - 1;
                    let pkt = page.slots[b].take().expect("occupied bit set");
                    on_retired(pkt);
                }
            }
            if self.pages[p_idx].occupied == 0 {
                self.remove_page_at(p_idx);
            } else {
                p_idx += 1;
            }
        }
    }

    /// Monotonic loss-frontier scan over `..=largest_acked`, retiring every
    /// packet lost by packet threshold (`pn + PACKET_THRESHOLD <= largest_acked`)
    /// or time threshold (`time_sent <= lost_before`) in strictly ascending
    /// `pn` order, updating `loss_time` for surviving packets in `..=largest_acked`.
    fn drain_lost_upto(
        &mut self,
        largest_acked: u64,
        lost_before: Option<Instant>,
        loss_delay: Duration,
        loss_time: &mut Option<Instant>,
        mut on_lost: impl FnMut(SentPacket),
    ) {
        if self.min_pn().is_none_or(|min| min > largest_acked) {
            return;
        }
        let pkt_thresh = largest_acked.checked_sub(PACKET_THRESHOLD);
        let mut p_idx = 0usize;
        while p_idx < self.pages.len() {
            let base = self.pages[p_idx].base;
            if base > largest_acked {
                break;
            }
            if pkt_thresh.is_some_and(|t| base + PAGE_MASK <= t) {
                // Entire page lies at or below the packet-threshold frontier.
                let page = &mut self.pages[p_idx];
                let mut hits = page.occupied;
                page.occupied = 0;
                page.ack_eliciting = 0;
                while hits != 0 {
                    let b = hits.trailing_zeros() as usize;
                    hits &= hits - 1;
                    let pkt = page.slots[b].take().expect("occupied bit set");
                    on_lost(pkt);
                }
                self.remove_page_at(p_idx);
                continue;
            }
            let max_bit = (largest_acked - base).min(PAGE_MASK) as u32;
            let upto_mask = if max_bit == 63 {
                u64::MAX
            } else {
                (1u64 << (max_bit + 1)) - 1
            };
            let page = &mut self.pages[p_idx];
            let mut cand = page.occupied & upto_mask;
            let mut removed = 0u64;
            while cand != 0 {
                let b = cand.trailing_zeros() as usize;
                cand &= cand - 1;
                let pn = base + b as u64;
                let pkt = page.slots[b].as_ref().expect("occupied bit set");
                let by_pkt = pkt_thresh.is_some_and(|t| pn <= t);
                let by_time = lost_before.is_some_and(|t| pkt.time_sent <= t);
                if by_pkt || by_time {
                    removed |= 1u64 << b;
                    let pkt = page.slots[b].take().expect("occupied bit set");
                    on_lost(pkt);
                } else {
                    let when = pkt.time_sent + loss_delay;
                    *loss_time = Some(loss_time.map_or(when, |t| t.min(when)));
                }
            }
            page.occupied &= !removed;
            page.ack_eliciting &= !removed;
            if self.pages[p_idx].occupied == 0 {
                self.remove_page_at(p_idx);
            } else {
                p_idx += 1;
            }
        }
    }

    fn iter(&self) -> PacketLedgerIter<'_> {
        PacketLedgerIter {
            pages: &self.pages,
            page_idx: 0,
            mask: self.pages.front().map_or(0, |p| p.occupied),
            ack_eliciting_only: false,
        }
    }

    fn iter_ack_eliciting(&self) -> PacketLedgerIter<'_> {
        PacketLedgerIter {
            pages: &self.pages,
            page_idx: 0,
            mask: self.pages.front().map_or(0, |p| p.ack_eliciting),
            ack_eliciting_only: true,
        }
    }
}

struct PacketLedgerIter<'a> {
    pages: &'a VecDeque<Box<PacketPage>>,
    page_idx: usize,
    mask: u64,
    ack_eliciting_only: bool,
}

impl<'a> Iterator for PacketLedgerIter<'a> {
    type Item = &'a SentPacket;

    #[inline]
    fn next(&mut self) -> Option<&'a SentPacket> {
        loop {
            if self.mask != 0 {
                let b = self.mask.trailing_zeros() as usize;
                self.mask &= self.mask - 1;
                return self.pages[self.page_idx].slots[b].as_ref();
            }
            self.page_idx += 1;
            let page = self.pages.get(self.page_idx)?;
            self.mask = if self.ack_eliciting_only {
                page.ack_eliciting
            } else {
                page.occupied
            };
        }
    }
}

/// Bounded ring capacity for recent non in flight ACK only packets
/// `(sent_pn, ack_largest, time_sent)` used for RFC 9000 section 13.2.4 ACK
/// truncation and RFC 9002 section 5.1 RTT sampling on mixed ACKs.
pub(crate) const ACK_ONLY_RING_CAP: usize = 128;

#[derive(Default)]
struct SpaceState {
    sent: PacketLedger,
    /// Bounded ring of recent non in flight ACK only
    /// `(sent_pn, ack_largest, time_sent)`.
    ack_only: VecDeque<(u64, u64, Instant)>,
    largest_sent: Option<u64>,
    largest_acked: Option<u64>,
    last_ack_eliciting: Option<Instant>,
    loss_time: Option<Instant>,
    ack_eliciting_in_flight: usize,
}

impl SpaceState {
    #[inline]
    fn record_ack_only(&mut self, pn: u64, ack_largest: u64, time_sent: Instant) {
        if self.ack_only.len() == ACK_ONLY_RING_CAP {
            self.ack_only.pop_front();
        }
        self.ack_only.push_back((pn, ack_largest, time_sent));
    }

    #[inline]
    fn forget(&mut self, packet: &SentPacket) {
        if packet.ack_eliciting && packet.in_flight && !packet.pmtu_probe {
            self.ack_eliciting_in_flight -= 1;
        }
    }
}

/// Event delivered in RFC 9002 order by [`Recovery::on_ack_with`]: all newly
/// acknowledged packets in ascending packet-number order, followed by all
/// newly detected lost packets in ascending packet-number order.
#[derive(Debug)]
pub enum PacketEvent {
    Acked(SentPacket),
    Lost(SentPacket),
}

/// Summary counts returned by zero-allocation [`Recovery::on_ack_with`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AckSummary {
    pub acked: usize,
    pub lost: usize,
    /// Largest peer packet number carried in any newly acknowledged ACK frame
    /// (in flight or ACK only), for RFC 9000 section 13.2.4 range truncation.
    pub acked_ack_largest: Option<u64>,
}

/// What an ACK frame did.
#[derive(Debug, Default)]
pub struct AckOutcome {
    pub acked: Vec<SentPacket>,
    pub lost: Vec<SentPacket>,
}

/// What the loss detection timer asks for when it fires (A.9).
#[derive(Debug)]
pub enum Timeout {
    Lost(Space, Vec<SentPacket>),
    /// Send one or two ack-eliciting probe packets in this space.
    Probe(Space),
}

/// Zero-allocation result of [`Recovery::on_timeout_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutEvent {
    Lost(Space, usize),
    /// Send one or two ack-eliciting probe packets in this space.
    Probe(Space),
}

pub struct Recovery {
    pub rtt: Rtt,
    spaces: [SpaceState; 3],
    pto_count: u32,
    /// The peer's max_ack_delay transport parameter.
    pub max_ack_delay: Duration,
    pub cc: NewReno,
    pub pacer: Pacer,
    /// Overflow scratch for >64 newly acknowledged in-flight packets in a
    /// single ACK frame so RFC 9002 Appendix B.5 runs after B.8 with zero
    /// steady-state heap allocation.
    cc_acked_scratch: Vec<(u64, Instant)>,
}

impl Recovery {
    pub fn new(max_datagram_size: u64) -> Recovery {
        Recovery {
            rtt: Rtt::default(),
            spaces: Default::default(),
            pto_count: 0,
            max_ack_delay: Duration::from_millis(25),
            cc: NewReno::new(max_datagram_size),
            pacer: Pacer::new(max_datagram_size),
            cc_acked_scratch: Vec::new(),
        }
    }

    pub fn largest_acked(&self, space: Space) -> Option<u64> {
        self.spaces[space.index()].largest_acked
    }

    pub fn ack_eliciting_in_flight(&self, space: Space) -> bool {
        self.spaces[space.index()].ack_eliciting_in_flight > 0
    }

    /// Whether `space` has any unacknowledged non-probe in-flight packet larger
    /// than `min_size` bytes (used by RFC 8899 section 4.3 PMTU blackhole detection).
    pub fn has_large_in_flight(&self, space: Space, min_size: u64) -> bool {
        self.spaces[space.index()]
            .sent
            .iter()
            .any(|p| p.in_flight && !p.pmtu_probe && p.size > min_size)
    }

    /// Removes a timed-out standalone PMTU probe from recovery tracking,
    /// releasing its `bytes_in_flight` exactly once without triggering a
    /// congestion control reaction (RFC 9000 section 14.4).
    pub fn forget_packet(&mut self, space: Space, pn: u64) {
        let state = &mut self.spaces[space.index()];
        if let Some(pkt) = state.sent.remove(pn) {
            state.forget(&pkt);
            if pkt.in_flight {
                self.cc.on_lost(pkt.size);
            }
        }
    }

    /// Records a sent packet number without adding it to recovery tracking
    /// (used for off path `PATH_RESPONSE` packets, RFC 9000 section 8.2.2, so a
    /// peer ACK referencing that packet number is not rejected as unsent).
    pub fn record_sent_pn(&mut self, space: Space, pn: u64) {
        let state = &mut self.spaces[space.index()];
        state.largest_sent = Some(state.largest_sent.map_or(pn, |l| l.max(pn)));
    }

    #[cfg(test)]
    pub(crate) fn ledger_pages(&self, space: Space) -> usize {
        self.spaces[space.index()].sent.pages.len()
    }

    #[cfg(test)]
    pub(crate) fn ledger_packets(&self, space: Space) -> usize {
        self.spaces[space.index()].sent.iter().count()
    }

    #[cfg(test)]
    pub(crate) fn ack_only_len(&self, space: Space) -> usize {
        self.spaces[space.index()].ack_only.len()
    }

    /// A.5.
    pub fn on_packet_sent(&mut self, space: Space, packet: SentPacket) {
        let state = &mut self.spaces[space.index()];
        state.largest_sent = Some(state.largest_sent.map_or(packet.pn, |l| l.max(packet.pn)));
        if !packet.in_flight && !packet.ack_eliciting {
            // Non in flight ACK only packets never consume congestion window or
            // pacer credit, never arm PTO, and never need retransmission on
            // loss. Track a bounded ring of `(pn, ack_largest, time_sent)` for
            // RFC 9000 section 13.2.4 truncation and RFC 9002 section 5.1 RTT
            // sampling on mixed ACKs while keeping `PacketLedger` bounded when
            // peers never ACK back.
            if let Some(largest) = packet.frames.iter().find_map(|f| match *f {
                SentFrame::Ack { largest } => Some(largest),
                _ => None,
            }) {
                state.record_ack_only(packet.pn, largest, packet.time_sent);
            }
            return;
        }
        if packet.in_flight {
            if packet.ack_eliciting && !packet.pmtu_probe {
                state.last_ack_eliciting = Some(packet.time_sent);
                state.ack_eliciting_in_flight += 1;
            }
            self.cc.on_sent(packet.size);
            self.pacer.on_sent(packet.size);
        }
        state.sent.insert(packet);
    }

    /// Zero-allocation RFC 9002 Appendix A.7 ACK processing: invokes
    /// `on_event` with [`PacketEvent::Acked`] for every newly acknowledged
    /// packet in ascending packet-number order, then runs monotonic loss
    /// detection (invoking `on_event` with [`PacketEvent::Lost`] in ascending
    /// packet-number order) and applies congestion control B.8 before B.5.
    pub fn on_ack_with(
        &mut self,
        space: Space,
        ack: &Ack<'_>,
        ack_delay_exponent: u64,
        handshake_confirmed: bool,
        now: Instant,
        mut on_event: impl FnMut(PacketEvent),
    ) -> Result<AckSummary, TransportError> {
        let state = &mut self.spaces[space.index()];
        // RFC 9000 section 13.1: acknowledging a packet never sent.
        if state.largest_sent.is_none_or(|sent| ack.largest > sent) {
            return Err(TransportError::protocol("ACK for a packet never sent"));
        }
        state.largest_acked = Some(
            state
                .largest_acked
                .map_or(ack.largest, |l| l.max(ack.largest)),
        );

        // Collect ACK ranges on stack (highest-first -> walk reversed for
        // strictly ascending packet-number retirement with zero heap alloc).
        let mut stack_ranges = [(0u64, 0u64); 33];
        let mut stack_len = 0usize;
        let mut spill_ranges: Vec<(u64, u64)> = Vec::new();
        for range in ack.ranges() {
            let pair = (*range.start(), *range.end());
            if stack_len < stack_ranges.len() {
                stack_ranges[stack_len] = pair;
                stack_len += 1;
            } else {
                if spill_ranges.is_empty() {
                    spill_ranges.extend_from_slice(&stack_ranges);
                }
                spill_ranges.push(pair);
            }
        }

        let mut acked_count = 0usize;
        let mut ack_only_acked = 0usize;
        let mut acked_ack_largest: Option<u64> = None;
        let mut any_ack_eliciting = false;
        let mut largest_newly_acked_sent: Option<Instant> = None;
        let mut cc_inline = [(0u64, now); INLINE_CC_ACKED];
        let mut cc_inline_len = 0usize;
        let cc_scratch = &mut self.cc_acked_scratch;
        cc_scratch.clear();

        let mut retire_one = |packet: SentPacket| {
            if packet.ack_eliciting && packet.in_flight && !packet.pmtu_probe {
                state.ack_eliciting_in_flight -= 1;
            }
            acked_count += 1;
            any_ack_eliciting |= packet.ack_eliciting;
            if packet.pn == ack.largest {
                largest_newly_acked_sent = Some(packet.time_sent);
            }
            for &frame in &packet.frames {
                if let SentFrame::Ack { largest } = frame {
                    acked_ack_largest =
                        Some(acked_ack_largest.map_or(largest, |prev| prev.max(largest)));
                }
            }
            if packet.in_flight {
                if cc_inline_len < INLINE_CC_ACKED {
                    cc_inline[cc_inline_len] = (packet.size, packet.time_sent);
                    cc_inline_len += 1;
                } else {
                    cc_scratch.push((packet.size, packet.time_sent));
                }
            }
            on_event(PacketEvent::Acked(packet));
        };

        if spill_ranges.is_empty() {
            for &(start, end) in stack_ranges[..stack_len].iter().rev() {
                state
                    .sent
                    .retire_range_ascending(start..=end, &mut retire_one);
            }
        } else {
            for &(start, end) in spill_ranges.iter().rev() {
                state
                    .sent
                    .retire_range_ascending(start..=end, &mut retire_one);
            }
        }

        if !state.ack_only.is_empty() {
            let ranges = if spill_ranges.is_empty() {
                &stack_ranges[..stack_len]
            } else {
                &spill_ranges[..]
            };
            state.ack_only.retain(|&(pn, ack_largest, time_sent)| {
                if ranges.iter().any(|&(start, end)| pn >= start && pn <= end) {
                    ack_only_acked += 1;
                    if pn == ack.largest {
                        largest_newly_acked_sent = Some(time_sent);
                    }
                    acked_ack_largest =
                        Some(acked_ack_largest.map_or(ack_largest, |prev| prev.max(ack_largest)));
                    false
                } else {
                    true
                }
            });
        }

        if acked_count == 0 && ack_only_acked == 0 {
            return Ok(AckSummary::default());
        }

        if let Some(newest_sent) = largest_newly_acked_sent
            && any_ack_eliciting
        {
            let latest = now.saturating_duration_since(newest_sent);
            // RFC 9002 section 5.3: ignore ack_delay in Initial and Handshake
            // spaces; the peer's max_ack_delay binds once the handshake is confirmed.
            let mut delay = if space != Space::Data {
                Duration::ZERO
            } else {
                let micros = ack
                    .delay
                    .checked_shl(ack_delay_exponent as u32)
                    .filter(|d| d >> ack_delay_exponent == ack.delay);
                Duration::from_micros(micros.unwrap_or(u64::MAX))
            };
            if handshake_confirmed {
                delay = delay.min(self.max_ack_delay);
            }
            self.rtt.update(latest, delay, now);
        }

        // RFC 9002 Appendix A.7 / B.8: detect and react to lost packets BEFORE
        // growing congestion window for newly acknowledged packets (B.5).
        let lost_count =
            self.detect_and_handle_lost(space, now, |pkt| on_event(PacketEvent::Lost(pkt)));
        for &(size, sent) in &cc_inline[..cc_inline_len] {
            self.cc.on_acked(size, sent);
        }
        for &(size, sent) in &self.cc_acked_scratch {
            self.cc.on_acked(size, sent);
        }
        // A server always considers its peer's address validated.
        self.pto_count = 0;
        Ok(AckSummary {
            acked: acked_count + ack_only_acked,
            lost: lost_count,
            acked_ack_largest,
        })
    }

    /// A.7. `ack_delay_exponent` is the peer's transport parameter.
    pub fn on_ack(
        &mut self,
        space: Space,
        ack: &Ack<'_>,
        ack_delay_exponent: u64,
        handshake_confirmed: bool,
        now: Instant,
    ) -> Result<AckOutcome, TransportError> {
        let mut outcome = AckOutcome::default();
        self.on_ack_with(
            space,
            ack,
            ack_delay_exponent,
            handshake_confirmed,
            now,
            |ev| match ev {
                PacketEvent::Acked(pkt) => outcome.acked.push(pkt),
                PacketEvent::Lost(pkt) => outcome.lost.push(pkt),
            },
        )?;
        Ok(outcome)
    }

    /// A.10 + B.8 (including persistent congestion, section 7.6.2), zero-alloc.
    fn detect_and_handle_lost(
        &mut self,
        space: Space,
        now: Instant,
        mut on_lost: impl FnMut(SentPacket),
    ) -> usize {
        let loss_delay = (self.rtt.latest.max(self.rtt.smoothed) * 9 / 8).max(GRANULARITY);
        let lost_before = now.checked_sub(loss_delay);
        let pc_params = self.rtt.first_sample.map(|first_sample| {
            (
                first_sample,
                (self.rtt.pto_base() + self.max_ack_delay) * PERSISTENT_CONGESTION_THRESHOLD,
            )
        });

        let state = &mut self.spaces[space.index()];
        state.loss_time = None;
        let Some(largest_acked) = state.largest_acked else {
            return 0;
        };

        let cc = &mut self.cc;
        let mut lost_count = 0usize;
        let mut last_loss: Option<Instant> = None;
        let mut pc_triggered = false;
        let mut run: Option<(u64, Option<Instant>, Option<Instant>)> = None;

        let ack_eliciting_in_flight = &mut state.ack_eliciting_in_flight;
        let loss_time = &mut state.loss_time;

        state.sent.drain_lost_upto(
            largest_acked,
            lost_before,
            loss_delay,
            loss_time,
            |packet| {
                if packet.ack_eliciting && packet.in_flight && !packet.pmtu_probe {
                    *ack_eliciting_in_flight -= 1;
                }
                if packet.in_flight {
                    cc.on_lost(packet.size);
                    // RFC 9000 section 14.4: PMTU probe loss releases bytes in
                    // flight without triggering a congestion event.
                    if !packet.pmtu_probe {
                        last_loss = last_loss.max(Some(packet.time_sent));
                    }
                }
                if !pc_triggered
                    && let Some((first_sample, duration)) = pc_params
                    && !packet.pmtu_probe
                    && packet.time_sent > first_sample
                {
                    let (start, end) = match run {
                        Some((last_pn, start, end)) if packet.pn == last_pn + 1 => (start, end),
                        _ => (None, None),
                    };
                    let (start, end) = if packet.ack_eliciting {
                        (start.or(Some(packet.time_sent)), Some(packet.time_sent))
                    } else {
                        (start, end)
                    };
                    if let (Some(start), Some(end)) = (start, end)
                        && end.saturating_duration_since(start) > duration
                    {
                        pc_triggered = true;
                    }
                    run = Some((packet.pn, start, end));
                }
                lost_count += 1;
                on_lost(packet);
            },
        );

        if !state.ack_only.is_empty()
            && let Some(pkt_thresh) = largest_acked.checked_sub(PACKET_THRESHOLD)
        {
            state.ack_only.retain(|&(pn, _, _)| pn > pkt_thresh);
        }

        if let Some(sent) = last_loss {
            self.cc.on_congestion_event(sent, now);
        }
        if pc_triggered {
            self.cc.on_persistent_congestion();
        }
        lost_count
    }

    /// A.8 GetLossTimeAndSpace.
    fn loss_time(&self) -> Option<(Instant, Space)> {
        Space::ALL
            .into_iter()
            .filter_map(|space| self.spaces[space.index()].loss_time.map(|t| (t, space)))
            .min_by_key(|&(t, _)| t)
    }

    /// The PTO period for a space, with backoff (section 6.2.1).
    fn pto_duration(&self, space: Space) -> Duration {
        let mut duration = self.rtt.pto_base();
        if space == Space::Data {
            duration += self.max_ack_delay;
        }
        duration * 2u32.saturating_pow(self.pto_count.min(16))
    }

    /// The current PTO period, for idle and closing timers (RFC 9000
    /// sections 10.1 and 10.2).
    pub fn pto(&self) -> Duration {
        (self.rtt.pto_base() + self.max_ack_delay) * 2u32.saturating_pow(self.pto_count.min(16))
    }

    /// A.8 GetPtoTimeAndSpace for a server (whose peer's address counts as
    /// validated, so there is no anti-deadlock probe).
    fn pto_time(&self, handshake_confirmed: bool) -> Option<(Instant, Space)> {
        let mut best: Option<(Instant, Space)> = None;
        for space in Space::ALL {
            let state = &self.spaces[space.index()];
            if state.ack_eliciting_in_flight == 0 {
                continue;
            }
            if space == Space::Data && !handshake_confirmed {
                break;
            }
            let Some(sent) = state.last_ack_eliciting else {
                continue;
            };
            let at = sent + self.pto_duration(space);
            if best.is_none_or(|(t, _)| at < t) {
                best = Some((at, space));
            }
        }
        best
    }

    /// A.8 SetLossDetectionTimer: when the loss detection timer fires.
    pub fn timer(&self, handshake_confirmed: bool, amplification_blocked: bool) -> Option<Instant> {
        if let Some((at, _)) = self.loss_time() {
            return Some(at);
        }
        if amplification_blocked {
            return None;
        }
        self.pto_time(handshake_confirmed).map(|(at, _)| at)
    }

    /// Zero-allocation A.9 timeout handler: invokes `on_lost` for each
    /// time-threshold lost packet or signals a PTO probe.
    pub fn on_timeout_with(
        &mut self,
        handshake_confirmed: bool,
        now: Instant,
        mut on_lost: impl FnMut(Space, SentPacket),
    ) -> Option<TimeoutEvent> {
        if let Some((_, space)) = self.loss_time() {
            let count = self.detect_and_handle_lost(space, now, |pkt| on_lost(space, pkt));
            return Some(TimeoutEvent::Lost(space, count));
        }
        let (_, space) = self.pto_time(handshake_confirmed)?;
        self.pto_count += 1;
        Some(TimeoutEvent::Probe(space))
    }

    /// A.9: the timer fired.
    pub fn on_timeout(&mut self, handshake_confirmed: bool, now: Instant) -> Option<Timeout> {
        let mut lost = Vec::new();
        match self.on_timeout_with(handshake_confirmed, now, |_, pkt| lost.push(pkt)) {
            Some(TimeoutEvent::Lost(space, _)) => Some(Timeout::Lost(space, lost)),
            Some(TimeoutEvent::Probe(space)) => Some(Timeout::Probe(space)),
            None => None,
        }
    }

    /// Zero-allocation iteration over frames of the oldest unacknowledged
    /// ack-eliciting non-probe packets in `space` for PTO probes (section 6.2.4).
    pub fn for_each_probe_frame(&self, space: Space, packets: usize, mut f: impl FnMut(SentFrame)) {
        for packet in self.spaces[space.index()]
            .sent
            .iter_ack_eliciting()
            .take(packets)
        {
            for &frame in &packet.frames {
                if !matches!(frame, SentFrame::Ack { .. }) {
                    f(frame);
                }
            }
        }
    }

    /// Frames of the oldest unacknowledged ack-eliciting packets in `space`,
    /// to repeat in PTO probes (section 6.2.4) without declaring them lost.
    pub fn probe_frames(&self, space: Space, packets: usize) -> Vec<SentFrame> {
        let mut frames = Vec::new();
        self.for_each_probe_frame(space, packets, |frame| frames.push(frame));
        frames
    }

    /// RFC 9000 section 9.4: a new path starts over with congestion
    /// control and RTT estimates. Packets already sent stay tracked.
    pub fn reset_path(&mut self, max_datagram_size: u64) {
        let in_flight = self.cc.in_flight();
        self.cc = NewReno::new(max_datagram_size);
        self.cc.on_sent(in_flight);
        self.pacer = Pacer::new(max_datagram_size);
        self.rtt = Rtt::default();
    }

    /// Updates congestion controller and pacer `max_datagram_size` after PMTU
    /// discovery or `EMSGSIZE` fallback.
    pub fn set_max_datagram_size(&mut self, max_datagram_size: u64) {
        self.cc.set_max_datagram_size(max_datagram_size);
        self.pacer.set_max_datagram_size(max_datagram_size);
    }

    /// A.11: Initial or Handshake keys were discarded.
    pub fn discard_space(&mut self, space: Space) {
        let state = std::mem::take(&mut self.spaces[space.index()]);
        for packet in state.sent.iter().filter(|p| p.in_flight) {
            self.cc.on_discarded(packet.size);
        }
        // Keep the numbering so a late ACK is still recognized as valid.
        self.spaces[space.index()].largest_sent = state.largest_sent;
        self.spaces[space.index()].largest_acked = state.largest_acked;
        self.pto_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{frame, ranges::RangeSet, varint::Reader};

    fn packet(pn: u64, at: Instant) -> SentPacket {
        SentPacket {
            pn,
            time_sent: at,
            size: 1200,
            ack_eliciting: true,
            in_flight: true,
            pmtu_probe: false,
            frames: SentFrames::from_frame(SentFrame::Ping),
        }
    }

    fn ack_frame(ranges: &[std::ops::Range<u64>], delay: u64) -> Vec<u8> {
        let mut set = RangeSet::new();
        for r in ranges {
            set.insert(r.clone());
        }
        let mut out = Vec::new();
        frame::write_ack(&mut out, &set, delay);
        out
    }

    fn on_ack(
        recovery: &mut Recovery,
        space: Space,
        bytes: &[u8],
        now: Instant,
    ) -> Result<AckOutcome, TransportError> {
        let frame::Frame::Ack(ack) = frame::parse(&mut Reader::new(bytes)).unwrap() else {
            panic!()
        };
        recovery.on_ack(space, &ack, 3, true, now)
    }

    #[test]
    fn first_sample_sets_the_estimates_and_later_ones_smooth() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        r.on_packet_sent(Space::Data, packet(0, t0));
        on_ack(
            &mut r,
            Space::Data,
            &ack_frame(&[0..1], 0),
            t0 + Duration::from_millis(50),
        )
        .unwrap();
        let ms = Duration::from_millis;
        assert_eq!(
            (r.rtt.smoothed, r.rtt.var, r.rtt.min),
            (ms(50), ms(25), ms(50))
        );
        // A 70 ms sample reporting 10 ms of delay (1250 * 2^3 us) adjusts to 60.
        r.on_packet_sent(Space::Data, packet(1, t0 + ms(200)));
        on_ack(&mut r, Space::Data, &ack_frame(&[0..2], 1250), t0 + ms(270)).unwrap();
        assert_eq!(r.rtt.min, ms(50));
        assert_eq!(r.rtt.smoothed, Duration::from_micros(51_250)); // (7*50 + 60) / 8
        assert_eq!(r.rtt.var, Duration::from_micros(21_250)); // (3*25 + 10) / 4
        // A sample below min + delay is not adjusted (section 5.3).
        r.on_packet_sent(Space::Data, packet(2, t0 + ms(300)));
        on_ack(&mut r, Space::Data, &ack_frame(&[0..3], 1250), t0 + ms(355)).unwrap();
        assert_eq!(
            r.rtt.smoothed,
            Duration::from_micros(51_718) + Duration::from_nanos(750)
        ); // (7*51.25 + 55) / 8
    }

    #[test]
    fn packet_and_time_thresholds_declare_loss() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        for pn in 0..5 {
            r.on_packet_sent(Space::Data, packet(pn, t0 + Duration::from_millis(pn)));
        }
        let now = t0 + Duration::from_millis(50);
        let outcome = on_ack(&mut r, Space::Data, &ack_frame(&[4..5], 0), now).unwrap();
        assert_eq!(outcome.acked.iter().map(|p| p.pn).collect::<Vec<_>>(), [4]);
        // 0 and 1 are 3 or more below the largest acked; 2 and 3 wait.
        assert_eq!(
            outcome.lost.iter().map(|p| p.pn).collect::<Vec<_>>(),
            [0, 1]
        );
        // Each waits 9/8 of the 46 ms RTT from its own send time.
        for pn in [2, 3] {
            let at = r.timer(true, false).expect("loss timer");
            assert_eq!(
                at - t0,
                Duration::from_millis(pn) + Duration::from_micros(51_750)
            );
            let Some(Timeout::Lost(Space::Data, lost)) = r.on_timeout(true, at) else {
                panic!("time threshold");
            };
            assert_eq!(lost.iter().map(|p| p.pn).collect::<Vec<_>>(), [pn]);
        }
        assert_eq!(r.cc.in_flight(), 0);
        assert!(r.cc.window() < 12_000, "loss halved the window");
    }

    #[test]
    fn acks_for_unsent_packets_are_protocol_violations() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        assert!(on_ack(&mut r, Space::Data, &ack_frame(&[0..1], 0), t0).is_err());
        r.on_packet_sent(Space::Data, packet(0, t0));
        assert!(on_ack(&mut r, Space::Data, &ack_frame(&[0..2], 0), t0).is_err());
    }

    #[test]
    fn pto_backs_off_and_probes_the_oldest_data() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        let mut first = packet(0, t0);
        first.frames = SentFrames::from_frame(SentFrame::Crypto {
            offset: 0,
            len: 900,
        });
        r.on_packet_sent(Space::Handshake, first);
        let pto = r.timer(false, false).unwrap();
        assert_eq!(
            pto - t0,
            INITIAL_RTT + 4 * (INITIAL_RTT / 2),
            "no max_ack_delay outside Data"
        );
        assert!(
            r.timer(false, true).is_none(),
            "blocked by anti-amplification"
        );
        assert!(matches!(
            r.on_timeout(false, pto),
            Some(Timeout::Probe(Space::Handshake))
        ));
        assert_eq!(r.timer(false, false).unwrap() - t0, 2 * (pto - t0));
        assert_eq!(
            r.probe_frames(Space::Handshake, 2),
            [SentFrame::Crypto {
                offset: 0,
                len: 900
            }]
        );
        r.discard_space(Space::Handshake);
        assert_eq!((r.cc.in_flight(), r.timer(false, false)), (0, None));
    }

    #[test]
    fn a_long_unacknowledged_run_is_persistent_congestion() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        r.on_packet_sent(Space::Data, packet(0, t0));
        on_ack(
            &mut r,
            Space::Data,
            &ack_frame(&[0..1], 0),
            t0 + Duration::from_millis(10),
        )
        .unwrap();
        // 10 ms RTT: the duration is (10 + 20 + 25) * 3 = 165 ms.
        for pn in 1..=5 {
            r.on_packet_sent(Space::Data, packet(pn, t0 + Duration::from_millis(50 * pn)));
        }
        r.on_packet_sent(Space::Data, packet(6, t0 + Duration::from_millis(400)));
        let outcome = on_ack(
            &mut r,
            Space::Data,
            &ack_frame(&[0..1, 6..7], 0),
            t0 + Duration::from_millis(410),
        )
        .unwrap();
        assert_eq!(outcome.lost.len(), 5);
        // Collapsed to the 2400-byte minimum, then (as in B.5, which runs
        // after B.8) grown by the one packet this ACK acknowledged.
        assert_eq!(r.cc.window(), 2_400 + 1_200);
    }

    #[test]
    fn sent_frames_stays_inline_up_to_four_and_spills_cleanly() {
        let mut frames = SentFrames::new();
        assert!(frames.is_empty());
        assert!(frames.is_inline());
        let sample = [
            SentFrame::Ack { largest: 10 },
            SentFrame::MaxData,
            SentFrame::MaxStreamData { id: 0 },
            SentFrame::Stream {
                id: 0,
                offset: 0,
                len: 1000,
                fin: false,
            },
        ];
        for (i, f) in sample.into_iter().enumerate() {
            frames.push(f);
            assert!(frames.is_inline());
            assert_eq!(frames.len(), i + 1);
        }
        assert_eq!(frames.as_slice(), &sample);

        // Fifth frame spills to Vec preserving exact order and values.
        frames.push(SentFrame::HandshakeDone);
        assert!(!frames.is_inline());
        assert_eq!(frames.len(), 5);
        assert_eq!(&frames[..4], &sample);
        assert_eq!(frames[4], SentFrame::HandshakeDone);
        assert_eq!(frames, SentFrames::from(frames.to_vec()));
    }

    #[test]
    fn segmented_ledger_handles_multi_page_acks_sparse_ranges_loss_and_page_recycling() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        // Send 200 packets spanning 4 64-packet pages (0..64, 64..128, 128..192, 192..200).
        for pn in 0..200u64 {
            r.on_packet_sent(
                Space::Data,
                packet(pn, t0 + Duration::from_micros(pn * 100)),
            );
        }
        assert_eq!(r.spaces[Space::Data.index()].sent.pages.len(), 4);
        assert_eq!(r.cc.in_flight(), 200 * 1200);

        // Multi-range ACK spanning page boundaries (skips 62..66, 126..130, 195..198).
        let now = t0 + Duration::from_millis(50);
        let ack_bytes = ack_frame(&[0..62, 66..126, 130..195, 198..200], 0);
        let frame::Frame::Ack(ack) = frame::parse(&mut Reader::new(&ack_bytes)).unwrap() else {
            panic!()
        };
        let mut acked_pns = Vec::new();
        let mut lost_pns = Vec::new();
        let summary = r
            .on_ack_with(Space::Data, &ack, 3, true, now, |ev| match ev {
                PacketEvent::Acked(p) => acked_pns.push(p.pn),
                PacketEvent::Lost(p) => lost_pns.push(p.pn),
            })
            .unwrap();

        // Must be retired in strictly ascending order!
        assert!(acked_pns.windows(2).all(|w| w[0] < w[1]));
        assert!(lost_pns.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(summary.acked, acked_pns.len());
        assert_eq!(summary.lost, lost_pns.len());
        assert_eq!(acked_pns.len(), 62 + 60 + 65 + 2);
        // 62..66, 126..130, 195, 196 are >= 3 below largest_acked (199) -> packet-threshold lost.
        // 197 is only 2 below 199 (still within time threshold: sent at 19.7ms, now=50ms,
        // latest RTT = 50 - 19.9 = 30.1ms, loss_delay = 33.86ms -> 50 - 33.86 = 16.14ms < 19.7ms).
        assert_eq!(lost_pns, [62, 63, 64, 65, 126, 127, 128, 129, 195, 196]);
        assert_eq!(r.cc.in_flight(), 1200, "only pn 197 remains in flight");
        // Pages 0, 1, 2 were completely emptied and one was stashed in `spare`.
        assert_eq!(r.spaces[Space::Data.index()].sent.pages.len(), 1);
        assert!(r.spaces[Space::Data.index()].sent.spare.is_some());

        // Time-threshold loss fires via on_timeout_with for pn 197.
        let at = r.timer(true, false).expect("loss timer for pn 197");
        let mut timeout_lost = Vec::new();
        let ev = r.on_timeout_with(true, at, |sp, p| {
            assert_eq!(sp, Space::Data);
            timeout_lost.push(p.pn);
        });
        assert_eq!(ev, Some(TimeoutEvent::Lost(Space::Data, 1)));
        assert_eq!(timeout_lost, [197]);
        assert_eq!(r.cc.in_flight(), 0);
        assert!(r.spaces[Space::Data.index()].sent.pages.is_empty());
        assert!(r.spaces[Space::Data.index()].sent.spare.is_some());

        // Sending pn 200 reuses `spare` cleanly.
        r.on_packet_sent(Space::Data, packet(200, at));
        assert_eq!(r.spaces[Space::Data.index()].sent.pages.len(), 1);
        assert!(r.spaces[Space::Data.index()].sent.spare.is_none());
    }

    #[test]
    fn ack_only_packets_never_grow_ledger_and_record_sent_pn_allows_acks() {
        let t0 = Instant::now();
        let mut r = Recovery::new(1200);
        for pn in 0..2_000u64 {
            r.on_packet_sent(
                Space::Data,
                SentPacket {
                    pn,
                    time_sent: t0 + Duration::from_micros(pn * 100),
                    size: 40,
                    ack_eliciting: false,
                    in_flight: false,
                    pmtu_probe: false,
                    frames: SentFrames::from_frame(SentFrame::Ack { largest: pn * 2 }),
                },
            );
        }
        assert_eq!(r.ledger_pages(Space::Data), 0);
        assert_eq!(r.ledger_packets(Space::Data), 0);
        assert_eq!(r.ack_only_len(Space::Data), ACK_ONLY_RING_CAP);
        assert_eq!(r.cc.in_flight(), 0);

        // ACKing a recent ACK-only packet succeeds, reports its acked_ack_largest,
        // and does not corrupt RTT or cwnd.
        let ack_bytes = ack_frame(&[1_999..2_000], 0);
        let frame::Frame::Ack(ack) = frame::parse(&mut Reader::new(&ack_bytes)).unwrap() else {
            panic!()
        };
        let cwnd_before = r.cc.window();
        let summary = r
            .on_ack_with(
                Space::Data,
                &ack,
                3,
                true,
                t0 + Duration::from_secs(1),
                |_| {},
            )
            .unwrap();
        assert_eq!(summary.acked, 1);
        assert_eq!(summary.lost, 0);
        assert_eq!(summary.acked_ack_largest, Some(1_999 * 2));
        assert_eq!(r.cc.window(), cwnd_before);
        assert_eq!(r.rtt.smoothed, INITIAL_RTT);

        // ACKing an unsent pn above largest_sent is still rejected, while
        // record_sent_pn advances largest_sent for off-path PATH_RESPONSE.
        assert!(on_ack(&mut r, Space::Data, &ack_frame(&[2_000..2_001], 0), t0).is_err());
        r.record_sent_pn(Space::Data, 2_000);
        assert_eq!(r.ledger_pages(Space::Data), 0);
        assert!(on_ack(&mut r, Space::Data, &ack_frame(&[2_000..2_001], 0), t0).is_ok());
    }

    #[test]
    fn mixed_ack_with_ack_only_largest_updates_rtt_per_rfc9002_5_1() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut r = Recovery::new(1200);

        // Send an ack eliciting packet (pn 10) followed by a newer non in flight
        // ACK only packet (pn 11).
        r.on_packet_sent(Space::Data, packet(10, t0 + ms(10)));
        r.on_packet_sent(
            Space::Data,
            SentPacket {
                pn: 11,
                time_sent: t0 + ms(25),
                size: 40,
                ack_eliciting: false,
                in_flight: false,
                pmtu_probe: false,
                frames: SentFrames::from_frame(SentFrame::Ack { largest: 77 }),
            },
        );
        assert_eq!(r.ack_only_len(Space::Data), 1);

        // Peer ACK newly acknowledges both pn 10 (ack eliciting) and pn 11
        // (ACK only, ack.largest) at t0 + 65ms -> latest RTT = 65 - 25 = 40ms.
        let ack_bytes = ack_frame(&[10..12], 0);
        let frame::Frame::Ack(ack) = frame::parse(&mut Reader::new(&ack_bytes)).unwrap() else {
            panic!()
        };
        let summary = r
            .on_ack_with(Space::Data, &ack, 3, true, t0 + ms(65), |_| {})
            .unwrap();
        assert_eq!(summary.acked, 2);
        assert_eq!(summary.acked_ack_largest, Some(77));
        assert_eq!(r.rtt.latest, ms(40));
        assert_eq!(r.rtt.smoothed, ms(40));
        assert_eq!(r.rtt.min, ms(40));
        assert_eq!(r.ack_only_len(Space::Data), 0);

        // A duplicate ACK for the same range must not alter RTT.
        let dup = r
            .on_ack_with(Space::Data, &ack, 3, true, t0 + ms(200), |_| {})
            .unwrap();
        assert_eq!(dup.acked, 0);
        assert_eq!(r.rtt.latest, ms(40));
        assert_eq!(r.rtt.smoothed, ms(40));

        // Verify the ring retains up to 128 recent ACK only packets cleanly.
        let mut cap_test = Recovery::new(1200);
        for pn in 0..128u64 {
            cap_test.on_packet_sent(
                Space::Data,
                SentPacket {
                    pn,
                    time_sent: t0 + ms(pn),
                    size: 40,
                    ack_eliciting: false,
                    in_flight: false,
                    pmtu_probe: false,
                    frames: SentFrames::from_frame(SentFrame::Ack { largest: pn }),
                },
            );
        }
        assert_eq!(cap_test.ack_only_len(Space::Data), 128);
    }
}
