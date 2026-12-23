//! One packet number space's state (RFC 9000 section 12.3): its keys (for
//! Initial and Handshake), the CRYPTO stream in each direction, packet
//! numbers, and what we received and still owe an acknowledgment for.

use std::time::{Duration, Instant};

use rustls::quic::Keys;

use crate::{
    buf::WriteBuf,
    frame,
    ranges::RangeSet,
    recovery::Space,
    streams::{Reassembly, SendStream},
};

/// ACK frames report at most this many ranges; older ones age out.
const MAX_ACK_RANGES: usize = 32;
/// Section 13.2.2: acknowledge at least every second ack-eliciting packet.
const ACK_ELICITING_THRESHOLD: u32 = 2;
/// RFC 9000 section 13.2.4: elicit an ACK with a PING after this many
/// consecutive ACK only packets so received ACK ranges stay bounded.
pub(super) const ACK_ONLY_PING_THRESHOLD: u32 = 16;

pub(super) struct PacketSpace {
    pub space: Space,
    /// Initial and Handshake keys; 1-RTT keys live on the connection.
    pub keys: Option<Keys>,
    pub discarded: bool,
    pub crypto_recv: Reassembly,
    pub crypto_send: SendStream,
    pub next_pn: u64,
    /// Received packet numbers: the ranges we acknowledge, and duplicate
    /// detection (anything below the lowest range counts as a duplicate).
    received: RangeSet,
    /// RFC 9000 section 13.2.4: stop acknowledging packet numbers strictly
    /// below `ack_floor` once a packet carrying an ACK for `ack_floor - 1`
    /// has been acknowledged by the peer.
    ack_floor: u64,
    largest: Option<(u64, Instant)>,
    /// The largest ack-eliciting packet number received.
    largest_eliciting: Option<u64>,
    /// Ack-eliciting packets received since our last ACK.
    unacked_eliciting: u32,
    /// Consecutive non ack eliciting (ACK only) packets sent in this space.
    pub consecutive_ack_only: u32,
    ack_now: bool,
    ack_deadline: Option<Instant>,
    /// PTO probes to send (RFC 9002 section 6.2.4).
    pub probes: u8,
}

impl PacketSpace {
    pub fn new(space: Space) -> PacketSpace {
        PacketSpace {
            space,
            keys: None,
            discarded: false,
            crypto_recv: Reassembly::default(),
            crypto_send: SendStream::new(u64::MAX),
            next_pn: 0,
            received: RangeSet::new(),
            ack_floor: 0,
            largest: None,
            largest_eliciting: None,
            unacked_eliciting: 0,
            consecutive_ack_only: 0,
            ack_now: false,
            ack_deadline: None,
            probes: 0,
        }
    }

    /// RFC 9000 section 13.2.4: once a packet carrying an ACK frame is
    /// acknowledged, stop acknowledging packets `<= largest`.
    pub fn on_ack_acked(&mut self, largest: u64) {
        self.ack_floor = self.ack_floor.max(largest.saturating_add(1));
    }

    pub fn largest_received(&self) -> Option<u64> {
        self.largest.map(|(pn, _)| pn)
    }

    /// Section 12.3: each packet number is processed once.
    pub fn is_duplicate(&self, pn: u64) -> bool {
        self.received.contains(pn) || self.received.min().is_some_and(|min| pn < min)
    }

    /// Records a processed packet and decides when to acknowledge it
    /// (section 13.2.1). `max_ack_delay` is ours.
    pub fn on_received(
        &mut self,
        pn: u64,
        ack_eliciting: bool,
        now: Instant,
        max_ack_delay: Duration,
    ) {
        let missing_before = self
            .largest
            .is_some_and(|(largest, _)| pn > largest + 1 && !self.received.contains(pn - 1));
        self.received.insert(pn..pn + 1);
        self.received.keep_highest(MAX_ACK_RANGES);
        if self.largest.is_none_or(|(largest, _)| pn > largest) {
            self.largest = Some((pn, now));
        }
        if !ack_eliciting {
            return;
        }
        // Out of order in either direction: acknowledge at once to help the
        // peer's loss detection.
        let reordered = self.largest_eliciting.is_some_and(|l| pn < l) || missing_before;
        self.largest_eliciting = Some(self.largest_eliciting.map_or(pn, |l| l.max(pn)));
        self.unacked_eliciting += 1;
        // Initial and Handshake packets are acknowledged immediately.
        if self.space != Space::Data
            || reordered
            || self.unacked_eliciting >= ACK_ELICITING_THRESHOLD
        {
            self.ack_now = true;
        } else if self.ack_deadline.is_none() {
            self.ack_deadline = Some(now + max_ack_delay);
        }
    }

    /// An ACK frame should go out now.
    pub fn ack_due(&self, now: Instant) -> bool {
        self.ack_now || self.ack_deadline.is_some_and(|at| at <= now)
    }

    /// When a delayed ACK comes due.
    pub fn ack_timer(&self) -> Option<Instant> {
        if self.ack_now {
            None
        } else {
            self.ack_deadline
        }
    }

    /// Whether there is anything to acknowledge at all (ACKs ride along
    /// with other frames whenever possible).
    pub fn has_ack(&self) -> bool {
        !self.received.is_empty() && (self.unacked_eliciting > 0 || self.ack_now)
    }

    /// Appends an ACK frame carrying as many of the newest ACK ranges as fit
    /// within `max_bytes`; returns `Some(largest)` and clears pending ACK
    /// state if at least the newest range fit, or `None` if `max_bytes` was
    /// too small for even one range.
    pub fn write_ack_capped(
        &mut self,
        out: &mut impl WriteBuf,
        ack_delay_exponent: u32,
        now: Instant,
        max_bytes: usize,
    ) -> Option<u64> {
        let (_, at) = self.largest?;
        let delay = if self.space == Space::Data {
            (now.saturating_duration_since(at).as_micros() as u64) >> ack_delay_exponent
        } else {
            0
        };
        let largest =
            frame::write_ack_capped_from_to(out, &self.received, delay, max_bytes, self.ack_floor)?;
        self.unacked_eliciting = 0;
        self.ack_now = false;
        self.ack_deadline = None;
        Some(largest)
    }

    #[cfg(test)]
    pub fn write_ack(
        &mut self,
        out: &mut impl WriteBuf,
        ack_delay_exponent: u32,
        now: Instant,
    ) -> Option<u64> {
        self.write_ack_capped(out, ack_delay_exponent, now, usize::MAX)
    }

    /// Crypto data (new or lost) waiting to be sent.
    pub fn has_crypto(&self) -> bool {
        self.crypto_send.has_data(u64::MAX)
    }

    /// Drops everything when this space's keys are discarded.
    pub fn discard(&mut self) {
        self.keys = None;
        self.discarded = true;
        self.crypto_send = SendStream::new(u64::MAX);
        self.crypto_recv = Reassembly::default();
        self.ack_floor = 0;
        self.unacked_eliciting = 0;
        self.consecutive_ack_only = 0;
        self.ack_now = false;
        self.ack_deadline = None;
        self.probes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_space_delays_acks_until_the_second_packet() {
        let now = Instant::now();
        let delay = Duration::from_millis(25);
        let mut s = PacketSpace::new(Space::Data);
        s.on_received(0, true, now, delay);
        assert!(!s.ack_due(now));
        assert_eq!(s.ack_timer(), Some(now + delay));
        s.on_received(1, true, now, delay);
        assert!(s.ack_due(now));
        let mut out = Vec::new();
        assert_eq!(s.write_ack(&mut out, 3, now), Some(1));
        assert!(!s.has_ack());
        // A gap is acknowledged at once.
        s.on_received(3, true, now, delay);
        assert!(s.ack_due(now));
        assert!(s.is_duplicate(1) && !s.is_duplicate(2));
    }

    #[test]
    fn handshake_spaces_ack_immediately() {
        let now = Instant::now();
        let mut s = PacketSpace::new(Space::Initial);
        s.on_received(0, false, now, Duration::ZERO);
        assert!(
            !s.ack_due(now) && !s.has_ack(),
            "ACK-only packets are not acknowledged"
        );
        s.on_received(1, true, now, Duration::ZERO);
        assert!(s.ack_due(now));
    }

    #[test]
    fn ack_floor_truncates_old_ranges_without_breaking_duplicate_detection() {
        use crate::varint::Reader;

        let now = Instant::now();
        let delay = Duration::from_millis(25);
        let mut s = PacketSpace::new(Space::Data);
        for pn in [0u64, 1, 2, 4, 6, 8, 9] {
            s.on_received(pn, true, now, delay);
        }
        // Peer acknowledged our ACK whose largest was 4 -> stop reporting <= 4.
        s.on_ack_acked(4);
        let mut out = Vec::new();
        assert_eq!(s.write_ack(&mut out, 3, now), Some(9));
        let frame::Frame::Ack(ack) = frame::parse(&mut Reader::new(&out)).unwrap() else {
            panic!("expected ACK frame");
        };
        let ranges: Vec<_> = ack.ranges().collect();
        assert_eq!(ranges, [8..=9, 6..=6]);
        // Duplicate detection remains accurate: 3 and 5 were never received, 2 and 4 were.
        assert!(s.is_duplicate(2) && s.is_duplicate(4));
        assert!(!s.is_duplicate(3) && !s.is_duplicate(5));
    }
}
