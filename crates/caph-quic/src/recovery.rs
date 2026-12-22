//! Loss detection and RTT estimation (RFC 9002 sections 5 and 6, Appendix
//! A), feeding the congestion controller in `cc.rs`.
//!
//! Every packet we send is recorded here with the frames it carried
//! ([`SentFrame`]), so when it is acknowledged or declared lost the
//! connection knows what to forget or send again. Packet numbers only grow
//! (section 4.2), so a `BTreeMap` per space keeps them ordered for both ACK
//! ranges and loss scans.

use std::{
    collections::BTreeMap,
    ops::Deref,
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

#[derive(Default)]
struct SpaceState {
    sent: BTreeMap<u64, SentPacket>,
    largest_sent: Option<u64>,
    largest_acked: Option<u64>,
    last_ack_eliciting: Option<Instant>,
    loss_time: Option<Instant>,
    ack_eliciting_in_flight: usize,
}

impl SpaceState {
    fn forget(&mut self, packet: &SentPacket) {
        if packet.ack_eliciting && packet.in_flight && !packet.pmtu_probe {
            self.ack_eliciting_in_flight -= 1;
        }
    }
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

pub struct Recovery {
    pub rtt: Rtt,
    spaces: [SpaceState; 3],
    pto_count: u32,
    /// The peer's max_ack_delay transport parameter.
    pub max_ack_delay: Duration,
    pub cc: NewReno,
    pub pacer: Pacer,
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
            .values()
            .any(|p| p.in_flight && !p.pmtu_probe && p.size > min_size)
    }

    /// Removes a timed-out standalone PMTU probe from recovery tracking,
    /// releasing its `bytes_in_flight` exactly once without triggering a
    /// congestion control reaction (RFC 9000 section 14.4).
    pub fn forget_packet(&mut self, space: Space, pn: u64) {
        let state = &mut self.spaces[space.index()];
        if let Some(pkt) = state.sent.remove(&pn) {
            state.forget(&pkt);
            if pkt.in_flight {
                self.cc.on_lost(pkt.size);
            }
        }
    }

    /// A.5.
    pub fn on_packet_sent(&mut self, space: Space, packet: SentPacket) {
        let state = &mut self.spaces[space.index()];
        state.largest_sent = Some(packet.pn);
        if packet.in_flight {
            if packet.ack_eliciting && !packet.pmtu_probe {
                state.last_ack_eliciting = Some(packet.time_sent);
                state.ack_eliciting_in_flight += 1;
            }
            self.cc.on_sent(packet.size);
            self.pacer.on_sent(packet.size);
        }
        state.sent.insert(packet.pn, packet);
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
        let mut outcome = AckOutcome::default();
        for range in ack.ranges() {
            let pns: Vec<u64> = state.sent.range(range).map(|(&pn, _)| pn).collect();
            for pn in pns {
                let packet = state.sent.remove(&pn).expect("listed");
                state.forget(&packet);
                outcome.acked.push(packet);
            }
        }
        if outcome.acked.is_empty() {
            return Ok(outcome);
        }
        outcome.acked.sort_unstable_by_key(|p| p.pn);
        let newest = outcome.acked.last().expect("not empty");
        if newest.pn == ack.largest && outcome.acked.iter().any(|p| p.ack_eliciting) {
            let latest = now.saturating_duration_since(newest.time_sent);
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
        outcome.lost = self.detect_lost(space, now);
        self.on_lost(&outcome.lost, now);
        for packet in &outcome.acked {
            if packet.in_flight {
                self.cc.on_acked(packet.size, packet.time_sent);
            }
        }
        // A server always considers its peer's address validated.
        self.pto_count = 0;
        Ok(outcome)
    }

    /// A.10.
    fn detect_lost(&mut self, space: Space, now: Instant) -> Vec<SentPacket> {
        let loss_delay = self.rtt.latest.max(self.rtt.smoothed) * 9 / 8;
        let loss_delay = loss_delay.max(GRANULARITY);
        let state = &mut self.spaces[space.index()];
        state.loss_time = None;
        let Some(largest_acked) = state.largest_acked else {
            return Vec::new();
        };
        let lost_before = now.checked_sub(loss_delay);
        let mut lost_pns = Vec::new();
        for (&pn, packet) in state.sent.range(..=largest_acked) {
            let too_old = lost_before.is_some_and(|t| packet.time_sent <= t);
            if too_old || largest_acked >= pn + PACKET_THRESHOLD {
                lost_pns.push(pn);
            } else {
                let when = packet.time_sent + loss_delay;
                state.loss_time = Some(state.loss_time.map_or(when, |t| t.min(when)));
            }
        }
        let mut lost = Vec::with_capacity(lost_pns.len());
        for pn in lost_pns {
            let packet = state.sent.remove(&pn).expect("listed");
            state.forget(&packet);
            lost.push(packet);
        }
        lost
    }

    /// B.8, including persistent congestion (section 7.6.2).
    fn on_lost(&mut self, lost: &[SentPacket], now: Instant) {
        let mut last_loss = None;
        for packet in lost.iter().filter(|p| p.in_flight) {
            self.cc.on_lost(packet.size);
            // RFC 9000 section 14.4: PMTU probe loss releases bytes in flight
            // without triggering a congestion event.
            if !packet.pmtu_probe {
                last_loss = last_loss.max(Some(packet.time_sent));
            }
        }
        if let Some(sent) = last_loss {
            self.cc.on_congestion_event(sent, now);
        }
        let Some(first_sample) = self.rtt.first_sample else {
            return;
        };
        let duration = (self.rtt.pto_base() + self.max_ack_delay) * PERSISTENT_CONGESTION_THRESHOLD;
        // Runs of consecutive packet numbers are packets none of which was
        // acknowledged; an ACK, an expired PMTU probe retired via
        // `forget_packet`, or a lost PMTU probe filtered out below breaks a
        // run, which is conservative.
        let mut run: Option<(u64, Option<Instant>, Option<Instant>)> = None;
        for packet in lost
            .iter()
            .filter(|p| !p.pmtu_probe && p.time_sent > first_sample)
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
                self.cc.on_persistent_congestion();
                return;
            }
            run = Some((packet.pn, start, end));
        }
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

    /// A.9: the timer fired.
    pub fn on_timeout(&mut self, handshake_confirmed: bool, now: Instant) -> Option<Timeout> {
        if let Some((_, space)) = self.loss_time() {
            let lost = self.detect_lost(space, now);
            self.on_lost(&lost, now);
            return Some(Timeout::Lost(space, lost));
        }
        let (_, space) = self.pto_time(handshake_confirmed)?;
        self.pto_count += 1;
        Some(Timeout::Probe(space))
    }

    /// Frames of the oldest unacknowledged ack-eliciting packets in `space`,
    /// to repeat in PTO probes (section 6.2.4) without declaring them lost.
    pub fn probe_frames(&self, space: Space, packets: usize) -> Vec<SentFrame> {
        self.spaces[space.index()]
            .sent
            .values()
            .filter(|p| p.ack_eliciting && !p.pmtu_probe)
            .take(packets)
            .flat_map(|p| {
                p.frames
                    .iter()
                    .filter(|f| !matches!(f, SentFrame::Ack { .. }))
                    .cloned()
            })
            .collect()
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
        for packet in state.sent.values().filter(|p| p.in_flight) {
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
}
