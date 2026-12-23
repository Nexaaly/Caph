//! Sending: one datagram per [`Connection::poll_transmit`] call, holding up
//! to one packet per space, coalesced Initial, Handshake, then 1-RTT
//! (RFC 9000 section 12.2), plus [`Connection::poll_transmit_gso`] for
//! Linux `UDP_SEGMENT` 1-RTT GSO batching.
//!
//! Limits applied, in order: the anti-amplification allowance of an
//! unvalidated path (section 8.1), then the congestion window and pacer
//! (RFC 9002 section 7), which ACK-only packets and PTO probes bypass. A
//! datagram with an ack-eliciting Initial is padded to 1200 bytes (section
//! 14.1). The last packet of a datagram stays unsealed until the datagram
//! is complete, so that padding can go inside it.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use super::{Connection, MIN_DATAGRAM_SIZE, PMTU_MAX_PROBES, PmtuState, State};
use crate::{
    buf::{SliceBuf, WriteBuf},
    cid,
    crypto::{self, TAG_LEN},
    error::{TransportError, code},
    frame,
    packet::{self, Kind},
    recovery::{SentFrame, SentFrames, SentPacket, Space},
};

/// Our ack_delay_exponent: the default, 3.
const ACK_DELAY_EXPONENT: u32 = 3;
/// The smallest room worth starting a packet in.
const MIN_PACKET_ROOM: usize = 64;
/// Linux `UDP_MAX_SEGMENTS` upper bound per `UDP_SEGMENT` sendmsg.
pub const MAX_GSO_SEGMENTS: usize = 64;
/// Maximum UDP payload size per `UDP_SEGMENT` GSO sendmsg (`65535 - 48`).
pub const MAX_GSO_BYTES: usize = 65_487;

/// One outbound transmit produced by [`Connection::poll_transmit_gso`].
///
/// When `segments == 1`, `segment_size` is `0` (send without `UDP_SEGMENT`).
/// When `segments > 1`, `buf[..len]` holds `segments` sealed 1-RTT QUIC
/// packets where the first `segments - 1` packets are each exactly
/// `segment_size` bytes and the final packet is `1..=segment_size` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsoTransmit {
    pub to: SocketAddr,
    pub len: usize,
    pub segment_size: u16,
    pub segments: u16,
}

/// Where a packet's header fields sit in the datagram buffer.
#[derive(Clone, Copy)]
struct Layout {
    space: Space,
    start: usize,
    /// The Length field of a long header, patched before sealing.
    length_at: Option<usize>,
    pn_at: usize,
    header_end: usize,
    pn: u64,
}

/// A packet written but not yet protected.
struct Unsealed {
    layout: Layout,
    eliciting: bool,
    padded: bool,
    frames: SentFrames,
}

impl Connection {
    /// Writes the next datagram into `buf` and returns where to send it,
    /// or `None` when there is nothing to send now.
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<SocketAddr> {
        buf.clear();
        self.poll_one_datagram(now, buf, usize::MAX)
    }

    /// Writes up to `max_segments` (capped at [`MAX_GSO_SEGMENTS`] = 64 and
    /// [`MAX_GSO_BYTES`] = 65,487 bytes) directly into `buf` for Linux
    /// `UDP_SEGMENT` GSO transmission, returning [`GsoTransmit`] metadata or
    /// `None` when there is nothing to send now.
    ///
    /// Enforces all Linux `UDP_SEGMENT` invariants:
    /// - Only `State::Established` 1-RTT packets to `self.remote` with
    ///   `amplification.is_none()` are coalesced (never handshake, off-path
    ///   `PATH_RESPONSE`, `Closing`, or PMTU probes).
    /// - Packet 1 sets `segment_size`; if `pkt1.len() != self.max_datagram_size`
    ///   or only one packet is ready, returns `segments = 1, segment_size = 0`.
    /// - Every segment `1..k-1` has exact length `== segment_size`; the first
    ///   segment `< segment_size` ends the batch cleanly.
    pub fn poll_transmit_gso(
        &mut self,
        now: Instant,
        max_segments: usize,
        buf: &mut [u8],
    ) -> Option<GsoTransmit> {
        let max_segs = max_segments.min(MAX_GSO_SEGMENTS);
        let max_bytes = buf.len().min(MAX_GSO_BYTES);
        if max_segs == 0 || max_bytes < MIN_PACKET_ROOM {
            return None;
        }
        let mut out = SliceBuf::new(&mut buf[..max_bytes]);
        let to = self.poll_one_datagram(now, &mut out, max_bytes)?;
        let pkt1_len = out.len();
        if max_segs == 1
            || self.state != State::Established
            || to != self.remote
            || self.amplification.is_some()
            || pkt1_len != self.max_datagram_size
            || pkt1_len > usize::from(u16::MAX)
        {
            return Some(GsoTransmit {
                to,
                len: pkt1_len,
                segment_size: 0,
                segments: 1,
            });
        }
        let segment_size = pkt1_len;
        let mut segments: usize = 1;
        let (window, srtt) = (self.recovery.cc.window(), self.recovery.rtt.smoothed);
        let mut pacer_refilled = false;
        let mut paced_segs_remaining = 0u64;
        while segments < max_segs && max_bytes - out.len() >= segment_size {
            if self
                .path_response
                .is_some_and(|(dest, _, _)| dest != self.remote)
            {
                break;
            }
            let Some(seg_len) = self.poll_gso_segment(
                now,
                &mut out,
                segment_size,
                window,
                srtt,
                &mut pacer_refilled,
                &mut paced_segs_remaining,
            ) else {
                break;
            };
            segments += 1;
            if seg_len < segment_size {
                break;
            }
        }
        let total_len = out.len();
        Some(GsoTransmit {
            to,
            len: total_len,
            segment_size: if segments > 1 { segment_size as u16 } else { 0 },
            segments: segments as u16,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_gso_segment(
        &mut self,
        now: Instant,
        buf: &mut impl WriteBuf,
        segment_size: usize,
        window: u64,
        srtt: Duration,
        pacer_refilled: &mut bool,
        paced_segs_remaining: &mut u64,
    ) -> Option<usize> {
        if let Some(keys) = &mut self.one_rtt {
            if keys.exhausted() {
                return None;
            }
            if keys.update_due() && keys.initiate_update(self.recovery.largest_acked(Space::Data)) {
                self.previous_keys_until = Some(now + 3 * self.recovery.pto());
            }
        }
        let probing = self.spaces[Space::Data.index()].probes > 0;
        let window_open = self.recovery.cc.available() >= segment_size as u64;
        let wants_data = self.wants_elicit_data_in_data_space();
        let paced = if !probing && window_open && wants_data {
            if !*pacer_refilled {
                *pacer_refilled = true;
                *paced_segs_remaining =
                    self.recovery
                        .pacer
                        .burst_allowance(segment_size as u64, window, srtt, now);
            }
            if *paced_segs_remaining > 0 {
                self.pacing_until = None;
                false
            } else {
                match self.recovery.pacer.delay_without_refill(
                    segment_size as u64,
                    window,
                    srtt,
                    now,
                ) {
                    Some(at) => {
                        self.pacing_until = Some(at);
                        true
                    }
                    None => {
                        self.pacing_until = None;
                        false
                    }
                }
            }
        } else {
            if !wants_data {
                self.pacing_until = None;
            }
            false
        };
        let may_elicit = probing || (window_open && !paced);
        if !self.wants_to_send(Space::Data, may_elicit, now) {
            return None;
        }
        let seg_start = buf.len();
        let packet = self.build(Space::Data, buf, seg_start + segment_size, may_elicit, now)?;
        let in_flight = packet.eliciting || packet.padded;
        self.seal(packet, buf, now);
        let seg_len = buf.len() - seg_start;
        debug_assert!(seg_len > 0 && seg_len <= segment_size);
        if in_flight && *pacer_refilled && seg_len == segment_size {
            *paced_segs_remaining = paced_segs_remaining.saturating_sub(1);
            debug_assert_eq!(
                *paced_segs_remaining,
                self.recovery.pacer.tokens() / (segment_size as u64)
            );
        }
        self.stats.bytes_sent += seg_len as u64;
        Some(seg_len)
    }

    fn poll_one_datagram(
        &mut self,
        now: Instant,
        buf: &mut impl WriteBuf,
        max_bytes: usize,
    ) -> Option<SocketAddr> {
        let start = buf.len();
        match self.state {
            State::Draining { .. } | State::Closed => return None,
            State::Closing { .. } => {
                let mut limit = self.max_datagram_size.min(max_bytes);
                if let Some((received, sent)) = self.amplification {
                    limit = limit.min((3 * received).saturating_sub(sent) as usize);
                }
                if limit < MIN_PACKET_ROOM || !std::mem::take(&mut self.close_pending) {
                    return None;
                }
                self.write_close(buf, start + limit, now);
                return self.finish_datagram(buf, start);
            }
            State::Handshake => {
                if self.expire_handshake_if_due(now) {
                    return None;
                }
            }
            State::Established => {}
        }
        if let Some(keys) = &mut self.one_rtt {
            // RFC 9001 section 6.6: enforce AEAD key-usage limit before any 1-RTT send.
            if keys.exhausted() {
                self.close_with(
                    TransportError::new(code::AEAD_LIMIT_REACHED, "key usage limit"),
                    now,
                );
                return self.poll_one_datagram(now, buf, max_bytes);
            }
            if self.handshake_complete
                && keys.update_due()
                && keys.initiate_update(self.recovery.largest_acked(Space::Data))
            {
                self.previous_keys_until = Some(now + 3 * self.recovery.pto());
            }
        }
        // RFC 9000 section 8.2.2: answer an off-path PATH_CHALLENGE on the path
        // it arrived on, respecting a destination-specific amplification allowance,
        // padding to MIN_DATAGRAM_SIZE when allowed, and leaving active-path
        // recovery/congestion state untouched.
        if self.state == State::Established
            && self.has_keys(Space::Data)
            && let Some((dest, _, _)) = self.path_response
            && dest != self.remote
        {
            let (dest, data, probe_len) = self.path_response.take().expect("checked");
            let probe_limit = probe_len
                .saturating_mul(3)
                .min(self.max_datagram_size)
                .min(max_bytes);
            if probe_limit >= MIN_PACKET_ROOM {
                let layout = self.write_header(Space::Data, buf);
                frame::write_path_response_to(buf, &data);
                pad_for_sample(buf, layout.pn_at);
                if probe_limit >= MIN_DATAGRAM_SIZE
                    && (buf.len() - layout.start) + TAG_LEN < MIN_DATAGRAM_SIZE
                {
                    buf.resize_zero(layout.start + MIN_DATAGRAM_SIZE - TAG_LEN);
                }
                if (buf.len() - layout.start) + TAG_LEN <= probe_limit {
                    self.protect(layout, buf);
                    self.recovery.record_sent_pn(Space::Data, layout.pn);
                    let size = buf.len() - layout.start;
                    self.stats.packets_sent += 1;
                    self.stats.bytes_sent += size as u64;
                    self.trace.record_at(
                        now,
                        "tx off-path PATH_RESPONSE pn={a} size={b}",
                        layout.pn,
                        size as u64,
                    );
                    return Some(dest);
                }
                buf.truncate(layout.start);
                self.spaces[Space::Data.index()].next_pn -= 1;
            }
        }
        // RFC 8899 DPLPMTUD: send standalone padded 1-RTT probe (PING + PADDING)
        // at target size once Established and path-confirmed by a 1-RTT ACK.
        if self.state == State::Established
            && self.amplification.is_none()
            && self.has_keys(Space::Data)
            && let PmtuState::Probing {
                target,
                sent,
                in_flight_pn: None,
                ..
            } = self.pmtu
            && sent < PMTU_MAX_PROBES
            && target <= max_bytes
            && self.recovery.cc.available() >= target as u64
        {
            let layout = self.write_header(Space::Data, buf);
            frame::write_ping_to(buf);
            let payload_end = layout.start + target - TAG_LEN;
            if buf.len() < payload_end {
                buf.resize_zero(payload_end);
            }
            self.protect(layout, buf);
            let size = buf.len() - layout.start;
            debug_assert_eq!(size, target);
            self.stats.packets_sent += 1;
            self.trace
                .record_at(now, "tx PMTU probe pn={a} size={b}", layout.pn, size as u64);
            if self.idle_restart_on_send {
                self.reset_idle_deadline(now);
                self.idle_restart_on_send = false;
            }
            self.recovery.on_packet_sent(
                Space::Data,
                SentPacket {
                    pn: layout.pn,
                    time_sent: now,
                    size: size as u64,
                    ack_eliciting: true,
                    // RFC 9000 section 14.4: PMTU probes count toward bytes in
                    // flight and pacer tokens, while `pmtu_probe: true` keeps
                    // probe loss from triggering congestion control and uses
                    // `probe_deadline` instead of arming PTO.
                    in_flight: true,
                    pmtu_probe: true,
                    frames: SentFrames::from_frame(SentFrame::Ping),
                },
            );
            self.pmtu = PmtuState::Probing {
                target,
                sent: sent + 1,
                in_flight_pn: Some(layout.pn),
                probe_deadline: Some(now + self.recovery.pto()),
            };
            return self.finish_datagram(buf, start);
        }
        let mut limit = self.max_datagram_size.min(max_bytes);
        if let Some((received, sent)) = self.amplification {
            limit = limit.min((3 * received).saturating_sub(sent) as usize);
        }
        if limit < MIN_PACKET_ROOM {
            return None;
        }
        let end_limit = start + limit;

        let probing = self.spaces.iter().any(|s| s.probes > 0);
        let window_open = self.recovery.cc.available() >= limit as u64;
        // Only consult the pacer when there is congestion-controlled work to
        // send, so idle drain calls do not arm `pacing_until`.
        let wants_data = self.wants_elicit_data();
        let paced = if self.handshake_complete && !probing && window_open && wants_data {
            let (window, srtt) = (self.recovery.cc.window(), self.recovery.rtt.smoothed);
            match self.recovery.pacer.delay(limit as u64, window, srtt, now) {
                Some(at) => {
                    self.pacing_until = Some(at);
                    true
                }
                None => {
                    self.pacing_until = None;
                    false
                }
            }
        } else {
            if !wants_data {
                self.pacing_until = None;
            }
            false
        };
        let may_elicit = probing || (window_open && !paced);

        let mut pad = false;
        let mut pending: Option<Unsealed> = None;
        for space in Space::ALL {
            if end_limit.saturating_sub(buf.len()) < MIN_PACKET_ROOM
                || !self.wants_to_send(space, may_elicit, now)
            {
                continue;
            }
            if let Some(packet) = pending.take() {
                self.seal(packet, buf, now);
            }
            // An ack-eliciting Initial needs room for 1200 bytes of padding.
            let elicit = may_elicit && (space != Space::Initial || limit >= MIN_DATAGRAM_SIZE);
            if let Some(packet) = self.build(space, buf, end_limit, elicit, now) {
                pad |= space == Space::Initial && packet.eliciting;
                pending = Some(packet);
            }
        }
        let mut last = pending?;
        if pad && (buf.len() - start) + TAG_LEN < MIN_DATAGRAM_SIZE {
            buf.resize_zero(start + MIN_DATAGRAM_SIZE - TAG_LEN);
            last.padded = true;
        }
        self.seal(last, buf, now);
        self.finish_datagram(buf, start)
    }

    fn finish_datagram(&mut self, buf: &impl WriteBuf, start: usize) -> Option<SocketAddr> {
        let written = buf.len() - start;
        if written == 0 {
            return None;
        }
        self.stats.bytes_sent += written as u64;
        if let Some((_, sent)) = &mut self.amplification {
            *sent += written as u64;
        }
        Some(self.remote)
    }

    fn has_keys(&self, space: Space) -> bool {
        match space {
            Space::Data => self.handshake_complete && self.one_rtt.is_some(),
            _ => self.spaces[space.index()].keys.is_some(),
        }
    }

    #[inline]
    fn wants_elicit_data_in_data_space(&self) -> bool {
        let s = &self.spaces[Space::Data.index()];
        !s.discarded
            && self.has_keys(Space::Data)
            && (s.has_crypto()
                || self.handshake_done_pending
                || self.path_response.is_some()
                || self.path_challenge_pending
                || !self.retire_pending.is_empty()
                || self.issued.iter().any(|i| i.announce)
                || self.streams.wants_to_send())
    }

    fn wants_elicit_data(&self) -> bool {
        Space::ALL.into_iter().any(|space| {
            let s = &self.spaces[space.index()];
            !s.discarded
                && self.has_keys(space)
                && (s.has_crypto()
                    || (space == Space::Data
                        && (self.handshake_done_pending
                            || self.path_response.is_some()
                            || self.path_challenge_pending
                            || !self.retire_pending.is_empty()
                            || self.issued.iter().any(|i| i.announce)
                            || self.streams.wants_to_send())))
        })
    }

    fn wants_to_send(&self, space: Space, may_elicit: bool, now: Instant) -> bool {
        let s = &self.spaces[space.index()];
        if s.discarded || !self.has_keys(space) {
            return false;
        }
        if s.ack_due(now) {
            return true;
        }
        if !may_elicit {
            return false;
        }
        s.has_crypto()
            || s.probes > 0
            || (space == Space::Data
                && (self.handshake_done_pending
                    || self.path_response.is_some()
                    || self.path_challenge_pending
                    || !self.retire_pending.is_empty()
                    || self.issued.iter().any(|i| i.announce)
                    || self.streams.wants_to_send()))
    }

    fn write_header(&mut self, space: Space, buf: &mut impl WriteBuf) -> Layout {
        let start = buf.len();
        let pn = self.spaces[space.index()].next_pn;
        self.spaces[space.index()].next_pn += 1;
        let pn_len = packet::packet_number_len(pn, self.recovery.largest_acked(space));
        let dcid = self.remote_cid.1;
        if space == Space::Data {
            let phase = self.one_rtt.as_ref().expect("1-RTT keys").phase();
            // The spin bit stays off (section 17.4 allows disabling it).
            let pn_at = packet::write_short_header_to(buf, &dcid, false, phase, pn, pn_len);
            Layout {
                space,
                start,
                length_at: None,
                pn_at,
                header_end: buf.len(),
                pn,
            }
        } else {
            let kind = if space == Space::Initial {
                Kind::Initial
            } else {
                Kind::Handshake
            };
            let scid = self.issued[0].id;
            let (length_at, pn_at) =
                packet::write_long_header_to(buf, kind, &dcid, &scid, pn, pn_len);
            Layout {
                space,
                start,
                length_at: Some(length_at),
                pn_at,
                header_end: buf.len(),
                pn,
            }
        }
    }

    fn build(
        &mut self,
        space: Space,
        buf: &mut impl WriteBuf,
        end_limit: usize,
        elicit: bool,
        now: Instant,
    ) -> Option<Unsealed> {
        let i = space.index();
        let layout = self.write_header(space, buf);
        let max = end_limit - TAG_LEN;
        let mut frames = SentFrames::new();
        let mut eliciting = false;

        if self.spaces[i].has_ack()
            && let Some(largest) = self.spaces[i].write_ack_capped(
                buf,
                ACK_DELAY_EXPONENT,
                now,
                max.saturating_sub(buf.len()),
            )
        {
            frames.push(SentFrame::Ack { largest });
        }
        if elicit {
            // CRYPTO: lost data first, then new (SendStream orders them).
            loop {
                let room = max.saturating_sub(buf.len() + 1 + 8 + 4);
                if room < 16 {
                    break;
                }
                let crypto = &mut self.spaces[i].crypto_send;
                let Some(chunk) = crypto.next_chunk(room, u64::MAX).filter(|c| c.len > 0) else {
                    break;
                };
                frame::write_crypto_header_to(buf, chunk.offset, chunk.len);
                crypto.copy_to(chunk, buf);
                crypto.on_sent(chunk);
                frames.push(SentFrame::Crypto {
                    offset: chunk.offset,
                    len: chunk.len as u64,
                });
                eliciting = true;
            }
            if space == Space::Data {
                eliciting |= self.write_data_frames(buf, max, &mut frames);
            }
            if self.spaces[i].probes > 0 {
                self.spaces[i].probes -= 1;
                if !eliciting && buf.len() < max {
                    frame::write_ping_to(buf);
                    frames.push(SentFrame::Ping);
                    eliciting = true;
                }
            }
        }
        // RFC 9000 section 13.2.4: periodically elicit an ACK with a PING
        // after consecutive ACK only packets (when no ack eliciting packet is
        // already in flight) so peer ACKs advance `ack_floor` and keep ranges
        // bounded.
        if !eliciting
            && elicit
            && space == Space::Data
            && !frames.is_empty()
            && self.spaces[i].consecutive_ack_only >= super::space::ACK_ONLY_PING_THRESHOLD
            && !self.recovery.ack_eliciting_in_flight(space)
            && buf.len() < max
        {
            frame::write_ping_to(buf);
            frames.push(SentFrame::Ping);
            eliciting = true;
        }
        if buf.len() == layout.header_end {
            // Nothing fit after all; give the packet number back.
            buf.truncate(layout.start);
            self.spaces[i].next_pn -= 1;
            return None;
        }
        if eliciting {
            self.spaces[i].consecutive_ack_only = 0;
        } else {
            self.spaces[i].consecutive_ack_only =
                self.spaces[i].consecutive_ack_only.saturating_add(1);
        }
        pad_for_sample(buf, layout.pn_at);
        Some(Unsealed {
            layout,
            eliciting,
            padded: false,
            frames,
        })
    }

    /// 1-RTT-only frames; returns whether any was written.
    fn write_data_frames(
        &mut self,
        buf: &mut impl WriteBuf,
        max: usize,
        frames: &mut SentFrames,
    ) -> bool {
        let before = (buf.len(), frames.len());
        let fits = |len: usize, n: usize| len + n <= max;
        if self.handshake_done_pending && fits(buf.len(), 1) {
            frame::write_handshake_done_to(buf);
            frames.push(SentFrame::HandshakeDone);
            self.handshake_done_pending = false;
        }
        if fits(buf.len(), 9)
            && self
                .path_response
                .is_some_and(|(dest, _, _)| dest == self.remote)
            && let Some((_, data, _)) = self.path_response.take()
        {
            frame::write_path_response_to(buf, &data);
        }
        if self.path_challenge_pending
            && fits(buf.len(), 9)
            && let Some(data) = self.path_challenge
        {
            frame::write_path_challenge_to(buf, &data);
            frames.push(SentFrame::PathChallenge);
            self.path_challenge_pending = false;
        }
        for issued in self.issued.iter_mut().filter(|i| i.announce) {
            if !fits(buf.len(), 1 + 8 + 8 + 1 + 20 + 16) {
                break;
            }
            let token = cid::reset_token(&self.config.reset_key, &issued.id);
            frame::write_new_connection_id_to(buf, issued.sequence, 0, &issued.id, &token);
            frames.push(SentFrame::NewConnectionId {
                sequence: issued.sequence,
            });
            issued.announce = false;
        }
        while fits(buf.len(), 9)
            && let Some(sequence) = self.retire_pending.pop()
        {
            frame::write_retire_connection_id_to(buf, sequence);
            frames.push(SentFrame::RetireConnectionId { sequence });
        }
        self.streams.write_frames_to(buf, max, frames);
        (buf.len(), frames.len()) != before
    }

    fn protect(&mut self, l: Layout, buf: &mut impl WriteBuf) {
        if let Some(at) = l.length_at {
            let length = buf.len() - l.pn_at + TAG_LEN;
            packet::patch_length(buf.as_mut_slice(), at, length);
        }
        match l.space {
            Space::Data => self.one_rtt.as_mut().expect("1-RTT keys").seal_to(
                buf,
                l.start,
                l.pn_at,
                l.header_end,
                l.pn,
            ),
            space => {
                let keys = self.spaces[space.index()].keys.as_ref().expect("keys");
                crypto::seal_to(
                    buf,
                    l.start,
                    l.pn_at,
                    l.header_end,
                    l.pn,
                    &*keys.local.packet,
                    &*keys.local.header,
                );
            }
        }
    }

    fn seal(&mut self, p: Unsealed, buf: &mut impl WriteBuf, now: Instant) {
        let l = p.layout;
        self.protect(l, buf);
        self.stats.packets_sent += 1;
        let size = (buf.len() - l.start) as u64;
        self.trace.record_at(
            now,
            match l.space {
                Space::Initial => "tx Initial pn={a} size={b}",
                Space::Handshake => "tx Handshake pn={a} size={b}",
                Space::Data => "tx 1-RTT pn={a} size={b}",
            },
            l.pn,
            size,
        );
        if p.eliciting && self.idle_restart_on_send {
            self.reset_idle_deadline(now);
            self.idle_restart_on_send = false;
        }
        self.recovery.on_packet_sent(
            l.space,
            SentPacket {
                pn: l.pn,
                time_sent: now,
                size,
                ack_eliciting: p.eliciting,
                in_flight: p.eliciting || p.padded,
                pmtu_probe: false,
                frames: p.frames,
            },
        );
    }

    /// Section 10.2.3: CONNECTION_CLOSE in every space the peer might be
    /// reading. Before the handshake completes that is Initial and
    /// Handshake, where an application close becomes APPLICATION_ERROR.
    fn write_close(&mut self, buf: &mut impl WriteBuf, end_limit: usize, now: Instant) {
        let Some(close) = self.close.clone() else {
            return;
        };
        let spaces: &[Space] = if self.handshake_complete {
            &[Space::Data]
        } else {
            &[Space::Initial, Space::Handshake]
        };
        for &space in spaces {
            if !self.has_keys(space)
                || self.spaces[space.index()].discarded
                || end_limit.saturating_sub(buf.len()) < MIN_PACKET_ROOM
            {
                continue;
            }
            let layout = self.write_header(space, buf);
            let Some(room) = end_limit.checked_sub(layout.header_end + TAG_LEN + 24) else {
                buf.truncate(layout.start);
                self.spaces[space.index()].next_pn -= 1;
                break;
            };
            if close.application && space != Space::Data {
                frame::write_connection_close_to(buf, false, code::APPLICATION_ERROR, 0, b"");
            } else {
                let reason = &close.reason[..close.reason.len().min(room)];
                frame::write_connection_close_to(
                    buf,
                    close.application,
                    close.error,
                    close.frame_type,
                    reason,
                );
            }
            pad_for_sample(buf, layout.pn_at);
            self.protect(layout, buf);
            self.stats.packets_sent += 1;
            self.trace.record_at(
                now,
                "tx CONNECTION_CLOSE pn={a} space={b}",
                layout.pn,
                space.index() as u64,
            );
        }
    }
}

/// RFC 9001 section 5.4.2: packet number plus payload must leave a full
/// header protection sample; PADDING frames make up the difference.
fn pad_for_sample(buf: &mut impl WriteBuf, pn_at: usize) {
    let min_end = pn_at + crypto::MIN_PAYLOAD_WITH_PN;
    if buf.len() < min_end {
        buf.resize_zero(min_end);
    }
}
