//! Sending: one datagram per [`Connection::poll_transmit`] call, holding up
//! to one packet per space, coalesced Initial, Handshake, then 1-RTT
//! (RFC 9000 section 12.2).
//!
//! Limits applied, in order: the anti-amplification allowance of an
//! unvalidated path (section 8.1), then the congestion window and pacer
//! (RFC 9002 section 7), which ACK-only packets and PTO probes bypass. A
//! datagram with an ack-eliciting Initial is padded to 1200 bytes (section
//! 14.1). The last packet of a datagram stays unsealed until the datagram
//! is complete, so that padding can go inside it.

use std::{net::SocketAddr, time::Instant};

use super::{Connection, MIN_DATAGRAM_SIZE, State};
use crate::{
    cid,
    crypto::{self, TAG_LEN},
    error::{TransportError, code},
    frame,
    packet::{self, Kind},
    recovery::{SentFrame, SentPacket, Space},
};

/// Our ack_delay_exponent: the default, 3.
const ACK_DELAY_EXPONENT: u32 = 3;
/// The smallest room worth starting a packet in.
const MIN_PACKET_ROOM: usize = 64;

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
    frames: Vec<SentFrame>,
}

impl Connection {
    /// Writes the next datagram into `buf` and returns where to send it,
    /// or `None` when there is nothing to send now.
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<SocketAddr> {
        buf.clear();
        match self.state {
            State::Draining { .. } | State::Closed => return None,
            State::Closing { .. } => {
                let mut limit = self.max_datagram_size;
                if let Some((received, sent)) = self.amplification {
                    limit = limit.min((3 * received).saturating_sub(sent) as usize);
                }
                if limit < MIN_PACKET_ROOM || !std::mem::take(&mut self.close_pending) {
                    return None;
                }
                self.write_close(buf, limit);
                return self.finish_datagram(buf);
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
                return self.poll_transmit(now, buf);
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
            let probe_limit = probe_len.saturating_mul(3).min(self.max_datagram_size);
            if probe_limit >= MIN_PACKET_ROOM {
                let layout = self.write_header(Space::Data, buf);
                frame::write_path_response(buf, &data);
                pad_for_sample(buf, layout.pn_at);
                if probe_limit >= MIN_DATAGRAM_SIZE && buf.len() + TAG_LEN < MIN_DATAGRAM_SIZE {
                    buf.resize(MIN_DATAGRAM_SIZE - TAG_LEN, 0);
                }
                if buf.len() + TAG_LEN <= probe_limit {
                    self.protect(layout, buf);
                    self.stats.packets_sent += 1;
                    self.stats.bytes_sent += buf.len() as u64;
                    self.trace.record(
                        "tx off-path PATH_RESPONSE pn={a} size={b}",
                        layout.pn,
                        (buf.len() - layout.start) as u64,
                    );
                    return Some(dest);
                }
                buf.truncate(layout.start);
                self.spaces[Space::Data.index()].next_pn -= 1;
            }
        }
        let mut limit = self.max_datagram_size;
        if let Some((received, sent)) = self.amplification {
            limit = limit.min((3 * received).saturating_sub(sent) as usize);
        }
        if limit < MIN_PACKET_ROOM {
            return None;
        }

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
            if limit.saturating_sub(buf.len()) < MIN_PACKET_ROOM
                || !self.wants_to_send(space, may_elicit, now)
            {
                continue;
            }
            if let Some(packet) = pending.take() {
                self.seal(packet, buf, now);
            }
            // An ack-eliciting Initial needs room for 1200 bytes of padding.
            let elicit = may_elicit && (space != Space::Initial || limit >= MIN_DATAGRAM_SIZE);
            if let Some(packet) = self.build(space, buf, limit, elicit, now) {
                pad |= space == Space::Initial && packet.eliciting;
                pending = Some(packet);
            }
        }
        let mut last = pending?;
        if pad && buf.len() + TAG_LEN < MIN_DATAGRAM_SIZE {
            buf.resize(MIN_DATAGRAM_SIZE - TAG_LEN, 0);
            last.padded = true;
        }
        self.seal(last, buf, now);
        self.finish_datagram(buf)
    }

    fn finish_datagram(&mut self, buf: &[u8]) -> Option<SocketAddr> {
        if buf.is_empty() {
            return None;
        }
        self.stats.bytes_sent += buf.len() as u64;
        if let Some((_, sent)) = &mut self.amplification {
            *sent += buf.len() as u64;
        }
        Some(self.remote)
    }

    fn has_keys(&self, space: Space) -> bool {
        match space {
            Space::Data => self.handshake_complete && self.one_rtt.is_some(),
            _ => self.spaces[space.index()].keys.is_some(),
        }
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

    fn write_header(&mut self, space: Space, buf: &mut Vec<u8>) -> Layout {
        let start = buf.len();
        let pn = self.spaces[space.index()].next_pn;
        self.spaces[space.index()].next_pn += 1;
        let pn_len = packet::packet_number_len(pn, self.recovery.largest_acked(space));
        let dcid = self.remote_cid.1;
        if space == Space::Data {
            let phase = self.one_rtt.as_ref().expect("1-RTT keys").phase();
            // The spin bit stays off (section 17.4 allows disabling it).
            let pn_at = packet::write_short_header(buf, &dcid, false, phase, pn, pn_len);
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
            let (length_at, pn_at) = packet::write_long_header(buf, kind, &dcid, &scid, pn, pn_len);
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
        buf: &mut Vec<u8>,
        limit: usize,
        elicit: bool,
        now: Instant,
    ) -> Option<Unsealed> {
        let i = space.index();
        let layout = self.write_header(space, buf);
        let max = limit - TAG_LEN;
        let mut frames = Vec::new();
        let mut eliciting = false;

        if self.spaces[i].has_ack()
            && buf.len() + self.spaces[i].ack_size() <= max
            && let Some(largest) = self.spaces[i].write_ack(buf, ACK_DELAY_EXPONENT, now)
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
                frame::write_crypto_header(buf, chunk.offset, chunk.len);
                crypto.copy(chunk, buf);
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
                    frame::write_ping(buf);
                    frames.push(SentFrame::Ping);
                    eliciting = true;
                }
            }
        }
        if buf.len() == layout.header_end {
            // Nothing fit after all; give the packet number back.
            buf.truncate(layout.start);
            self.spaces[i].next_pn -= 1;
            return None;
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
        buf: &mut Vec<u8>,
        max: usize,
        frames: &mut Vec<SentFrame>,
    ) -> bool {
        let before = (buf.len(), frames.len());
        let fits = |buf: &Vec<u8>, n: usize| buf.len() + n <= max;
        if self.handshake_done_pending && fits(buf, 1) {
            frame::write_handshake_done(buf);
            frames.push(SentFrame::HandshakeDone);
            self.handshake_done_pending = false;
        }
        if fits(buf, 9)
            && self
                .path_response
                .is_some_and(|(dest, _, _)| dest == self.remote)
            && let Some((_, data, _)) = self.path_response.take()
        {
            frame::write_path_response(buf, &data);
        }
        if self.path_challenge_pending
            && fits(buf, 9)
            && let Some(data) = self.path_challenge
        {
            frame::write_path_challenge(buf, &data);
            frames.push(SentFrame::PathChallenge);
            self.path_challenge_pending = false;
        }
        for issued in self.issued.iter_mut().filter(|i| i.announce) {
            if !fits(buf, 1 + 8 + 8 + 1 + 20 + 16) {
                break;
            }
            let token = cid::reset_token(&self.config.reset_key, &issued.id);
            frame::write_new_connection_id(buf, issued.sequence, 0, &issued.id, &token);
            frames.push(SentFrame::NewConnectionId {
                sequence: issued.sequence,
            });
            issued.announce = false;
        }
        while fits(buf, 9)
            && let Some(sequence) = self.retire_pending.pop()
        {
            frame::write_retire_connection_id(buf, sequence);
            frames.push(SentFrame::RetireConnectionId { sequence });
        }
        self.streams.write_frames(buf, max, frames);
        (buf.len(), frames.len()) != before
    }

    fn protect(&mut self, l: Layout, buf: &mut Vec<u8>) {
        if let Some(at) = l.length_at {
            let length = buf.len() - l.pn_at + TAG_LEN;
            packet::patch_length(buf, at, length);
        }
        match l.space {
            Space::Data => self.one_rtt.as_mut().expect("1-RTT keys").seal(
                buf,
                l.start,
                l.pn_at,
                l.header_end,
                l.pn,
            ),
            space => {
                let keys = self.spaces[space.index()].keys.as_ref().expect("keys");
                crypto::seal(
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

    fn seal(&mut self, p: Unsealed, buf: &mut Vec<u8>, now: Instant) {
        let l = p.layout;
        self.protect(l, buf);
        self.stats.packets_sent += 1;
        self.trace.record(
            match l.space {
                Space::Initial => "tx Initial pn={a} size={b}",
                Space::Handshake => "tx Handshake pn={a} size={b}",
                Space::Data => "tx 1-RTT pn={a} size={b}",
            },
            l.pn,
            (buf.len() - l.start) as u64,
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
                size: (buf.len() - l.start) as u64,
                ack_eliciting: p.eliciting,
                in_flight: p.eliciting || p.padded,
                frames: p.frames,
            },
        );
    }

    /// Section 10.2.3: CONNECTION_CLOSE in every space the peer might be
    /// reading. Before the handshake completes that is Initial and
    /// Handshake, where an application close becomes APPLICATION_ERROR.
    fn write_close(&mut self, buf: &mut Vec<u8>, limit: usize) {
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
                || limit.saturating_sub(buf.len()) < MIN_PACKET_ROOM
            {
                continue;
            }
            let layout = self.write_header(space, buf);
            let Some(room) = limit.checked_sub(layout.header_end + TAG_LEN + 24) else {
                buf.truncate(layout.start);
                self.spaces[space.index()].next_pn -= 1;
                break;
            };
            if close.application && space != Space::Data {
                frame::write_connection_close(buf, false, code::APPLICATION_ERROR, 0, b"");
            } else {
                let reason = &close.reason[..close.reason.len().min(room)];
                frame::write_connection_close(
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
            self.trace.record(
                "tx CONNECTION_CLOSE pn={a} space={b}",
                layout.pn,
                space.index() as u64,
            );
        }
    }
}

/// RFC 9001 section 5.4.2: packet number plus payload must leave a full
/// header protection sample; PADDING frames make up the difference.
fn pad_for_sample(buf: &mut Vec<u8>, pn_at: usize) {
    let min_end = pn_at + crypto::MIN_PAYLOAD_WITH_PN;
    if buf.len() < min_end {
        buf.resize(min_end, 0);
    }
}
