//! Receiving: splitting a datagram into its coalesced packets (RFC 9000
//! section 12.2), removing protection, and handling each frame.

use std::{net::SocketAddr, time::Instant};

use rustls::quic::KeyChange;

use super::{
    CidEvent, Close, Connection, Issued, MAX_ACK_DELAY, MAX_CRYPTO_BUFFER, MAX_ISSUED_CIDS,
    MAX_PEER_IDLE, MAX_RETIRE_PENDING, MIN_DATAGRAM_SIZE, PMTU_TARGET_V4, PMTU_TARGET_V6,
    PmtuState, State,
};
use crate::{
    cid::{self, LOCAL_CID_LEN},
    crypto::{self, OneRttKeys, Opened},
    error::{TransportError, code},
    frame::{self, Frame, kind},
    packet::{self, ConnectionId, Kind, Parsed},
    params::TransportParams,
    recovery::{SentFrame, Space},
    varint::Reader,
};

impl Connection {
    /// Handles one UDP datagram from `remote`.
    pub fn handle_datagram(&mut self, remote: SocketAddr, datagram: &mut [u8], now: Instant) {
        match self.state {
            State::Draining { .. } | State::Closed => return,
            State::Closing { .. } => {
                // Section 10.2.1: answer with the close again.
                self.close_pending = true;
                return;
            }
            _ => {}
        }
        if self.expire_handshake_if_due(now) {
            return;
        }
        let datagram_len = datagram.len() as u64;
        if remote == self.remote
            && let Some((received, _)) = &mut self.amplification
        {
            *received += datagram_len;
        }
        self.stats.bytes_received += datagram_len;
        let mut first_dcid = None;
        let mut offset = 0;
        while offset < datagram.len() {
            let packet = &mut datagram[offset..];
            let Some(Parsed::Packet(header)) = packet::parse(packet, LOCAL_CID_LEN) else {
                break;
            };
            let (kind, dcid, pn_offset, end) =
                (header.kind, header.dcid, header.pn_offset, header.end);
            // Section 12.2: later packets for another connection are ignored.
            if *first_dcid.get_or_insert(dcid) != dcid {
                break;
            }
            self.current_dcid = dcid;
            if let Err(error) = self.handle_packet(
                remote,
                kind,
                &mut packet[..end],
                pn_offset,
                datagram_len,
                now,
            ) {
                self.trace.record_at(
                    now,
                    "protocol error code={a:x} frame={b:x}",
                    error.code,
                    error.frame_type,
                );
                self.close_with(error, now);
            }
            if self.is_closing() {
                return;
            }
            offset += end;
        }
    }

    fn handle_packet(
        &mut self,
        remote: SocketAddr,
        kind: Kind,
        packet: &mut [u8],
        pn_offset: usize,
        datagram_len: u64,
        now: Instant,
    ) -> Result<(), TransportError> {
        let space = match kind {
            Kind::Initial => Space::Initial,
            Kind::Handshake => Space::Handshake,
            // RFC 9001 section 5.7: no 1-RTT before the handshake completes.
            Kind::OneRtt if self.handshake_complete => Space::Data,
            // 0-RTT is refused (max_early_data_size is 0).
            _ => return Ok(()),
        };
        // Only a validated client may move, and only in 1-RTT (section 9).
        if remote != self.remote && space != Space::Data {
            return Ok(());
        }
        let largest = self.spaces[space.index()].largest_received();
        let (unmasked, len) = if space == Space::Data {
            let keys = self.one_rtt.as_mut().expect("handshake complete");
            let Some(unmasked) = crypto::unmask(packet, pn_offset, largest, keys.header_remote())
            else {
                return Ok(());
            };
            let Some((len, opened)) = keys.open(packet, &unmasked) else {
                return Ok(());
            };
            if opened == Opened::Updated {
                self.trace.record_at(
                    now,
                    "key update by peer (phase {a})",
                    u64::from(keys.phase()),
                    0,
                );
                // RFC 9001 section 6.5: keep the old key about 3 PTO.
                self.previous_keys_until = Some(now + 3 * self.recovery.pto());
            }
            (unmasked, len)
        } else {
            let Some(keys) = &self.spaces[space.index()].keys else {
                return Ok(());
            };
            let Some(unmasked) = crypto::unmask(packet, pn_offset, largest, &*keys.remote.header)
            else {
                return Ok(());
            };
            let Some(len) = crypto::open(packet, &unmasked, &*keys.remote.packet) else {
                self.trace.record_at(
                    now,
                    "drop: does not decrypt, space={a}",
                    space.index() as u64,
                    0,
                );
                return Ok(());
            };
            (unmasked, len)
        };
        if !unmasked.reserved_bits_clear() {
            return Err(TransportError::protocol("reserved header bits set"));
        }
        let pn = unmasked.pn;
        if self.spaces[space.index()].is_duplicate(pn) {
            self.trace.record_at(now, "drop: duplicate pn={a}", pn, 0);
            return Ok(());
        }
        self.stats.packets_received += 1;
        self.trace.record_at(
            now,
            match space {
                Space::Initial => "rx Initial pn={a} len={b}",
                Space::Handshake => "rx Handshake pn={a} len={b}",
                Space::Data => "rx 1-RTT pn={a} len={b}",
            },
            pn,
            len as u64,
        );
        if space == Space::Handshake {
            // RFC 9000 section 8.1: a Handshake packet validates the
            // address; RFC 9001 section 4.9.1: Initial keys go.
            if self.amplification.is_some() && self.path_challenge.is_none() {
                self.amplification = None;
            }
            self.discard_space(Space::Initial);
        }
        let payload = &packet[unmasked.header_end..unmasked.header_end + len];
        if payload.is_empty() {
            // Section 12.4: a packet carries at least one frame.
            return Err(TransportError::protocol("packet without frames"));
        }
        let mut r = Reader::new(payload);
        let mut ack_eliciting = false;
        let mut probing = true;
        while !r.is_empty() {
            let frame = frame::parse(&mut r)?;
            if !frame.allowed_in(kind) {
                return Err(TransportError::protocol(
                    "frame not allowed in this packet type",
                ));
            }
            ack_eliciting |= frame.is_ack_eliciting();
            // Section 9.1: probing frames do not move the connection.
            probing &= matches!(
                frame,
                Frame::Padding
                    | Frame::PathChallenge(_)
                    | Frame::PathResponse(_)
                    | Frame::NewConnectionId { .. }
            );
            self.on_frame(space, remote, datagram_len as usize, frame, now)?;
            if self.is_closing() {
                return Ok(());
            }
        }
        let is_largest = largest.is_none_or(|l| pn > l);
        if !self.spaces[space.index()].discarded {
            self.spaces[space.index()].on_received(pn, ack_eliciting, now, MAX_ACK_DELAY);
        }
        self.reset_idle_deadline(now);
        self.idle_restart_on_send = true;
        if remote != self.remote && !probing && is_largest {
            self.migrate(remote, datagram_len, now);
        }
        Ok(())
    }

    /// Section 9.3: the client's address changed (a NAT rebinding, since
    /// we disabled active migration). Validate the new path before sending
    /// much to it, crediting the triggering datagram's bytes (section 8.1).
    fn migrate(&mut self, remote: SocketAddr, received: u64, now: Instant) {
        let port_only = remote.ip() == self.remote.ip();
        self.trace.record_at(
            now,
            "path change to port {a} (same IP: {b})",
            u64::from(remote.port()),
            u64::from(port_only),
        );
        self.remote = remote;
        if !port_only {
            // Section 9.4 & 14.3: a new path gets fresh congestion, RTT, and PMTU state.
            let peer_max = self
                .peer_params
                .as_ref()
                .map_or(MIN_DATAGRAM_SIZE, |p| p.max_udp_payload_size as usize);
            self.max_datagram_size = self
                .config
                .max_datagram_size
                .max(MIN_DATAGRAM_SIZE)
                .min(peer_max);
            // Retire any outstanding PMTU probe before resetting path state so
            // its bytes are not stranded in the new path's `bytes_in_flight`.
            self.retire_pmtu_probe();
            self.recovery.reset_path(self.max_datagram_size as u64);
            if self.pmtu != PmtuState::Disabled {
                self.pmtu = PmtuState::Waiting;
            }
            self.pmtu_blackhole_ptos = 0;
        }
        self.amplification = Some((received, 0));
        self.prev_path_challenge = None;
        self.path_challenge = Some(cid::random());
        self.path_challenge_pending = true;
    }

    fn on_frame(
        &mut self,
        space: Space,
        remote: SocketAddr,
        datagram_len: usize,
        frame: Frame<'_>,
        now: Instant,
    ) -> Result<(), TransportError> {
        self.trace_frame(&frame, now);
        match frame {
            Frame::Padding | Frame::Ping | Frame::DataBlocked(_) | Frame::StreamsBlocked { .. } => {
            }
            Frame::Ack(ack) => {
                let exponent = self
                    .peer_params
                    .as_ref()
                    .map_or(3, |p| p.ack_delay_exponent);
                let outcome = self
                    .recovery
                    .on_ack(space, &ack, exponent, self.handshake_complete, now)
                    .map_err(|e| e.with_frame(kind::ACK))?;
                for packet in &outcome.acked {
                    if space == Space::Data {
                        if packet.size > MIN_DATAGRAM_SIZE as u64 {
                            self.pmtu_blackhole_ptos = 0;
                        }
                        self.on_pmtu_probe_acked(packet.pn, now);
                    }
                    for frame in &packet.frames {
                        self.on_frame_acked(space, frame);
                    }
                }
                if space == Space::Data
                    && self.state == State::Established
                    && !outcome.acked.is_empty()
                {
                    let ready_to_probe = matches!(self.pmtu, PmtuState::Waiting)
                        || matches!(self.pmtu, PmtuState::Cooldown { reprobe_at } if now >= reprobe_at);
                    if ready_to_probe {
                        self.start_pmtu_probing();
                    }
                }
                self.stats.packets_lost += outcome.lost.len() as u64;
                for packet in &outcome.lost {
                    self.trace.record_at(
                        now,
                        "lost pn={a} space={b}",
                        packet.pn,
                        space.index() as u64,
                    );
                    if space == Space::Data {
                        self.on_pmtu_probe_lost(packet.pn);
                    }
                    for frame in &packet.frames {
                        self.on_frame_lost(space, frame);
                    }
                }
            }
            Frame::Crypto { offset, data } => self.on_crypto(space, offset, data, now)?,
            // Sections 19.7 and 19.20: only servers send these.
            Frame::NewToken { .. } => {
                return Err(
                    TransportError::protocol("NEW_TOKEN from a client").with_frame(kind::NEW_TOKEN)
                );
            }
            Frame::HandshakeDone => {
                return Err(TransportError::protocol("HANDSHAKE_DONE from a client")
                    .with_frame(kind::HANDSHAKE_DONE));
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                self.streams
                    .on_stream(id, offset, data, fin)
                    .map_err(|e| e.with_frame(kind::STREAM))?;
            }
            Frame::ResetStream {
                id,
                error,
                final_size,
            } => self
                .streams
                .on_reset_stream(id, error, final_size)
                .map_err(|e| e.with_frame(kind::RESET_STREAM))?,
            Frame::StopSending { id, error } => {
                self.streams
                    .on_stop_sending(id, error)
                    .map_err(|e| e.with_frame(kind::STOP_SENDING))?;
            }
            Frame::MaxData(max) => self.streams.on_max_data(max),
            Frame::MaxStreamData { id, max } => self
                .streams
                .on_max_stream_data(id, max)
                .map_err(|e| e.with_frame(kind::MAX_STREAM_DATA))?,
            Frame::MaxStreams { bidi, max } => self.streams.on_max_streams(bidi, max),
            Frame::StreamDataBlocked { id, .. } => self
                .streams
                .on_stream_data_blocked(id)
                .map_err(|e| e.with_frame(kind::STREAM_DATA_BLOCKED))?,
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                id,
                ..
            } => self
                .on_new_connection_id(sequence, retire_prior_to, id)
                .map_err(|e| e.with_frame(kind::NEW_CONNECTION_ID))?,
            Frame::RetireConnectionId { sequence } => self
                .on_retire_connection_id(sequence)
                .map_err(|e| e.with_frame(kind::RETIRE_CONNECTION_ID))?,
            Frame::PathChallenge(data) => self.path_response = Some((remote, data, datagram_len)),
            Frame::PathResponse(data) => {
                if self.path_challenge == Some(data) || self.prev_path_challenge == Some(data) {
                    self.path_challenge = None;
                    self.prev_path_challenge = None;
                    self.path_challenge_pending = false;
                    self.amplification = None;
                }
            }
            Frame::ConnectionClose {
                application,
                error,
                frame_type,
                reason,
            } => self.start_draining(
                Close {
                    application,
                    error,
                    frame_type,
                    reason: reason[..reason.len().min(256)].to_vec(),
                },
                now,
            ),
        }
        Ok(())
    }

    /// Records the frames worth seeing in a failure's trace (not PADDING).
    fn trace_frame(&mut self, frame: &Frame<'_>, now: Instant) {
        let (what, a, b) = match *frame {
            Frame::Padding => return,
            Frame::Ping => ("  PING", 0, 0),
            Frame::Ack(ref ack) => ("  ACK largest={a} delay={b}", ack.largest, ack.delay),
            Frame::Crypto { offset, data } => {
                ("  CRYPTO offset={a} len={b}", offset, data.len() as u64)
            }
            Frame::Stream { id, data, fin, .. } => (
                if fin {
                    "  STREAM id={a} len={b} FIN"
                } else {
                    "  STREAM id={a} len={b}"
                },
                id,
                data.len() as u64,
            ),
            Frame::ResetStream { id, error, .. } => ("  RESET_STREAM id={a} code={b:x}", id, error),
            Frame::StopSending { id, error } => ("  STOP_SENDING id={a} code={b:x}", id, error),
            Frame::MaxData(max) => ("  MAX_DATA {a}", max, 0),
            Frame::MaxStreamData { id, max } => ("  MAX_STREAM_DATA id={a} max={b}", id, max),
            Frame::MaxStreams { bidi, max } => {
                ("  MAX_STREAMS bidi={a} max={b}", u64::from(bidi), max)
            }
            Frame::DataBlocked(max) => ("  DATA_BLOCKED {a}", max, 0),
            Frame::StreamDataBlocked { id, max } => {
                ("  STREAM_DATA_BLOCKED id={a} max={b}", id, max)
            }
            Frame::StreamsBlocked { bidi, max } => {
                ("  STREAMS_BLOCKED bidi={a} max={b}", u64::from(bidi), max)
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                ..
            } => (
                "  NEW_CONNECTION_ID seq={a} retire_prior_to={b}",
                sequence,
                retire_prior_to,
            ),
            Frame::RetireConnectionId { sequence } => {
                ("  RETIRE_CONNECTION_ID seq={a}", sequence, 0)
            }
            Frame::PathChallenge(_) => ("  PATH_CHALLENGE", 0, 0),
            Frame::PathResponse(_) => ("  PATH_RESPONSE", 0, 0),
            Frame::NewToken { .. } => ("  NEW_TOKEN", 0, 0),
            Frame::HandshakeDone => ("  HANDSHAKE_DONE", 0, 0),
            Frame::ConnectionClose {
                error, frame_type, ..
            } => (
                "  CONNECTION_CLOSE code={a:x} frame={b:x}",
                error,
                frame_type,
            ),
        };
        self.trace.record_at(now, what, a, b);
    }

    fn start_pmtu_probing(&mut self) {
        let base_target = match self.remote.ip().to_canonical() {
            std::net::IpAddr::V4(_) => PMTU_TARGET_V4,
            std::net::IpAddr::V6(_) => PMTU_TARGET_V6,
        };
        let peer_max = self
            .peer_params
            .as_ref()
            .map_or(MIN_DATAGRAM_SIZE, |p| p.max_udp_payload_size as usize);
        let target = base_target.min(peer_max);
        if target > self.max_datagram_size {
            self.pmtu = PmtuState::Probing {
                target,
                sent: 0,
                in_flight_pn: None,
                probe_deadline: None,
            };
        } else {
            self.pmtu = PmtuState::Done;
        }
    }

    fn on_pmtu_probe_acked(&mut self, pn: u64, now: Instant) {
        if let PmtuState::Probing {
            target,
            in_flight_pn: Some(probe_pn),
            ..
        } = self.pmtu
            && pn == probe_pn
        {
            self.max_datagram_size = target;
            self.recovery.set_max_datagram_size(target as u64);
            self.pmtu = PmtuState::Done;
            self.pmtu_blackhole_ptos = 0;
            self.trace
                .record_at(now, "pmtu raised to {a} pn={b}", target as u64, pn);
        }
    }

    pub(super) fn on_frame_acked(&mut self, space: Space, frame: &SentFrame) {
        match *frame {
            SentFrame::Crypto { offset, len } => {
                if !self.spaces[space.index()].discarded {
                    self.spaces[space.index()]
                        .crypto_send
                        .on_acked(offset, len, false);
                }
            }
            SentFrame::Ack { .. }
            | SentFrame::HandshakeDone
            | SentFrame::PathChallenge
            | SentFrame::NewConnectionId { .. }
            | SentFrame::RetireConnectionId { .. }
            | SentFrame::Ping => {}
            _ => self.streams.on_frame_acked(frame),
        }
    }

    pub(super) fn on_frame_lost(&mut self, space: Space, frame: &SentFrame) {
        match *frame {
            SentFrame::Crypto { offset, len } => {
                if !self.spaces[space.index()].discarded {
                    self.spaces[space.index()]
                        .crypto_send
                        .on_lost(offset, len, false);
                }
            }
            SentFrame::HandshakeDone => self.handshake_done_pending = true,
            SentFrame::PathChallenge => self.refresh_path_challenge(),
            SentFrame::NewConnectionId { sequence } => {
                if let Some(issued) = self.issued.iter_mut().find(|i| i.sequence == sequence) {
                    issued.announce = true;
                }
            }
            SentFrame::RetireConnectionId { sequence } => {
                // Already accepted when received: always re-queue on packet loss
                // so a retirement obligation is never silently dropped.
                if !self.retire_pending.contains(&sequence) {
                    self.retire_pending.push(sequence);
                }
            }
            SentFrame::Ack { .. } | SentFrame::Ping => {}
            _ => self.streams.on_frame_lost(frame),
        }
    }

    fn on_crypto(
        &mut self,
        space: Space,
        offset: u64,
        data: &[u8],
        now: Instant,
    ) -> Result<(), TransportError> {
        let s = &mut self.spaces[space.index()];
        if s.discarded {
            return Ok(());
        }
        if space != self.read_space {
            // RFC 9001 sections 4.1.3 and 4.1.4: TLS handshake data must arrive
            // at the expected encryption level. Retransmissions of already-consumed
            // Initial bytes while awaiting Handshake are harmlessly ignored.
            if space == Space::Initial
                && self.read_space == Space::Handshake
                && offset + data.len() as u64 <= s.crypto_recv.read_offset()
            {
                return Ok(());
            }
            return Err(
                TransportError::protocol("CRYPTO data at wrong encryption level")
                    .with_frame(kind::CRYPTO),
            );
        }
        if offset + data.len() as u64 > s.crypto_recv.read_offset() + MAX_CRYPTO_BUFFER {
            return Err(TransportError::new(
                code::CRYPTO_BUFFER_EXCEEDED,
                "too much CRYPTO data ahead",
            )
            .with_frame(kind::CRYPTO));
        }
        s.crypto_recv.insert(offset, data);
        let n = s.crypto_recv.readable();
        if n == 0 {
            return Ok(());
        }
        let result = self
            .tls
            .read_hs(self.spaces[space.index()].crypto_recv.peek());
        self.spaces[space.index()].crypto_recv.consume(n);
        if let Err(error) = &result {
            caph_obs::debug!("QUIC TLS handshake with {} failed: {error}", self.remote);
            // RFC 9001 section 4.8: TLS alerts become CRYPTO_ERROR codes.
            let alert = self.tls.alert().map_or(80, u8::from); // internal_error
            return Err(TransportError::new(
                code::CRYPTO_ERROR + u64::from(alert),
                "TLS handshake failed",
            ));
        }
        self.drive_tls(now)
    }

    /// Collects TLS output into the right CRYPTO stream, installs new keys,
    /// and reacts to the peer's transport parameters and to completion.
    fn drive_tls(&mut self, now: Instant) -> Result<(), TransportError> {
        if self.peer_params.is_none()
            && let Some(raw) = self.tls.quic_transport_parameters()
        {
            let params = TransportParams::parse_client(raw)?;
            if params.initial_source_connection_id != Some(self.client_scid) {
                return Err(TransportError::new(
                    code::TRANSPORT_PARAMETER_ERROR,
                    "initial_source_connection_id mismatch",
                ));
            }
            self.apply_peer_params(params);
        }
        loop {
            let mut out = Vec::new();
            let change = self.tls.write_hs(&mut out);
            if !out.is_empty() {
                self.spaces[self.write_space.index()]
                    .crypto_send
                    .write(&out);
            }
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.spaces[Space::Handshake.index()].keys = Some(keys);
                    self.write_space = Space::Handshake;
                    self.read_space = Space::Handshake;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.one_rtt = Some(OneRttKeys::new(keys, next));
                    self.write_space = Space::Data;
                }
                None => break,
            }
        }
        if !self.handshake_complete && !self.tls.is_handshaking() {
            self.on_handshake_complete(now);
        }
        Ok(())
    }

    fn apply_peer_params(&mut self, params: TransportParams) {
        self.streams.set_peer_params(&params);
        self.recovery.max_ack_delay = std::time::Duration::from_millis(params.max_ack_delay);
        let peer_idle =
            std::time::Duration::from_millis(params.max_idle_timeout).min(MAX_PEER_IDLE);
        // Section 10.1: the smaller of the two, where zero means none.
        if !peer_idle.is_zero() && (self.idle_timeout.is_zero() || peer_idle < self.idle_timeout) {
            self.idle_timeout = peer_idle;
        }
        self.max_datagram_size = self
            .max_datagram_size
            .min(params.max_udp_payload_size as usize);
        self.peer_params = Some(params);
    }

    /// RFC 9001 section 4.1.2: a server's handshake is confirmed when it
    /// completes.
    fn on_handshake_complete(&mut self, now: Instant) {
        self.trace.record_at(
            now,
            "handshake complete after {a}ms",
            self.age(now).as_millis() as u64,
            0,
        );
        self.handshake_complete = true;
        self.read_space = Space::Data;
        self.state = State::Established;
        self.handshake_done_pending = true;
        if self.path_challenge.is_none() {
            self.amplification = None;
        }
        // RFC 9001 section 4.9.2.
        self.discard_space(Space::Handshake);
        self.discard_space(Space::Initial);
        let limit = self
            .peer_params
            .as_ref()
            .map_or(2, |p| p.active_connection_id_limit);
        while (self.issued.len() as u64) < limit.min(MAX_ISSUED_CIDS) {
            self.issue_cid();
        }
        self.reset_idle_deadline(now);
    }

    fn issue_cid(&mut self) {
        let id = loop {
            let candidate = cid::generate_with(self.cid_mint);
            if !self.issued.iter().any(|i| i.id == candidate) {
                break candidate;
            }
        };
        self.issued.push(Issued {
            sequence: self.next_cid_sequence,
            id,
            announce: true,
        });
        self.next_cid_sequence += 1;
        self.cid_events.push(CidEvent::Issued(id));
    }

    /// Section 19.15: the client offers another of its connection IDs.
    fn on_new_connection_id(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
    ) -> Result<(), TransportError> {
        if self.remote_cid.1.is_empty() {
            return Err(TransportError::protocol(
                "NEW_CONNECTION_ID with zero-length IDs",
            ));
        }
        if let Some(known) = self.remote_cids.get(&sequence)
            && *known != id
        {
            return Err(TransportError::protocol("connection ID sequence reused"));
        }
        if sequence < self.retire_prior_to {
            // Already retired: retire it again (section 19.15), bounded.
            self.queue_retire(sequence)?;
            return Ok(());
        }
        self.remote_cids.insert(sequence, id);
        if retire_prior_to > self.retire_prior_to {
            self.retire_prior_to = retire_prior_to;
            let retired: Vec<u64> = self
                .remote_cids
                .range(..retire_prior_to)
                .map(|(&s, _)| s)
                .collect();
            for s in retired {
                self.remote_cids.remove(&s);
                self.queue_retire(s)?;
            }
            if self.remote_cid.0 < retire_prior_to {
                let (&s, &next) = self.remote_cids.iter().next().expect("the new ID survives");
                self.remote_cid = (s, next);
            }
        }
        // We advertised active_connection_id_limit = 2.
        if self.remote_cids.len() > 2 {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "too many connection IDs",
            ));
        }
        Ok(())
    }

    fn queue_retire(&mut self, sequence: u64) -> Result<(), TransportError> {
        if self.retire_pending.contains(&sequence) {
            return Ok(());
        }
        if self.retire_pending.len() >= MAX_RETIRE_PENDING {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "too many pending connection ID retirements",
            ));
        }
        self.retire_pending.push(sequence);
        Ok(())
    }

    /// Section 19.16: the client stops using one of our connection IDs.
    fn on_retire_connection_id(&mut self, sequence: u64) -> Result<(), TransportError> {
        if sequence >= self.next_cid_sequence {
            return Err(TransportError::protocol(
                "retiring a connection ID never issued",
            ));
        }
        let Some(i) = self
            .issued
            .iter()
            .position(|issued| issued.sequence == sequence)
        else {
            return Ok(());
        };
        if self.issued[i].id == self.current_dcid {
            return Err(TransportError::protocol(
                "retiring the connection ID in use",
            ));
        }
        let retired = self.issued.remove(i);
        self.cid_events.push(CidEvent::Retired(retired.id));
        self.issue_cid();
        Ok(())
    }
}
