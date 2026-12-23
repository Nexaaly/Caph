//! One server-side QUIC connection (RFC 9000), sans-IO.
//!
//! The owner feeds it datagrams ([`Connection::handle_datagram`]) and
//! timeouts ([`Connection::handle_timeout`]), and drains datagrams to send
//! ([`Connection::poll_transmit`]) until it returns `None`, then sleeps
//! until [`Connection::poll_timeout`]. The application reads and writes
//! through [`Connection::streams`].
//!
//! Life of a connection: `Handshake` (TLS in CRYPTO frames; address not
//! yet validated, so at most 3x the bytes received may be sent, section
//! 8.1) → `Established` (handshake complete and, for a server, confirmed:
//! HANDSHAKE_DONE sent, Handshake keys dropped) → `Closing` (we sent
//! CONNECTION_CLOSE; repeat it to incoming packets for 3 PTO) or
//! `Draining` (the peer closed; stay silent for 3 PTO) → `Closed`.
//!
//! - `space.rs`: per packet number space state (keys, CRYPTO, ACKs).
//! - `recv.rs`: unprotecting packets and handling every frame.
//! - `send.rs`: assembling, coalescing, padding and protecting packets.

mod recv;
mod send;
mod space;
#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use aws_lc_rs::hmac;
use caph_obs::trace::Trace;
use rustls::quic::{self as tls_quic, Version};

pub use self::send::{GsoTransmit, MAX_GSO_BYTES, MAX_GSO_SEGMENTS};
use self::space::PacketSpace;
pub use crate::streams::WriteError;
use crate::{
    cid::{self, CidMint},
    crypto::{self, OneRttKeys},
    error::TransportError,
    packet::ConnectionId,
    params::TransportParams,
    recovery::{Recovery, SentFrame, Space},
    streams::{Limits, Streams},
};

/// Tracks whether the peer's TLS `ClientHello` carried the QUIC v1
/// `quic_transport_parameters` extension (`0x0039`, RFC 9001 section 8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitialClientHello {
    /// Waiting to reassemble a complete TLS `ClientHello` in Initial CRYPTO.
    Awaiting,
    /// Complete `ClientHello` inspected and contains extension `0x0039`.
    Valid,
    /// Complete `ClientHello` inspected and lacks extension `0x0039`
    /// (for example draft-only `0xffa5`).
    MissingV1Params,
    /// Non-`ClientHello` or oversize (`> 65535` B) Initial payload passed
    /// directly to `rustls`.
    Passthrough,
}

/// Our max_ack_delay: the default, so it is not sent (section 18.2).
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// Section 14: every path carries 1200-byte datagrams.
pub const MIN_DATAGRAM_SIZE: usize = 1200;
/// Largest UDP payload we advertise in transport parameters (`0x03`), matching
/// the 4 KiB per-slot RX slab so compliant peers never truncate packets.
pub const MAX_UDP_PAYLOAD_SIZE: u64 = 4096;
/// RFC 8899 DPLPMTUD target UDP payload for IPv4 paths.
pub const PMTU_TARGET_V4: usize = 1452;
/// RFC 8899 DPLPMTUD target UDP payload for IPv6 paths.
pub const PMTU_TARGET_V6: usize = 1432;
/// Maximum number of RFC 8899 DPLPMTUD probe datagrams sent per path.
pub(super) const PMTU_MAX_PROBES: u8 = 2;
/// RFC 8899 section 4.3: consecutive 1-RTT PTOs with unacked large packets
/// before dropping back to [`MIN_DATAGRAM_SIZE`].
pub(super) const PMTU_BLACKHOLE_PTO_THRESHOLD: u8 = 2;
/// Cooldown after a PMTU blackhole drop before attempting to probe again.
pub(super) const PMTU_BLACKHOLE_COOLDOWN: Duration = Duration::from_secs(60);
/// CRYPTO data buffered beyond what TLS consumed (section 7.5): sized to fit a
/// maximum 65,535 byte ClientHello body plus its 4 byte TLS handshake header.
const MAX_CRYPTO_BUFFER: u64 = (64 << 10) + 4;
/// How many connection IDs we keep issued at once.
const MAX_ISSUED_CIDS: u64 = 4;
/// Upper bound on queued RETIRE_CONNECTION_ID frames (RFC 9000 section 5.1.2).
const MAX_RETIRE_PENDING: usize = 32;
/// Defensive ceiling on a peer's max_idle_timeout so Instant addition never overflows.
const MAX_PEER_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

/// Settings shared by every connection of an endpoint.
pub struct Config {
    /// ALPN `h3`, TLS 1.3 only, no early data.
    pub tls: Arc<rustls::ServerConfig>,
    pub limits: Limits,
    /// Our max_idle_timeout.
    pub idle_timeout: Duration,
    /// Maximum total time allowed to complete the handshake before closing,
    /// regardless of decrypted packet or PING activity.
    pub handshake_timeout: Duration,
    /// The largest UDP payload we send (at least 1200).
    pub max_datagram_size: usize,
    pub reset_key: hmac::Key,
}

impl Config {
    pub fn new(tls: Arc<rustls::ServerConfig>) -> Config {
        Config {
            tls,
            limits: Limits::default(),
            idle_timeout: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(10),
            max_datagram_size: MIN_DATAGRAM_SIZE,
            reset_key: cid::reset_key(),
        }
    }

    /// The same endpoint identity (TLS config and reset key, so tokens for
    /// existing connection IDs stay valid) with a new idle timeout.
    pub fn with_idle_timeout(&self, idle_timeout: Duration) -> Config {
        self.with_timeouts(idle_timeout, self.handshake_timeout)
    }

    /// The same endpoint identity with updated idle and handshake timeouts.
    pub fn with_timeouts(&self, idle_timeout: Duration, handshake_timeout: Duration) -> Config {
        Config {
            tls: Arc::clone(&self.tls),
            limits: self.limits,
            idle_timeout,
            handshake_timeout,
            max_datagram_size: self.max_datagram_size,
            reset_key: self.reset_key.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Handshake,
    Established,
    Closing { until: Instant },
    Draining { until: Instant },
    Closed,
}

/// A CONNECTION_CLOSE, ours or the peer's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Close {
    /// Type 0x1d (application) rather than 0x1c (transport).
    pub application: bool,
    pub error: u64,
    pub frame_type: u64,
    pub reason: Vec<u8>,
}

/// A connection ID we issued.
struct Issued {
    sequence: u64,
    id: ConnectionId,
    /// A NEW_CONNECTION_ID frame for it is due.
    announce: bool,
}

/// Why a connection ended, for logs and the anomaly registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ending {
    /// Still open.
    Open,
    /// Nothing arrived for the idle timeout (section 10.1).
    Idle,
    /// We closed it.
    Local(Close),
    /// The peer closed it.
    Peer(Close),
}

/// Counters for the end-of-connection log line.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub packets_received: u64,
    pub packets_sent: u64,
    pub packets_lost: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub smoothed_rtt: Duration,
    pub congestion_window: u64,
}

/// Connection ID changes the endpoint must mirror in its routing table.
#[derive(Debug, PartialEq, Eq)]
pub enum CidEvent {
    Issued(ConnectionId),
    Retired(ConnectionId),
}

/// RFC 8899 DPLPMTUD probe state for the current network path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PmtuState {
    /// Waiting for `State::Established` and the first 1-RTT ACK confirming the path.
    Waiting,
    /// Probing `target` (up to [`PMTU_MAX_PROBES`] attempts). `probe_deadline`
    /// gives standalone `pmtu_probe: true` probes a reliable retry timeout
    /// independent of `ack_eliciting_in_flight` PTO accounting.
    Probing {
        target: usize,
        sent: u8,
        in_flight_pn: Option<u64>,
        probe_deadline: Option<Instant>,
    },
    /// Target confirmed or probe budget exhausted on this path.
    Done,
    /// Blackhole detected (RFC 8899 section 4.3): clamped back to
    /// [`MIN_DATAGRAM_SIZE`] until `reprobe_at` before trying to raise again.
    Cooldown { reprobe_at: Instant },
    /// Permanently disabled after [`Connection::on_emsgsize`].
    Disabled,
}

pub struct Connection {
    config: Arc<Config>,
    tls: tls_quic::ServerConnection,
    state: State,
    /// What we send while closing.
    close: Option<Close>,
    close_pending: bool,
    peer_close: Option<Close>,

    spaces: [PacketSpace; 3],
    one_rtt: Option<OneRttKeys>,
    /// Where TLS output goes: it moves forward with each key change.
    write_space: Space,
    /// The encryption level incoming CRYPTO frames must use (RFC 9001 section 4.1.3).
    read_space: Space,
    /// RFC 9001 section 8.2: enforces QUIC v1 `0x0039` transport parameters
    /// presence on the client's `ClientHello` (rejecting draft-only `0xffa5`).
    initial_client_hello: InitialClientHello,
    handshake_complete: bool,
    handshake_done_pending: bool,
    /// When to drop the previous 1-RTT receive key after an update.
    previous_keys_until: Option<Instant>,

    /// The Destination Connection ID of the client's first Initial (before Retry).
    original_dcid: ConnectionId,
    /// When accepted after a stateless Retry (RFC 9000 section 8.1.2), the
    /// Retry packet's Source Connection ID (= the retried Initial's wire DCID).
    retry_scid: Option<ConnectionId>,
    /// The client's Source Connection ID, checked against its transport
    /// parameters (section 7.3).
    client_scid: ConnectionId,
    issued: Vec<Issued>,
    next_cid_sequence: u64,
    cid_events: Vec<CidEvent>,
    cid_mint: Option<CidMint>,
    /// The DCID of the packet being processed.
    current_dcid: ConnectionId,
    /// The client's connection IDs by sequence number, and which we use.
    remote_cids: BTreeMap<u64, ConnectionId>,
    remote_cid: (u64, ConnectionId),
    retire_prior_to: u64,
    retire_pending: Vec<u64>,
    peer_params: Option<TransportParams>,

    recovery: Recovery,
    streams: Streams,
    max_datagram_size: usize,
    pmtu: PmtuState,
    /// Consecutive 1-RTT PTOs while unacked large (> 1200 B) packets are in
    /// flight without any large packet ACK (RFC 8899 section 4.3).
    pmtu_blackhole_ptos: u8,

    remote: SocketAddr,
    /// While the path is unvalidated: bytes received and sent on it, for
    /// the anti-amplification limit (section 8.1).
    amplification: Option<(u64, u64)>,
    path_challenge: Option<[u8; 8]>,
    /// Previous PATH_CHALLENGE data retained so a delayed PATH_RESPONSE still validates.
    prev_path_challenge: Option<[u8; 8]>,
    path_challenge_pending: bool,
    /// Pending PATH_RESPONSE paired with the source address and datagram size
    /// that sent PATH_CHALLENGE.
    path_response: Option<(SocketAddr, [u8; 8], usize)>,

    idle_timeout: Duration,
    idle_deadline: Instant,
    /// Section 10.1: an ack-eliciting send restarts the idle timer once per
    /// received packet.
    idle_restart_on_send: bool,
    pacing_until: Option<Instant>,

    /// The flight recorder: recent packets, frames and state changes.
    trace: Trace,
    ending: Ending,
    stats: Stats,
    started: Instant,
}

impl Connection {
    /// A connection for a client's first Initial packet: `original_dcid`
    /// and `client_scid` come from its header, `local_cid` is the ID we
    /// chose (the endpoint routes both to this connection).
    pub fn new(
        config: Arc<Config>,
        remote: SocketAddr,
        original_dcid: ConnectionId,
        client_scid: ConnectionId,
        local_cid: ConnectionId,
        now: Instant,
    ) -> Result<Connection, rustls::Error> {
        Connection::create(
            config,
            remote,
            original_dcid,
            None,
            client_scid,
            local_cid,
            now,
        )
    }

    /// A connection for a client's retried Initial packet after stateless
    /// Retry validation (RFC 9000 sections 7.3, 8.1.2, and 18.2).
    ///
    /// `original_dcid` is the DCID from the client's pre-Retry Initial
    /// (recovered from the validated Retry token) and is emitted as
    /// `original_destination_connection_id` (`0x00`). `retry_scid` is the SCID
    /// of our Retry packet (and the retried Initial's wire DCID), emitted as
    /// `retry_source_connection_id` (`0x10`) and used to derive Initial keys
    /// (RFC 9001 section 5.2). Because the Retry token already validated the
    /// client's return address, the 3x anti-amplification cap is lifted
    /// immediately (RFC 9000 section 8.1).
    pub fn new_after_retry(
        config: Arc<Config>,
        remote: SocketAddr,
        original_dcid: ConnectionId,
        retry_scid: ConnectionId,
        client_scid: ConnectionId,
        local_cid: ConnectionId,
        now: Instant,
    ) -> Result<Connection, rustls::Error> {
        debug_assert_ne!(
            retry_scid, original_dcid,
            "RFC 9000 section 17.2.5.1: Retry SCID must differ from ODCID"
        );
        Connection::create(
            config,
            remote,
            original_dcid,
            Some(retry_scid),
            client_scid,
            local_cid,
            now,
        )
    }

    fn create(
        config: Arc<Config>,
        remote: SocketAddr,
        original_dcid: ConnectionId,
        retry_scid: Option<ConnectionId>,
        client_scid: ConnectionId,
        local_cid: ConnectionId,
        now: Instant,
    ) -> Result<Connection, rustls::Error> {
        let mut params = TransportParams {
            original_destination_connection_id: Some(original_dcid),
            initial_source_connection_id: Some(local_cid),
            // RFC 9000 sections 7.3 and 18.2: emit retry_source_connection_id
            // (0x10) if and only if the server sent a Retry packet.
            retry_source_connection_id: retry_scid,
            stateless_reset_token: Some(cid::reset_token(&config.reset_key, &local_cid)),
            max_idle_timeout: config.idle_timeout.as_millis() as u64,
            max_udp_payload_size: MAX_UDP_PAYLOAD_SIZE,
            active_connection_id_limit: 2,
            // We would not validate a new path for a client that moved on
            // purpose; NAT rebinding is still handled.
            disable_active_migration: true,
            ..TransportParams::default()
        };
        config.limits.apply(&mut params);
        let mut encoded = Vec::new();
        params.encode(&mut encoded);
        let tls = tls_quic::ServerConnection::new(config.tls.clone(), Version::V1, encoded)?;
        let mut spaces = [
            PacketSpace::new(Space::Initial),
            PacketSpace::new(Space::Handshake),
            PacketSpace::new(Space::Data),
        ];
        // RFC 9001 section 5.2: Initial keys derive from the client Initial's
        // wire DCID, which after Retry is `retry_scid`.
        let initial_dcid = retry_scid.unwrap_or(original_dcid);
        spaces[0].keys = Some(crypto::initial_keys(initial_dcid.as_slice()));
        let max_datagram_size = config.max_datagram_size.max(MIN_DATAGRAM_SIZE);
        let mut trace = Trace::new_at(now);
        if retry_scid.is_some() {
            trace.record_at(now, "accepted after Retry", 0, 0);
        }
        Ok(Connection {
            tls,
            state: State::Handshake,
            close: None,
            close_pending: false,
            peer_close: None,
            spaces,
            one_rtt: None,
            write_space: Space::Initial,
            read_space: Space::Initial,
            initial_client_hello: InitialClientHello::Awaiting,
            handshake_complete: false,
            handshake_done_pending: false,
            previous_keys_until: None,
            original_dcid,
            retry_scid,
            client_scid,
            issued: vec![Issued {
                sequence: 0,
                id: local_cid,
                announce: false,
            }],
            next_cid_sequence: 1,
            cid_events: Vec::new(),
            cid_mint: None,
            current_dcid: local_cid,
            remote_cids: BTreeMap::from([(0, client_scid)]),
            remote_cid: (0, client_scid),
            retire_prior_to: 0,
            retire_pending: Vec::new(),
            peer_params: None,
            recovery: Recovery::new(max_datagram_size as u64),
            streams: Streams::new(config.limits),
            max_datagram_size,
            pmtu: PmtuState::Waiting,
            pmtu_blackhole_ptos: 0,
            remote,
            // RFC 9000 section 8.1: a valid Retry token already proved the
            // client's return address, lifting the 3x anti-amplification cap.
            amplification: if retry_scid.is_some() {
                None
            } else {
                Some((0, 0))
            },
            path_challenge: None,
            prev_path_challenge: None,
            path_challenge_pending: false,
            path_response: None,
            idle_timeout: config.idle_timeout,
            idle_deadline: now
                + if config.idle_timeout.is_zero() {
                    config.handshake_timeout
                } else {
                    config.idle_timeout.min(config.handshake_timeout)
                },
            idle_restart_on_send: false,
            pacing_until: None,
            trace,
            ending: Ending::Open,
            stats: Stats::default(),
            started: now,
            config,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The handshake finished: streams may be used.
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Closing, draining or closed: no more application data.
    pub fn is_closing(&self) -> bool {
        matches!(
            self.state,
            State::Closing { .. } | State::Draining { .. } | State::Closed
        )
    }

    /// The endpoint can forget this connection.
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    pub fn peer_close(&self) -> Option<&Close> {
        self.peer_close.as_ref()
    }

    /// Why the connection ended (`Open` while it has not).
    pub fn ending(&self) -> &Ending {
        &self.ending
    }

    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    /// Lets the application add its own events (HTTP/3) to the trace.
    pub fn trace_mut(&mut self) -> &mut Trace {
        &mut self.trace
    }

    pub fn stats(&self) -> Stats {
        Stats {
            smoothed_rtt: self.recovery.rtt.smoothed,
            congestion_window: self.recovery.cc.window(),
            ..self.stats
        }
    }

    /// How long the connection has existed.
    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.started)
    }

    /// Whether the handshake ever completed.
    pub fn handshake_completed(&self) -> bool {
        self.handshake_complete
    }

    pub fn remote(&self) -> SocketAddr {
        self.remote
    }

    pub fn original_dcid(&self) -> ConnectionId {
        self.original_dcid
    }

    /// The Retry Source Connection ID when this connection was accepted after
    /// stateless Retry (`None` otherwise).
    pub fn retry_scid(&self) -> Option<ConnectionId> {
        self.retry_scid
    }

    /// The wire DCID of the Initial packet that created this connection:
    /// `retry_scid` after Retry, otherwise `original_dcid`. This is the key
    /// registered in the endpoint's initial route table.
    pub fn initial_dcid(&self) -> ConnectionId {
        self.retry_scid.unwrap_or(self.original_dcid)
    }

    /// Whether the peer's current address is validated (via Retry, Handshake
    /// packet receipt, or PATH_RESPONSE), lifting the 3x anti-amplification
    /// limit (RFC 9000 section 8.1).
    pub fn address_validated(&self) -> bool {
        self.amplification.is_none()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.tls.server_name()
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    pub fn streams(&mut self) -> &mut Streams {
        &mut self.streams
    }

    /// Immutable access to stream state (for zero-copy [`crate::streams::Streams::peek_chunk`]).
    #[inline]
    pub fn streams_ref(&self) -> &Streams {
        &self.streams
    }

    /// Configures a worker CID stamper so future `NEW_CONNECTION_ID` frames
    /// carry this worker's tag (builder form).
    pub fn with_cid_mint(mut self, cid_mint: Option<CidMint>) -> Connection {
        self.cid_mint = cid_mint;
        self
    }

    /// Sets or clears the worker CID stamper used by `issue_cid`.
    pub fn set_cid_mint(&mut self, cid_mint: Option<CidMint>) {
        self.cid_mint = cid_mint;
    }

    /// The worker CID stamper configured on this connection, if any.
    pub fn cid_mint(&self) -> Option<CidMint> {
        self.cid_mint
    }

    /// Buffers `prefix` followed by zero-copy shared `body` on stream `id`,
    /// optionally finishing the stream's send half (`fin`).
    pub fn write_shared(
        &mut self,
        id: u64,
        prefix: &[u8],
        body: Arc<[u8]>,
        fin: bool,
    ) -> Result<usize, WriteError> {
        if self.is_closing() {
            return Err(WriteError::ConnectionClosed);
        }
        self.streams.write_shared(id, prefix, body, fin)
    }

    /// Current maximum UDP payload size for outbound datagrams on this path.
    pub fn max_datagram_size(&self) -> usize {
        self.max_datagram_size
    }

    /// Retires any outstanding standalone PMTU probe from recovery tracking,
    /// releasing its `bytes_in_flight` once before leaving [`PmtuState::Probing`].
    pub(super) fn retire_pmtu_probe(&mut self) {
        if let PmtuState::Probing {
            in_flight_pn: Some(pn),
            ..
        } = self.pmtu
        {
            self.recovery.forget_packet(Space::Data, pn);
        }
    }

    /// Reacts to a kernel `EMSGSIZE` send failure by immediately clamping
    /// `max_datagram_size` back to [`MIN_DATAGRAM_SIZE`], retiring any
    /// outstanding PMTU probe so its reserved `bytes_in_flight` are freed, and
    /// permanently disabling further DPLPMTUD probes on this connection.
    pub fn on_emsgsize(&mut self) {
        self.retire_pmtu_probe();
        self.max_datagram_size = MIN_DATAGRAM_SIZE;
        self.recovery
            .set_max_datagram_size(MIN_DATAGRAM_SIZE as u64);
        self.pmtu = PmtuState::Disabled;
        self.pmtu_blackhole_ptos = 0;
    }

    /// Connection IDs issued or retired since the last call.
    pub fn take_cid_events(&mut self) -> Vec<CidEvent> {
        std::mem::take(&mut self.cid_events)
    }

    /// Every connection ID of ours still routing to this connection.
    pub fn local_cids(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.issued.iter().map(|i| i.id)
    }

    /// Closes with an application error code (HTTP/3's, RFC 9114 section 8.1).
    pub fn close(&mut self, error: u64, reason: &[u8], now: Instant) {
        self.start_close(
            Close {
                application: true,
                error,
                frame_type: 0,
                reason: reason[..reason.len().min(256)].to_vec(),
            },
            now,
        );
    }

    fn close_with(&mut self, error: TransportError, now: Instant) {
        self.start_close(
            Close {
                application: false,
                error: error.code,
                frame_type: error.frame_type,
                reason: error.reason.as_bytes().to_vec(),
            },
            now,
        );
    }

    /// Section 10.2.1: enter the closing state.
    fn start_close(&mut self, close: Close, now: Instant) {
        if self.is_closing() {
            return;
        }
        self.trace.record_at(
            now,
            if close.application {
                "close (ours, application) code={a:x}"
            } else {
                "close (ours) code={a:x} frame={b:x}"
            },
            close.error,
            close.frame_type,
        );
        self.ending = Ending::Local(close.clone());
        self.close = Some(close);
        self.close_pending = true;
        self.state = State::Closing {
            until: now + 3 * self.recovery.pto(),
        };
    }

    /// Section 10.2.2: the peer closed; stay silent while it drains.
    fn start_draining(&mut self, close: Close, now: Instant) {
        self.trace.record_at(
            now,
            if close.application {
                "close (peer, application) code={a:x}"
            } else {
                "close (peer) code={a:x} frame={b:x}"
            },
            close.error,
            close.frame_type,
        );
        self.ending = Ending::Peer(close.clone());
        self.peer_close = Some(close);
        self.state = State::Draining {
            until: now + 3 * self.recovery.pto(),
        };
    }

    /// Section 10.1: the effective idle timeout, never under 3 PTO.
    fn idle_period(&self) -> Duration {
        let base = if self.handshake_complete {
            self.idle_timeout
        } else if self.idle_timeout.is_zero() {
            self.config.handshake_timeout
        } else {
            self.idle_timeout.min(self.config.handshake_timeout)
        };
        base.max(3 * self.recovery.pto())
    }

    pub(super) fn refresh_path_challenge(&mut self) {
        refresh_path_challenge_parts(
            &self.amplification,
            &mut self.path_challenge_pending,
            &mut self.path_challenge,
            &mut self.prev_path_challenge,
        );
    }

    fn amplification_blocked(&self) -> bool {
        self.amplification
            .is_some_and(|(received, sent)| sent + 64 > 3 * received)
    }

    fn discard_space(&mut self, space: Space) {
        if !self.spaces[space.index()].discarded {
            self.spaces[space.index()].discard();
            self.recovery.discard_space(space);
        }
    }

    /// Hard wall-clock deadline for completing the QUIC handshake against
    /// `self.started`: decrypted packets, PINGs, and server retransmissions
    /// never extend this deadline.
    pub(super) fn handshake_deadline(&self) -> Option<Instant> {
        (!self.handshake_complete)
            .then(|| self.started.checked_add(self.config.handshake_timeout))
            .flatten()
    }

    /// Extends `idle_deadline` per RFC 9000 section 10.1, clamped by the hard
    /// handshake deadline while the handshake is still incomplete.
    pub(super) fn reset_idle_deadline(&mut self, now: Instant) {
        let next = now + self.idle_period();
        self.idle_deadline = match self.handshake_deadline() {
            Some(deadline) => next.min(deadline),
            None => next,
        };
    }

    /// Closes the connection if the hard handshake deadline has elapsed before
    /// handshake completion. Returns `true` when closed.
    pub(super) fn expire_handshake_if_due(&mut self, now: Instant) -> bool {
        if self.handshake_deadline().is_some_and(|d| now >= d) {
            self.trace.record_at(
                now,
                "handshake timeout after {a}ms",
                self.age(now).as_millis() as u64,
                0,
            );
            self.ending = Ending::Idle;
            self.state = State::Closed;
            return true;
        }
        false
    }

    fn pmtu_probe_timer(&self) -> Option<Instant> {
        match self.pmtu {
            PmtuState::Probing { probe_deadline, .. } => probe_deadline,
            _ => None,
        }
    }

    /// When the connection next needs [`Connection::handle_timeout`].
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Closing { until } | State::Draining { until } => return Some(until),
            State::Closed => return None,
            _ => {}
        }
        let blocked = self.amplification_blocked();
        let timers = [
            Some(self.idle_deadline),
            self.handshake_deadline(),
            self.recovery.timer(self.handshake_complete, blocked),
            (!blocked)
                .then(|| {
                    self.spaces
                        .iter()
                        .filter(|s| !s.discarded)
                        .filter_map(|s| s.ack_timer())
                        .min()
                })
                .flatten(),
            self.pmtu_probe_timer(),
            self.pacing_until,
            self.previous_keys_until,
        ];
        timers.into_iter().flatten().min()
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        match self.state {
            State::Closing { until } | State::Draining { until } => {
                if now >= until {
                    self.state = State::Closed;
                }
                return;
            }
            State::Closed => return,
            _ => {}
        }
        if self.expire_handshake_if_due(now) {
            return;
        }
        if now >= self.idle_deadline {
            // Section 10.1: an idle connection closes silently.
            self.trace.record_at(
                now,
                "idle timeout after {a}ms",
                self.idle_period().as_millis() as u64,
                0,
            );
            self.ending = Ending::Idle;
            self.state = State::Closed;
            return;
        }
        if self.previous_keys_until.is_some_and(|at| at <= now) {
            self.previous_keys_until = None;
            if let Some(keys) = &mut self.one_rtt {
                keys.discard_previous();
            }
        }
        if self.pacing_until.is_some_and(|at| at <= now) {
            self.pacing_until = None;
        }
        if let PmtuState::Probing {
            in_flight_pn: Some(probe_pn),
            probe_deadline: Some(deadline),
            ..
        } = self.pmtu
            && now >= deadline
        {
            self.trace
                .record_at(now, "pmtu probe timeout pn={a}", probe_pn, 0);
            self.on_pmtu_probe_lost(probe_pn);
        }
        let loss_timer = self
            .recovery
            .timer(self.handshake_complete, self.amplification_blocked());
        if loss_timer.is_some_and(|at| at <= now) {
            self.on_loss_timeout(now);
        }
    }

    fn on_loss_timeout(&mut self, now: Instant) {
        use crate::recovery::TimeoutEvent;
        let probe_pn = match self.pmtu {
            PmtuState::Probing { in_flight_pn, .. } => in_flight_pn,
            _ => None,
        };
        let mut pmtu_lost_pn = None;
        let event = {
            let recovery = &mut self.recovery;
            let spaces = &mut self.spaces;
            let streams = &mut self.streams;
            let trace = &mut self.trace;
            let stats = &mut self.stats;
            let handshake_done_pending = &mut self.handshake_done_pending;
            let amplification = &self.amplification;
            let path_challenge_pending = &mut self.path_challenge_pending;
            let path_challenge = &mut self.path_challenge;
            let prev_path_challenge = &mut self.prev_path_challenge;
            let issued = &mut self.issued;
            let retire_pending = &mut self.retire_pending;

            recovery.on_timeout_with(self.handshake_complete, now, |space, packet| {
                stats.packets_lost += 1;
                trace.record_at(
                    now,
                    "lost (timer) pn={a} space={b}",
                    packet.pn,
                    space.index() as u64,
                );
                if space == Space::Data && probe_pn == Some(packet.pn) {
                    pmtu_lost_pn = Some(packet.pn);
                }
                for frame in &packet.frames {
                    on_frame_lost_parts(
                        space,
                        frame,
                        spaces,
                        streams,
                        handshake_done_pending,
                        amplification,
                        path_challenge_pending,
                        path_challenge,
                        prev_path_challenge,
                        issued,
                        retire_pending,
                    );
                }
            })
        };
        if let Some(pn) = pmtu_lost_pn {
            self.on_pmtu_probe_lost(pn);
        }
        match event {
            Some(TimeoutEvent::Lost(_, _)) | None => {}
            Some(TimeoutEvent::Probe(space)) => {
                self.trace
                    .record_at(now, "PTO probe space={a}", space.index() as u64, 0);
                // RFC 9002 section 6.2.4: repeat the oldest data in probes.
                {
                    let recovery = &self.recovery;
                    let spaces = &mut self.spaces;
                    let streams = &mut self.streams;
                    let handshake_done_pending = &mut self.handshake_done_pending;
                    let amplification = &self.amplification;
                    let path_challenge_pending = &mut self.path_challenge_pending;
                    let path_challenge = &mut self.path_challenge;
                    let prev_path_challenge = &mut self.prev_path_challenge;
                    let issued = &mut self.issued;
                    let retire_pending = &mut self.retire_pending;

                    recovery.for_each_probe_frame(space, 2, |frame| {
                        on_frame_lost_parts(
                            space,
                            &frame,
                            spaces,
                            streams,
                            handshake_done_pending,
                            amplification,
                            path_challenge_pending,
                            path_challenge,
                            prev_path_challenge,
                            issued,
                            retire_pending,
                        );
                    });
                }
                if space == Space::Data {
                    self.refresh_path_challenge();
                    // RFC 8899 section 4.3: detect path MTU blackholes without
                    // relying solely on ICMP. After consecutive 1-RTT PTOs with
                    // unacked large (> 1200 B) packets in flight, drop back to
                    // MIN_DATAGRAM_SIZE before sending the PTO probes.
                    if self.max_datagram_size > MIN_DATAGRAM_SIZE
                        && self
                            .recovery
                            .has_large_in_flight(Space::Data, MIN_DATAGRAM_SIZE as u64)
                    {
                        self.pmtu_blackhole_ptos = self.pmtu_blackhole_ptos.saturating_add(1);
                        if self.pmtu_blackhole_ptos >= PMTU_BLACKHOLE_PTO_THRESHOLD {
                            self.max_datagram_size = MIN_DATAGRAM_SIZE;
                            self.recovery
                                .set_max_datagram_size(MIN_DATAGRAM_SIZE as u64);
                            self.pmtu_blackhole_ptos = 0;
                            if self.pmtu != PmtuState::Disabled {
                                self.retire_pmtu_probe();
                                self.pmtu = PmtuState::Cooldown {
                                    reprobe_at: now + PMTU_BLACKHOLE_COOLDOWN,
                                };
                            }
                            self.trace.record_at(
                                now,
                                "pmtu blackhole detected; clamped to {a}",
                                MIN_DATAGRAM_SIZE as u64,
                                0,
                            );
                        }
                    }
                }
                self.spaces[space.index()].probes = 2;
            }
        }
    }

    pub(super) fn on_pmtu_probe_lost(&mut self, pn: u64) {
        if let PmtuState::Probing {
            target,
            sent,
            in_flight_pn: Some(probe_pn),
            ..
        } = self.pmtu
            && pn == probe_pn
        {
            self.recovery.forget_packet(Space::Data, probe_pn);
            if sent >= PMTU_MAX_PROBES {
                self.pmtu = PmtuState::Done;
            } else {
                self.pmtu = PmtuState::Probing {
                    target,
                    sent,
                    in_flight_pn: None,
                    probe_deadline: None,
                };
            }
        }
    }
}

fn refresh_path_challenge_parts(
    amplification: &Option<(u64, u64)>,
    path_challenge_pending: &mut bool,
    path_challenge: &mut Option<[u8; 8]>,
    prev_path_challenge: &mut Option<[u8; 8]>,
) {
    if amplification.is_some()
        && !*path_challenge_pending
        && let Some(old) = path_challenge.replace(cid::random())
    {
        // RFC 9000 section 8.2.1: never reuse PATH_CHALLENGE data; only
        // rotate once the current token has actually been transmitted.
        *prev_path_challenge = Some(old);
        *path_challenge_pending = true;
    }
}

fn on_frame_acked_parts(
    space: Space,
    frame: &SentFrame,
    spaces: &mut [PacketSpace; 3],
    streams: &mut Streams,
) {
    match *frame {
        SentFrame::Crypto { offset, len } => {
            if !spaces[space.index()].discarded {
                spaces[space.index()]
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
        _ => streams.on_frame_acked(frame),
    }
}

#[allow(clippy::too_many_arguments)]
fn on_frame_lost_parts(
    space: Space,
    frame: &SentFrame,
    spaces: &mut [PacketSpace; 3],
    streams: &mut Streams,
    handshake_done_pending: &mut bool,
    amplification: &Option<(u64, u64)>,
    path_challenge_pending: &mut bool,
    path_challenge: &mut Option<[u8; 8]>,
    prev_path_challenge: &mut Option<[u8; 8]>,
    issued: &mut [Issued],
    retire_pending: &mut Vec<u64>,
) {
    match *frame {
        SentFrame::Crypto { offset, len } => {
            if !spaces[space.index()].discarded {
                spaces[space.index()]
                    .crypto_send
                    .on_lost(offset, len, false);
            }
        }
        SentFrame::HandshakeDone => *handshake_done_pending = true,
        SentFrame::PathChallenge => refresh_path_challenge_parts(
            amplification,
            path_challenge_pending,
            path_challenge,
            prev_path_challenge,
        ),
        SentFrame::NewConnectionId { sequence } => {
            if let Some(issued) = issued.iter_mut().find(|i| i.sequence == sequence) {
                issued.announce = true;
            }
        }
        SentFrame::RetireConnectionId { sequence } => {
            // Already accepted when received: always re-queue on packet loss
            // so a retirement obligation is never silently dropped.
            if !retire_pending.contains(&sequence) {
                retire_pending.push(sequence);
            }
        }
        SentFrame::Ack { .. } | SentFrame::Ping => {}
        _ => streams.on_frame_lost(frame),
    }
}
