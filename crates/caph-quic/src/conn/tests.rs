//! Connection tests against a small in-process client: rustls's QUIC
//! client side for TLS, our wire codecs for packets. The codecs are checked
//! against RFC vectors on their own; here the point is the state machine.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use caph_tls::{CertStore, Certs, config, selfsigned, store::certified_key};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    quic::{self as tls_quic, KeyChange, Keys, Version},
};

use super::{
    Config, Connection, MAX_GSO_BYTES, MAX_GSO_SEGMENTS, MAX_UDP_PAYLOAD_SIZE, MIN_DATAGRAM_SIZE,
    PMTU_TARGET_V4, PMTU_TARGET_V6, State, WriteError,
};
use crate::{
    cid::{self, CidMint},
    crypto::{self, OneRttKeys, TAG_LEN},
    frame::{self, Frame},
    packet::{self, ConnectionId, Kind, Parsed},
    params::TransportParams,
    ranges::RangeSet,
    streams::{Read, Reassembly},
    varint::Reader,
};

fn configs() -> (Arc<Config>, Arc<rustls::ClientConfig>) {
    let store = Arc::new(CertStore::new());
    let issued = selfsigned::generate(&["quic.test"], Duration::from_secs(3600), &[]).unwrap();
    let cert = CertificateDer::from(issued.cert_der.clone());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let key = certified_key(
        vec![cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
    )
    .unwrap();
    let mut certs = Certs::default();
    certs.insert("quic.test", key);
    store.replace_files(certs);
    let server = config::server_config(store, &[b"h3"]).unwrap();
    let client = config::client_config(roots, &[b"h3"]).unwrap();
    (Arc::new(Config::new(server)), client)
}

const CLIENT: &str = "127.0.0.1:50000";
const SERVER: &str = "127.0.0.1:443";

/// Just enough of a QUIC client to drive the server through a handshake
/// and a request.
struct Client {
    tls: tls_quic::ClientConnection,
    keys: [Option<Keys>; 2],
    one_rtt: Option<OneRttKeys>,
    level: usize,
    crypto_out: [Vec<u8>; 3],
    crypto_sent: [u64; 3],
    crypto_in: [Reassembly; 3],
    next_pn: [u64; 3],
    received: [RangeSet; 3],
    ack_owed: [bool; 3],
    scid: ConnectionId,
    dcid: ConnectionId,
    retry_token: Vec<u8>,
    client_hello: Vec<u8>,
    handshake_done: bool,
    streams: HashMap<u64, (Vec<u8>, bool)>,
    outgoing: Vec<(u64, Vec<u8>, bool)>,
    closed: Option<u64>,
}

impl Client {
    fn new(config: Arc<rustls::ClientConfig>) -> Client {
        Client::new_with_version(config, Version::V1)
    }

    fn new_with_version(config: Arc<rustls::ClientConfig>, tls_version: Version) -> Client {
        let scid = cid::generate();
        let dcid = ConnectionId::new(&cid::random::<12>()).unwrap();
        let mut params = Vec::new();
        TransportParams {
            initial_source_connection_id: Some(scid),
            initial_max_data: 1 << 20,
            initial_max_stream_data_bidi_local: 1 << 20,
            initial_max_stream_data_uni: 1 << 16,
            initial_max_streams_uni: 3,
            max_idle_timeout: 10_000,
            ..TransportParams::default()
        }
        .encode(&mut params);
        let name = ServerName::try_from("quic.test").unwrap();
        let tls = tls_quic::ClientConnection::new(config, tls_version, name, params).unwrap();
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        let mut client = Client {
            tls,
            keys: [
                Some(suite.keys(dcid.as_slice(), rustls::Side::Client, Version::V1)),
                None,
            ],
            one_rtt: None,
            level: 0,
            crypto_out: Default::default(),
            crypto_sent: [0; 3],
            crypto_in: Default::default(),
            next_pn: [0; 3],
            received: Default::default(),
            ack_owed: [false; 3],
            scid,
            dcid,
            retry_token: Vec::new(),
            client_hello: Vec::new(),
            handshake_done: false,
            streams: HashMap::new(),
            outgoing: Vec::new(),
            closed: None,
        };
        client.drive_tls();
        client.client_hello = client.crypto_out[0].clone();
        client
    }

    /// Processes a Retry packet (RFC 9000 section 17.2.5.2-3): verifies the
    /// integrity tag, switches DCID and Initial keys to the Retry SCID, stores
    /// the Retry token for all subsequent Initials, and re-queues the exact
    /// same ClientHello without resetting packet numbers.
    fn apply_retry(&mut self, datagram: &[u8]) -> ConnectionId {
        let parsed =
            crate::retry::parse_retry_packet(datagram, &self.dcid).expect("valid Retry packet");
        assert_eq!(parsed.dcid, self.scid);
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        self.dcid = parsed.scid;
        self.keys[0] = Some(suite.keys(self.dcid.as_slice(), rustls::Side::Client, Version::V1));
        self.retry_token = parsed.token.to_vec();
        self.crypto_out[0] = self.client_hello.clone();
        self.crypto_sent[0] = 0;
        parsed.scid
    }

    fn drive_tls(&mut self) {
        loop {
            let mut out = Vec::new();
            let change = self.tls.write_hs(&mut out);
            self.crypto_out[self.level].extend_from_slice(&out);
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.keys[1] = Some(keys);
                    self.level = 1;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.one_rtt = Some(OneRttKeys::new(keys, next));
                    self.level = 2;
                }
                None => break,
            }
        }
    }

    /// One datagram with a packet for every level that has something.
    fn datagram(&mut self) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut initial = false;
        for level in 0..3 {
            let has_keys = if level == 2 {
                self.one_rtt.is_some() && !self.tls.is_handshaking()
            } else {
                self.keys[level].is_some()
            };
            let streams = level == 2 && !self.outgoing.is_empty();
            if !has_keys || (self.crypto_out[level].is_empty() && !self.ack_owed[level] && !streams)
            {
                continue;
            }
            let start = buf.len();
            let pn = self.next_pn[level];
            self.next_pn[level] += 1;
            let (length_at, pn_at) = if level == 2 {
                let phase = self.one_rtt.as_ref().unwrap().phase();
                (
                    None,
                    packet::write_short_header(&mut buf, &self.dcid, false, phase, pn, 2),
                )
            } else {
                let (l, p) = if level == 0 && !self.retry_token.is_empty() {
                    write_client_initial_header(
                        &mut buf,
                        &self.dcid,
                        &self.scid,
                        &self.retry_token,
                        pn,
                        2,
                    )
                } else {
                    let kind = if level == 0 {
                        Kind::Initial
                    } else {
                        Kind::Handshake
                    };
                    packet::write_long_header(&mut buf, kind, &self.dcid, &self.scid, pn, 2)
                };
                (Some(l), p)
            };
            let header_end = buf.len();
            if !self.received[level].is_empty() {
                frame::write_ack(&mut buf, &self.received[level], 0);
                self.ack_owed[level] = false;
            }
            // Fill the datagram; the rest waits for the next one.
            let room = (MIN_DATAGRAM_SIZE - TAG_LEN).saturating_sub(buf.len() + 8);
            let n = self.crypto_out[level].len().min(room);
            if n > 0 {
                let data: Vec<u8> = self.crypto_out[level].drain(..n).collect();
                frame::write_crypto(&mut buf, self.crypto_sent[level], &data);
                self.crypto_sent[level] += n as u64;
                initial |= level == 0;
            }
            if level == 2 {
                for (id, data, fin) in self.outgoing.drain(..) {
                    frame::write_stream(&mut buf, id, 0, &data, fin, true);
                }
            }
            if initial && level == 0 {
                let target = MIN_DATAGRAM_SIZE - TAG_LEN;
                buf.resize(target.max(buf.len()), 0);
            }
            if buf.len() < pn_at + 4 {
                buf.resize(pn_at + 4, 0);
            }
            if let Some(at) = length_at {
                let length = buf.len() - pn_at + TAG_LEN;
                packet::patch_length(&mut buf, at, length);
            }
            if level == 2 {
                self.one_rtt
                    .as_mut()
                    .unwrap()
                    .seal(&mut buf, start, pn_at, header_end, pn);
            } else {
                let keys = self.keys[level].as_ref().unwrap();
                crypto::seal(
                    &mut buf,
                    start,
                    pn_at,
                    header_end,
                    pn,
                    &*keys.local.packet,
                    &*keys.local.header,
                );
            }
        }
        (!buf.is_empty()).then_some(buf)
    }

    fn receive(&mut self, mut datagram: Vec<u8>) {
        let mut offset = 0;
        while offset < datagram.len() {
            let packet = &mut datagram[offset..];
            let Some(Parsed::Packet(header)) = packet::parse(packet, cid::LOCAL_CID_LEN) else {
                return;
            };
            let (kind, scid, pn_offset, end) =
                (header.kind, header.scid, header.pn_offset, header.end);
            offset += end;
            let packet = &mut packet[..end];
            let level = match kind {
                Kind::Initial => 0,
                Kind::Handshake => 1,
                _ => 2,
            };
            if level < 2 {
                // Section 7.2: switch to the server's chosen ID.
                self.dcid = scid;
            }
            let largest = self.received[level].max();
            let (unmasked, len) = if level == 2 {
                let keys = self.one_rtt.as_mut().unwrap();
                let u = crypto::unmask(packet, pn_offset, largest, keys.header_remote()).unwrap();
                let (len, _) = keys.open(packet, &u).expect("1-RTT packet opens");
                (u, len)
            } else {
                let keys = self.keys[level].as_ref().expect("keys for this level");
                let u = crypto::unmask(packet, pn_offset, largest, &*keys.remote.header).unwrap();
                let len = crypto::open(packet, &u, &*keys.remote.packet).expect("packet opens");
                (u, len)
            };
            assert!(unmasked.reserved_bits_clear());
            self.received[level].insert(unmasked.pn..unmasked.pn + 1);
            let payload = packet[unmasked.header_end..unmasked.header_end + len].to_vec();
            let mut r = Reader::new(&payload);
            while !r.is_empty() {
                let frame = frame::parse(&mut r).expect("server frames parse");
                if frame.is_ack_eliciting() {
                    self.ack_owed[level] = true;
                }
                match frame {
                    Frame::Crypto { offset, data } => {
                        self.crypto_in[level].insert(offset, data);
                        let n = self.crypto_in[level].readable();
                        if n > 0 {
                            self.tls
                                .read_hs(self.crypto_in[level].peek())
                                .expect("server TLS is valid");
                            self.crypto_in[level].consume(n);
                            self.drive_tls();
                        }
                    }
                    Frame::HandshakeDone => self.handshake_done = true,
                    Frame::Stream {
                        id,
                        offset,
                        data,
                        fin,
                    } => {
                        let entry = self.streams.entry(id).or_default();
                        let end = offset as usize + data.len();
                        if entry.0.len() < end {
                            entry.0.resize(end, 0);
                        }
                        entry.0[offset as usize..end].copy_from_slice(data);
                        entry.1 |= fin;
                    }
                    Frame::ConnectionClose { error, .. } => self.closed = Some(error),
                    _ => {}
                }
            }
        }
    }
}

struct Pair {
    client: Client,
    server: Connection,
    now: Instant,
    /// Bytes each way, for the amplification check.
    to_server: u64,
    to_client: u64,
}

impl Pair {
    fn new() -> Pair {
        let (server_config, client_config) = configs();
        let client = Client::new(client_config);
        let now = Instant::now();
        let local = cid::generate();
        let remote: SocketAddr = CLIENT.parse().unwrap();
        let server =
            Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();
        let mut pair = Pair {
            client,
            server,
            now,
            to_server: 0,
            to_client: 0,
        };
        // The post-quantum key share makes the ClientHello span two Initials.
        let mut datagrams = 0;
        while let Some(mut datagram) = pair.client.datagram() {
            assert_eq!(
                datagram.len(),
                MIN_DATAGRAM_SIZE,
                "client Initials are padded"
            );
            pair.to_server += datagram.len() as u64;
            pair.server.handle_datagram(remote, &mut datagram, now);
            datagrams += 1;
        }
        assert!(datagrams >= 1);
        pair
    }

    /// Delivers everything the server wants to send; returns the count.
    fn server_to_client(&mut self) -> usize {
        let mut buf = Vec::new();
        let mut n = 0;
        while let Some(to) = self.server.poll_transmit(self.now, &mut buf) {
            assert_eq!(to, CLIENT.parse().unwrap());
            assert!(buf.len() <= self.server.max_datagram_size().max(PMTU_TARGET_V4));
            self.to_client += buf.len() as u64;
            self.client.receive(buf.clone());
            n += 1;
        }
        n
    }

    fn client_to_server(&mut self) -> usize {
        let mut n = 0;
        while let Some(mut datagram) = self.client.datagram() {
            self.to_server += datagram.len() as u64;
            self.server
                .handle_datagram(CLIENT.parse().unwrap(), &mut datagram, self.now);
            n += 1;
        }
        n
    }

    fn run(&mut self) {
        for _ in 0..20 {
            self.now += Duration::from_millis(1);
            let moved = self.server_to_client() + self.client_to_server();
            if moved == 0 {
                break;
            }
        }
    }
}

#[test]
fn handshake_completes_and_confirms() {
    let mut pair = Pair::new();
    // Before the client says more, the server may send at most 3x what
    // it received (RFC 9000 section 8.1).
    pair.server_to_client();
    assert!(
        pair.to_client <= 3 * pair.to_server,
        "{} > 3 * {}",
        pair.to_client,
        pair.to_server
    );
    pair.run();
    assert_eq!(pair.server.state(), State::Established);
    assert!(!pair.client.tls.is_handshaking());
    assert!(pair.client.handshake_done, "HANDSHAKE_DONE delivered");
    assert_eq!(pair.server.alpn(), Some(&b"h3"[..]));
    assert_eq!(pair.server.server_name(), Some("quic.test"));
    assert!(
        pair.server.spaces[0].discarded && pair.server.spaces[1].discarded,
        "handshake keys dropped"
    );
    // The client was offered more connection IDs, up to its limit of 2.
    assert_eq!(pair.server.local_cids().count(), 2);
}

#[test]
fn a_request_and_response_cross_a_stream() {
    let mut pair = Pair::new();
    pair.run();
    pair.client.outgoing.push((0, b"GET /".to_vec(), true));
    pair.client_to_server();
    let streams = pair.server.streams();
    assert_eq!(streams.accept_bidi(), Some(0));
    let mut buf = [0; 64];
    assert_eq!(streams.read(0, &mut buf), Some(Read::Data(5)));
    assert_eq!(&buf[..5], b"GET /");
    assert_eq!(streams.read(0, &mut buf), Some(Read::Finished));
    let body = vec![7u8; 5000];
    streams.write(0, &body);
    streams.finish(0);
    pair.run();
    assert_eq!(pair.client.streams.get(&0), Some(&(body, true)));
}

#[test]
fn an_application_close_reaches_the_client_then_the_server_closes() {
    let mut pair = Pair::new();
    pair.run();
    pair.server.close(0x100, b"bye", pair.now);
    pair.server_to_client();
    assert_eq!(pair.client.closed, Some(0x100));
    assert!(matches!(pair.server.state(), State::Closing { .. }));
    let deadline = pair.server.poll_timeout().unwrap();
    pair.server.handle_timeout(deadline);
    assert!(pair.server.is_closed());
}

#[test]
fn a_silent_client_times_out() {
    let mut pair = Pair::new();
    pair.run();
    let mut at = pair.now;
    // Probes and ACK timers fire along the way; the idle timer ends it.
    for _ in 0..100 {
        let Some(next) = pair.server.poll_timeout() else {
            break;
        };
        at = next;
        pair.server.handle_timeout(at);
        let mut buf = Vec::new();
        while pair.server.poll_transmit(at, &mut buf).is_some() {}
        if pair.server.is_closed() {
            break;
        }
    }
    assert!(pair.server.is_closed());
    let idle = at - pair.now;
    assert!(
        idle > Duration::from_millis(9_900) && idle < Duration::from_millis(10_100),
        "the client's 10 s idle timeout applies: {idle:?}"
    );
}

#[test]
fn garbage_and_unknown_frames_close_with_the_right_code() {
    let mut pair = Pair::new();
    pair.run();
    // A 1-RTT packet carrying an unknown frame type (0x3f).
    let client = &mut pair.client;
    let mut buf = Vec::new();
    let pn = client.next_pn[2];
    client.next_pn[2] += 1;
    let pn_at = packet::write_short_header(&mut buf, &client.dcid, false, false, pn, 2);
    let header_end = buf.len();
    buf.extend_from_slice(&[0x3f, 0, 0, 0]);
    client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut buf, 0, pn_at, header_end, pn);
    pair.server
        .handle_datagram(CLIENT.parse().unwrap(), &mut buf, pair.now);
    assert!(matches!(pair.server.state(), State::Closing { .. }));
    // The ending and the flight recorder say what happened, for the logs.
    let super::Ending::Local(close) = pair.server.ending() else {
        panic!("{:?}", pair.server.ending());
    };
    assert_eq!(
        (close.error, close.frame_type),
        (crate::error::code::FRAME_ENCODING_ERROR, 0x3f)
    );
    let trace = pair.server.trace().render();
    assert!(
        trace.contains("protocol error code=0x7 frame=0x3f"),
        "{trace}"
    );
    assert!(trace.contains("handshake complete"), "{trace}");
    pair.server_to_client();
    assert_eq!(
        pair.client.closed,
        Some(crate::error::code::FRAME_ENCODING_ERROR)
    );
    // Random bytes from another client are ignored, not fatal.
    let mut junk = cid::random::<64>().to_vec();
    junk[0] = 0x40;
    let mut fresh = Pair::new();
    fresh.run();
    fresh
        .server
        .handle_datagram(CLIENT.parse().unwrap(), &mut junk, fresh.now);
    assert_eq!(fresh.server.state(), State::Established);
    let _ = SERVER;
}

#[test]
fn nat_rebinding_credits_triggering_datagram_and_sends_path_challenge() {
    let mut pair = Pair::new();
    pair.run();
    // Client sends one 1-RTT PING from a new UDP port (NAT rebind).
    let client = &mut pair.client;
    let mut buf = Vec::new();
    let pn = client.next_pn[2];
    client.next_pn[2] += 1;
    let pn_at = packet::write_short_header(&mut buf, &client.dcid, false, false, pn, 2);
    let header_end = buf.len();
    buf.push(0x01); // PING
    buf.resize(header_end + 32, 0);
    client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut buf, 0, pn_at, header_end, pn);
    let rebound: SocketAddr = "127.0.0.1:49999".parse().unwrap();
    pair.server.handle_datagram(rebound, &mut buf, pair.now);
    let mut out = Vec::new();
    let dest = pair
        .server
        .poll_transmit(pair.now, &mut out)
        .expect("server must send PATH_CHALLENGE without waiting for a second packet");
    assert_eq!(dest, rebound);
}

#[test]
fn write_close_handles_tight_amplification_budget_without_underflow() {
    let mut pair = Pair::new();
    pair.run();
    // Set a tiny unvalidated budget (64..=80 bytes remaining) and close.
    pair.server.amplification = Some((24, 0)); // 3 * 24 = 72 bytes
    pair.server.close(0x100, &[b'x'; 200], pair.now);
    let mut out = Vec::new();
    let _ = pair.server.poll_transmit(pair.now, &mut out);
    assert!(
        out.len() <= 72,
        "must respect amplification budget: {}",
        out.len()
    );
}

fn write_client_initial_header(
    out: &mut Vec<u8>,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    pn: u64,
    pn_len: usize,
) -> (usize, usize) {
    out.push(0xc0 | (pn_len as u8 - 1));
    out.extend_from_slice(&packet::VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    crate::varint::write(out, token.len() as u64);
    out.extend_from_slice(token);
    let length_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let pn_at = out.len();
    out.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);
    (length_at, pn_at)
}

/// Decodes the three server connection-ID transport parameters (RFC 9000
/// section 18.2) from the server's raw TLS transport parameters extension.
fn parse_server_cid_params(
    raw: &[u8],
) -> (
    Option<ConnectionId>,
    Option<ConnectionId>,
    Option<ConnectionId>,
) {
    let mut r = Reader::new(raw);
    let (mut odcid, mut initial_scid, mut retry_scid) = (None, None, None);
    while !r.is_empty() {
        let id = r.varint().unwrap();
        let val = r.prefixed().unwrap();
        match id {
            0x00 => odcid = Some(ConnectionId::new(val).unwrap()),
            0x0f => initial_scid = Some(ConnectionId::new(val).unwrap()),
            0x10 => retry_scid = Some(ConnectionId::new(val).unwrap()),
            _ => {}
        }
    }
    (odcid, initial_scid, retry_scid)
}

#[test]
fn retried_handshake_emits_both_cids_and_lifts_anti_amplification() {
    use crate::{
        endpoint::{Route, Router},
        retry::RetryTokens,
    };

    let (server_config, client_config) = configs();
    let mut client = Client::new(client_config);
    let original_odcid = client.dcid;
    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let mut router = Router::new();
    let mut tokens = RetryTokens::new(now);

    // 1. Client sends its first Initial flight (no token) -> Router sends Retry.
    let first_dgram = client.datagram().expect("client first Initial");
    let Route::Respond(retry_pkt) = router.route_with_retry(
        &first_dgram,
        remote,
        &server_config.reset_key,
        &mut tokens,
        true,
        now,
    ) else {
        panic!("expected stateless Retry");
    };
    // Drain any 2nd pre-Retry Initial from the PQ ClientHello.
    while client.datagram().is_some() {}

    // 2. Client validates the Retry packet, switches DCID & Initial keys, and
    // re-sends its ClientHello (spanning multiple Initials with PQ keyshare).
    let retry_scid = client.apply_retry(&retry_pkt);
    assert_ne!(retry_scid, original_odcid);

    let mut retried_flight = Vec::new();
    while let Some(dgram) = client.datagram() {
        assert_eq!(dgram.len(), MIN_DATAGRAM_SIZE);
        retried_flight.push(dgram);
    }
    assert!(
        retried_flight.len() >= 2,
        "PQ ClientHello with Retry token should exercise multi-packet retried Initials"
    );

    // 3. First retried Initial validates the token and creates the connection;
    // subsequent packets of the same flight route directly via `router.initial`
    // without re-validating or tripping the single-use anti-replay filter.
    let Route::Accept {
        original_dcid,
        retry_scid: accepted_retry_scid,
        client_scid,
    } = router.route_with_retry(
        &retried_flight[0],
        remote,
        &server_config.reset_key,
        &mut tokens,
        true,
        now,
    )
    else {
        panic!("expected Route::Accept on valid retried Initial");
    };
    assert_eq!(original_dcid, original_odcid);
    assert_eq!(accepted_retry_scid, Some(retry_scid));
    assert_eq!(client_scid, client.scid);

    let local_cid = router.fresh_cid_avoiding(&retry_scid);
    let server = Connection::new_after_retry(
        server_config.clone(),
        remote,
        original_dcid,
        retry_scid,
        client_scid,
        local_cid,
        now,
    )
    .unwrap();
    assert!(
        server.address_validated(),
        "RFC 9000 section 8.1: Retry immediately lifts the 3x anti-amplification limit"
    );
    assert_eq!(server.original_dcid(), original_odcid);
    assert_eq!(server.retry_scid(), Some(retry_scid));
    assert_eq!(server.initial_dcid(), retry_scid);

    router.insert(local_cid, 1);
    router.insert_initial(server.initial_dcid(), remote, 1);

    let mut pair = Pair {
        client,
        server,
        now,
        to_server: 0,
        to_client: 0,
    };
    for (idx, mut dgram) in retried_flight.into_iter().enumerate() {
        if idx > 0 {
            assert_eq!(
                router.route_with_retry(
                    &dgram,
                    remote,
                    &server_config.reset_key,
                    &mut tokens,
                    true,
                    now,
                ),
                Route::Connection(1),
                "2nd retried Initial must route to existing connection, not trigger replay"
            );
        }
        pair.to_server += dgram.len() as u64;
        pair.server.handle_datagram(remote, &mut dgram, now);
    }

    pair.run();
    assert_eq!(pair.server.state(), State::Established);
    assert!(!pair.client.tls.is_handshaking());
    assert!(pair.client.handshake_done);

    // 4. Verify RFC 9000 section 7.3 server transport parameters on the client.
    let raw_params = pair
        .client
        .tls
        .quic_transport_parameters()
        .expect("server transport parameters received");
    let (tp_odcid, tp_initial_scid, tp_retry_scid) = parse_server_cid_params(raw_params);
    assert_eq!(tp_odcid, Some(original_odcid));
    assert_eq!(tp_initial_scid, Some(local_cid));
    assert_eq!(tp_retry_scid, Some(retry_scid));

    // 5. Exchange stream data over the retried connection.
    pair.client
        .outgoing
        .push((0, b"after-retry".to_vec(), true));
    pair.client_to_server();
    let streams = pair.server.streams();
    assert_eq!(streams.accept_bidi(), Some(0));
    let mut buf = [0; 32];
    assert_eq!(streams.read(0, &mut buf), Some(Read::Data(11)));
    assert_eq!(&buf[..11], b"after-retry");
    assert_eq!(streams.read(0, &mut buf), Some(Read::Finished));
    streams.write(0, b"ok");
    streams.finish(0);
    pair.run();
    assert_eq!(pair.client.streams.get(&0), Some(&(b"ok".to_vec(), true)));

    // 6. Contrast: a non-retried handshake must NOT emit retry_source_connection_id.
    let mut plain = Pair::new();
    plain.run();
    let plain_params = plain.client.tls.quic_transport_parameters().unwrap();
    let (_, _, plain_retry_scid) = parse_server_cid_params(plain_params);
    assert_eq!(plain_retry_scid, None);
}

#[test]
fn invalid_retry_token_closes_statelessly_with_invalid_token_error() {
    use crate::{
        endpoint::{Route, Router},
        error::code,
        retry::RetryTokens,
    };

    let (server_config, client_config) = configs();
    let mut client = Client::new(client_config);
    client.retry_token = b"corrupted-retry-token".to_vec();
    let dgram = client.datagram().expect("Initial with bad token");
    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let router = Router::new();
    let mut tokens = RetryTokens::new(now);

    let Route::Respond(close_pkt) = router.route_with_retry(
        &dgram,
        remote,
        &server_config.reset_key,
        &mut tokens,
        true,
        now,
    ) else {
        panic!("expected stateless INVALID_TOKEN close");
    };
    client.receive(close_pkt);
    assert_eq!(client.closed, Some(code::INVALID_TOKEN));
}

/// Builds an encrypted Initial packet carrying only a PING frame (padded to
/// 1200 bytes as RFC 9000 section 14.1 requires for client Initials).
fn client_initial_ping(client: &mut Client) -> Vec<u8> {
    let mut buf = Vec::new();
    let pn = client.next_pn[0];
    client.next_pn[0] += 1;
    let (length_at, pn_at) =
        packet::write_long_header(&mut buf, Kind::Initial, &client.dcid, &client.scid, pn, 2);
    let header_end = buf.len();
    frame::write_ping(&mut buf);
    buf.resize(MIN_DATAGRAM_SIZE - TAG_LEN, 0);
    let length = buf.len() - pn_at + TAG_LEN;
    packet::patch_length(&mut buf, length_at, length);
    let keys = client.keys[0].as_ref().unwrap();
    crypto::seal(
        &mut buf,
        0,
        pn_at,
        header_end,
        pn,
        &*keys.local.packet,
        &*keys.local.header,
    );
    buf
}

#[test]
fn decrypted_pings_cannot_extend_incomplete_handshake_past_deadline() {
    let mut pair = Pair::new();
    let started = pair.now;
    let handshake_timeout = pair.server.config.handshake_timeout;
    let remote: SocketAddr = CLIENT.parse().unwrap();

    // Send decrypted Initial PING packets every 2s and let the server reply
    // with ACKs/probes: neither incoming packets nor outgoing ack-eliciting
    // sends may push the hard handshake deadline past `started + handshake_timeout`.
    let mut out = Vec::new();
    for step in 1..5u64 {
        pair.now = started + Duration::from_secs(step * 2);
        let mut ping = client_initial_ping(&mut pair.client);
        pair.server.handle_datagram(remote, &mut ping, pair.now);
        while pair.server.poll_transmit(pair.now, &mut out).is_some() {}
        assert_eq!(pair.server.state(), State::Handshake);
        let next = pair.server.poll_timeout().expect("handshake timer armed");
        assert!(
            next <= started + handshake_timeout,
            "poll_timeout {next:?} exceeded hard handshake deadline"
        );
    }

    // At the exact hard handshake deadline, handle_timeout closes silently
    // as Ending::Idle without completing the handshake.
    let deadline = started + handshake_timeout;
    pair.server.handle_timeout(deadline);
    assert!(pair.server.is_closed());
    assert!(!pair.server.handshake_completed());
    assert_eq!(pair.server.ending(), &super::Ending::Idle);
    assert!(
        pair.server.trace().render().contains("handshake timeout"),
        "{}",
        pair.server.trace().render()
    );
}

#[test]
fn datagram_or_transmit_past_handshake_deadline_closes_immediately() {
    // 1. A finishing Handshake datagram arriving at or after the hard deadline
    //    cannot sneak handshake completion past `started + handshake_timeout`.
    let mut pair = Pair::new();
    let started = pair.now;
    let deadline = started + pair.server.config.handshake_timeout;
    pair.server_to_client();
    let mut finishing = pair
        .client
        .datagram()
        .expect("client has Handshake Finished flight");
    pair.server
        .handle_datagram(CLIENT.parse().unwrap(), &mut finishing, deadline);
    assert!(pair.server.is_closed());
    assert!(!pair.server.handshake_completed());
    assert_eq!(pair.server.ending(), &super::Ending::Idle);

    // 2. poll_transmit also stops once the hard handshake deadline passes.
    let mut pair2 = Pair::new();
    let deadline2 = pair2.now + pair2.server.config.handshake_timeout;
    let mut out = Vec::new();
    assert_eq!(pair2.server.poll_transmit(deadline2, &mut out), None);
    assert!(pair2.server.is_closed());
    assert_eq!(pair2.server.ending(), &super::Ending::Idle);

    // 3. Contrast: an established connection survives well past handshake_timeout
    //    when kept active by 1-RTT PINGs.
    let mut ok = Pair::new();
    let t0 = ok.now;
    ok.run();
    assert_eq!(ok.server.state(), State::Established);
    let remote: SocketAddr = CLIENT.parse().unwrap();
    for step in 1..=4u64 {
        ok.now = t0 + Duration::from_secs(step * 5);
        let mut buf = Vec::new();
        let pn = ok.client.next_pn[2];
        ok.client.next_pn[2] += 1;
        let pn_at = packet::write_short_header(&mut buf, &ok.client.dcid, false, false, pn, 2);
        let header_end = buf.len();
        frame::write_ping(&mut buf);
        buf.resize(header_end + 32, 0);
        ok.client
            .one_rtt
            .as_mut()
            .unwrap()
            .seal(&mut buf, 0, pn_at, header_end, pn);
        ok.server.handle_datagram(remote, &mut buf, ok.now);
        ok.server.handle_timeout(ok.now);
        assert_eq!(ok.server.state(), State::Established);
    }
}

#[test]
fn server_advertises_max_udp_payload_size_4096() {
    let mut pair = Pair::new();
    pair.run();
    let raw = pair
        .client
        .tls
        .quic_transport_parameters()
        .expect("server transport params");
    let mut r = Reader::new(raw);
    let mut advertised = None;
    while !r.is_empty() {
        let id = r.varint().unwrap();
        let val = r.prefixed().unwrap();
        if id == 0x03 {
            let (v, used) = crate::varint::read(val).unwrap();
            assert_eq!(used, val.len());
            advertised = Some(v);
        }
    }
    assert_eq!(advertised, Some(MAX_UDP_PAYLOAD_SIZE));
    assert_eq!(advertised, Some(4096));
}

#[test]
fn cid_mint_preserves_worker_tag_across_handshake_and_rotation() {
    use crate::endpoint::Router;

    let key = cid::cid_key();
    let worker = 9;
    let mint = CidMint::new(worker, key);
    let router = Router::with_cid_mint(mint);

    let (server_config, client_config) = configs();
    let client = Client::new(client_config);
    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let local = router.fresh_cid();
    assert_eq!(CidMint::decode_worker(local.as_slice(), key), Some(worker));
    let server = Connection::new(server_config, remote, client.dcid, client.scid, local, now)
        .unwrap()
        .with_cid_mint(Some(mint));
    assert_eq!(server.cid_mint(), Some(mint));

    let mut pair = Pair {
        client,
        server,
        now,
        to_server: 0,
        to_client: 0,
    };
    while let Some(mut dgram) = pair.client.datagram() {
        pair.server.handle_datagram(remote, &mut dgram, now);
    }
    pair.run();
    assert_eq!(pair.server.state(), State::Established);

    // Both initial CID (seq 0) and handshake-issued CID (seq 1) carry worker tag.
    let cids: Vec<ConnectionId> = pair.server.local_cids().collect();
    assert_eq!(cids.len(), 2);
    for id in &cids {
        assert_eq!(
            CidMint::decode_worker(id.as_slice(), key),
            Some(worker),
            "handshake-issued CID {id:?} lost worker tag"
        );
    }
    let seq1_cid = cids[1];
    let _ = pair.server.take_cid_events();

    // Client switches DCID to seq 1 and retires seq 0 -> server rotates via issue_cid().
    let mut pkt = Vec::new();
    let pn = pair.client.next_pn[2];
    pair.client.next_pn[2] += 1;
    let pn_at = packet::write_short_header(&mut pkt, &seq1_cid, false, false, pn, 2);
    let header_end = pkt.len();
    frame::write_retire_connection_id(&mut pkt, 0);
    pkt.resize(header_end + 32, 0);
    pair.client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut pkt, 0, pn_at, header_end, pn);
    pair.server.handle_datagram(remote, &mut pkt, pair.now);

    let events = pair.server.take_cid_events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], super::CidEvent::Retired(local));
    let super::CidEvent::Issued(rotated) = events[1] else {
        panic!("expected CidEvent::Issued, got {events:?}");
    };
    assert_ne!(rotated, local);
    assert_ne!(rotated, seq1_cid);
    assert_eq!(
        CidMint::decode_worker(rotated.as_slice(), key),
        Some(worker),
        "rotated NEW_CONNECTION_ID must carry the worker tag"
    );
}

#[test]
fn connection_write_shared_delivers_zero_copy_response_and_releases_arc() {
    let mut pair = Pair::new();
    pair.run();
    pair.client.outgoing.push((0, b"GET /asset".to_vec(), true));
    pair.client_to_server();
    assert_eq!(pair.server.streams().accept_bidi(), Some(0));
    let mut req = [0u8; 32];
    assert_eq!(
        pair.server.streams().read(0, &mut req),
        Some(Read::Data(10))
    );
    assert_eq!(
        pair.server.streams().read(0, &mut req),
        Some(Read::Finished)
    );

    let prefix = b"HTTP3-HEADERS-AND-DATA-PREFIX:";
    let body_bytes: Vec<u8> = (0..25_000usize)
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect();
    let body: Arc<[u8]> = Arc::from(body_bytes.as_slice());
    assert_eq!(
        pair.server.write_shared(0, prefix, Arc::clone(&body), true),
        Ok(prefix.len() + body.len())
    );
    assert_eq!(Arc::strong_count(&body), 2);
    pair.run();

    let mut expected = Vec::with_capacity(prefix.len() + body.len());
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(&body);
    assert_eq!(pair.client.streams.get(&0), Some(&(expected, true)));
    assert_eq!(
        Arc::strong_count(&body),
        1,
        "shared Arc must be dropped after peer ACKs stream"
    );

    pair.server.close(0, b"done", pair.now);
    assert_eq!(
        pair.server.write_shared(0, b"x", Arc::clone(&body), true),
        Err(WriteError::ConnectionClosed)
    );
}

#[test]
fn poll_transmit_gso_enforces_segment_size_and_isolation_invariants() {
    let remote: SocketAddr = CLIENT.parse().unwrap();

    // 1. Handshake packets are NEVER coalesced via GSO.
    let mut hs_pair = Pair::new();
    let mut gso_buf = vec![0u8; 128 * 1024];
    let hs_tx = hs_pair
        .server
        .poll_transmit_gso(hs_pair.now, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("handshake datagram");
    assert_eq!(hs_tx.segments, 1);
    assert_eq!(hs_tx.segment_size, 0);
    assert_eq!(hs_tx.to, remote);

    // Complete handshake and establish path.
    let mut pair = Pair::new();
    pair.run();
    let mss = pair.server.max_datagram_size();
    assert_eq!(mss, PMTU_TARGET_V4);

    // 2. Short packet 1 (< mss) stops immediately at 1 segment with segment_size == 0.
    pair.client.outgoing.push((0, b"GET /1".to_vec(), true));
    pair.client_to_server();
    pair.server.streams().accept_bidi();
    pair.server.streams().write(0, b"short-body");
    pair.server.streams().finish(0);
    let short_tx = pair
        .server
        .poll_transmit_gso(pair.now, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("short response");
    assert_eq!(short_tx.segments, 1);
    assert_eq!(short_tx.segment_size, 0);
    assert!(short_tx.len < mss);
    pair.client.receive(gso_buf[..short_tx.len].to_vec());
    pair.run();

    // 3. [mss, mss, tail] batching: queue ~2.4 * mss bytes so 3 segments go in one GSO call.
    pair.client.outgoing.push((4, b"GET /2".to_vec(), true));
    pair.client_to_server();
    pair.server.streams().accept_bidi();
    let payload: Vec<u8> = (0..(mss * 2 + 400)).map(|i| (i & 0xff) as u8).collect();
    let body: Arc<[u8]> = Arc::from(payload.as_slice());
    pair.server
        .write_shared(4, b"", Arc::clone(&body), true)
        .unwrap();
    pair.now += Duration::from_millis(5);
    let batch = pair
        .server
        .poll_transmit_gso(pair.now, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("GSO batch");
    assert_eq!(batch.to, remote);
    assert_eq!(batch.segments, 3);
    assert_eq!(batch.segment_size as usize, mss);
    assert!(batch.len > 2 * mss && batch.len < 3 * mss);
    // Split like Linux UDP_SEGMENT and feed every chunk to the client!
    let chunks: Vec<&[u8]> = gso_buf[..batch.len]
        .chunks(batch.segment_size as usize)
        .collect();
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].len(), mss);
    assert_eq!(chunks[1].len(), mss);
    assert!(chunks[2].len() < mss);
    for chunk in chunks {
        pair.client.receive(chunk.to_vec());
    }
    assert_eq!(pair.client.streams.get(&4), Some(&(payload, true)));
    pair.run();

    // 4. Cap at max_segments.min(64) and <= 65_487.min(buf.len()).
    // Open cwnd well past 128 KiB and advance 1 ms so pacer refills to 64 KiB.
    for _ in 0..200 {
        pair.server.recovery.cc.on_sent(mss as u64);
        pair.server.recovery.cc.on_acked(mss as u64, pair.now);
    }
    pair.client.outgoing.push((8, b"GET /big".to_vec(), true));
    pair.client_to_server();
    pair.server.streams().accept_bidi();
    let big: Arc<[u8]> = Arc::from(vec![0xab; 120_000]);
    pair.server
        .write_shared(8, b"", Arc::clone(&big), true)
        .unwrap();

    // Explicit max_segments cap (4).
    pair.now += Duration::from_millis(2);
    let capped = pair
        .server
        .poll_transmit_gso(pair.now, 4, &mut gso_buf)
        .expect("4-segment batch");
    assert_eq!(capped.segments, 4);
    assert_eq!(capped.segment_size as usize, mss);
    assert_eq!(capped.len, 4 * mss);

    // Huge max_segments (100) and huge buffer (128 KiB): MUST respect <= 64 and <= 65_487.
    pair.now += Duration::from_millis(2);
    let full = pair
        .server
        .poll_transmit_gso(pair.now, 100, &mut gso_buf)
        .expect("max GSO batch");
    assert!(full.segments as usize <= MAX_GSO_SEGMENTS);
    assert!(full.len <= MAX_GSO_BYTES);
    assert!(
        full.segments > 10,
        "expected large GSO burst, got {}",
        full.segments
    );
    assert_eq!(full.segment_size as usize, mss);

    // 5. Off-path PATH_RESPONSE is NEVER coalesced with active-path stream data.
    let other: SocketAddr = "127.0.0.1:59999".parse().unwrap();
    let mut challenge_pkt = Vec::new();
    let pn = pair.client.next_pn[2];
    pair.client.next_pn[2] += 1;
    let pn_at =
        packet::write_short_header(&mut challenge_pkt, &pair.client.dcid, false, false, pn, 2);
    let header_end = challenge_pkt.len();
    frame::write_path_challenge(&mut challenge_pkt, &[0x42; 8]);
    challenge_pkt.resize(header_end + 40, 0);
    pair.client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut challenge_pkt, 0, pn_at, header_end, pn);
    pair.server
        .handle_datagram(other, &mut challenge_pkt, pair.now);
    let off_path = pair
        .server
        .poll_transmit_gso(pair.now, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("off-path PATH_RESPONSE");
    assert_eq!(off_path.to, other);
    assert_eq!(off_path.segments, 1);
    assert_eq!(off_path.segment_size, 0);

    // 6. Unvalidated path (amplification.is_some()) is NEVER coalesced.
    pair.server.amplification = Some((5000, 0));
    pair.now += Duration::from_millis(2);
    let unval = pair
        .server
        .poll_transmit_gso(pair.now, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("single packet under amplification");
    assert_eq!(unval.segments, 1);
    assert_eq!(unval.segment_size, 0);
    pair.server.amplification = None;

    // 7. State::Closing is NEVER coalesced.
    pair.server.close(0x100, b"closing", pair.now);
    let closing = pair
        .server
        .poll_transmit_gso(pair.now, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("CONNECTION_CLOSE");
    assert_eq!(closing.segments, 1);
    assert_eq!(closing.segment_size, 0);
}

fn establish_with_remote(remote: SocketAddr) -> (Client, Connection, Instant) {
    let (server_config, client_config) = configs();
    let mut client = Client::new(client_config);
    let now = Instant::now();
    let local = cid::generate();
    let mut server =
        Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();
    // Drive handshake up to State::Established WITHOUT letting the client ACK 1-RTT yet.
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    let mut buf = Vec::new();
    while server.poll_transmit(now, &mut buf).is_some() {
        client.receive(buf.clone());
    }
    // Client sends Handshake Finished -> server completes handshake and enters Established.
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    assert_eq!(server.state(), State::Established);
    assert_eq!(server.max_datagram_size(), MIN_DATAGRAM_SIZE);
    (client, server, now)
}

#[test]
fn dplpmtud_promotes_v4_and_v6_and_on_emsgsize_clamps_to_1200() {
    // 1. IPv4 promotion: 1200 -> 1452.
    let v4_remote: SocketAddr = "127.0.0.1:50001".parse().unwrap();
    let (mut client, mut server, mut now) = establish_with_remote(v4_remote);
    let mut buf = Vec::new();
    // Server sends HANDSHAKE_DONE + NEW_CONNECTION_ID (still <= 1200, no probe before 1-RTT ACK).
    while server.poll_transmit(now, &mut buf).is_some() {
        assert!(buf.len() <= MIN_DATAGRAM_SIZE);
        client.receive(buf.clone());
    }
    assert_eq!(server.max_datagram_size(), MIN_DATAGRAM_SIZE);

    // Client ACKs first 1-RTT packet -> path confirmed -> server arms PMTU probe at 1452.
    now += Duration::from_millis(1);
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(v4_remote, &mut d, now);
    }
    let to = server
        .poll_transmit(now, &mut buf)
        .expect("1452 B PMTU probe");
    assert_eq!(to, v4_remote);
    assert_eq!(buf.len(), PMTU_TARGET_V4);
    assert_eq!(
        server.max_datagram_size(),
        MIN_DATAGRAM_SIZE,
        "must not promote until probe is acknowledged"
    );

    // Client receives and ACKs the probe -> server promotes max_datagram_size to 1452!
    client.receive(buf.clone());
    now += Duration::from_millis(1);
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(v4_remote, &mut d, now);
    }
    assert_eq!(server.max_datagram_size(), PMTU_TARGET_V4);

    // 2. on_emsgsize() immediately clamps back to 1200 and disables further probes.
    server.on_emsgsize();
    assert_eq!(server.max_datagram_size(), MIN_DATAGRAM_SIZE);
    client.outgoing.push((0, b"GET /after".to_vec(), true));
    now += Duration::from_millis(1);
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(v4_remote, &mut d, now);
    }
    server.streams().accept_bidi();
    server.streams().write(0, &[0x55; 4000]);
    server.streams().finish(0);
    while server.poll_transmit(now, &mut buf).is_some() {
        assert!(
            buf.len() <= MIN_DATAGRAM_SIZE,
            "after on_emsgsize, packets must stay <= 1200, got {}",
            buf.len()
        );
        client.receive(buf.clone());
    }
    now += Duration::from_millis(1);
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(v4_remote, &mut d, now);
    }
    assert_eq!(
        server.max_datagram_size(),
        MIN_DATAGRAM_SIZE,
        "no further PMTU probes after on_emsgsize"
    );

    // 3. IPv6 promotion: 1200 -> 1432.
    let v6_remote: SocketAddr = "[::1]:50002".parse().unwrap();
    let (mut client6, mut server6, mut now6) = establish_with_remote(v6_remote);
    while server6.poll_transmit(now6, &mut buf).is_some() {
        client6.receive(buf.clone());
    }
    now6 += Duration::from_millis(1);
    while let Some(mut d) = client6.datagram() {
        server6.handle_datagram(v6_remote, &mut d, now6);
    }
    let to6 = server6
        .poll_transmit(now6, &mut buf)
        .expect("1432 B IPv6 PMTU probe");
    assert_eq!(to6, v6_remote);
    assert_eq!(buf.len(), PMTU_TARGET_V6);
    client6.receive(buf.clone());
    now6 += Duration::from_millis(1);
    while let Some(mut d) = client6.datagram() {
        server6.handle_datagram(v6_remote, &mut d, now6);
    }
    assert_eq!(server6.max_datagram_size(), PMTU_TARGET_V6);

    // 3b. IPv4-mapped IPv6 remote (dual-stack socket) promotes to IPv4 target (1452)
    // and poll_transmit_gso never coalesces a PMTU probe with later packets.
    let mapped_remote: SocketAddr = "[::ffff:127.0.0.1]:50004".parse().unwrap();
    let (mut client_m, mut server_m, mut now_m) = establish_with_remote(mapped_remote);
    while server_m.poll_transmit(now_m, &mut buf).is_some() {
        client_m.receive(buf.clone());
    }
    now_m += Duration::from_millis(1);
    client_m.outgoing.push((0, b"GET /m".to_vec(), true));
    while let Some(mut d) = client_m.datagram() {
        server_m.handle_datagram(mapped_remote, &mut d, now_m);
    }
    server_m.streams().accept_bidi();
    server_m.streams().write(0, &[0x33; 4000]);
    server_m.streams().finish(0);
    let mut gso_buf = vec![0u8; 64 * 1024];
    let probe_tx = server_m
        .poll_transmit_gso(now_m, MAX_GSO_SEGMENTS, &mut gso_buf)
        .expect("standalone PMTU probe via poll_transmit_gso");
    assert_eq!(probe_tx.to, mapped_remote);
    assert_eq!(probe_tx.segments, 1);
    assert_eq!(probe_tx.segment_size, 0);
    assert_eq!(probe_tx.len, PMTU_TARGET_V4);
    client_m.receive(gso_buf[..probe_tx.len].to_vec());
    now_m += Duration::from_millis(1);
    while let Some(mut d) = client_m.datagram() {
        server_m.handle_datagram(mapped_remote, &mut d, now_m);
    }
    assert_eq!(server_m.max_datagram_size(), PMTU_TARGET_V4);

    // 4. Dropped probes retry at most once (total 2 probes) without reducing cwnd.
    let v4_drop: SocketAddr = "127.0.0.1:50003".parse().unwrap();
    let (mut client_d, mut server_d, mut now_d) = establish_with_remote(v4_drop);
    while server_d.poll_transmit(now_d, &mut buf).is_some() {
        client_d.receive(buf.clone());
    }
    now_d += Duration::from_millis(1);
    while let Some(mut d) = client_d.datagram() {
        server_d.handle_datagram(v4_drop, &mut d, now_d);
    }
    // Drop probe #1.
    server_d.poll_transmit(now_d, &mut buf).expect("probe #1");
    assert_eq!(buf.len(), PMTU_TARGET_V4);
    let cwnd_before = server_d.recovery.cc.window();

    // Send 4 small packets so packet threshold (3) declares probe #1 lost.
    client_d.outgoing.push((0, b"a".to_vec(), false));
    while let Some(mut d) = client_d.datagram() {
        server_d.handle_datagram(v4_drop, &mut d, now_d);
    }
    server_d.streams().accept_bidi();
    for _ in 0..4 {
        server_d.streams().write(0, b"x");
        now_d += Duration::from_millis(1);
        server_d.poll_transmit(now_d, &mut buf).expect("data pkt");
        assert!(buf.len() <= MIN_DATAGRAM_SIZE);
        client_d.receive(buf.clone());
    }
    now_d += Duration::from_millis(1);
    while let Some(mut d) = client_d.datagram() {
        server_d.handle_datagram(v4_drop, &mut d, now_d);
    }
    assert!(
        server_d.recovery.cc.window() >= cwnd_before,
        "RFC 9000 §14.4: lost PMTU probe must not reduce cwnd"
    );
    // Probe #2 is now sent; drop it too.
    server_d.poll_transmit(now_d, &mut buf).expect("probe #2");
    assert_eq!(buf.len(), PMTU_TARGET_V4);
    for _ in 0..4 {
        server_d.streams().write(0, b"y");
        now_d += Duration::from_millis(1);
        server_d.poll_transmit(now_d, &mut buf).expect("data pkt");
        client_d.receive(buf.clone());
    }
    now_d += Duration::from_millis(1);
    while let Some(mut d) = client_d.datagram() {
        server_d.handle_datagram(v4_drop, &mut d, now_d);
    }
    // After 2 failed probes, no 3rd probe is emitted and MTU stays 1200.
    assert_eq!(server_d.poll_transmit(now_d, &mut buf), None);
    assert_eq!(server_d.max_datagram_size(), MIN_DATAGRAM_SIZE);
}

#[test]
fn lost_standalone_pmtu_probe_retries_via_poll_timeout_without_cwnd_penalty() {
    let mut pair = Pair::new();
    pair.run();
    assert_eq!(pair.server.state(), State::Established);
    assert_eq!(pair.server.max_datagram_size(), PMTU_TARGET_V4);

    // Start a fresh connection where the standalone PMTU probe is the ONLY
    // outstanding packet (no other traffic to trigger ACK packet threshold).
    let remote: SocketAddr = "127.0.0.1:50021".parse().unwrap();
    let (server_config, client_config) = configs();
    let mut client = Client::new(client_config);
    let mut now = Instant::now();
    let local = cid::generate();
    let mut server =
        Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();
    let mut buf = Vec::new();
    for _ in 0..32 {
        let mut moved = false;
        while let Some(mut d) = client.datagram() {
            server.handle_datagram(remote, &mut d, now);
            moved = true;
        }
        if server.state() == State::Established && server.pmtu != super::PmtuState::Waiting {
            break;
        }
        while server.poll_transmit(now, &mut buf).is_some() {
            client.receive(buf.clone());
            moved = true;
        }
        if !moved {
            break;
        }
        now += Duration::from_millis(1);
    }
    // Emit standalone probe #1 and drop it silently (no other packets in flight!).
    assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
    assert_eq!(buf.len(), PMTU_TARGET_V4);
    assert!(
        matches!(
            server.pmtu,
            super::PmtuState::Probing {
                sent: 1,
                in_flight_pn: Some(_),
                probe_deadline: Some(_),
                ..
            }
        ),
        "standalone probe #1 must be in flight with an independent deadline: {:?}",
        server.pmtu
    );
    let cwnd_before = server.recovery.cc.window();
    let deadline = server
        .poll_timeout()
        .expect("probe_deadline must surface via poll_timeout()");
    assert!(
        deadline.saturating_duration_since(now) < Duration::from_secs(5),
        "probe timeout must fire well before idle_timeout"
    );

    // Advance to probe_deadline with ZERO other traffic -> server retries probe #2!
    now = deadline;
    server.handle_timeout(now);
    assert!(
        server.recovery.cc.window() >= cwnd_before,
        "standalone probe timeout must not reduce cwnd"
    );
    assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
    assert_eq!(buf.len(), PMTU_TARGET_V4, "retry probe #2 must be emitted");
    // Deliver probe #2 and confirm PMTU raises to 1452.
    client.receive(buf.clone());
    now += Duration::from_millis(1);
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    assert_eq!(server.max_datagram_size(), PMTU_TARGET_V4);
}

#[test]
fn pmtu_blackhole_clamps_back_to_1200_after_two_consecutive_ptos() {
    let mut pair = Pair::new();
    pair.run();
    assert_eq!(pair.server.state(), State::Established);
    assert_eq!(pair.server.max_datagram_size(), PMTU_TARGET_V4);

    // Open a stream and queue > 4 KiB so the server emits full 1452 B packets.
    let remote: SocketAddr = CLIENT.parse().unwrap();
    pair.client.outgoing.push((0, b"go".to_vec(), true));
    while let Some(mut d) = pair.client.datagram() {
        pair.server.handle_datagram(remote, &mut d, pair.now);
    }
    assert_eq!(pair.server.streams().accept_bidi(), Some(0));
    pair.server.streams().write(0, &[0xab; 8192]);
    pair.server.streams().finish(0);

    // Transmit large (> 1200 B) packets and blackhole ALL of them (drop silently).
    let mut buf = Vec::new();
    let mut saw_large = false;
    while pair.server.poll_transmit(pair.now, &mut buf).is_some() {
        if buf.len() > MIN_DATAGRAM_SIZE {
            saw_large = true;
        }
    }
    assert!(
        saw_large,
        "server must transmit > 1200 B packets once PMTU is raised"
    );

    // PTO #1: still at 1452 B (1 consecutive PTO is below threshold 2).
    let pto1 = pair.server.poll_timeout().expect("PTO #1 armed");
    pair.now = pto1;
    pair.server.handle_timeout(pair.now);
    assert_eq!(pair.server.max_datagram_size(), PMTU_TARGET_V4);
    while pair.server.poll_transmit(pair.now, &mut buf).is_some() {}

    // PTO #2: blackhole detected (RFC 8899 §4.3) -> drops back to 1200 B BEFORE
    // PTO #2 probe retransmits go out!
    let pto2 = pair.server.poll_timeout().expect("PTO #2 armed");
    pair.now = pto2;
    pair.server.handle_timeout(pair.now);
    assert_eq!(
        pair.server.max_datagram_size(),
        MIN_DATAGRAM_SIZE,
        "2 consecutive PTOs with unacked large packets must clamp PMTU to 1200"
    );
    assert!(matches!(
        pair.server.pmtu,
        super::PmtuState::Cooldown { .. }
    ));

    // Every subsequent PTO probe packet fits <= 1200 B and delivers cleanly!
    let mut sent_small = 0usize;
    while pair.server.poll_transmit(pair.now, &mut buf).is_some() {
        assert!(
            buf.len() <= MIN_DATAGRAM_SIZE,
            "post-blackhole packet {} > 1200 B",
            buf.len()
        );
        pair.client.receive(buf.clone());
        sent_small += 1;
    }
    assert!(sent_small > 0);
}

#[test]
fn shortened_ack_fits_tight_anti_amplification_budget_with_32_ranges() {
    let mut pair = Pair::new();
    pair.run();
    assert_eq!(pair.server.state(), State::Established);

    let remote: SocketAddr = CLIENT.parse().unwrap();
    // Skip odd packet numbers so the server accumulates 32 disjoint ACK ranges
    // (old worst-case `ack_size()` = 545 B).
    for _ in 0..32 {
        pair.client.next_pn[2] += 1;
        let pn = pair.client.next_pn[2];
        pair.client.next_pn[2] += 1;
        let mut pkt = Vec::new();
        let pn_at = packet::write_short_header(&mut pkt, &pair.client.dcid, false, false, pn, 2);
        let header_end = pkt.len();
        frame::write_ping(&mut pkt);
        pkt.resize(header_end + 32, 0);
        pair.client
            .one_rtt
            .as_mut()
            .unwrap()
            .seal(&mut pkt, 0, pn_at, header_end, pn);
        pair.server.handle_datagram(remote, &mut pkt, pair.now);
    }
    let mut buf = Vec::new();
    while pair.server.poll_transmit(pair.now, &mut buf).is_some() {
        pair.client.receive(buf.clone());
    }

    // Migrate to a new source port with one ~120 B in-order PING -> 3x budget is
    // ~360 B (< 545 B worst-case ack_size!), and ignore PATH_CHALLENGE.
    let new_port: SocketAddr = "127.0.0.1:59999".parse().unwrap();
    let pn = pair.client.next_pn[2];
    pair.client.next_pn[2] += 1;
    let mut pkt = Vec::new();
    let pn_at = packet::write_short_header(&mut pkt, &pair.client.dcid, false, false, pn, 2);
    let header_end = pkt.len();
    frame::write_ping(&mut pkt);
    pkt.resize(header_end + 80, 0);
    pair.client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut pkt, 0, pn_at, header_end, pn);
    assert!(pkt.len() < 180, "test packet ~120 B so 3x budget < 545 B");
    pair.server.handle_datagram(new_port, &mut pkt, pair.now);

    // Advance past delayed-ACK deadline (25 ms) and confirm the server emits a
    // shortened ACK fitting the budget and clears its ACK timer!
    pair.now += Duration::from_millis(30);
    pair.server.handle_timeout(pair.now);
    let sent = pair.server.poll_transmit(pair.now, &mut buf);
    assert_eq!(sent, Some(new_port), "shortened ACK must fit 3x budget");
    assert!(buf.len() <= 3 * pkt.len());
    assert!(
        !pair.server.spaces[crate::recovery::Space::Data.index()].ack_due(pair.now),
        "shortened ACK must clear pending ACK deadline"
    );
}

#[test]
fn pmtu_probe_reserves_cwnd_and_releases_on_timeout_without_reducing_cwnd() {
    let remote: SocketAddr = "127.0.0.1:50029".parse().unwrap();
    let (server_config, client_config) = configs();
    let mut client = Client::new(client_config);
    let mut now = Instant::now();
    let local = cid::generate();
    let mut server =
        Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();
    let mut buf = Vec::new();
    for _ in 0..32 {
        let mut moved = false;
        while let Some(mut d) = client.datagram() {
            server.handle_datagram(remote, &mut d, now);
            moved = true;
        }
        if server.state() == State::Established && server.pmtu != super::PmtuState::Waiting {
            break;
        }
        while server.poll_transmit(now, &mut buf).is_some() {
            client.receive(buf.clone());
            moved = true;
        }
        if !moved {
            break;
        }
        now += Duration::from_millis(1);
    }
    assert!(matches!(
        server.pmtu,
        super::PmtuState::Probing {
            sent: 0,
            in_flight_pn: None,
            ..
        }
    ));

    // Open a stream and queue application data.
    client.outgoing.push((0, b"go".to_vec(), true));
    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    assert_eq!(server.streams().accept_bidi(), Some(0));
    server.streams().write(0, &[0x77; 16 * 1024]);
    server.streams().finish(0);

    // Exhaust cwnd down to just barely enough for one 1452 B PMTU probe
    // (leaving < MIN_DATAGRAM_SIZE remaining after the probe!).
    let cwnd_before = server.recovery.cc.window();
    let already_in_flight = server.recovery.cc.in_flight();
    let fill = cwnd_before.saturating_sub(already_in_flight + PMTU_TARGET_V4 as u64 + 100);
    server.recovery.cc.on_sent(fill);
    let avail_before = server.recovery.cc.available();
    assert!(avail_before >= PMTU_TARGET_V4 as u64);
    assert!(avail_before - (PMTU_TARGET_V4 as u64) < MIN_DATAGRAM_SIZE as u64);

    // 1. Emitting the PMTU probe MUST reserve its 1452 bytes in `bytes_in_flight`,
    //    preventing queued application data from overshooting `cwnd`.
    assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
    assert_eq!(buf.len(), PMTU_TARGET_V4);
    assert_eq!(
        server.recovery.cc.in_flight(),
        already_in_flight + fill + PMTU_TARGET_V4 as u64,
        "RFC 9000 §14.4: PMTU probe must reserve bytes_in_flight"
    );
    assert!(
        server.recovery.cc.available() < MIN_DATAGRAM_SIZE as u64,
        "remaining cwnd after probe must block application data overshoot"
    );
    assert_eq!(
        server.poll_transmit(now, &mut buf),
        None,
        "queued application data must wait until probe bytes leave flight"
    );

    // 2. When the probe's independent deadline expires (dropped probe), its
    //    1452 bytes release EXACTLY ONCE without reducing `cwnd`.
    let super::PmtuState::Probing {
        in_flight_pn: Some(probe_pn),
        probe_deadline: Some(probe_deadline),
        ..
    } = server.pmtu
    else {
        panic!("expected in-flight probe with deadline: {:?}", server.pmtu);
    };
    assert!(
        server.poll_timeout().is_some_and(|t| t <= probe_deadline),
        "poll_timeout must fire at or before probe_deadline"
    );
    now = probe_deadline;
    server.handle_timeout(now);
    assert_eq!(
        server.recovery.cc.window(),
        cwnd_before,
        "RFC 9000 §14.4: PMTU probe timeout must NOT reduce cwnd"
    );
    assert_eq!(
        server.recovery.cc.in_flight(),
        already_in_flight + fill,
        "probe timeout must release exact probe bytes_in_flight once"
    );
    // Double-release guard: calling `forget_packet` / `on_pmtu_probe_lost` again is a no-op.
    server
        .recovery
        .forget_packet(crate::recovery::Space::Data, probe_pn);
    assert_eq!(
        server.recovery.cc.in_flight(),
        already_in_flight + fill,
        "expired probe bytes must never double-release"
    );

    // 3. Free the synthetic filler and exhaust probe #2 so application data
    //    proceeds cleanly once window space is available.
    server.recovery.cc.on_lost(fill);
    assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
    assert_eq!(buf.len(), PMTU_TARGET_V4, "retry probe #2");
    assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
    assert!(
        buf.len() <= MIN_DATAGRAM_SIZE,
        "queued app data transmits cleanly"
    );
}

#[test]
fn pmtu_probe_accounting_on_emsgsize_migration_ack_and_threshold_loss() {
    fn setup_ready_to_probe(remote: SocketAddr) -> (Client, Connection, Instant) {
        let (server_config, client_config) = configs();
        let mut client = Client::new(client_config);
        let mut now = Instant::now();
        let local = cid::generate();
        let mut server =
            Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();
        let mut buf = Vec::new();
        for _ in 0..32 {
            let mut moved = false;
            while let Some(mut d) = client.datagram() {
                server.handle_datagram(remote, &mut d, now);
                moved = true;
            }
            if server.state() == State::Established && server.pmtu != super::PmtuState::Waiting {
                break;
            }
            while server.poll_transmit(now, &mut buf).is_some() {
                client.receive(buf.clone());
                moved = true;
            }
            if !moved {
                break;
            }
            now += Duration::from_millis(1);
        }
        assert!(matches!(
            server.pmtu,
            super::PmtuState::Probing {
                sent: 0,
                in_flight_pn: None,
                ..
            }
        ));
        (client, server, now)
    }

    // 1. EMSGSIZE during an outstanding probe at the 2400 B minimum cwnd floor:
    //    must immediately release the 1452 B probe from `bytes_in_flight` so
    //    queued application data is never stalled, keep cwnd unchanged, and
    //    prevent double-release.
    {
        let remote: SocketAddr = "127.0.0.1:50031".parse().unwrap();
        let (mut client, mut server, now) = setup_ready_to_probe(remote);
        client.outgoing.push((0, b"hi".to_vec(), true));
        while let Some(mut d) = client.datagram() {
            server.handle_datagram(remote, &mut d, now);
        }
        assert_eq!(server.streams().accept_bidi(), Some(0));
        server.streams().write(0, &[0x55; 4096]);
        server.streams().finish(0);

        // Simulate persistent congestion dropping cwnd to its 2400 B floor.
        server.recovery.cc.on_persistent_congestion();
        let cwnd_floor = server.recovery.cc.window();
        assert_eq!(cwnd_floor, 2 * MIN_DATAGRAM_SIZE as u64);
        assert_eq!(server.recovery.cc.in_flight(), 0);

        let mut buf = Vec::new();
        assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
        assert_eq!(buf.len(), PMTU_TARGET_V4);
        let super::PmtuState::Probing {
            in_flight_pn: Some(probe_pn),
            ..
        } = server.pmtu
        else {
            panic!("expected in-flight probe");
        };
        assert_eq!(server.recovery.cc.in_flight(), PMTU_TARGET_V4 as u64);
        // Only 948 B left (< 1200 B): application data cannot go out while probe is in flight.
        assert_eq!(server.poll_transmit(now, &mut buf), None);

        // Kernel rejects the probe with EMSGSIZE -> bytes_in_flight drops back to 0!
        server.on_emsgsize();
        assert_eq!(server.max_datagram_size(), MIN_DATAGRAM_SIZE);
        assert_eq!(server.recovery.cc.window(), cwnd_floor);
        assert_eq!(
            server.recovery.cc.in_flight(),
            0,
            "on_emsgsize() must release outstanding PMTU probe bytes_in_flight"
        );
        // Double-release guard.
        server
            .recovery
            .forget_packet(crate::recovery::Space::Data, probe_pn);
        assert_eq!(server.recovery.cc.in_flight(), 0);

        // Queued application data now transmits immediately at <= 1200 B!
        assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
        assert!(buf.len() <= MIN_DATAGRAM_SIZE);
    }

    // 2. IP migration during an outstanding probe: `retire_pmtu_probe()` frees
    //    the old probe's bytes BEFORE `reset_path()` snapshots `bytes_in_flight`.
    {
        let remote: SocketAddr = "127.0.0.1:50032".parse().unwrap();
        let (mut client, mut server, now) = setup_ready_to_probe(remote);
        assert_eq!(server.recovery.cc.in_flight(), 0);
        let mut buf = Vec::new();
        assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
        assert_eq!(buf.len(), PMTU_TARGET_V4);
        let super::PmtuState::Probing {
            in_flight_pn: Some(probe_pn),
            ..
        } = server.pmtu
        else {
            panic!("expected in-flight probe");
        };
        assert_eq!(server.recovery.cc.in_flight(), PMTU_TARGET_V4 as u64);

        // Client migrates to a different IP address (`!port_only`).
        let migrated_remote: SocketAddr = "127.0.0.2:50032".parse().unwrap();
        let pn = client.next_pn[2];
        client.next_pn[2] += 1;
        let mut pkt = Vec::new();
        let pn_at = packet::write_short_header(&mut pkt, &client.dcid, false, false, pn, 2);
        let header_end = pkt.len();
        frame::write_ping(&mut pkt);
        pkt.resize(header_end + 32, 0);
        client
            .one_rtt
            .as_mut()
            .unwrap()
            .seal(&mut pkt, 0, pn_at, header_end, pn);
        server.handle_datagram(migrated_remote, &mut pkt, now);

        assert_eq!(server.pmtu, super::PmtuState::Waiting);
        assert_eq!(
            server.recovery.cc.in_flight(),
            0,
            "IP migration must retire outstanding probe bytes before reset_path"
        );
        // Double-release guard.
        server
            .recovery
            .forget_packet(crate::recovery::Space::Data, probe_pn);
        assert_eq!(server.recovery.cc.in_flight(), 0);
    }

    // 3. Probe ACK releases exact `bytes_in_flight` back to 0.
    {
        let remote: SocketAddr = "127.0.0.1:50033".parse().unwrap();
        let (mut client, mut server, mut now) = setup_ready_to_probe(remote);
        assert_eq!(server.recovery.cc.in_flight(), 0);
        let mut buf = Vec::new();
        assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
        assert_eq!(buf.len(), PMTU_TARGET_V4);
        assert_eq!(server.recovery.cc.in_flight(), PMTU_TARGET_V4 as u64);

        client.receive(buf.clone());
        now += Duration::from_millis(1);
        while let Some(mut d) = client.datagram() {
            server.handle_datagram(remote, &mut d, now);
        }
        assert_eq!(server.max_datagram_size(), PMTU_TARGET_V4);
        assert_eq!(
            server.recovery.cc.in_flight(),
            0,
            "acked PMTU probe must release exact bytes_in_flight"
        );
    }

    // 4. Probe packet-threshold loss releases exact `bytes_in_flight` without
    //    reducing `cwnd`.
    {
        let remote: SocketAddr = "127.0.0.1:50034".parse().unwrap();
        let (mut client, mut server, mut now) = setup_ready_to_probe(remote);
        let cwnd_before = server.recovery.cc.window();
        let mut buf = Vec::new();
        // Drop probe #1.
        assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
        assert_eq!(buf.len(), PMTU_TARGET_V4);
        assert_eq!(server.recovery.cc.in_flight(), PMTU_TARGET_V4 as u64);

        client.outgoing.push((0, b"a".to_vec(), false));
        while let Some(mut d) = client.datagram() {
            server.handle_datagram(remote, &mut d, now);
        }
        assert_eq!(server.streams().accept_bidi(), Some(0));
        for _ in 0..4 {
            server.streams().write(0, b"x");
            now += Duration::from_millis(1);
            assert_eq!(server.poll_transmit(now, &mut buf), Some(remote));
            client.receive(buf.clone());
        }
        now += Duration::from_millis(1);
        while let Some(mut d) = client.datagram() {
            server.handle_datagram(remote, &mut d, now);
        }
        assert_eq!(
            server.recovery.cc.in_flight(),
            0,
            "packet-threshold lost PMTU probe must release exact bytes_in_flight"
        );
        assert!(
            server.recovery.cc.window() >= cwnd_before,
            "packet-threshold lost PMTU probe must not reduce cwnd"
        );
    }
}

/// Seals a single QUIC v1 client Initial packet carrying one CRYPTO frame at
/// `offset` with `crypto_data`, padded to `MIN_DATAGRAM_SIZE`.
fn seal_client_initial_crypto(
    dcid: &ConnectionId,
    scid: &ConnectionId,
    pn: u64,
    offset: u64,
    crypto_data: &[u8],
) -> Vec<u8> {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .unwrap();
    let keys = suite.keys(dcid.as_slice(), rustls::Side::Client, Version::V1);
    let mut buf = Vec::new();
    let (length_at, pn_at) = packet::write_long_header(&mut buf, Kind::Initial, dcid, scid, pn, 2);
    let header_end = buf.len();
    frame::write_crypto(&mut buf, offset, crypto_data);
    let target = MIN_DATAGRAM_SIZE - TAG_LEN;
    if buf.len() < target {
        buf.resize(target, 0);
    }
    let length = buf.len() - pn_at + TAG_LEN;
    packet::patch_length(&mut buf, length_at, length);
    crypto::seal(
        &mut buf,
        0,
        pn_at,
        header_end,
        pn,
        &*keys.local.packet,
        &*keys.local.header,
    );
    buf
}

/// Inspects every outbound server datagram after a handshake rejection and
/// asserts that only Initial `CONNECTION_CLOSE` (`0x1c`, `frame_type == 0`,
/// `error == expected_error`) was emitted with no ServerHello or Handshake packet.
fn assert_initial_only_close(
    server: &mut Connection,
    dcid: &ConnectionId,
    now: Instant,
    expected_error: u64,
) {
    assert_eq!(
        server.ending(),
        &super::Ending::Local(super::Close {
            application: false,
            error: expected_error,
            frame_type: 0,
            reason: match server.ending() {
                super::Ending::Local(c) => c.reason.clone(),
                _ => Vec::new(),
            },
        })
    );
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .unwrap();
    let keys = suite.keys(dcid.as_slice(), rustls::Side::Client, Version::V1);
    let mut saw_close = false;
    let mut buf = Vec::new();
    while server.poll_transmit(now, &mut buf).is_some() {
        let mut offset = 0;
        while offset < buf.len() {
            let pkt = &mut buf[offset..];
            let Parsed::Packet(header) = packet::parse(pkt, cid::LOCAL_CID_LEN).unwrap() else {
                panic!("expected QUIC packet");
            };
            assert_eq!(
                header.kind,
                Kind::Initial,
                "must emit only Initial packets, never Handshake or 1-RTT"
            );
            let end = header.end;
            let pn_offset = header.pn_offset;
            let slice = &mut pkt[..end];
            let unmasked = crypto::unmask(slice, pn_offset, None, &*keys.remote.header).unwrap();
            let len = crypto::open(slice, &unmasked, &*keys.remote.packet).unwrap();
            let payload = &slice[unmasked.header_end..unmasked.header_end + len];
            let mut r = Reader::new(payload);
            while !r.is_empty() {
                match frame::parse(&mut r).unwrap() {
                    Frame::ConnectionClose {
                        application,
                        error,
                        frame_type,
                        ..
                    } => {
                        assert!(!application);
                        assert_eq!(error, expected_error);
                        assert_eq!(frame_type, 0);
                        saw_close = true;
                    }
                    Frame::Crypto { .. } => panic!("unexpected ServerHello CRYPTO frame"),
                    Frame::Padding | Frame::Ack(_) => {}
                    other => panic!("unexpected frame in close packet: {other:?}"),
                }
            }
            offset += end;
        }
    }
    assert!(saw_close, "server must transmit Initial CONNECTION_CLOSE");
}

/// Locates the `extensions` length offset and extension entries inside a full
/// TLS `ClientHello` handshake message (4-byte header + body).
fn client_hello_extensions_offset(ch: &[u8]) -> usize {
    assert_eq!(ch[0], 0x01);
    let mut pos = 4 + 2 + 32; // header + legacy_version + random
    let sid_len = usize::from(ch[pos]);
    pos += 1 + sid_len;
    let cs_len = usize::from(u16::from_be_bytes([ch[pos], ch[pos + 1]]));
    pos += 2 + cs_len;
    let cm_len = usize::from(ch[pos]);
    pos += 1 + cm_len;
    pos
}

/// Replaces extension type `from_ext` with `to_ext` in a TLS `ClientHello`
/// handshake message; returns how many entries were patched.
fn patch_client_hello_ext_type(ch: &mut [u8], from_ext: u16, to_ext: u16) -> usize {
    let ext_len_off = client_hello_extensions_offset(ch);
    let ext_total = usize::from(u16::from_be_bytes([ch[ext_len_off], ch[ext_len_off + 1]]));
    let mut pos = ext_len_off + 2;
    let end = pos + ext_total;
    assert_eq!(end, ch.len());
    let mut patched = 0;
    while pos < end {
        let ty = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]));
        if ty == from_ext {
            ch[pos..pos + 2].copy_from_slice(&to_ext.to_be_bytes());
            patched += 1;
        }
        pos += 4 + len;
    }
    patched
}

/// Appends an extra TLS extension `(ext_type, payload)` to a TLS `ClientHello`
/// handshake message, updating both the 3-byte handshake length and 2-byte
/// extensions length.
fn append_client_hello_ext(ch: &mut Vec<u8>, ext_type: u16, payload: &[u8]) {
    let ext_len_off = client_hello_extensions_offset(ch);
    let added = 4 + payload.len();
    let old_body = ((usize::from(ch[1])) << 16) | ((usize::from(ch[2])) << 8) | usize::from(ch[3]);
    let new_body = old_body + added;
    ch[1] = ((new_body >> 16) & 0xff) as u8;
    ch[2] = ((new_body >> 8) & 0xff) as u8;
    ch[3] = (new_body & 0xff) as u8;

    let old_ext = usize::from(u16::from_be_bytes([ch[ext_len_off], ch[ext_len_off + 1]]));
    let new_ext = (old_ext + added) as u16;
    ch[ext_len_off..ext_len_off + 2].copy_from_slice(&new_ext.to_be_bytes());

    ch.extend_from_slice(&ext_type.to_be_bytes());
    ch.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    ch.extend_from_slice(payload);
}

#[test]
fn draft_0xffa5_only_client_hello_closes_with_missing_extension_0x016d() {
    // Test 1 from #316: real rustls `Version::V1Draft` PQ multi-packet ClientHello
    // carrying only draft `0xffa5` over QUIC v1 Initial keys must close with
    // `0x016d` (CRYPTO_ERROR + MissingExtension, frame_type = 0) and emit only
    // Initial CONNECTION_CLOSE with no ServerHello or Handshake packet.
    let (server_config, client_config) = configs();
    let mut client = Client::new_with_version(client_config, Version::V1Draft);
    assert!(
        client.client_hello.len() > MIN_DATAGRAM_SIZE,
        "PQ ClientHello spans multiple Initial packets"
    );
    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let local = cid::generate();
    let mut server =
        Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();

    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    assert_initial_only_close(&mut server, &client.dcid, now, 0x016d);
}

#[test]
fn split_header_and_out_of_order_initial_crypto_fragments_validate_v1_and_reject_draft() {
    // Test 2 from #316: split TLS handshake header (1 byte + remainder) and
    // out-of-order Initial CRYPTO fragments for both Version::V1 (succeeds)
    // and Version::V1Draft (closes 0x016d).
    for (version, expect_ok) in [(Version::V1, true), (Version::V1Draft, false)] {
        let (server_config, client_config) = configs();
        let client = Client::new_with_version(client_config, version);
        let ch = client.client_hello.clone();
        assert!(ch.len() > 200);

        let now = Instant::now();
        let remote: SocketAddr = CLIENT.parse().unwrap();
        let local = cid::generate();
        let mut server =
            Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();

        // Split into 4 pieces delivered out of order:
        // [0..1] (1-byte partial header), [1..4] (rest of 4-byte header),
        // [4..mid], [mid..end] — deliver [mid..end] first, then [0..1],
        // then [4..mid], and finally [1..4] to complete reassembly.
        let mid = ch.len() / 2;
        let chunks: &[(u64, &[u8])] = &[
            (mid as u64, &ch[mid..]),
            (0, &ch[..1]),
            (4, &ch[4..mid]),
            (1, &ch[1..4]),
        ];
        for (pn, &(offset, slice)) in chunks.iter().enumerate() {
            // Break large slices into <= 1000 B Initial packets if needed.
            let mut sub_off = 0;
            let mut sub_pn = (pn as u64) * 8;
            while sub_off < slice.len() {
                let end = (sub_off + 900).min(slice.len());
                let mut pkt = seal_client_initial_crypto(
                    &client.dcid,
                    &client.scid,
                    sub_pn,
                    offset + sub_off as u64,
                    &slice[sub_off..end],
                );
                server.handle_datagram(remote, &mut pkt, now);
                sub_off = end;
                sub_pn += 1;
            }
        }

        if expect_ok {
            assert!(
                !server.is_closing(),
                "valid V1 ClientHello split across out-of-order fragments must succeed"
            );
            assert_eq!(
                server.initial_client_hello,
                super::InitialClientHello::Valid
            );
            assert!(server.peer_params.is_some());
            assert_eq!(server.read_space, crate::recovery::Space::Handshake);
        } else {
            assert_initial_only_close(&mut server, &client.dcid, now, 0x016d);
        }
    }
}

#[test]
fn draft_0xffa5_with_mismatched_alpn_preserves_0x0178_alert_precedence() {
    // Test 3 from #316: `Version::V1Draft` ClientHello offering ALPN `h2` must
    // still fail in rustls with `no_application_protocol` (`0x0178`), proving
    // RFC alert precedence runs before the `0x0039` check.
    let store = Arc::new(CertStore::new());
    let issued = selfsigned::generate(&["quic.test"], Duration::from_secs(3600), &[]).unwrap();
    let cert = CertificateDer::from(issued.cert_der.clone());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let key = certified_key(
        vec![cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
    )
    .unwrap();
    let mut certs = Certs::default();
    certs.insert("quic.test", key);
    store.replace_files(certs);
    let server_tls = config::server_config(store, &[b"h3"]).unwrap();
    let client_tls = config::client_config(roots, &[b"h2"]).unwrap();

    let mut client = Client::new_with_version(client_tls, Version::V1Draft);
    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let local = cid::generate();
    let mut server = Connection::new(
        Arc::new(Config::new(server_tls)),
        remote,
        client.dcid,
        client.scid,
        local,
        now,
    )
    .unwrap();

    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    assert_initial_only_close(&mut server, &client.dcid, now, 0x0178);
}

#[test]
fn both_extensions_succeed_hrr_drop_closes_0x016d_and_passthrough_non_client_hello_alerts() {
    // Test 4a from #316: ClientHello carrying BOTH `0x0039` and `0xffa5` succeeds.
    {
        let (server_config, client_config) = configs();
        let client = Client::new_with_version(client_config, Version::V1);
        let mut ch = client.client_hello.clone();
        let mut draft_params = Vec::new();
        TransportParams {
            initial_source_connection_id: Some(client.scid),
            ..TransportParams::default()
        }
        .encode(&mut draft_params);
        append_client_hello_ext(&mut ch, 0xffa5, &draft_params);

        let now = Instant::now();
        let remote: SocketAddr = CLIENT.parse().unwrap();
        let local = cid::generate();
        let mut server =
            Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();

        let mut off = 0usize;
        let mut pn = 0u64;
        while off < ch.len() {
            let end = (off + 900).min(ch.len());
            let mut pkt = seal_client_initial_crypto(
                &client.dcid,
                &client.scid,
                pn,
                off as u64,
                &ch[off..end],
            );
            server.handle_datagram(remote, &mut pkt, now);
            off = end;
            pn += 1;
        }
        assert!(
            !server.is_closing(),
            "ClientHello carrying both 0x0039 and 0xffa5 must succeed"
        );
        assert_eq!(
            server.initial_client_hello,
            super::InitialClientHello::Valid
        );
        assert!(server.peer_params.is_some());
        assert_eq!(server.read_space, crate::recovery::Space::Handshake);
    }

    // Test 4b from #316: HelloRetryRequest (HRR) resets `InitialClientHello`
    // back to `Awaiting`; valid CH2 with `0x0039` completes handshake, while
    // CH2 dropping `0x0039` to `0xffa5` closes with `0x016d`.
    {
        let issued = selfsigned::generate(&["quic.test"], Duration::from_secs(3600), &[]).unwrap();
        let cert = CertificateDer::from(issued.cert_der.clone());
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();

        let mut server_provider = rustls::crypto::aws_lc_rs::default_provider();
        server_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
            )
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let server_cfg = Arc::new(Config::new(Arc::new(server_tls)));

        let mut client_provider = rustls::crypto::aws_lc_rs::default_provider();
        client_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        ];
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        client_tls.resumption = rustls::client::Resumption::disabled();
        let client_cfg = Arc::new(client_tls);

        for drop_v1_on_ch2 in [false, true] {
            let mut client = Client::new_with_version(Arc::clone(&client_cfg), Version::V1);
            let initial_dcid = client.dcid;
            let now = Instant::now();
            let remote: SocketAddr = CLIENT.parse().unwrap();
            let local = cid::generate();
            let mut server = Connection::new(
                Arc::clone(&server_cfg),
                remote,
                initial_dcid,
                client.scid,
                local,
                now,
            )
            .unwrap();

            // Flight 1: ClientHello #1 (X25519 share, valid 0x0039) -> server sends HRR.
            while let Some(mut d) = client.datagram() {
                server.handle_datagram(remote, &mut d, now);
            }
            assert!(!server.is_closing());
            assert_eq!(
                server.read_space,
                crate::recovery::Space::Initial,
                "HRR keeps read_space at Initial"
            );
            assert!(server.peer_params.is_none());
            assert_eq!(
                server.initial_client_hello,
                super::InitialClientHello::Awaiting,
                "HRR must reset InitialClientHello to Awaiting for CH2"
            );

            // Deliver server HRR to client so client generates CH2 in `crypto_out[0]`.
            let mut buf = Vec::new();
            let mut hrr_sent = 0;
            while server.poll_transmit(now, &mut buf).is_some() {
                client.receive(buf.clone());
                hrr_sent += 1;
            }
            assert!(hrr_sent >= 1);
            assert!(
                !client.crypto_out[0].is_empty(),
                "client must produce CH2 after HRR"
            );

            if drop_v1_on_ch2 {
                let patched =
                    patch_client_hello_ext_type(&mut client.crypto_out[0], 0x0039, 0xffa5);
                assert_eq!(patched, 1, "CH2 must contain exactly one 0x0039 extension");
                while let Some(mut d) = client.datagram() {
                    server.handle_datagram(remote, &mut d, now);
                }
                assert_initial_only_close(&mut server, &initial_dcid, now, 0x016d);
            } else {
                // Positive HRR control: unmodified CH2 completes handshake cleanly.
                for _ in 0..8 {
                    while let Some(mut d) = client.datagram() {
                        server.handle_datagram(remote, &mut d, now);
                    }
                    while server.poll_transmit(now, &mut buf).is_some() {
                        client.receive(buf.clone());
                    }
                    if server.is_established() {
                        break;
                    }
                }
                assert!(
                    server.is_established(),
                    "valid CH2 after HRR must reach State::Established"
                );
            }
        }
    }

    // Test 4c from #316: fragmented non-ClientHello handshake message in Initial
    // switches to `Passthrough` and triggers TLS `unexpected_message` (`0x010a`).
    {
        let (server_config, client_config) = configs();
        let client = Client::new_with_version(client_config, Version::V1);
        let now = Instant::now();
        let remote: SocketAddr = CLIENT.parse().unwrap();
        let local = cid::generate();
        let mut server =
            Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();

        // TLS Handshake `Finished` (msg_type = 0x14, body_len = 32) split across two packets.
        let mut finished = vec![0x14, 0x00, 0x00, 0x20];
        finished.extend_from_slice(&[0xaa; 32]);
        let mut p0 = seal_client_initial_crypto(&client.dcid, &client.scid, 0, 0, &finished[..12]);
        server.handle_datagram(remote, &mut p0, now);
        assert_eq!(
            server.initial_client_hello,
            super::InitialClientHello::Passthrough
        );
        let mut p1 = seal_client_initial_crypto(&client.dcid, &client.scid, 1, 12, &finished[12..]);
        server.handle_datagram(remote, &mut p1, now);
        // AlertDescription::UnexpectedMessage = 10 = 0x0a -> CRYPTO_ERROR 0x010a.
        assert_initial_only_close(&mut server, &client.dcid, now, 0x010a);
    }
}

#[test]
fn client_hello_extension_scanner_validates_structure_and_extensions() {
    // Test 5 from #316: direct unit tests for `client_hello_has_v1_transport_params`.
    use super::recv::client_hello_has_v1_transport_params;

    fn build_ch_body(sid: &[u8], cs: &[u8], cm: &[u8], exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(sid.len() as u8);
        body.extend_from_slice(sid);
        body.extend_from_slice(&(cs.len() as u16).to_be_bytes());
        body.extend_from_slice(cs);
        body.push(cm.len() as u8);
        body.extend_from_slice(cm);
        let mut ext_bytes = Vec::new();
        for &(ty, data) in exts {
            ext_bytes.extend_from_slice(&ty.to_be_bytes());
            ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext_bytes.extend_from_slice(data);
        }
        body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_bytes);
        body
    }

    // 1. 0x0039 only -> true.
    let v1_only = build_ch_body(&[], &[0x13, 0x01], &[0x00], &[(0x0039, &[1, 2, 3])]);
    assert!(client_hello_has_v1_transport_params(&v1_only));

    // 2. 0xffa5 only -> false.
    let draft_only = build_ch_body(&[], &[0x13, 0x01], &[0x00], &[(0xffa5, &[1, 2, 3])]);
    assert!(!client_hello_has_v1_transport_params(&draft_only));

    // 3. Both 0x0039 and 0xffa5 (in either order) -> true.
    let both_a = build_ch_body(
        &[0x22; 32],
        &[0x13, 0x01, 0x13, 0x02],
        &[0x00],
        &[(0x0039, b"v1"), (0xffa5, b"draft")],
    );
    let both_b = build_ch_body(
        &[0x22; 32],
        &[0x13, 0x01],
        &[0x00],
        &[(0xffa5, b"draft"), (0x0039, b"v1")],
    );
    assert!(client_hello_has_v1_transport_params(&both_a));
    assert!(client_hello_has_v1_transport_params(&both_b));

    // 4. Neither (other extensions or empty extensions) -> false.
    let neither = build_ch_body(
        &[],
        &[0x13, 0x01],
        &[0x00],
        &[(0x0000, b"sni"), (0x0010, b"h3")],
    );
    let empty_exts = build_ch_body(&[], &[0x13, 0x01], &[0x00], &[]);
    assert!(!client_hello_has_v1_transport_params(&neither));
    assert!(!client_hello_has_v1_transport_params(&empty_exts));

    // 5. Truncated at EVERY prefix length -> false.
    for cut in 0..v1_only.len() {
        assert!(
            !client_hello_has_v1_transport_params(&v1_only[..cut]),
            "truncated at {cut} must return false"
        );
    }

    // 6. Trailing bytes after extensions -> false.
    let mut with_trailing = v1_only.clone();
    with_trailing.push(0x00);
    assert!(!client_hello_has_v1_transport_params(&with_trailing));

    // 7. 0x0039 present followed by truncated tail extension -> false (no early exit).
    let mut truncated_tail = build_ch_body(
        &[],
        &[0x13, 0x01],
        &[0x00],
        &[(0x0039, b"ok"), (0x0010, b"1234")],
    );
    // Drop the last byte of the second extension and shrink outer ext_total by 1
    // so `ext_end == body.len()`, leaving the second extension's inner length invalid.
    truncated_tail.pop();
    let ext_off = 2 + 32 + 1 + 2 + 2 + 1 + 1;
    let old_ext_len = u16::from_be_bytes([truncated_tail[ext_off], truncated_tail[ext_off + 1]]);
    truncated_tail[ext_off..ext_off + 2].copy_from_slice(&(old_ext_len - 1).to_be_bytes());
    assert!(!client_hello_has_v1_transport_params(&truncated_tail));

    // 8. Invalid field bounds: sid_len > 32, odd/empty cipher_suites, empty compression_methods.
    let bad_sid = build_ch_body(&[0; 33], &[0x13, 0x01], &[0x00], &[(0x0039, b"")]);
    let bad_cs_empty = build_ch_body(&[], &[], &[0x00], &[(0x0039, b"")]);
    let bad_cs_odd = build_ch_body(&[], &[0x13, 0x01, 0x02], &[0x00], &[(0x0039, b"")]);
    let bad_cm_empty = build_ch_body(&[], &[0x13, 0x01], &[], &[(0x0039, b"")]);
    assert!(!client_hello_has_v1_transport_params(&bad_sid));
    assert!(!client_hello_has_v1_transport_params(&bad_cs_empty));
    assert!(!client_hello_has_v1_transport_params(&bad_cs_odd));
    assert!(!client_hello_has_v1_transport_params(&bad_cm_empty));
}

#[test]
fn ack_only_flood_keeps_packet_ledger_bounded_and_elicits_periodic_ping() {
    use crate::recovery::Space;

    let mut pair = Pair::new();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    // Finish handshake and any PMTU probes so server starts with empty Data ledger.
    pair.run();
    assert_eq!(pair.server.recovery.ledger_packets(Space::Data), 0);

    // Send 1,024 skipping-PN client PINGs without ever sending an ACK back:
    // every skipped PN forces an immediate server ACK in Data space.
    let mut saw_periodic_ping = false;
    let mut server_ping_pn: Option<u64> = None;
    let mut last_server_pn = pair.client.received[2].max().unwrap_or(0);
    let mut buf = Vec::new();
    let mut client_pn = pair.client.next_pn[2] + 2;
    for i in 0..1_024u64 {
        let mut pkt = Vec::new();
        let phase = pair.client.one_rtt.as_ref().unwrap().phase();
        let pn_at =
            packet::write_short_header(&mut pkt, &pair.client.dcid, false, phase, client_pn, 2);
        let header_end = pkt.len();
        frame::write_ping(&mut pkt);
        pkt.resize(header_end + 32, 0);
        pair.client
            .one_rtt
            .as_mut()
            .unwrap()
            .seal(&mut pkt, 0, pn_at, header_end, client_pn);
        client_pn += 2; // skip a PN every packet to trigger immediate ACK
        pair.server.handle_datagram(remote, &mut pkt, pair.now);

        while pair.server.poll_transmit(pair.now, &mut buf).is_some() {
            let Parsed::Packet(header) = packet::parse(&buf, cid::LOCAL_CID_LEN).unwrap() else {
                panic!("expected 1-RTT packet");
            };
            let mut copy = buf.clone();
            let keys = pair.client.one_rtt.as_mut().unwrap();
            let unmasked = crypto::unmask(
                &mut copy,
                header.pn_offset,
                Some(last_server_pn),
                keys.header_remote(),
            )
            .unwrap();
            let (len, _) = keys.open(&mut copy, &unmasked).unwrap();
            last_server_pn = unmasked.pn;
            let payload = &copy[unmasked.header_end..unmasked.header_end + len];
            let mut r = Reader::new(payload);
            while !r.is_empty() {
                if matches!(frame::parse(&mut r).unwrap(), Frame::Ping) {
                    saw_periodic_ping = true;
                    server_ping_pn.get_or_insert(unmasked.pn);
                }
            }
        }
        // Ledger must stay bounded at <= 1 packet (the single unacked periodic PING),
        // never growing with the 1,000+ ACK-only packets!
        assert!(
            pair.server.recovery.ledger_packets(Space::Data) <= 1,
            "iteration {i}: PacketLedger grew to {} packets",
            pair.server.recovery.ledger_packets(Space::Data)
        );
        assert!(pair.server.recovery.ledger_pages(Space::Data) <= 1);
        assert!(
            pair.server.recovery.ack_only_len(Space::Data) <= crate::recovery::ACK_ONLY_RING_CAP
        );
    }
    assert!(
        saw_periodic_ping,
        "server must periodically bundle PING into ACK-only stream (RFC 9000 section 13.2.4)"
    );

    // Once client ACKs the periodic PING and latest ACK-only packet, ledger clears
    // and the next server ACK truncates older peer ranges via ack_floor.
    let ping_pn = server_ping_pn.unwrap();
    let mut ack_set = RangeSet::new();
    ack_set.insert(ping_pn..ping_pn + 1);
    ack_set.insert(last_server_pn..last_server_pn + 1);
    let mut pkt = Vec::new();
    let phase = pair.client.one_rtt.as_ref().unwrap().phase();
    let pn_at = packet::write_short_header(&mut pkt, &pair.client.dcid, false, phase, client_pn, 2);
    let header_end = pkt.len();
    frame::write_ack(&mut pkt, &ack_set, 0);
    frame::write_ping(&mut pkt);
    pkt.resize(header_end + 64, 0);
    pair.client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut pkt, 0, pn_at, header_end, client_pn);
    pair.server.handle_datagram(remote, &mut pkt, pair.now);
    assert_eq!(pair.server.recovery.ledger_packets(Space::Data), 0);
    assert_eq!(pair.server.recovery.ledger_pages(Space::Data), 0);

    // Next server ACK must only report ranges above the acknowledged ACK's largest.
    assert!(pair.server.poll_transmit(pair.now, &mut buf).is_some());
    let Parsed::Packet(header) = packet::parse(&buf, cid::LOCAL_CID_LEN).unwrap() else {
        panic!("expected 1-RTT packet");
    };
    let mut copy = buf.clone();
    let keys = pair.client.one_rtt.as_mut().unwrap();
    let unmasked = crypto::unmask(
        &mut copy,
        header.pn_offset,
        Some(last_server_pn),
        keys.header_remote(),
    )
    .unwrap();
    let (len, _) = keys.open(&mut copy, &unmasked).unwrap();
    let payload = &copy[unmasked.header_end..unmasked.header_end + len];
    let mut r = Reader::new(payload);
    let mut saw_truncated_ack = false;
    while !r.is_empty() {
        if let Frame::Ack(ack) = frame::parse(&mut r).unwrap() {
            let ranges: Vec<_> = ack.ranges().collect();
            assert_eq!(
                ranges,
                [client_pn..=client_pn],
                "RFC 9000 section 13.2.4: older already-acked ranges must be truncated"
            );
            saw_truncated_ack = true;
        }
    }
    assert!(saw_truncated_ack);
}

#[test]
fn max_size_client_hello_fits_max_crypto_buffer() {
    let (server_config, client_config) = configs();
    let client = Client::new_with_version(client_config, Version::V1);
    let mut ch = client.client_hello.clone();
    // Pad the ClientHello with TLS padding extension (0x0015) up to the exact
    // 65,535-byte body limit (65,539 total wire bytes including 4-byte header).
    let target_total = 4 + 0xffff;
    assert!(ch.len() + 4 <= target_total);
    let pad_payload_len = target_total - ch.len() - 4;
    let pad_payload = vec![0u8; pad_payload_len];
    append_client_hello_ext(&mut ch, 0x0015, &pad_payload);
    assert_eq!(ch.len(), target_total);

    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let local = cid::generate();
    let mut server =
        Connection::new(server_config, remote, client.dcid, client.scid, local, now).unwrap();

    let mut off = 0usize;
    let mut pn = 0u64;
    while off < ch.len() {
        let end = (off + 1000).min(ch.len());
        let mut pkt =
            seal_client_initial_crypto(&client.dcid, &client.scid, pn, off as u64, &ch[off..end]);
        server.handle_datagram(remote, &mut pkt, now);
        off = end;
        pn += 1;
    }
    assert!(
        !server.is_closing(),
        "65,535-byte ClientHello body (65,539 B total) must not trip CRYPTO_BUFFER_EXCEEDED: {:?}",
        server.ending()
    );
    assert_eq!(
        server.initial_client_hello,
        super::InitialClientHello::Valid
    );
    assert_eq!(server.read_space, crate::recovery::Space::Handshake);
}

#[test]
fn draft_0xffa5_client_hello_with_non_preferred_key_share_closes_0x016d_without_hrr() {
    let issued = selfsigned::generate(&["quic.test"], Duration::from_secs(3600), &[]).unwrap();
    let cert = CertificateDer::from(issued.cert_der.clone());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();

    // Server only accepts SECP256R1; client offers X25519 share first so rustls
    // would normally emit a HelloRetryRequest before setting peer transport params.
    let mut server_provider = rustls::crypto::aws_lc_rs::default_provider();
    server_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(server_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let server_cfg = Arc::new(Config::new(Arc::new(server_tls)));

    let mut client_provider = rustls::crypto::aws_lc_rs::default_provider();
    client_provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    client_tls.resumption = rustls::client::Resumption::disabled();
    let client_cfg = Arc::new(client_tls);

    let mut client = Client::new_with_version(client_cfg, Version::V1Draft);
    let initial_dcid = client.dcid;
    let now = Instant::now();
    let remote: SocketAddr = CLIENT.parse().unwrap();
    let local = cid::generate();
    let mut server =
        Connection::new(server_cfg, remote, initial_dcid, client.scid, local, now).unwrap();

    while let Some(mut d) = client.datagram() {
        server.handle_datagram(remote, &mut d, now);
    }
    // Must reject immediately with 0x016d and emit ONLY Initial CONNECTION_CLOSE
    // with ZERO HelloRetryRequest CRYPTO frames!
    assert_initial_only_close(&mut server, &initial_dcid, now, 0x016d);
}

#[test]
fn off_path_path_response_advances_largest_sent_so_immediate_ack_succeeds() {
    let mut pair = Pair::new();
    pair.run();

    // Send off-path PATH_CHALLENGE from an alternate address.
    let other: SocketAddr = "127.0.0.1:59998".parse().unwrap();
    let mut challenge_pkt = Vec::new();
    let pn = pair.client.next_pn[2];
    pair.client.next_pn[2] += 1;
    let phase = pair.client.one_rtt.as_ref().unwrap().phase();
    let pn_at =
        packet::write_short_header(&mut challenge_pkt, &pair.client.dcid, false, phase, pn, 2);
    let header_end = challenge_pkt.len();
    frame::write_path_challenge(&mut challenge_pkt, &[0x5a; 8]);
    challenge_pkt.resize(header_end + 40, 0);
    pair.client
        .one_rtt
        .as_mut()
        .unwrap()
        .seal(&mut challenge_pkt, 0, pn_at, header_end, pn);
    pair.server
        .handle_datagram(other, &mut challenge_pkt, pair.now);

    // Server answers off-path PATH_RESPONSE with a brand new 1-RTT packet number.
    let mut resp_buf = Vec::new();
    assert_eq!(
        pair.server.poll_transmit(pair.now, &mut resp_buf),
        Some(other)
    );
    let Parsed::Packet(header) = packet::parse(&resp_buf, cid::LOCAL_CID_LEN).unwrap() else {
        panic!("expected 1-RTT PATH_RESPONSE");
    };
    let mut copy = resp_buf.clone();
    let largest_rx = pair.client.received[2].max();
    let keys = pair.client.one_rtt.as_mut().unwrap();
    let unmasked = crypto::unmask(
        &mut copy,
        header.pn_offset,
        largest_rx,
        keys.header_remote(),
    )
    .unwrap();
    let resp_pn = unmasked.pn;

    // Peer immediately ACKs `resp_pn` BEFORE the server sends any other 1-RTT packet.
    let mut ack_set = RangeSet::new();
    ack_set.insert(resp_pn..resp_pn + 1);
    let mut ack_pkt = Vec::new();
    let ack_client_pn = pair.client.next_pn[2];
    pair.client.next_pn[2] += 1;
    let ack_pn_at = packet::write_short_header(
        &mut ack_pkt,
        &pair.client.dcid,
        false,
        phase,
        ack_client_pn,
        2,
    );
    let ack_header_end = ack_pkt.len();
    frame::write_ack(&mut ack_pkt, &ack_set, 0);
    ack_pkt.resize(ack_header_end + 32, 0);
    pair.client.one_rtt.as_mut().unwrap().seal(
        &mut ack_pkt,
        0,
        ack_pn_at,
        ack_header_end,
        ack_client_pn,
    );
    let remote: SocketAddr = CLIENT.parse().unwrap();
    pair.server.handle_datagram(remote, &mut ack_pkt, pair.now);

    assert!(
        pair.server.is_established(),
        "ACK for off-path PATH_RESPONSE must not trigger PROTOCOL_VIOLATION: {:?}",
        pair.server.ending()
    );
}
