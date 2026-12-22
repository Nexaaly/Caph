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

use super::{Config, Connection, MIN_DATAGRAM_SIZE, State};
use crate::{
    cid,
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
        let tls = tls_quic::ClientConnection::new(config, Version::V1, name, params).unwrap();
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
            assert!(buf.len() <= MIN_DATAGRAM_SIZE);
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
