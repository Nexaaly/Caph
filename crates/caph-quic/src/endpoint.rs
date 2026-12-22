//! Demultiplexing datagrams to connections (RFC 9000 sections 5.2, 6, and
//! 8.1.2), sans-IO: the [`Router`] decides where a datagram goes, the owner of
//! the socket keeps the connections.
//!
//! Routes: our connection IDs map to a connection whatever address they come
//! from (so NAT rebinding works); the initial Destination Connection ID
//! (client-chosen, or our Retry SCID after Retry) maps only together with the
//! client's address, so a third party cannot steer Initials into someone
//! else's connection. Unknown datagrams get a Version Negotiation packet
//! (unsupported version), a stateless Retry or `INVALID_TOKEN` close, a new
//! connection (a padded Initial), a stateless reset (a short header,
//! section 10.3) or nothing.

use std::{collections::HashMap, net::SocketAddr, time::Instant};

use aws_lc_rs::hmac;

use crate::{
    cid::{self, CidMint, LOCAL_CID_LEN},
    conn::MIN_DATAGRAM_SIZE,
    packet::{self, ConnectionId, Kind, Parsed, VERSION_1},
    retry::{self, RetryTokens},
};

/// Section 7.2: a client's first Destination Connection ID is at least 8
/// bytes of randomness.
const MIN_INITIAL_DCID_LEN: usize = 8;
/// Section 10.3: a stateless reset is at least 21 bytes and one shorter
/// than what triggered it, so two endpoints cannot loop.
const MIN_RESET_LEN: usize = 21;
const MAX_RESET_LEN: usize = 43;

/// Where a datagram goes.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    Connection(u64),
    /// A client's Initial starting a new connection (directly or after Retry).
    Accept {
        /// The DCID of the client's first Initial before any Retry.
        original_dcid: ConnectionId,
        /// The Retry packet's SCID (= retried Initial's wire DCID) when
        /// accepted via a validated Retry token; `None` otherwise.
        retry_scid: Option<ConnectionId>,
        client_scid: ConnectionId,
    },
    /// Send these bytes back to the source, holding no state.
    Respond(Vec<u8>),
    Drop,
}

#[derive(Default)]
pub struct Router {
    cids: HashMap<ConnectionId, u64>,
    initial: HashMap<(ConnectionId, SocketAddr), u64>,
    cid_mint: Option<CidMint>,
}

impl Router {
    pub fn new() -> Router {
        Router::default()
    }

    /// Creates a router whose minted local CIDs and Retry SCIDs carry
    /// `cid_mint`'s worker tag.
    pub fn with_cid_mint(cid_mint: CidMint) -> Router {
        Router {
            cid_mint: Some(cid_mint),
            ..Router::default()
        }
    }

    /// Sets or clears the worker CID stamper used for future local CIDs and
    /// Retry SCIDs.
    pub fn set_cid_mint(&mut self, cid_mint: Option<CidMint>) {
        self.cid_mint = cid_mint;
    }

    /// The worker CID stamper configured on this router, if any.
    pub fn cid_mint(&self) -> Option<CidMint> {
        self.cid_mint
    }

    /// Looks up a local connection ID without invoking stateless responses.
    pub fn lookup(&self, id: &ConnectionId) -> Option<u64> {
        self.cids.get(id).copied()
    }

    /// Routes one of our connection IDs.
    pub fn insert(&mut self, id: ConnectionId, handle: u64) {
        self.cids.insert(id, handle);
    }

    pub fn remove(&mut self, id: &ConnectionId) {
        self.cids.remove(id);
    }

    /// Routes a client's original Destination Connection ID from `remote`.
    pub fn insert_initial(&mut self, id: ConnectionId, remote: SocketAddr, handle: u64) {
        self.initial.insert((id, remote), handle);
    }

    pub fn remove_initial(&mut self, id: ConnectionId, remote: SocketAddr) {
        self.initial.remove(&(id, remote));
    }

    /// A connection ID not yet routed anywhere, for a new connection.
    pub fn fresh_cid(&self) -> ConnectionId {
        loop {
            let id = cid::generate_with(self.cid_mint);
            if !self.cids.contains_key(&id) {
                return id;
            }
        }
    }

    /// A connection ID not yet routed anywhere and distinct from `avoid`
    /// (used for Retry SCIDs per RFC 9000 section 17.2.5.1, and for choosing a
    /// local CID distinct from the Retry SCID).
    pub fn fresh_cid_avoiding(&self, avoid: &ConnectionId) -> ConnectionId {
        loop {
            let id = cid::generate_with(self.cid_mint);
            if id != *avoid && !self.cids.contains_key(&id) {
                return id;
            }
        }
    }

    /// Routes a datagram without stateless Retry enforcement.
    pub fn route(&self, datagram: &[u8], remote: SocketAddr, reset_key: &hmac::Key) -> Route {
        self.route_inner(datagram, remote, reset_key, None)
    }

    /// Routes a datagram with stateless Retry support (RFC 9000 section 8.1.2).
    ///
    /// - Any unknown Initial carrying a non-empty token is validated against
    ///   `retry` regardless of `require_retry` (so clients issued a Retry
    ///   during a pressure spike still complete after pressure subsides, and
    ///   invalid/expired/replayed tokens are rejected statelessly with
    ///   `INVALID_TOKEN`).
    /// - Any unknown Initial with an empty token receives a stateless Retry
    ///   packet when `require_retry` is true, or `Route::Accept` otherwise.
    pub fn route_with_retry(
        &self,
        datagram: &[u8],
        remote: SocketAddr,
        reset_key: &hmac::Key,
        retry: &mut RetryTokens,
        require_retry: bool,
        now: Instant,
    ) -> Route {
        self.route_inner(
            datagram,
            remote,
            reset_key,
            Some((retry, require_retry, now)),
        )
    }

    fn route_inner(
        &self,
        datagram: &[u8],
        remote: SocketAddr,
        reset_key: &hmac::Key,
        retry: Option<(&mut RetryTokens, bool, Instant)>,
    ) -> Route {
        let Some(parsed) = packet::parse(datagram, LOCAL_CID_LEN) else {
            return Route::Drop;
        };
        let header = match parsed {
            Parsed::UnsupportedVersion { dcid, scid } => {
                // Section 14.1: only for datagrams a client pads fully, so
                // Version Negotiation never amplifies.
                if datagram.len() < MIN_DATAGRAM_SIZE {
                    return Route::Drop;
                }
                let mut out = Vec::new();
                // A greased version (section 15) keeps clients honest.
                let grease = 0x0a0a_0a0a | (u32::from_be_bytes(cid::random()) & 0xf0f0_f0f0);
                packet::version_negotiation(
                    &mut out,
                    scid,
                    dcid,
                    &[VERSION_1, grease],
                    cid::random::<1>()[0],
                );
                return Route::Respond(out);
            }
            Parsed::Packet(header) => header,
        };
        if let Some(&handle) = self.cids.get(&header.dcid) {
            return Route::Connection(handle);
        }
        if header.kind != Kind::OneRtt
            && let Some(&handle) = self.initial.get(&(header.dcid, remote))
        {
            return Route::Connection(handle);
        }
        match header.kind {
            Kind::Initial
                if datagram.len() >= MIN_DATAGRAM_SIZE
                    && header.dcid.len() >= MIN_INITIAL_DCID_LEN =>
            {
                if let Some((tokens, require_retry, now)) = retry {
                    if !header.token.is_empty() {
                        // RFC 9000 section 8.1.2: validate Retry token; reject
                        // invalid/expired/replayed tokens statelessly with
                        // INVALID_TOKEN (0x0b) without allocating state.
                        return match tokens.open(header.token, remote, &header.dcid, now) {
                            Ok(original_dcid) => Route::Accept {
                                original_dcid,
                                retry_scid: Some(header.dcid),
                                client_scid: header.scid,
                            },
                            Err(_) => Route::Respond(retry::invalid_token_close(
                                &header.dcid,
                                &header.scid,
                            )),
                        };
                    }
                    if require_retry {
                        // RFC 9000 section 17.2.5.1: Retry SCID MUST NOT equal
                        // client's ODCID and must not collide with active CIDs.
                        let retry_scid = self.fresh_cid_avoiding(&header.dcid);
                        let token = tokens.seal(remote, &header.dcid, &retry_scid, now);
                        let pkt = retry::build_retry_packet(
                            &header.dcid,
                            &header.scid,
                            &retry_scid,
                            &token,
                            cid::random::<1>()[0],
                        );
                        return Route::Respond(pkt);
                    }
                }
                Route::Accept {
                    original_dcid: header.dcid,
                    retry_scid: None,
                    client_scid: header.scid,
                }
            }
            Kind::OneRtt if datagram.len() > MIN_RESET_LEN => {
                Route::Respond(stateless_reset(datagram.len(), &header.dcid, reset_key))
            }
            _ => Route::Drop,
        }
    }
}

/// Section 10.3: random bytes that look like a short header, ending in the
/// token for the connection ID the peer used.
fn stateless_reset(trigger_len: usize, dcid: &ConnectionId, key: &hmac::Key) -> Vec<u8> {
    let len = (trigger_len - 1).min(MAX_RESET_LEN);
    let mut out = cid::random::<MAX_RESET_LEN>()[..len - 16].to_vec();
    out[0] = 0x40 | (out[0] & 0x3f);
    out.extend_from_slice(&cid::reset_token(key, dcid));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn initial(dcid: &[u8], len: usize) -> Vec<u8> {
        let dcid = ConnectionId::new(dcid).unwrap();
        let scid = ConnectionId::new(&[9; 4]).unwrap();
        let mut out = Vec::new();
        let (length_at, pn_at) =
            packet::write_long_header(&mut out, Kind::Initial, &dcid, &scid, 0, 2);
        out.resize(len, 0);
        let length = len - pn_at;
        packet::patch_length(&mut out, length_at, length);
        out
    }

    #[test]
    fn padded_initials_with_long_enough_ids_are_accepted() {
        let router = Router::new();
        let key = cid::reset_key();
        let route = router.route(&initial(&[1; 8], 1200), addr(1), &key);
        assert!(
            matches!(route, Route::Accept { original_dcid, .. } if original_dcid.as_slice() == [1; 8])
        );
        assert_eq!(
            router.route(&initial(&[1; 8], 1199), addr(1), &key),
            Route::Drop,
            "not padded"
        );
        assert_eq!(
            router.route(&initial(&[1; 7], 1200), addr(1), &key),
            Route::Drop,
            "short DCID"
        );
    }

    #[test]
    fn known_ids_route_and_initial_routes_need_the_same_address() {
        let mut router = Router::new();
        let key = cid::reset_key();
        let ours = router.fresh_cid();
        router.insert(ours, 7);
        let original = ConnectionId::new(&[1; 8]).unwrap();
        router.insert_initial(original, addr(1), 7);
        let mut short = Vec::new();
        packet::write_short_header(&mut short, &ours, false, false, 0, 2);
        short.resize(40, 0);
        assert_eq!(
            router.route(&short, addr(2), &key),
            Route::Connection(7),
            "our IDs route from anywhere"
        );
        assert_eq!(
            router.route(&initial(&[1; 8], 1200), addr(1), &key),
            Route::Connection(7)
        );
        assert!(matches!(
            router.route(&initial(&[1; 8], 1200), addr(2), &key),
            Route::Accept { .. }
        ));
    }

    #[test]
    fn unknown_versions_get_version_negotiation() {
        let router = Router::new();
        let mut datagram = initial(&[1; 8], 1200);
        datagram[1..5].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        let Route::Respond(vn) = router.route(&datagram, addr(1), &cid::reset_key()) else {
            panic!("expected Version Negotiation");
        };
        assert_eq!(&vn[1..5], &[0; 4]);
        assert_eq!(&vn[6..10], &[9; 4], "the client's SCID becomes our DCID");
        assert!(vn.windows(4).any(|w| w == VERSION_1.to_be_bytes()));
        datagram.truncate(1000);
        assert_eq!(
            router.route(&datagram, addr(1), &cid::reset_key()),
            Route::Drop,
            "never amplify"
        );
    }

    fn initial_with_token(dcid: &[u8], scid: &[u8], token: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0xc1); // Initial, 2-byte pn
        out.extend_from_slice(&VERSION_1.to_be_bytes());
        out.push(dcid.len() as u8);
        out.extend_from_slice(dcid);
        out.push(scid.len() as u8);
        out.extend_from_slice(scid);
        crate::varint::write(&mut out, token.len() as u64);
        out.extend_from_slice(token);
        let length_at = out.len();
        out.extend_from_slice(&[0, 0]);
        let pn_at = out.len();
        out.extend_from_slice(&[0, 0]);
        out.resize(len, 0);
        let length = len - pn_at;
        packet::patch_length(&mut out, length_at, length);
        out
    }

    #[test]
    fn unknown_short_headers_get_a_smaller_stateless_reset() {
        let router = Router::new();
        let key = cid::reset_key();
        let dcid = cid::generate();
        let mut short = Vec::new();
        packet::write_short_header(&mut short, &dcid, false, false, 0, 2);
        short.resize(30, 0);
        let Route::Respond(reset) = router.route(&short, addr(1), &key) else {
            panic!("expected a reset");
        };
        assert_eq!(reset.len(), 29);
        assert_eq!(reset[0] & 0xc0, 0x40, "looks like a short header");
        assert_eq!(&reset[reset.len() - 16..], &cid::reset_token(&key, &dcid));
        short.truncate(21);
        assert_eq!(
            router.route(&short, addr(1), &key),
            Route::Drop,
            "too small to answer"
        );
    }

    #[test]
    fn retry_flow_issues_token_accepts_once_and_rejects_replay_and_bad_tokens() {
        let mut router = Router::new();
        let key = cid::reset_key();
        let now = Instant::now();
        let mut tokens = RetryTokens::new(now);
        let odcid = ConnectionId::new(&[0x11; 8]).unwrap();
        let client_scid = ConnectionId::new(&[0x22; 6]).unwrap();

        // 1. Padded Initial without token under require_retry -> stateless Retry.
        let first = initial_with_token(odcid.as_slice(), client_scid.as_slice(), &[], 1200);
        let Route::Respond(retry_pkt) =
            router.route_with_retry(&first, addr(1), &key, &mut tokens, true, now)
        else {
            panic!("expected stateless Retry packet");
        };
        assert!(retry_pkt.len() < 1200, "Retry never amplifies");
        let parsed = retry::parse_retry_packet(&retry_pkt, &odcid).expect("valid Retry packet");
        assert_eq!(parsed.dcid, client_scid);
        assert_ne!(parsed.scid, odcid);
        assert!(!parsed.token.is_empty());

        // 2. Retried Initial carrying that token from the same IP but a
        // different UDP source port is rejected statelessly with INVALID_TOKEN
        // (RFC 9000 section 8.1.4), without consuming the token.
        let retried = initial_with_token(
            parsed.scid.as_slice(),
            client_scid.as_slice(),
            parsed.token,
            1200,
        );
        let Route::Respond(mut wrong_port_close) =
            router.route_with_retry(&retried, addr(2), &key, &mut tokens, true, now)
        else {
            panic!("expected stateless INVALID_TOKEN close on different UDP source port");
        };
        assert!(wrong_port_close.len() < 120, "compact non-amplifying close");
        let Some(Parsed::Packet(wp_hdr)) = packet::parse(&wrong_port_close, LOCAL_CID_LEN) else {
            panic!("valid Initial close");
        };
        assert_eq!(wp_hdr.kind, Kind::Initial);
        assert_eq!(wp_hdr.dcid, client_scid);
        let wp_pn_offset = wp_hdr.pn_offset;
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        let client_keys = suite.keys(
            parsed.scid.as_slice(),
            rustls::Side::Client,
            rustls::quic::Version::V1,
        );
        let unmasked = crate::crypto::unmask(
            &mut wrong_port_close,
            wp_pn_offset,
            None,
            &*client_keys.remote.header,
        )
        .unwrap();
        let len = crate::crypto::open(
            &mut wrong_port_close,
            &unmasked,
            &*client_keys.remote.packet,
        )
        .unwrap();
        let mut reader = crate::varint::Reader::new(
            &wrong_port_close[unmasked.header_end..unmasked.header_end + len],
        );
        assert!(matches!(
            crate::frame::parse(&mut reader).unwrap(),
            crate::frame::Frame::ConnectionClose {
                application: false,
                error: crate::error::code::INVALID_TOKEN,
                ..
            }
        ));

        // 3. Retried Initial carrying that token from the exact same IP and port
        // -> Accept, even if `require_retry` has turned back off in the meantime!
        let route = router.route_with_retry(&retried, addr(1), &key, &mut tokens, false, now);
        assert_eq!(
            route,
            Route::Accept {
                original_dcid: odcid,
                retry_scid: Some(parsed.scid),
                client_scid,
            }
        );

        // 4. Replaying that token before/without a matching initial route -> INVALID_TOKEN close.
        let Route::Respond(replay_close) =
            router.route_with_retry(&retried, addr(1), &key, &mut tokens, true, now)
        else {
            panic!("expected stateless INVALID_TOKEN close on replay");
        };
        assert!(replay_close.len() < 120, "compact non-amplifying close");
        let Some(Parsed::Packet(close_hdr)) = packet::parse(&replay_close, LOCAL_CID_LEN) else {
            panic!("valid Initial close");
        };
        assert_eq!(close_hdr.kind, Kind::Initial);
        assert_eq!(close_hdr.dcid, client_scid);

        // 4. Registering the connection's `retry_scid` in `router.initial` routes
        // subsequent packets of a multi-packet retried ClientHello directly to
        // the connection without re-checking the single-use Retry token.
        router.insert_initial(parsed.scid, addr(1), 42);
        assert_eq!(
            router.route_with_retry(&retried, addr(1), &key, &mut tokens, true, now),
            Route::Connection(42)
        );

        // 5. Bogus token or wrong client IP -> stateless INVALID_TOKEN close.
        let bogus = initial_with_token(&[0x33; 8], client_scid.as_slice(), b"forged-token", 1200);
        let Route::Respond(bogus_close) =
            router.route_with_retry(&bogus, addr(1), &key, &mut tokens, false, now)
        else {
            panic!("expected INVALID_TOKEN close for forged token");
        };
        assert!(bogus_close.len() < 120);

        // 6. Unpadded Initial carrying a token is dropped silently (RFC 9000 §14.1).
        let short_bogus =
            initial_with_token(&[0x33; 8], client_scid.as_slice(), b"forged-token", 600);
        assert_eq!(
            router.route_with_retry(&short_bogus, addr(1), &key, &mut tokens, true, now),
            Route::Drop
        );
    }

    #[test]
    fn router_with_cid_mint_stamps_local_cids_and_retry_scids() {
        let secret = 0xc371;
        let worker = 11;
        let mint = CidMint::new(worker, secret);
        let router = Router::with_cid_mint(mint);
        assert_eq!(router.cid_mint(), Some(mint));

        let cid1 = router.fresh_cid();
        let cid2 = router.fresh_cid_avoiding(&cid1);
        assert_ne!(cid1, cid2);
        assert_eq!(
            CidMint::decode_worker(cid1.as_slice(), secret),
            Some(worker)
        );
        assert_eq!(
            CidMint::decode_worker(cid2.as_slice(), secret),
            Some(worker)
        );

        // Retry SCID emitted by route_with_retry must also carry the worker tag.
        let key = cid::reset_key();
        let now = Instant::now();
        let mut tokens = RetryTokens::new(now);
        let odcid = ConnectionId::new(&[0x44; 8]).unwrap();
        let client_scid = ConnectionId::new(&[0x55; 6]).unwrap();
        let first = initial_with_token(odcid.as_slice(), client_scid.as_slice(), &[], 1200);
        let Route::Respond(retry_pkt) =
            router.route_with_retry(&first, addr(1), &key, &mut tokens, true, now)
        else {
            panic!("expected stateless Retry packet");
        };
        let parsed = retry::parse_retry_packet(&retry_pkt, &odcid).expect("valid Retry");
        assert_eq!(parsed.scid.len(), LOCAL_CID_LEN);
        assert_eq!(
            CidMint::decode_worker(parsed.scid.as_slice(), secret),
            Some(worker),
            "retry_scid must decode to the originating worker"
        );
    }
}
