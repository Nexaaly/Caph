//! Demultiplexing datagrams to connections (RFC 9000 sections 5.2 and 6),
//! sans-IO: the [`Router`] decides where a datagram goes, the owner of the
//! socket keeps the connections.
//!
//! Routes: our connection IDs map to a connection whatever address they come
//! from (so NAT rebinding works); the client-chosen Destination Connection
//! ID of a first Initial maps only together with the client's address, so a
//! third party cannot steer Initials into someone else's connection.
//! Unknown datagrams get a Version Negotiation packet (unsupported version),
//! a new connection (a padded Initial), a stateless reset (a short header,
//! section 10.3) or nothing.

use std::{collections::HashMap, net::SocketAddr};

use aws_lc_rs::hmac;

use crate::{
    cid::{self, LOCAL_CID_LEN},
    conn::MIN_DATAGRAM_SIZE,
    packet::{self, ConnectionId, Kind, Parsed, VERSION_1},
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
    /// A client's first Initial: create a connection with these IDs.
    Accept {
        original_dcid: ConnectionId,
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
}

impl Router {
    pub fn new() -> Router {
        Router::default()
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
            let id = cid::generate();
            if !self.cids.contains_key(&id) {
                return id;
            }
        }
    }

    pub fn route(&self, datagram: &[u8], remote: SocketAddr, reset_key: &hmac::Key) -> Route {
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
                Route::Accept {
                    original_dcid: header.dcid,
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
}
