//! Raw UDP datagrams before any key is known: the endpoint's routing
//! (caph-quic `endpoint`), header parsing (`packet`), and the frame and
//! transport-parameter parsers every packet's plaintext goes through.
#![no_main]

use std::{net::SocketAddr, time::Instant};

use aws_lc_rs::hmac;
use caph_quic::{
    endpoint::Router,
    frame::{self, Frame},
    packet::{self, ConnectionId, Kind},
    params::TransportParams,
    retry::{self, RetryTokens},
    varint::Reader,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = packet::parse(data, 8);
    let odcid = ConnectionId::new(&[2; 8]).unwrap();
    let _ = retry::parse_retry_packet(data, &odcid);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[7; 32]);
    let mut router = Router::new();
    router.insert(ConnectionId::new(&[1; 8]).unwrap(), 1);
    let remote: SocketAddr = "192.0.2.1:443".parse().unwrap();
    router.insert_initial(odcid, remote, 2);
    let _ = router.route(data, remote, &key);
    let now = Instant::now();
    let mut tokens = RetryTokens::with_config(
        now,
        std::time::Duration::from_secs(30),
        std::time::Duration::from_secs(30),
        16,
    );
    let _ = router.route_with_retry(data, remote, &key, &mut tokens, true, now);

    let mut reader = Reader::new(data);
    for _ in 0..data.len() + 1 {
        if reader.is_empty() {
            break;
        }
        let Ok(frame) = frame::parse(&mut reader) else {
            break;
        };
        for kind in [Kind::Initial, Kind::ZeroRtt, Kind::Handshake, Kind::OneRtt] {
            let _ = frame.allowed_in(kind);
        }
        let _ = frame.is_ack_eliciting();
        if let Frame::Ack(ack) = &frame {
            for range in ack.ranges().take(10_000) {
                assert!(range.start() <= range.end(), "an ACK range runs backwards");
            }
        }
    }
    let _ = TransportParams::parse_client(data);
});
