//! Unit tests for stateless QUIC Retry packets, RFC 9001 Appendix A.4
//! integrity tags, rotating AES-256-GCM tokens, IP and port binding,
//! bounded anti-replay, and stateless `INVALID_TOKEN` closes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{
    replay::{EMPTY_SLOT, ReplayFilter},
    *,
};
use crate::{frame::Frame, packet::Parsed, varint::Reader};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn retry_packet_and_integrity_tag_match_rfc_9001_appendix_a4() {
    // RFC 9001 Appendix A.4: Retry packet in response to Appendix A.2 Initial.
    let odcid = ConnectionId::new(&hex("8394c8f03e515708")).unwrap();
    let dcid = ConnectionId::default(); // client SCID in Appendix A.2 is empty
    let scid = ConnectionId::new(&hex("f067a5502a4262b5")).unwrap();
    let token = b"token";
    let expected = hex(
        "ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f
         0f2496ba",
    );

    let built = build_retry_packet(&odcid, &dcid, &scid, token, 0x0f);
    assert_eq!(
        built, expected,
        "must match RFC 9001 Appendix A.4 byte for byte"
    );

    let parsed = parse_retry_packet(&built, &odcid).expect("valid Retry packet");
    assert_eq!(parsed.unused, 0x0f);
    assert_eq!(parsed.dcid, dcid);
    assert_eq!(parsed.scid, scid);
    assert_eq!(parsed.token, token);

    // Wrong ODCID must fail tag verification.
    let wrong_odcid = ConnectionId::new(&hex("8394c8f03e515709")).unwrap();
    assert!(parse_retry_packet(&built, &wrong_odcid).is_none());

    // Flipping any byte in the packet must fail tag verification.
    for i in 0..built.len() {
        let mut tampered = built.clone();
        tampered[i] ^= 0x01;
        assert!(
            parse_retry_packet(&tampered, &odcid).is_none(),
            "byte {i} flip must fail verification"
        );
    }
}

#[test]
fn token_round_trip_and_canonical_ip_and_port_binding() {
    let now = Instant::now();
    let mut tokens = RetryTokens::new(now);
    let odcid = ConnectionId::new(&[0xaa; 12]).unwrap();
    let retry_scid = ConnectionId::new(&[0xbb; 8]).unwrap();
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 4433);
    let v4_mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
        4433,
    );
    let v4_other_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 4434);

    let token = tokens.seal(v4, &odcid, &retry_scid, now);
    // Same IP with a different UDP source port is rejected (RFC 9000 section 8.1.4).
    assert_eq!(
        tokens.open(&token, v4_other_port, &retry_scid, now),
        Err(TokenError::Invalid),
        "different source port on same IP must fail"
    );
    assert_eq!(
        tokens.replay_len(),
        0,
        "wrong-port probe must not pollute replay filter"
    );
    // Dual-stack ::ffff:192.0.2.10:4433 canonicalizes to the same IPv4 + port.
    let recovered = tokens
        .open(
            &token,
            v4_mapped,
            &retry_scid,
            now + Duration::from_millis(50),
        )
        .expect("canonical IPv4-mapped address with same port matches");
    assert_eq!(recovered, odcid);

    // IPv6 round-trip and port mismatch check.
    let v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        55000,
    );
    let v6_other_port = SocketAddr::new(v6.ip(), 55001);
    let token6 = tokens.seal(v6, &odcid, &retry_scid, now);
    assert_eq!(
        tokens.open(&token6, v6_other_port, &retry_scid, now),
        Err(TokenError::Invalid)
    );
    assert_eq!(tokens.open(&token6, v6, &retry_scid, now), Ok(odcid));
}

#[test]
fn token_rejects_wrong_ip_wrong_port_wrong_dcid_and_tampering() {
    let now = Instant::now();
    let mut tokens = RetryTokens::new(now);
    let odcid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let retry_scid = ConnectionId::new(&[9, 8, 7, 6, 5, 4, 3, 2]).unwrap();
    let wrong_scid = ConnectionId::new(&[9, 8, 7, 6, 5, 4, 3, 1]).unwrap();
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 51000);
    let other_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 51000);
    let other_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 51001);

    let token = tokens.seal(remote, &odcid, &retry_scid, now);

    // Wrong client IP, wrong port, and wrong DCID fail without burning the nonce.
    assert_eq!(
        tokens.open(&token, other_ip, &retry_scid, now),
        Err(TokenError::Invalid)
    );
    assert_eq!(
        tokens.open(&token, other_port, &retry_scid, now),
        Err(TokenError::Invalid)
    );
    assert_eq!(
        tokens.open(&token, remote, &wrong_scid, now),
        Err(TokenError::Invalid)
    );
    // Flipping every single byte (version, nonce, ciphertext, tag) is rejected.
    for i in 0..token.len() {
        let mut bad = token.clone();
        bad[i] ^= 0x80;
        assert_eq!(
            tokens.open(&bad, remote, &retry_scid, now),
            Err(TokenError::Invalid),
            "tampering byte {i} must fail"
        );
    }
    // Truncated and oversized tokens fail cleanly.
    assert_eq!(
        tokens.open(&token[..token.len() - 1], remote, &retry_scid, now),
        Err(TokenError::Invalid)
    );
    let mut extended = token.clone();
    extended.push(0);
    assert_eq!(
        tokens.open(&extended, remote, &retry_scid, now),
        Err(TokenError::Invalid)
    );
    assert_eq!(
        tokens.replay_len(),
        0,
        "failed probes must not pollute replay filter"
    );

    // The untouched token still succeeds once.
    assert_eq!(tokens.open(&token, remote, &retry_scid, now), Ok(odcid));
    assert_eq!(tokens.replay_len(), 1);
}

#[test]
fn token_expiry_and_key_rotation() {
    let t0 = Instant::now();
    // Rotation every 10 s, token max lifetime 25 s so we can distinguish
    // rotated-out keys from timestamp expiry cleanly.
    let mut tokens =
        RetryTokens::with_config(t0, Duration::from_secs(10), Duration::from_secs(25), 64);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 40000);
    let odcid = ConnectionId::new(&[0x11; 8]).unwrap();
    let scid = ConnectionId::new(&[0x22; 8]).unwrap();

    let tok_k0_a = tokens.seal(remote, &odcid, &scid, t0);
    let tok_k0_b = tokens.seal(remote, &odcid, &scid, t0);

    // At t0 + 11s: key rotates to K1, keeping K0 as previous.
    // tok_k0_a is only 11s old (< 25s) and decrypts under previous key K0.
    let t1 = t0 + Duration::from_secs(11);
    assert_eq!(tokens.open(&tok_k0_a, remote, &scid, t1), Ok(odcid));

    // Issue a token under K1 at t1.
    let tok_k1 = tokens.seal(remote, &odcid, &scid, t1);

    // At t0 + 22s: key rotates to K2, previous becomes K1, K0 is dropped.
    // tok_k0_b is still < 25s old, yet K0 was rotated out -> Invalid.
    let t2 = t0 + Duration::from_secs(22);
    assert_eq!(
        tokens.open(&tok_k0_b, remote, &scid, t2),
        Err(TokenError::Invalid),
        "rotated-out key must be rejected"
    );
    // tok_k1 still decrypts under previous key K1 (age 11s <= 25s).
    assert_eq!(tokens.open(&tok_k1, remote, &scid, t2), Ok(odcid));

    // Expiry check with default 30s rotation / 30s lifetime:
    let mut std_tokens = RetryTokens::new(t0);
    let tok = std_tokens.seal(remote, &odcid, &scid, t0);
    assert_eq!(
        std_tokens.open(
            &tok,
            remote,
            &scid,
            t0 + Duration::from_secs(30) + Duration::from_millis(1)
        ),
        Err(TokenError::Expired),
        "token past MAX_TOKEN_AGE must be rejected as Expired"
    );
}

#[test]
fn single_use_replay_rejected_and_filter_stays_bounded() {
    let now = Instant::now();
    let cap = 16;
    let mut tokens =
        RetryTokens::with_config(now, Duration::from_secs(30), Duration::from_secs(30), cap);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 45000);
    let odcid = ConnectionId::new(&[0x33; 8]).unwrap();
    let scid = ConnectionId::new(&[0x44; 8]).unwrap();

    let first = tokens.seal(remote, &odcid, &scid, now);
    assert_eq!(tokens.open(&first, remote, &scid, now), Ok(odcid));
    assert_eq!(
        tokens.open(&first, remote, &scid, now),
        Err(TokenError::Replayed),
        "immediate replay must fail"
    );

    // Hammer well past capacity to verify fixed memory & backward-shift integrity.
    let mut recent = Vec::new();
    for _ in 0..500 {
        let tok = tokens.seal(remote, &odcid, &scid, now);
        assert_eq!(tokens.open(&tok, remote, &scid, now), Ok(odcid));
        assert!(
            tokens.replay_len() <= cap,
            "replay table must never grow past capacity {cap}"
        );
        recent.push(tok);
    }
    assert_eq!(tokens.replay_len(), cap);
    assert_eq!(tokens.replay_capacity(), cap);

    // Every one of the most recent `cap` tokens must still be detected as a replay.
    for tok in &recent[recent.len() - cap..] {
        assert_eq!(
            tokens.open(tok, remote, &scid, now),
            Err(TokenError::Replayed)
        );
    }
}

#[test]
fn replay_filter_backward_shift_preserves_every_invariant() {
    let cap = 16;
    let mut filter = ReplayFilter::new(cap);
    let mut window = std::collections::VecDeque::new();
    for i in 0u64..2000 {
        let mut nonce = [0u8; TOKEN_NONCE_LEN];
        nonce[..8].copy_from_slice(&i.to_le_bytes());
        assert!(filter.check_and_insert(nonce));
        if window.len() == cap {
            window.pop_front();
        }
        window.push_back(nonce);

        // Check load count matches occupied slots in hash table.
        let occupied_in_table = filter.table.iter().filter(|&&s| s != EMPTY_SLOT).count();
        assert_eq!(occupied_in_table, filter.len());
        assert_eq!(filter.len(), window.len());

        // Every item in the active window must still be found (rejected as replay).
        for &seen in &window {
            assert!(!filter.check_and_insert(seen));
        }
    }
}

#[test]
fn invalid_token_close_decrypts_as_initial_invalid_token_without_amplifying() {
    let client_dcid = ConnectionId::new(&[0x55; 8]).unwrap();
    let client_scid = ConnectionId::new(&[0x66; 8]).unwrap();
    let mut pkt = invalid_token_close(&client_dcid, &client_scid);
    assert!(
        pkt.len() < 120,
        "compact non-amplifying reply: {}",
        pkt.len()
    );

    let Some(Parsed::Packet(header)) = packet::parse(&pkt, 8) else {
        panic!("valid Initial header");
    };
    assert_eq!(header.kind, Kind::Initial);
    assert_eq!(header.dcid, client_scid);
    assert_eq!(header.scid, client_dcid);
    assert!(header.token.is_empty(), "server Initial carries no token");
    let pn_offset = header.pn_offset;

    // Decrypt from the client's perspective using keys derived from client_dcid.
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .unwrap();
    let client_keys = suite.keys(
        client_dcid.as_slice(),
        rustls::Side::Client,
        rustls::quic::Version::V1,
    );
    let unmasked = crypto::unmask(&mut pkt, pn_offset, None, &*client_keys.remote.header).unwrap();
    assert!(unmasked.reserved_bits_clear());
    let len = crypto::open(&mut pkt, &unmasked, &*client_keys.remote.packet).unwrap();
    let mut reader = Reader::new(&pkt[unmasked.header_end..unmasked.header_end + len]);
    let frame = frame::parse(&mut reader).unwrap();
    assert!(matches!(
        frame,
        Frame::ConnectionClose {
            application: false,
            error: code::INVALID_TOKEN,
            frame_type: 0,
            ..
        }
    ));
}
