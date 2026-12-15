//! Stateless QUIC Retry (RFC 9000 sections 8.1.2, 8.1.4, 17.2.5; RFC 9001
//! section 5.8): Retry packet parsing and integrity tag verification, Retry
//! token sealing/opening/rotation/anti-replay, and `Router::route_with_retry`.
#![no_main]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use aws_lc_rs::hmac;
use caph_fuzz::Bytes;
use caph_quic::{
    endpoint::{Route, Router},
    packet::{self, ConnectionId, MAX_CID_LEN, VERSION_1},
    retry::{self, RetryTokens, TokenError},
    varint,
};
use libfuzzer_sys::fuzz_target;

fn pick_ip(selector: u8) -> IpAddr {
    match selector & 3 {
        0 => IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        1 => IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
        2 => IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        _ => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
    }
}

fn padded_initial(dcid: &ConnectionId, scid: &ConnectionId, token: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1200);
    out.push(0xc1);
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    varint::write(&mut out, token.len() as u64);
    out.extend_from_slice(token);
    let length_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let pn_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let target = (pn_at + 4).max(1200);
    out.resize(target, 0);
    let length = target - pn_at;
    if length < 16_384 {
        packet::patch_length(&mut out, length_at, length);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let mut bytes = Bytes::new(data);
    let odcid_raw = bytes.take(8);
    let odcid = ConnectionId::new(odcid_raw).unwrap_or_default();
    let _ = retry::parse_retry_packet(data, &odcid);

    let start = Instant::now();
    let mut now = start;
    // Small fixed capacity so fuzzing exercises ring wraparound and
    // backward-shift deletion rapidly without large per-iteration allocations.
    let mut tokens =
        RetryTokens::with_config(start, Duration::from_secs(10), Duration::from_secs(20), 16);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x5a; 32]);
    let mut router = Router::new();
    let mut saved: Vec<(Vec<u8>, ConnectionId, ConnectionId, SocketAddr)> = Vec::new();

    for _ in 0..64 {
        let Some(op) = bytes.u8() else {
            break;
        };
        match op % 6 {
            0 => {
                // Feed raw fuzzer bytes to token decoder.
                let ip = pick_ip(bytes.u8().unwrap_or(0));
                let port = bytes.u16().unwrap_or(4433);
                let scid_len = usize::from(bytes.u8().unwrap_or(8)) % (MAX_CID_LEN + 1);
                let scid = ConnectionId::new(bytes.take(scid_len)).unwrap_or_default();
                let token = bytes.chunk().unwrap_or(&[]);
                let _ = tokens.open(token, SocketAddr::new(ip, port), &scid, now);
            }
            1 => {
                // Feed raw fuzzer bytes to Router::route_with_retry.
                let ip = pick_ip(bytes.u8().unwrap_or(0));
                let port = bytes.u16().unwrap_or(4433);
                let require_retry = bytes.u8().unwrap_or(1) & 1 == 1;
                let datagram = bytes.chunk16().unwrap_or(&[]);
                let route = router.route_with_retry(
                    datagram,
                    SocketAddr::new(ip, port),
                    &key,
                    &mut tokens,
                    require_retry,
                    now,
                );
                if let Route::Respond(reply) = route {
                    // Stateless replies (Retry, Version Negotiation,
                    // INVALID_TOKEN close, stateless reset) must never amplify.
                    assert!(
                        reply.len() <= datagram.len(),
                        "stateless reply amplified: {} > {}",
                        reply.len(),
                        datagram.len()
                    );
                }
            }
            2 => {
                // Full Retry issue -> parse -> save token for later redeem/tamper/replay.
                let ip = pick_ip(bytes.u8().unwrap_or(0));
                let port = bytes.u16().unwrap_or(4433);
                let odcid_len = 8 + (usize::from(bytes.u8().unwrap_or(0)) % (MAX_CID_LEN - 7));
                let scid_len = usize::from(bytes.u8().unwrap_or(8)) % (MAX_CID_LEN + 1);
                let odcid_bytes = bytes.take(odcid_len);
                if odcid_bytes.len() < 8 {
                    continue;
                }
                let odcid = ConnectionId::new(odcid_bytes).unwrap();
                let scid = ConnectionId::new(bytes.take(scid_len)).unwrap();
                let init = padded_initial(&odcid, &scid, &[]);
                let remote = SocketAddr::new(ip, port);
                let route = router.route_with_retry(&init, remote, &key, &mut tokens, true, now);
                let Route::Respond(retry_pkt) = route else {
                    continue;
                };
                assert!(retry_pkt.len() < init.len());
                let parsed = retry::parse_retry_packet(&retry_pkt, &odcid)
                    .expect("server-generated Retry must verify");
                assert_eq!(parsed.dcid, scid);
                assert_ne!(parsed.scid, odcid);
                if saved.len() < 32 {
                    saved.push((parsed.token.to_vec(), odcid, parsed.scid, remote));
                }
            }
            3 => {
                // Redeem a saved token (optionally mutating IP, port, DCID, or token bytes).
                if saved.is_empty() {
                    continue;
                }
                let idx = usize::from(bytes.u8().unwrap_or(0)) % saved.len();
                let mode = bytes.u8().unwrap_or(0) % 5;
                let (mut token, expected_odcid, retry_scid, orig_remote) = saved[idx].clone();
                let remote = match mode {
                    1 => SocketAddr::new(pick_ip(bytes.u8().unwrap_or(2)), orig_remote.port()),
                    4 => SocketAddr::new(orig_remote.ip(), orig_remote.port().wrapping_add(1)),
                    _ => orig_remote,
                };
                let scid = if mode == 2 {
                    ConnectionId::new(&[0xee; 8]).unwrap()
                } else {
                    retry_scid
                };
                if mode == 3 && !token.is_empty() {
                    let flip_at = usize::from(bytes.u8().unwrap_or(0)) % token.len();
                    token[flip_at] ^= 0x01;
                }
                let res = tokens.open(&token, remote, &scid, now);
                if mode == 3 || mode == 4 {
                    assert_eq!(res, Err(TokenError::Invalid));
                } else if let Ok(recovered) = res {
                    assert_eq!(recovered, expected_odcid);
                    // Immediate replay must always fail.
                    assert_eq!(
                        tokens.open(&token, remote, &scid, now),
                        Err(TokenError::Replayed)
                    );
                }
                assert!(tokens.replay_len() <= tokens.replay_capacity());
            }
            4 => {
                // Advance monotonic clock across expiry and key rotation boundaries.
                let secs = u64::from(bytes.u8().unwrap_or(1) % 45);
                now += Duration::from_secs(secs);
            }
            _ => {
                // Register or remove an initial route to exercise mixed routing.
                let id = ConnectionId::new(&[bytes.u8().unwrap_or(1); 8]).unwrap();
                let remote = SocketAddr::new(pick_ip(bytes.u8().unwrap_or(0)), 4433);
                if bytes.u8().unwrap_or(0) & 1 == 0 {
                    router.insert_initial(id, remote, 1);
                } else {
                    router.remove_initial(id, remote);
                }
            }
        }
    }
});
