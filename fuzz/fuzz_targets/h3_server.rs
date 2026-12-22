//! HTTP/3 (RFC 9114) stream events from a client into the sans-IO server
//! (caph-http `h3::server`): data on request and unidirectional streams,
//! resets and STOP_SENDING, in any order, exercising both `Event::Request`
//! and `recv_at_with_fast_path` (`validate_fast_h3_request`).
//!
//! Whenever `validate_fast_h3_request` accepts a request and the hook declines
//! it, `fields::to_http1` MUST accept the same stream with identical method,
//! path, host, and empty framing.
#![no_main]

use std::{collections::BTreeMap, time::Instant};

use caph_fuzz::Bytes;
use caph_http::{
    h1::Framing,
    h3::{Config, Connection, Event, encode_data_frame_prefix, encode_headers_frame_prefix},
    qpack::{STATELESS_PREFIX, encode_stateless_field, encode_stateless_status},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::new(Config::default());
    let now = Instant::now();
    // Our control stream, as the reactor opens it.
    conn.open_control(3, 0x21);

    let mut fast_head = Vec::new();
    encode_stateless_status(200, &mut fast_head);
    encode_stateless_field(b"content-type", b"text/plain", false, &mut fast_head);
    encode_stateless_field(b"content-length", b"5", false, &mut fast_head);

    let mut declined: BTreeMap<u64, (&'static [u8], Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let mut bytes = Bytes::new(data);
    while let Some(op) = bytes.u8() {
        // Client bidirectional streams 0, 4 .. 20; client unidirectional 2, 6, 10, 14.
        let stream = match op & 0x07 {
            n @ 0..=5 => u64::from(n) * 4,
            n => 2 + u64::from(n - 6) * 4 + if op & 0x08 != 0 { 8 } else { 0 },
        };
        let code = u64::from(op);
        let result = match op >> 4 {
            0..=11 => {
                let chunk = bytes.chunk().unwrap_or_default();
                let fin = op >> 4 == 11;
                conn.recv_at_with_fast_path(stream, chunk, fin, now, |sid, req| {
                    if (sid / 4).is_multiple_of(2) {
                        // Decline half of fast-validated streams so
                        // `fields::to_http1` must accept them with identical
                        // method, target, host, and empty framing.
                        declined.insert(
                            sid,
                            (
                                req.method.as_bytes(),
                                req.raw_target.to_vec(),
                                req.authority.to_vec(),
                            ),
                        );
                        false
                    } else {
                        let (_, hdr_len) =
                            encode_headers_frame_prefix(STATELESS_PREFIX.len() + fast_head.len());
                        assert!(hdr_len > 0);
                        if !req.method.is_head() {
                            let (_, data_len) = encode_data_frame_prefix(5);
                            assert!(data_len > 0);
                        }
                        true
                    }
                })
            }
            12 => conn.on_reset(stream, code, now),
            13 => conn.on_stop_sending(stream, code, now),
            14 => {
                conn.request_done(stream);
                Ok(())
            }
            _ => {
                let _ = conn.shutdown();
                Ok(())
            }
        };
        while let Some(event) = conn.poll_event() {
            if let Event::Request {
                stream,
                request,
                end_stream,
            } = event
                && let Some((method, path, authority)) = declined.remove(&stream)
            {
                assert!(end_stream, "fast path only accepts END_STREAM requests");
                assert_eq!(request.head.method(), method);
                assert_eq!(request.head.target(), path.as_slice());
                assert_eq!(request.head.host(), Some(authority.as_slice()));
                assert!(matches!(
                    request.head.framing(),
                    Framing::None | Framing::Length(0)
                ));
            }
        }
        assert!(
            declined.is_empty(),
            "validate_fast_h3_request accepted stream(s) rejected by to_http1: {:?}",
            declined.keys().collect::<Vec<_>>()
        );
        while conn.poll_action().is_some() {}
        if result.is_err() {
            break;
        }
    }
});
