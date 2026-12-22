//! A client's HTTP/2 byte stream after the preface, into the sans-IO server
//! (caph-http `h2::server`), exercising both the normal `Event::Request` path
//! and `recv_with_fast_path` (`validate_fast_request` + `send_preencoded`).
//!
//! Whenever `validate_fast_request` accepts a request and the hook declines it,
//! `fields::to_http1` MUST accept the same stream with identical method, path,
//! host, and empty framing.
#![no_main]

use std::{collections::BTreeMap, sync::Arc, time::Instant};

use caph_http::{
    h1::Framing,
    h2::{Config, Connection, Event},
    hpack::{encode_stateless_field, encode_stateless_status},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::new(Config::default());
    let now = Instant::now();
    let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    input.extend_from_slice(data);
    let mut rest = &input[..];

    let mut fast_head = Vec::new();
    encode_stateless_status(200, &mut fast_head);
    encode_stateless_field(b"content-type", b"text/plain", false, &mut fast_head);
    encode_stateless_field(b"content-length", b"5", false, &mut fast_head);
    let fast_body: Arc<[u8]> = Arc::from(&b"hello"[..]);
    let mut declined: BTreeMap<u32, (&'static [u8], Vec<u8>, Vec<u8>)> = BTreeMap::new();

    for _ in 0..100_000 {
        if rest.is_empty() || conn.is_finished() {
            break;
        }
        let n = conn.recv_with_fast_path(rest, now, |req, resp| {
            if (req.stream_id / 2).is_multiple_of(2) {
                // Decline half of fast-validated streams so `fields::to_http1`
                // must accept them with identical method, target, and host.
                declined.insert(
                    req.stream_id,
                    (
                        req.method.as_bytes(),
                        req.raw_target.to_vec(),
                        req.authority.to_vec(),
                    ),
                );
            } else {
                let body = (!req.method.is_head()).then(|| Arc::clone(&fast_body));
                let _ = resp.send_preencoded(&[&fast_head], body);
            }
        });
        assert!(n <= rest.len());
        rest = &rest[n..];
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Request {
                    stream,
                    request,
                    end_stream,
                } => {
                    if let Some((method, path, authority)) = declined.remove(&stream) {
                        assert!(end_stream, "fast path only accepts END_STREAM requests");
                        assert_eq!(request.head.method(), method);
                        assert_eq!(request.head.target(), path.as_slice());
                        assert_eq!(request.head.host(), Some(authority.as_slice()));
                        assert!(matches!(
                            request.head.framing(),
                            Framing::None | Framing::Length(0)
                        ));
                    }
                    let fields = [(&b"content-type"[..], &b"text/plain"[..])];
                    conn.send_response(stream, 200, fields.into_iter(), false);
                    conn.queue_data(stream, b"hello".to_vec());
                    if end_stream {
                        conn.queue_end(stream, std::iter::empty());
                        conn.app_done(stream);
                    }
                }
                Event::Data { stream, data } => conn.release(stream, data.len()),
                Event::End { stream, .. } => {
                    conn.queue_end(stream, std::iter::empty());
                    conn.app_done(stream);
                }
                Event::Reset { stream, .. } => conn.app_done(stream),
                Event::Drained { .. } | Event::GoAway { .. } => {}
            }
        }
        assert!(
            declined.is_empty(),
            "validate_fast_request accepted stream(s) rejected by to_http1: {:?}",
            declined.keys().collect::<Vec<_>>()
        );
        conn.flush();
        conn.output().clear();
        if n == 0 {
            break;
        }
    }
});
