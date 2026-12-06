//! An upstream's HTTP/2 byte stream into the sans-IO client (caph-http
//! `h2::client`) with one request open, the way `transport http2` and gRPC
//! proxying use it: a hostile upstream must not crash the proxy.
#![no_main]

use caph_http::{
    h2::client::{Config, Connection, Event},
    hpack::FieldList,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::new(Config::default());
    let mut request = FieldList::default();
    for (name, value) in [
        (&b":method"[..], &b"POST"[..]),
        (b":scheme", b"https"),
        (b":authority", b"upstream.test"),
        (b":path", b"/rpc"),
    ] {
        request.push(name, value);
    }
    let mut stream = None;
    let mut rest = data;
    for _ in 0..100_000 {
        if stream.is_none() && conn.is_ready() {
            stream = conn.open(&request, false).ok();
            if let Some(id) = stream {
                conn.queue_data(id, b"request body".to_vec());
                conn.queue_end(id, None);
            }
        }
        if rest.is_empty() {
            break;
        }
        let Ok(n) = conn.recv(rest) else {
            break;
        };
        assert!(n <= rest.len());
        rest = &rest[n..];
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Data { stream, data } => conn.release(stream, data.len()),
                Event::End { stream, .. } | Event::Reset { stream, .. } => conn.app_done(stream),
                _ => {}
            }
        }
        conn.flush();
        conn.output().clear();
        if n == 0 {
            break;
        }
    }
});
