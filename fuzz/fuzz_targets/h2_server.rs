//! A client's HTTP/2 byte stream after the preface, into the sans-IO server
//! (caph-http `h2::server`), with the application answering every request,
//! draining bodies and releasing flow-control credit as the proxy does.
#![no_main]

use std::time::Instant;

use caph_http::h2::{Config, Connection, Event};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::new(Config::default());
    let now = Instant::now();
    let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    input.extend_from_slice(data);
    let mut rest = &input[..];
    for _ in 0..100_000 {
        if rest.is_empty() || conn.is_finished() {
            break;
        }
        let n = conn.recv(rest, now);
        assert!(n <= rest.len());
        rest = &rest[n..];
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Request {
                    stream, end_stream, ..
                } => {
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
        conn.flush();
        conn.output().clear();
        if n == 0 {
            break;
        }
    }
});
