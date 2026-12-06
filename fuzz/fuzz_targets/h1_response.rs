//! HTTP/1.1 responses from upstreams: head, framing for the request method,
//! and body (caph-http `h1`).
#![no_main]

use caph_fuzz::drain_body;
use caph_http::h1::{Decoder, Limits, ResponseHead};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let method: &[u8] = [&b"GET"[..], b"HEAD", b"CONNECT", b"POST"][usize::from(choice) % 4];
    let mut head = ResponseHead::new();
    let Ok(Some(end)) = head.parse(data, &Limits::default()) else {
        return;
    };
    assert!(end <= data.len());
    let _ = head.status();
    let Ok(framing) = head.framing(method) else {
        return;
    };
    drain_body(Decoder::new(framing), &data[end..]);
});
