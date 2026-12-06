//! HTTP/1.1 requests from clients: head, target and body (caph-http `h1`,
//! `uri`). The parser must not panic, must stay inside its input, and the
//! body decoder must make progress.
#![no_main]

use caph_fuzz::drain_body;
use caph_http::h1::{Decoder, Limits, RequestHead};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let mut head = RequestHead::new();
    // As from a socket: a prefix first, then everything.
    let cut = data.first().map_or(0, |&b| usize::from(b)).min(data.len());
    let end = match head.parse(&data[..cut], &limits) {
        Ok(Some(end)) => end,
        Ok(None) => match head.parse(data, &limits) {
            Ok(Some(end)) => end,
            _ => return,
        },
        Err(_) => return,
    };
    assert!(end <= data.len());
    let _ = (
        head.method(),
        head.version(),
        head.host(),
        head.keep_alive(),
    );
    let _ = (
        head.upgrade(),
        head.expect_continue(),
        head.headers().count(),
    );
    if let Ok(target) = caph_http::uri::parse_target(head.target()) {
        let _ = target.forward_target();
    }
    drain_body(Decoder::new(head.framing()), &data[end..]);
});
