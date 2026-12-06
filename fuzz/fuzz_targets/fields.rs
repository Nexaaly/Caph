//! HTTP/2 and HTTP/3 request fields rebuilt as an HTTP/1.1 head (caph-http
//! `fields::to_http1`), the step every multiplexed request takes to an
//! HTTP/1.1 upstream. Every regular field must arrive as itself and no
//! other line may appear: a value that smuggled in a header line or a
//! second framing would show up here. `content-length` is the framing we
//! derive: exactly one line, and only when the request has a length.
#![no_main]

use caph_fuzz::Bytes;
use caph_http::{fields::to_http1, h1::Framing, hpack::FieldList};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let mut list = FieldList::default();
    if flags & 4 != 0 {
        // Start from a valid request so the checks below get exercised.
        for (name, value) in [
            (&b":method"[..], &b"GET"[..]),
            (b":scheme", b"https"),
            (b":authority", b"a.test"),
            (b":path", b"/"),
        ] {
            list.push(name, value);
        }
    }
    let mut bytes = Bytes::new(rest);
    while let (Some(name), Some(value)) = (bytes.chunk(), bytes.chunk()) {
        list.push(name, value);
    }
    let mut scratch = Vec::new();
    let Ok(request) = to_http1(&list, flags & 1 != 0, flags & 2 != 0, &mut scratch) else {
        return;
    };
    let ours = |name: &[u8]| {
        [
            &b"host"[..],
            b"cookie",
            b"transfer-encoding",
            b"upgrade",
            b"connection",
            b"content-length",
        ]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
    };
    let expected: Vec<(&[u8], &[u8])> = list
        .iter()
        .filter(|(n, _)| !n.starts_with(b":") && *n != b"host" && *n != b"cookie")
        .collect();
    let got: Vec<(&[u8], &[u8])> = request.head.headers().filter(|(n, _)| !ours(n)).collect();
    let expected: Vec<(&[u8], &[u8])> = expected.into_iter().filter(|(n, _)| !ours(n)).collect();
    assert_eq!(got, expected, "fields changed on the way to HTTP/1.1");
    let smuggled = |name: &[u8]| {
        request
            .head
            .headers()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .count()
    };
    assert!(smuggled(b"transfer-encoding") <= 1 && smuggled(b"content-length") <= 1);
    assert!(!(smuggled(b"transfer-encoding") == 1 && smuggled(b"content-length") == 1));
    assert_eq!(
        smuggled(b"content-length"),
        usize::from(request.content_length.is_some())
    );
    if let Some(n) = request.content_length {
        assert_eq!(request.head.framing(), Framing::Length(n));
    }
});
