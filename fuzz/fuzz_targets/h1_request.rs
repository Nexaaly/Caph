//! HTTP/1.1 requests from clients: head, target and body (caph-http `h1`,
//! `uri`), plus differential fuzzing of `parse_request_head_borrowed` against
//! `RequestHead::parse`. Both parsers must agree on every non fallback outcome
//! without panicking, must stay inside their input, and the body decoder must
//! make progress.
#![no_main]

use caph_fuzz::drain_body;
use caph_http::h1::{
    Decoder, HeadError, LastFastHost, Limits, ParsedBorrowed, RequestHead,
    parse_request_head_borrowed,
};
use libfuzzer_sys::fuzz_target;

fn check_borrowed_parity(
    raw: &[u8],
    owned_res: Result<Option<usize>, HeadError>,
    owned: &RequestHead,
    limits: &Limits,
    last_host: &mut LastFastHost,
) {
    match (parse_request_head_borrowed(raw, limits, last_host), owned_res) {
        (Ok(ParsedBorrowed::FallbackOwned), _) => {}
        (Ok(ParsedBorrowed::Incomplete), Ok(None)) => {}
        (Ok(ParsedBorrowed::Complete(borrowed)), Ok(Some(end))) => {
            assert_eq!(borrowed.consumed(), end);
            assert_eq!(borrowed.method(), owned.method());
            assert_eq!(borrowed.target(), owned.target());
            assert_eq!(borrowed.canonical_origin(), owned.canonical_origin());
            assert_eq!(borrowed.version(), owned.version());
            assert_eq!(borrowed.host(), owned.host());
            assert_eq!(borrowed.framing(), owned.framing());
            assert_eq!(borrowed.expect_continue(), owned.expect_continue());
            assert_eq!(borrowed.keep_alive(), owned.keep_alive());
            assert_eq!(borrowed.upgrade(), owned.upgrade());
            assert_eq!(borrowed.is_idempotent(), owned.is_idempotent());
            assert!(borrowed.headers().eq(owned.headers()));
            for (name, _) in owned.headers() {
                assert_eq!(borrowed.is_hop_by_hop(name), owned.is_hop_by_hop(name));
            }
            for probe in [
                &b"connection"[..],
                b"keep-alive",
                b"te",
                b"upgrade",
                b"x-custom",
            ] {
                assert_eq!(borrowed.is_hop_by_hop(probe), owned.is_hop_by_hop(probe));
            }

            let mut copied = RequestHead::new();
            copied.copy_from_borrowed(&borrowed);
            assert_eq!(copied.method(), owned.method());
            assert_eq!(copied.target(), owned.target());
            assert_eq!(copied.canonical_origin(), owned.canonical_origin());
            assert_eq!(copied.version(), owned.version());
            assert_eq!(copied.host(), owned.host());
            assert_eq!(copied.framing(), owned.framing());
            assert_eq!(copied.expect_continue(), owned.expect_continue());
            assert_eq!(copied.keep_alive(), owned.keep_alive());
            assert_eq!(copied.upgrade(), owned.upgrade());
            assert!(copied.headers().eq(owned.headers()));
            for (name, _) in owned.headers() {
                assert_eq!(copied.is_hop_by_hop(name), owned.is_hop_by_hop(name));
            }
        }
        (Err(borrowed_err), Err(owned_err)) => {
            assert_eq!(borrowed_err, owned_err);
        }
        (borrowed, owned_outcome) => {
            panic!("borrowed/owned mismatch: borrowed={borrowed:?}, owned={owned_outcome:?}");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let mut head = RequestHead::new();
    let mut last_host = LastFastHost::empty();
    // Also exercise tight non-default limits (head bytes, header count, target).
    let tight_limits = Limits {
        max_head_bytes: 128,
        max_headers: 4,
        max_target_bytes: 32,
        ..Limits::default()
    };
    let mut tight_head = RequestHead::new();
    let mut tight_host = LastFastHost::empty();
    let tight_res = tight_head.parse(data, &tight_limits);
    check_borrowed_parity(
        data,
        tight_res,
        &tight_head,
        &tight_limits,
        &mut tight_host,
    );
    // As from a socket: a prefix first, then everything.
    let cut = data.first().map_or(0, |&b| usize::from(b)).min(data.len());
    let prefix_res = head.parse(&data[..cut], &limits);
    check_borrowed_parity(&data[..cut], prefix_res, &head, &limits, &mut last_host);
    let end = match prefix_res {
        Ok(Some(end)) => end,
        Ok(None) => {
            let full_res = head.parse(data, &limits);
            check_borrowed_parity(data, full_res, &head, &limits, &mut last_host);
            match full_res {
                Ok(Some(end)) => end,
                _ => return,
            }
        }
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
