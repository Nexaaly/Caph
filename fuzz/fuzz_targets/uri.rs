//! Request targets (caph-http `uri`): the canonical path we route on must be
//! a fixed point (what we forward parses back to the same path), and must
//! hold no dot segments, so routing and the upstream never disagree about
//! which resource was asked for.
#![no_main]

use caph_http::uri::{TargetForm, parse_target};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // What the head parser admits (visible ASCII); HTTP/2 and HTTP/3
    // targets pass the same parser after `fields::to_http1`.
    if data.is_empty() || !data.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
        return;
    }
    let Ok(target) = parse_target(data) else {
        return;
    };
    // CONNECT's `host:port` and OPTIONS' `*` are answered locally, never routed.
    if !matches!(target.form, TargetForm::Origin | TargetForm::Absolute) {
        return;
    }
    for segment in target.path.split(|&b| b == b'/') {
        assert!(
            segment != b"." && segment != b"..",
            "a dot segment survived in {:?} from {:?}",
            String::from_utf8_lossy(&target.path),
            String::from_utf8_lossy(data)
        );
    }
    assert!(
        target.path.starts_with(b"/"),
        "{target:?} from {:?}",
        String::from_utf8_lossy(data)
    );
    let forwarded = target.forward_target();
    let again = parse_target(forwarded.as_bytes())
        .unwrap_or_else(|e| panic!("our own upstream target {forwarded:?} does not parse: {e}"));
    assert_eq!(again.path, target.path, "the upstream sees another path");
    assert_eq!(again.route_path, target.route_path);
    assert_eq!(again.forward_target(), forwarded, "not a fixed point");
});
