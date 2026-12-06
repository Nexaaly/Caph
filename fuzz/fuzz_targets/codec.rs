//! Our own decoders for what the CA and certificate files send (caph-codec
//! `json`, `base64`, `der`; caph-tls `x509`): no panic, no runaway
//! recursion, and base64 round-trips.
#![no_main]

use caph_codec::{base64, der, json};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = json::parse(text);
        let _ = base64::decode(text);
        let _ = base64::decode_url(text);
    }
    let _ = caph_tls::x509::parse(data);
    let _ = der::parse_oid(data);
    if let Some((&tag, rest)) = data.split_first() {
        let _ = der::parse_time(tag, rest);
    }
    assert_eq!(base64::decode(&base64::encode(data)).unwrap(), data);
    assert_eq!(base64::decode_url(&base64::encode_url(data)).unwrap(), data);
});
