//! HPACK (RFC 7541): arbitrary blocks through one decoder, whose dynamic
//! table persists across blocks as on a connection; then fields from the
//! input round-trip through our encoder and decoder unchanged.
#![no_main]

use caph_fuzz::{Bytes, fields};
use caph_http::hpack::{Decoder, Encoder, FieldList};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut decoder = Decoder::new(4096);
    let mut out = FieldList::default();
    let mut bytes = Bytes::new(data);
    while let Some(block) = bytes.chunk() {
        if decoder.decode(block, 64 * 1024, &mut out).is_err() {
            break;
        }
        assert!(out.iter().count() == out.len());
    }

    let fields = fields(data);
    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new(4096);
    let mut decoded = FieldList::default();
    // Two blocks, so the second can refer to what the first added.
    for _ in 0..2 {
        let mut block = Vec::new();
        encoder.encode(fields.iter().map(|(n, v)| (&n[..], &v[..])), &mut block);
        decoder
            .decode(&block, usize::MAX, &mut decoded)
            .expect("our own encoding decodes");
        let back: Vec<(&[u8], &[u8])> = decoded.iter().collect();
        let sent: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (&n[..], &v[..])).collect();
        assert_eq!(back, sent);
    }
});
