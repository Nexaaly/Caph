//! QPACK (RFC 9204) with the zero-capacity table we advertise: arbitrary
//! field sections and encoder/decoder stream bytes, then a round trip of
//! fields from the input.
#![no_main]

use caph_fuzz::fields;
use caph_http::{
    hpack::FieldList,
    qpack::{check_decoder_stream, check_encoder_stream, decode, encode},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = FieldList::default();
    let _ = decode(data, 64 * 1024, &mut out);
    let _ = check_encoder_stream(data);
    let _ = check_decoder_stream(data);

    let fields = fields(data);
    let mut block = Vec::new();
    encode(fields.iter().map(|(n, v)| (&n[..], &v[..])), &mut block);
    let mut decoded = FieldList::default();
    decode(&block, usize::MAX, &mut decoded).expect("our own encoding decodes");
    let back: Vec<(&[u8], &[u8])> = decoded.iter().collect();
    let sent: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    assert_eq!(back, sent);
});
