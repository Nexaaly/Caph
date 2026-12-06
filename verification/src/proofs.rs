//! Proof specifications. Symbolic bytes include malformed and truncated
//! input; assumptions bound sizes or establish a documented caller contract.
//! No implementation is stubbed and unwinding assertions stay enabled.

use crate::{der, h1, hpack, uri, varint};

#[kani::proof]
#[kani::unwind(10)]
fn quic_varint_read_all_wire_inputs() {
    let data: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= data.len());
    let input = &data[..len];
    let result = varint::read(input);
    if len == 0 {
        assert!(result.is_none());
    } else {
        let required = 1usize << (data[0] >> 6);
        assert_eq!(result.is_some(), len >= required);
        if let Some((value, used)) = result {
            assert_eq!(used, required);
            assert!(used <= len);
            assert!(value <= varint::MAX);
        }
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn quic_varint_write_read_roundtrip() {
    let value: u64 = kani::any();
    kani::assume(value <= varint::MAX);
    let mut bytes = Vec::with_capacity(8);
    varint::write(&mut bytes, value);
    assert!(matches!(bytes.len(), 1 | 2 | 4 | 8));
    assert_eq!(bytes.len(), varint::size(value));
    assert_eq!(varint::read(&bytes), Some((value, bytes.len())));
}

#[kani::proof]
#[kani::unwind(14)]
fn quic_reader_bounds_and_failure_position() {
    let data: [u8; 8] = kani::any();
    let len: usize = kani::any();
    let take: usize = kani::any();
    kani::assume(len <= data.len());
    let mut reader = varint::Reader::new(&data[..len]);
    let _ = reader.varint();
    assert!(reader.position() <= len);
    let before = reader.position();
    match reader.bytes(take) {
        Some(bytes) => {
            assert_eq!(bytes.len(), take);
            assert_eq!(reader.position(), before + take);
            assert!(reader.position() <= len);
        }
        None => assert_eq!(reader.position(), before),
    }
    assert_eq!(reader.remaining().len(), len - reader.position());
}

#[kani::proof]
#[kani::unwind(24)]
fn http_decimal_rejects_non_digits_and_matches_value() {
    let data: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= data.len());
    let input = &data[..len];
    let parsed = h1::head::parse_decimal(input);
    let mut valid = len > 0 && len <= 19;
    let mut expected = 0u128;
    for &byte in input {
        if byte < b'0' || byte > b'9' {
            valid = false;
        } else {
            expected = expected * 10 + u128::from(byte - b'0');
        }
    }
    if valid {
        assert_eq!(parsed, Some(expected as u64));
    } else {
        assert!(parsed.is_none());
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn http_field_character_rules() {
    let byte: u8 = kani::any();
    if matches!(byte, 0 | b'\r' | b'\n') {
        assert!(!h1::head::is_field_vchar(byte));
        assert!(!h1::head::is_tchar(byte));
    }
    if h1::head::is_tchar(byte) {
        assert!((0x21..=0x7e).contains(&byte));
    }
}

#[kani::proof]
#[kani::unwind(128)]
fn http_conflicting_framing_is_rejected() {
    let digit: u8 = kani::any();
    let reverse: bool = kani::any();
    kani::assume(digit <= 9);
    let mut input = Vec::new();
    input.extend_from_slice(b"GET / HTTP/1.1\r\nHost: a.test\r\n");
    if reverse {
        input.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    input.extend_from_slice(b"Content-Length: ");
    input.push(b'0' + digit);
    input.extend_from_slice(b"\r\n");
    if !reverse {
        input.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    input.extend_from_slice(b"\r\n");
    let result = h1::RequestHead::new().parse(&input, &h1::Limits::default());
    assert!(matches!(result, Err(h1::HeadError { status: 400, .. })));
}

#[kani::proof]
#[kani::unwind(16)]
fn hpack_integer_arbitrary_bytes_no_panic() {
    let data: [u8; 12] = kani::any();
    let len: usize = kani::any();
    let prefix: u8 = kani::any();
    kani::assume(len <= data.len());
    // RFC 7541 section 5.1: a valid prefix width is between 1 and 8.
    kani::assume(prefix >= 1 && prefix <= 8);
    if let Ok((value, used)) = hpack::decode_int(&data[..len], prefix) {
        assert!(used > 0 && used <= len);
        assert!(value <= u64::from(u32::MAX));
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn der_reader_arbitrary_bytes_no_panic() {
    let data: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= data.len());
    let mut reader = der::Reader::new(&data[..len]);
    if let Ok((tag, value)) = reader.read() {
        assert!(len >= 2);
        assert_eq!(tag, data[0]);
        assert!(value.len() <= len - 2);
        assert_ne!(tag & 0x1f, 0x1f);
    }
}

#[kani::proof]
#[kani::unwind(48)]
fn origin_path_canonicalization_bounded() {
    let mut data: [u8; 12] = kani::any();
    data[0] = b'/';
    let len: usize = kani::any();
    kani::assume(len >= 1 && len <= data.len());
    let input = &data[..len];
    // This proof concerns origin-form paths, not query strings or authorities.
    for &byte in input {
        kani::assume(byte != b'?');
    }
    let result = uri::parse_target(input);
    let dangerous_escape = input.windows(3).any(|bytes| {
        bytes[0] == b'%'
            && ((bytes[1] == b'2' && matches!(bytes[2], b'f' | b'F'))
                || (bytes[1] == b'5' && matches!(bytes[2], b'c' | b'C')))
    });
    if dangerous_escape {
        assert!(result.is_err());
    }
    if let Ok(target) = result {
        assert_eq!(target.form, uri::TargetForm::Origin);
        assert!(target.path.starts_with(b"/"));
        assert!(target.route_path.starts_with(b"/"));
        assert!(!target.path.contains(&b'\\'));
        assert!(!target.path.contains(&0));
        assert!(
            target
                .route_path
                .split(|byte| *byte == b'/')
                .all(|segment| segment != b"." && segment != b"..")
        );
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn control_quic_varint_always_uses_one_byte_false() {
    let data: [u8; 8] = kani::any();
    if let Some((_, used)) = varint::read(&data) {
        // Deliberately false: the experiment must produce a counterexample.
        assert_eq!(used, 1);
    }
}
