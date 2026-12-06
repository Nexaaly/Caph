//! Phage properties over the same production modules as the Kani harnesses.
//! Input sizes are bounded explicitly. Excluded inputs return true; the
//! production code is included without a stub or replacement implementation.
#![allow(dead_code)]

#[path = "../src/lib.rs"]
mod production;
pub use production::{der, h1, hpack, status, time, uri, varint};

#[unsafe(no_mangle)]
pub fn quic_read(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8, h: u8, len: usize) -> bool {
    if len > 8 {
        return true;
    }
    let data = [a, b, c, d, e, f, g, h];
    let result = varint::read(&data[..len]);
    if len == 0 {
        return result.is_none();
    }
    let required = 1usize << (a >> 6);
    match result {
        Some((value, used)) => used == required && used <= len && value <= varint::MAX,
        None => len < required,
    }
}

#[unsafe(no_mangle)]
pub fn quic_roundtrip(value: u64) -> bool {
    if value > varint::MAX {
        return true;
    }
    let mut data = Vec::with_capacity(8);
    varint::write(&mut data, value);
    matches!(data.len(), 1 | 2 | 4 | 8)
        && data.len() == varint::size(value)
        && varint::read(&data) == Some((value, data.len()))
}

#[unsafe(no_mangle)]
pub fn quic_cursor(
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
    g: u8,
    h: u8,
    len: usize,
    take: usize,
) -> bool {
    if len > 8 {
        return true;
    }
    let data = [a, b, c, d, e, f, g, h];
    let mut reader = varint::Reader::new(&data[..len]);
    let _ = reader.varint();
    let before = reader.position();
    if before > len {
        return false;
    }
    let correct = match reader.bytes(take) {
        Some(bytes) => {
            bytes.len() == take && reader.position() == before + take && reader.position() <= len
        }
        None => reader.position() == before,
    };
    correct && reader.remaining().len() == len - reader.position()
}

#[unsafe(no_mangle)]
pub fn http_decimal(
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
    g: u8,
    h: u8,
    i: u8,
    j: u8,
    k: u8,
    l: u8,
    m: u8,
    n: u8,
    o: u8,
    p: u8,
    q: u8,
    r: u8,
    s: u8,
    t: u8,
    len: usize,
) -> bool {
    if len > 20 {
        return true;
    }
    let data = [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r, s, t];
    let input = &data[..len];
    let parsed = h1::head::parse_decimal(input);
    if len == 0 || len > 19 {
        return parsed.is_none();
    }
    let mut expected = 0u64;
    for &byte in input {
        if !byte.is_ascii_digit() {
            return parsed.is_none();
        }
        expected = expected * 10 + u64::from(byte - b'0');
    }
    parsed == Some(expected)
}

#[unsafe(no_mangle)]
pub fn http_field(byte: u8) -> bool {
    if matches!(byte, 0 | b'\r' | b'\n')
        && (h1::head::is_field_vchar(byte) || h1::head::is_tchar(byte))
    {
        return false;
    }
    !h1::head::is_tchar(byte) || (0x21..=0x7e).contains(&byte)
}

#[unsafe(no_mangle)]
pub fn hpack_integer(
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
    g: u8,
    h: u8,
    i: u8,
    j: u8,
    k: u8,
    l: u8,
    len: usize,
    prefix: u8,
) -> bool {
    if len > 12 || !(1..=8).contains(&prefix) {
        return true;
    }
    let data = [a, b, c, d, e, f, g, h, i, j, k, l];
    // RFC 7541 section 5.1: legal prefix widths are 1 through 8.
    match hpack::decode_int(&data[..len], prefix) {
        Ok((value, used)) => used > 0 && used <= len && value <= u64::from(u32::MAX),
        Err(_) => true,
    }
}

#[unsafe(no_mangle)]
pub fn der_reader(
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
    g: u8,
    h: u8,
    i: u8,
    j: u8,
    k: u8,
    l: u8,
    m: u8,
    n: u8,
    o: u8,
    p: u8,
    len: usize,
) -> bool {
    if len > 16 {
        return true;
    }
    let data = [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p];
    match der::Reader::new(&data[..len]).read() {
        Ok((tag, value)) => {
            len >= 2 && tag == data[0] && value.len() <= len - 2 && tag & 0x1f != 0x1f
        }
        Err(_) => true,
    }
}

#[unsafe(no_mangle)]
pub fn http_conflicting_framing(digit: u8, reverse: bool) -> bool {
    if digit > 9 {
        return true;
    }
    let mut input = Vec::with_capacity(128);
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
    matches!(
        h1::RequestHead::new().parse(&input, &h1::Limits::default()),
        Err(h1::HeadError { status: 400, .. })
    )
}

#[unsafe(no_mangle)]
pub fn origin_path(
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
    g: u8,
    h: u8,
    i: u8,
    j: u8,
    k: u8,
    len: usize,
) -> bool {
    if len == 0 || len > 12 {
        return true;
    }
    let data = [b'/', a, b, c, d, e, f, g, h, i, j, k];
    let input = &data[..len];
    if input.contains(&b'?') {
        return true;
    }
    let dangerous = input.windows(3).any(|x| {
        x[0] == b'%'
            && ((x[1] == b'2' && matches!(x[2], b'f' | b'F'))
                || (x[1] == b'5' && matches!(x[2], b'c' | b'C')))
    });
    let parsed = uri::parse_target(input);
    if dangerous && parsed.is_ok() {
        return false;
    }
    match parsed {
        Ok(target) => {
            target.form == uri::TargetForm::Origin
                && target.path.starts_with(b"/")
                && target.route_path.starts_with(b"/")
                && !target.path.contains(&b'\\')
                && !target.path.contains(&0)
                && target
                    .route_path
                    .split(|b| *b == b'/')
                    .all(|segment| segment != b"." && segment != b"..")
        }
        Err(_) => true,
    }
}

#[unsafe(no_mangle)]
pub fn control_quic_one_byte_false(value: u64) -> bool {
    if value > varint::MAX {
        return true;
    }
    // Deliberately false. A counterexample and native replay are required.
    let mut bytes = Vec::with_capacity(8);
    varint::write(&mut bytes, value);
    bytes.len() == 1
}
