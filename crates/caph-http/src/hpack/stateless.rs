//! Stateless HPACK field encoding (RFC 7541 sections 6.1, 6.2.2, 6.2.3).
//!
//! Pre-encoded response headers can be interleaved with stateful [`Encoder`]
//! header blocks on the same HTTP/2 connection without desynchronizing the
//! peer's dynamic table, provided two invariants hold:
//!
//! 1. **Stateless opcodes only:** every pre-encoded field uses only Static
//!    Indexed (`0x80`, index `1..=61`), Literal without Indexing (`0x00`,
//!    static name index `1..=61` or `0` + lowercase literal name), or Literal
//!    Never Indexed (`0x10`, same). Incremental Indexing (`0x40`) and any
//!    dynamic index (`>= 62`) are never emitted, so dynamic table entries and
//!    evictions are untouched.
//! 2. **Pending table size updates flushed first:** callers writing a header
//!    block from stateless bytes on a live connection must call
//!    [`Encoder::flush_table_size_updates`] at byte 0 of the block (RFC 7541
//!    sections 4.2 and 6.3).
//!
//! This module stays pure `std` so `verification/` can include `hpack`
//! standalone without extra crate dependencies.

use std::{
    cell::Cell,
    time::{SystemTime, UNIX_EPOCH},
};

use super::{
    encode_int, encode_str, encoder::is_sensitive, huffman, table::find_static, tables::STATIC,
};

/// RFC 7541 Appendix A static table index for `date` (`STATIC[32]`).
const DATE_STATIC_INDEX: u8 = 33;

const DAY_NAMES: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
const MONTH_NAMES: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Encodes `:status` without reading, inserting, or evicting from the HPACK
/// dynamic table (RFC 7541 sections 6.1 and 6.2.2).
///
/// Emits a 1-byte static Indexed Header Field (`0x88`..=`0x8e`) for statuses
/// in the static table (`200`, `204`, `206`, `304`, `400`, `404`, `500`), or
/// Literal Header Field without Indexing referencing static name index 8
/// (`0x08`) followed by the status code string otherwise.
pub fn encode_stateless_status(status: u16, out: &mut Vec<u8>) {
    let indexed = match status {
        200 => Some(8u8),
        204 => Some(9),
        206 => Some(10),
        304 => Some(11),
        400 => Some(12),
        404 => Some(13),
        500 => Some(14),
        _ => None,
    };
    if let Some(index) = indexed {
        out.push(0x80 | index);
        return;
    }
    // RFC 7541 section 6.2.2: Literal without Indexing, 4-bit static name
    // index 8 (`:status`).
    out.push(0x08);
    let mut buf = [0u8; 5];
    let text = format_status(status, &mut buf);
    encode_str(out, 0, 7, text);
}

/// Encodes a single header field without reading, inserting, or evicting from
/// the HPACK dynamic table (RFC 7541 sections 6.1, 6.2.2, 6.2.3, and 7.1.3).
///
/// Header names are lowercased per RFC 9113 section 8.2. Emits ONLY:
/// - Static Indexed (`0x80 | idx`, `1..=61`) when `!sensitive` and not a
///   credential field (`set-cookie`, `authorization`, `proxy-authorization`,
///   `cookie`) and an exact static table match exists;
/// - Literal Never Indexed (`0x10`, 4-bit static name index `1..=61` or `0`
///   plus lowercase literal name) when `sensitive` is true or the name is a
///   credential field;
/// - Literal without Indexing (`0x00`, 4-bit static name index `1..=61` or `0`
///   plus lowercase literal name) otherwise.
///
/// Never emits `0x40` (Incremental Indexing) and never emits any index `>= 62`.
pub fn encode_stateless_field(name: &[u8], value: &[u8], sensitive: bool, out: &mut Vec<u8>) {
    let mut stack_name = [0u8; 128];
    let mut heap_name = Vec::new();
    let lower: &[u8] = if !name.iter().any(u8::is_ascii_uppercase) {
        name
    } else if name.len() <= stack_name.len() {
        for (dst, &src) in stack_name.iter_mut().zip(name.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        &stack_name[..name.len()]
    } else {
        heap_name.extend(name.iter().map(u8::to_ascii_lowercase));
        &heap_name
    };

    let never_index = sensitive || is_sensitive(lower);
    let (exact, static_name) = find_static(lower, value);
    if !never_index && let Some(index) = exact {
        debug_assert!((1..=STATIC.len()).contains(&index));
        encode_int(out, 0x80, 7, index as u64);
        return;
    }

    let flags = if never_index { 0x10 } else { 0x00 };
    match static_name {
        Some(index) => {
            debug_assert!((1..=STATIC.len()).contains(&index));
            encode_int(out, flags, 4, index as u64);
        }
        None => {
            encode_int(out, flags, 4, 0);
            encode_str(out, 0, 7, lower);
        }
    }
    encode_str(out, 0, 7, value);
}

/// Current Unix epoch timestamp in whole seconds.
#[inline]
pub fn unix_seconds_now() -> i64 {
    unix_seconds(SystemTime::now())
}

/// Formats `seconds` (Unix epoch) as a 29-byte IMF-fixdate (RFC 9110 §5.6.7)
/// with zero heap allocation.
#[inline]
pub fn imf_fixdate_at(seconds: i64) -> [u8; 29] {
    imf_fixdate_bytes(seconds)
}

/// Returns `(imf_bytes, encoded_value_buf, encoded_value_len)` for `seconds`,
/// cached per thread for the current second with zero heap allocation.
/// `&encoded_value_buf[..encoded_value_len]` is the RFC 7541 §5.2 string
/// literal (H flag + 7-bit length + Huffman/raw bytes) for the `date` value.
pub(super) fn cached_date_parts(seconds: i64) -> ([u8; 29], [u8; 32], usize) {
    thread_local! {
        static CACHED_PARTS: Cell<(i64, [u8; 29], [u8; 32], usize)> = const {
            Cell::new((i64::MIN, [0u8; 29], [0u8; 32], 0))
        };
    }
    CACHED_PARTS.with(|cell| {
        let (cached_sec, imf, val_buf, val_len) = cell.get();
        if cached_sec == seconds && val_len > 0 {
            return (imf, val_buf, val_len);
        }
        let fresh_imf = imf_fixdate_bytes(seconds);
        let mut fresh_buf = [0u8; 32];
        let hlen = huffman::encoded_len(&fresh_imf);
        let fresh_len = if hlen < fresh_imf.len() {
            fresh_buf[0] = 0x80 | (hlen as u8);
            let written = huffman::encode_into(&fresh_imf, &mut fresh_buf[1..]);
            debug_assert_eq!(written, hlen);
            1 + written
        } else {
            fresh_buf[0] = fresh_imf.len() as u8;
            fresh_buf[1..1 + fresh_imf.len()].copy_from_slice(&fresh_imf);
            1 + fresh_imf.len()
        };
        cell.set((seconds, fresh_imf, fresh_buf, fresh_len));
        (fresh_imf, fresh_buf, fresh_len)
    })
}

/// Current HTTP `date` header field pre-encoded as stateless HPACK bytes
/// (RFC 7541 section 6.2.2, Literal without Indexing, static name index 33),
/// cached per thread for the current second with zero heap allocation.
///
/// Returns `(buf, len)` where `&buf[..len]` is the complete HPACK field.
pub fn http_date_hpack_field() -> ([u8; 40], usize) {
    thread_local! {
        static CACHED: Cell<(i64, [u8; 40], usize)> = const {
            Cell::new((i64::MIN, [0u8; 40], 0))
        };
    }
    let seconds = unix_seconds(SystemTime::now());
    CACHED.with(|cell| {
        let (cached_sec, cached_buf, cached_len) = cell.get();
        if cached_sec == seconds && cached_len > 0 {
            return (cached_buf, cached_len);
        }
        let (fresh_buf, fresh_len) = encode_date_hpack_at(seconds);
        cell.set((seconds, fresh_buf, fresh_len));
        (fresh_buf, fresh_len)
    })
}

fn encode_date_hpack_at(seconds: i64) -> ([u8; 40], usize) {
    let imf = imf_fixdate_bytes(seconds);
    let mut buf = [0u8; 40];
    // RFC 7541 section 6.2.2: Literal without Indexing (0x00), 4-bit prefix
    // index 33 (`date`): 15 + 18 = 33.
    const { assert!(DATE_STATIC_INDEX >= 15 && DATE_STATIC_INDEX - 15 < 128) };
    buf[0] = 0x0f;
    buf[1] = DATE_STATIC_INDEX - 15;
    let hlen = huffman::encoded_len(&imf);
    if hlen < imf.len() {
        buf[2] = 0x80 | (hlen as u8);
        let written = huffman::encode_into(&imf, &mut buf[3..]);
        debug_assert_eq!(written, hlen);
        (buf, 3 + written)
    } else {
        buf[2] = imf.len() as u8;
        buf[3..3 + imf.len()].copy_from_slice(&imf);
        (buf, 3 + imf.len())
    }
}

/// Encodes a complete stateless HPACK response header block (`:status`,
/// optional `content-type`, optional `content-length`, `extra` headers with
/// connection-specific fields stripped and OWS trimmed, and the thread-local
/// 1-second cached `date` header) into `out` without clearing `out`.
///
/// Allocates nothing when `out` has capacity. Skips `content-length` for `1xx`
/// and `204` responses per RFC 9110 section 8.6.
pub fn encode_stateless_response_block<'f>(
    status: u16,
    content_type: Option<&[u8]>,
    content_length: Option<usize>,
    extra: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    out: &mut Vec<u8>,
) {
    encode_stateless_status(status, out);
    if let Some(ct) = content_type {
        encode_stateless_field(b"content-type", trim_ows(ct), false, out);
    }
    if status >= 200
        && status != 204
        && let Some(len) = content_length
    {
        let mut len_buf = [0u8; 20];
        let len_bytes = format_decimal(len, &mut len_buf);
        encode_stateless_field(b"content-length", len_bytes, false, out);
    }
    for (name, value) in extra {
        if connection_specific(name) {
            continue;
        }
        encode_stateless_field(name, trim_ows(value), false, out);
    }
    let (date_buf, date_len) = http_date_hpack_field();
    out.extend_from_slice(&date_buf[..date_len]);
}

#[inline]
pub(super) fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let Some(&b) = value.first() {
        if b == b' ' || b == b'\t' {
            value = &value[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = value.last() {
        if b == b' ' || b == b'\t' {
            value = &value[..value.len() - 1];
        } else {
            break;
        }
    }
    value
}

#[inline]
pub(super) fn connection_specific(name: &[u8]) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case(b"te"),
        7 => name.eq_ignore_ascii_case(b"upgrade"),
        10 => name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive"),
        14 => name.eq_ignore_ascii_case(b"http2-settings"),
        16 => name.eq_ignore_ascii_case(b"proxy-connection"),
        17 => name.eq_ignore_ascii_case(b"transfer-encoding"),
        _ => false,
    }
}

#[inline]
fn format_decimal(mut value: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &buf[i..];
        }
    }
}

pub(super) fn format_status(mut status: u16, buf: &mut [u8; 5]) -> &[u8] {
    if (100..=999).contains(&status) {
        buf[0] = b'0' + (status / 100) as u8;
        buf[1] = b'0' + ((status / 10) % 10) as u8;
        buf[2] = b'0' + (status % 10) as u8;
        return &buf[..3];
    }
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (status % 10) as u8;
        status /= 10;
        if status == 0 {
            return &buf[i..];
        }
    }
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(before) => -(before.duration().as_secs() as i64),
    }
}

/// Formats `seconds` (Unix epoch) as an IMF-fixdate (RFC 9110 section 5.6.7)
/// using Howard Hinnant's `civil_from_days` algorithm with zero allocation.
fn imf_fixdate_bytes(seconds: i64) -> [u8; 29] {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (yoe + era * 400 + i64::from(month <= 2)).clamp(0, 9999) as u32;
    let hour = rem / 3600;
    let minute = rem / 60 % 60;
    let second = rem % 60;

    let weekday = DAY_NAMES[days.rem_euclid(7) as usize];
    let month_name = MONTH_NAMES[month as usize - 1];
    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    out[0..3].copy_from_slice(weekday);
    out[5] = b'0' + (day / 10) as u8;
    out[6] = b'0' + (day % 10) as u8;
    out[8..11].copy_from_slice(month_name);
    out[12] = b'0' + (year / 1000) as u8;
    out[13] = b'0' + ((year / 100) % 10) as u8;
    out[14] = b'0' + ((year / 10) % 10) as u8;
    out[15] = b'0' + (year % 10) as u8;
    out[17] = b'0' + (hour / 10) as u8;
    out[18] = b'0' + (hour % 10) as u8;
    out[20] = b'0' + (minute / 10) as u8;
    out[21] = b'0' + (minute % 10) as u8;
    out[23] = b'0' + (second / 10) as u8;
    out[24] = b'0' + (second % 10) as u8;
    out
}

#[cfg(test)]
mod tests {
    use super::super::{Decoder, Encoder, FieldList, decode_int, decode_str};
    use super::*;

    /// Verifies that every instruction inside `block` obeys the hard stateless
    /// HPACK invariants: no Incremental Indexing (`0x40`), no table size update
    /// (`0x20`), and no index `>= 62` (static table `1..=61` only).
    fn assert_strictly_stateless(block: &[u8]) {
        let mut pos = 0usize;
        let mut scratch = Vec::new();
        while pos < block.len() {
            let b = block[pos];
            if b & 0x80 != 0 {
                let (idx, used) = decode_int(&block[pos..], 7).expect("indexed int");
                assert!(
                    (1..=STATIC.len() as u64).contains(&idx),
                    "indexed field {idx} outside static table 1..=61"
                );
                pos += used;
            } else {
                assert_ne!(b & 0xc0, 0x40, "forbidden Incremental Indexing (0x40)");
                assert_ne!(b & 0xe0, 0x20, "unexpected table size update (0x20)");
                let (idx, used) = decode_int(&block[pos..], 4).expect("literal name int");
                assert!(
                    idx <= STATIC.len() as u64,
                    "literal name index {idx} outside static table 0..=61"
                );
                pos += used;
                if idx == 0 {
                    scratch.clear();
                    pos += decode_str(&block[pos..], 7, &mut scratch).expect("literal name");
                }
                scratch.clear();
                pos += decode_str(&block[pos..], 7, &mut scratch).expect("literal value");
            }
        }
        assert_eq!(pos, block.len());
    }

    type TableSnapshot = (usize, usize, Vec<(Vec<u8>, Vec<u8>)>);

    fn table_snapshot(table: &super::super::table::DynamicTable) -> TableSnapshot {
        (
            table.max(),
            table.size(),
            table
                .iter()
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect(),
        )
    }

    #[test]
    fn stateless_status_and_fields_round_trip_and_respect_opcodes() {
        // Static-table statuses emit 1-byte static indexed representations.
        for &(status, expected_byte) in &[
            (200u16, 0x88u8),
            (204, 0x89),
            (206, 0x8a),
            (304, 0x8b),
            (400, 0x8c),
            (404, 0x8d),
            (500, 0x8e),
        ] {
            let mut out = Vec::new();
            encode_stateless_status(status, &mut out);
            assert_eq!(out, [expected_byte], "status {status}");
            assert_strictly_stateless(&out);
            let mut dec = Decoder::new(4096);
            let mut list = FieldList::default();
            dec.decode(&out, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs, [(&b":status"[..], status.to_string().as_bytes())]);
            assert!(dec.table().is_empty());
        }

        // Non-static statuses emit 0x08 (Literal without Indexing, static name 8).
        for status in [100u16, 201, 301, 308, 412, 416, 431, 502, 503, 999] {
            let mut out = Vec::new();
            encode_stateless_status(status, &mut out);
            assert_eq!(out[0], 0x08, "status {status}");
            assert_strictly_stateless(&out);
            let mut dec = Decoder::new(4096);
            let mut list = FieldList::default();
            dec.decode(&out, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs, [(&b":status"[..], status.to_string().as_bytes())]);
            assert!(dec.table().is_empty());
        }

        // Mixed static-indexed, static-name, custom-name, uppercase, long-name,
        // and sensitive/never-indexed fields.
        let long_name = "X-".to_string() + &"a".repeat(150);
        let mut block = Vec::new();
        encode_stateless_status(200, &mut block);
        encode_stateless_field(
            b"Content-Type",
            b"text/html; charset=utf-8",
            false,
            &mut block,
        );
        encode_stateless_field(b"Content-Encoding", b"br", false, &mut block);
        encode_stateless_field(b"ETag", b"\"deadbeef\"", false, &mut block);
        encode_stateless_field(b"Vary", b"Accept-Encoding", false, &mut block);
        encode_stateless_field(b"X-Custom-Header", b"plain-value", false, &mut block);
        encode_stateless_field(long_name.as_bytes(), b"long-ok", false, &mut block);
        let sensitive_start = block.len();
        encode_stateless_field(b"X-Api-Token", b"secret-123", true, &mut block);
        assert_eq!(
            block[sensitive_start] & 0xf0,
            0x10,
            "explicit sensitive => 0x10"
        );
        let cookie_start = block.len();
        encode_stateless_field(b"Set-Cookie", b"sid=xyz; HttpOnly", false, &mut block);
        assert_eq!(block[cookie_start] & 0xf0, 0x10, "credential name => 0x10");
        let exact_start = block.len();
        encode_stateless_field(b"Accept-Encoding", b"gzip, deflate", false, &mut block);
        assert_eq!(
            block[exact_start],
            0x80 | 16,
            "exact static match => 0x80 | idx"
        );

        assert_strictly_stateless(&block);

        let mut dec = Decoder::new(4096);
        let mut list = FieldList::default();
        dec.decode(&block, 64 * 1024, &mut list).unwrap();
        let decoded: Vec<(&[u8], &[u8])> = list.iter().collect();
        let long_lower = long_name.to_ascii_lowercase();
        assert_eq!(
            decoded,
            [
                (&b":status"[..], &b"200"[..]),
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-encoding", b"br"),
                (b"etag", b"\"deadbeef\""),
                (b"vary", b"Accept-Encoding"),
                (b"x-custom-header", b"plain-value"),
                (long_lower.as_bytes(), b"long-ok"),
                (b"x-api-token", b"secret-123"),
                (b"set-cookie", b"sid=xyz; HttpOnly"),
                (b"accept-encoding", b"gzip, deflate"),
            ]
        );
        assert!(
            dec.table().is_empty(),
            "stateless decode must not populate dynamic table"
        );
    }

    #[test]
    fn http_date_hpack_field_matches_known_vectors_and_stateless_encoder() {
        let vectors: &[(i64, &[u8; 29])] = &[
            (0, b"Thu, 01 Jan 1970 00:00:00 GMT"),
            (784_111_777, b"Sun, 06 Nov 1994 08:49:37 GMT"),
            (951_782_400, b"Tue, 29 Feb 2000 00:00:00 GMT"),
            (1_382_386_401, b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (1_709_164_800, b"Thu, 29 Feb 2024 00:00:00 GMT"),
            (4_107_542_400, b"Mon, 01 Mar 2100 00:00:00 GMT"),
            (253_402_300_799, b"Fri, 31 Dec 9999 23:59:59 GMT"),
        ];
        for &(secs, expected_date) in vectors {
            assert_eq!(&imf_fixdate_bytes(secs), expected_date);
            let (buf, len) = encode_date_hpack_at(secs);
            let slice = &buf[..len];
            assert_strictly_stateless(slice);
            assert_eq!(&slice[..2], &[0x0f, 18], "static name index 33 = date");
            let mut ref_out = Vec::new();
            encode_stateless_field(b"date", expected_date, false, &mut ref_out);
            assert_eq!(slice, ref_out.as_slice(), "secs={secs}");
            let mut dec = Decoder::new(4096);
            let mut list = FieldList::default();
            dec.decode(slice, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs, [(&b"date"[..], &expected_date[..])]);
            assert!(dec.table().is_empty());
        }

        // Live thread-local cached helper decodes to a valid 29-byte IMF-fixdate.
        let (buf1, len1) = http_date_hpack_field();
        let (buf2, len2) = http_date_hpack_field();
        for (buf, len) in [(buf1, len1), (buf2, len2)] {
            assert!(len > 2 && len <= 40);
            assert_strictly_stateless(&buf[..len]);
            let mut dec = Decoder::new(4096);
            let mut list = FieldList::default();
            dec.decode(&buf[..len], 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs.len(), 1);
            assert_eq!(pairs[0].0, b"date");
            assert_eq!(pairs[0].1.len(), 29);
            assert!(pairs[0].1.ends_with(b" GMT"));
        }
    }

    #[test]
    fn interleaved_stateful_stateless_and_table_size_updates_stay_bit_exact() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096);
        let mut out = FieldList::default();

        // Pre-encode two reusable static response blocks once (stateless).
        let mut static_br = Vec::new();
        encode_stateless_status(200, &mut static_br);
        encode_stateless_field(
            b"content-type",
            b"application/javascript; charset=utf-8",
            false,
            &mut static_br,
        );
        encode_stateless_field(b"content-encoding", b"br", false, &mut static_br);
        encode_stateless_field(b"etag", b"\"0123456789abcdef-br\"", false, &mut static_br);
        encode_stateless_field(b"vary", b"Accept-Encoding", false, &mut static_br);
        encode_stateless_field(b"content-length", b"16384", false, &mut static_br);
        encode_stateless_field(
            b"strict-transport-security",
            b"max-age=31536000",
            false,
            &mut static_br,
        );
        assert_strictly_stateless(&static_br);

        let mut static_plain = Vec::new();
        encode_stateless_status(200, &mut static_plain);
        encode_stateless_field(
            b"content-type",
            b"text/css; charset=utf-8",
            false,
            &mut static_plain,
        );
        encode_stateless_field(b"accept-ranges", b"bytes", false, &mut static_plain);
        encode_stateless_field(b"etag", b"\"fedcba9876543210\"", false, &mut static_plain);
        encode_stateless_field(b"vary", b"Accept-Encoding", false, &mut static_plain);
        encode_stateless_field(b"content-length", b"4096", false, &mut static_plain);
        assert_strictly_stateless(&static_plain);

        let size_schedule: &[(usize, &[usize])] = &[
            (10, &[1024]),
            (25, &[0, 2048]),
            (40, &[512, 128, 4096]),
            (65, &[256]),
            (85, &[0]),
            (105, &[4096]),
            (120, &[64, 3072]),
        ];

        for i in 0..140usize {
            if let Some(&(_, updates)) = size_schedule.iter().find(|&&(step, _)| step == i) {
                for &sz in updates {
                    encoder.set_peer_max(sz);
                }
            }

            let mut block = Vec::new();
            let (date_buf, date_len) = encode_date_hpack_at(1_700_000_000 + i as i64);
            let expected_date = imf_fixdate_bytes(1_700_000_000 + i as i64);

            match i % 3 {
                // Stateful dynamic-table response (populates, reuses, and evicts dynamic entries).
                0 => {
                    let custom_name = format!("x-dyn-{}", i % 17);
                    let custom_val = format!("value-{i}-{}", "z".repeat((i % 7) * 20));
                    let status = if i % 6 == 0 { "404" } else { "200" };
                    let fields: [(&[u8], &[u8]); 5] = [
                        (b":status", status.as_bytes()),
                        (b"content-type", b"application/json"),
                        (b"cache-control", b"public, max-age=60"),
                        (custom_name.as_bytes(), custom_val.as_bytes()),
                        (b"x-req-id", b"stable-token"),
                    ];
                    encoder.encode(fields.into_iter(), &mut block);
                    decoder.decode(&block, 64 * 1024, &mut out).unwrap();
                    let got: Vec<(&[u8], &[u8])> = out.iter().collect();
                    assert_eq!(got, fields, "stateful step {i}");
                }
                // Stateless pre-encoded brotli static hit + pending table size update flush + date.
                1 => {
                    let before_table = table_snapshot(encoder.table());
                    encoder.flush_table_size_updates(&mut block);
                    block.extend_from_slice(&static_br);
                    block.extend_from_slice(&date_buf[..date_len]);
                    decoder.decode(&block, 64 * 1024, &mut out).unwrap();
                    let got: Vec<(&[u8], &[u8])> = out.iter().collect();
                    assert_eq!(
                        got,
                        [
                            (&b":status"[..], &b"200"[..]),
                            (b"content-type", b"application/javascript; charset=utf-8"),
                            (b"content-encoding", b"br"),
                            (b"etag", b"\"0123456789abcdef-br\""),
                            (b"vary", b"Accept-Encoding"),
                            (b"content-length", b"16384"),
                            (b"strict-transport-security", b"max-age=31536000"),
                            (b"date", &expected_date[..]),
                        ],
                        "stateless br step {i}"
                    );
                    assert_eq!(
                        table_snapshot(encoder.table()),
                        before_table,
                        "stateless step {i} must not mutate encoder dynamic table"
                    );
                }
                // Stateless pre-encoded identity static hit + date.
                _ => {
                    let before_table = table_snapshot(encoder.table());
                    encoder.flush_table_size_updates(&mut block);
                    block.extend_from_slice(&static_plain);
                    block.extend_from_slice(&date_buf[..date_len]);
                    decoder.decode(&block, 64 * 1024, &mut out).unwrap();
                    let got: Vec<(&[u8], &[u8])> = out.iter().collect();
                    assert_eq!(
                        got,
                        [
                            (&b":status"[..], &b"200"[..]),
                            (b"content-type", b"text/css; charset=utf-8"),
                            (b"accept-ranges", b"bytes"),
                            (b"etag", b"\"fedcba9876543210\""),
                            (b"vary", b"Accept-Encoding"),
                            (b"content-length", b"4096"),
                            (b"date", &expected_date[..]),
                        ],
                        "stateless plain step {i}"
                    );
                    assert_eq!(
                        table_snapshot(encoder.table()),
                        before_table,
                        "stateless step {i} must not mutate encoder dynamic table"
                    );
                }
            }

            // Hard invariant at EVERY step: encoder and decoder dynamic tables
            // are bit-exact in max size, current size, and every entry!
            assert_eq!(
                table_snapshot(encoder.table()),
                table_snapshot(decoder.table()),
                "dynamic table divergence at step {i}"
            );
        }
    }

    #[test]
    fn stateless_response_block_encodes_dynamic_headers_and_strips_hop_by_hop() {
        let mut buf = Vec::with_capacity(256);
        let cap = buf.capacity();
        encode_stateless_response_block(
            200,
            Some(b" application/json "),
            Some(42),
            [
                (&b"Cache-Control"[..], &b" no-store "[..]),
                (b"Connection", b"keep-alive"),
                (b"Transfer-Encoding", b"chunked"),
                (b"TE", b"trailers"),
                (b"X-Mod", b"add"),
            ],
            &mut buf,
        );
        assert_eq!(
            buf.capacity(),
            cap,
            "zero reallocation within pre-sized buf"
        );
        assert_strictly_stateless(&buf);

        let mut dec = Decoder::new(4096);
        let mut list = FieldList::default();
        dec.decode(&buf, 64 * 1024, &mut list).unwrap();
        let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(pairs.len(), 6);
        assert_eq!(
            pairs[..5],
            [
                (&b":status"[..], &b"200"[..]),
                (b"content-type", b"application/json"),
                (b"content-length", b"42"),
                (b"cache-control", b"no-store"),
                (b"x-mod", b"add"),
            ]
        );
        assert_eq!(pairs[5].0, b"date");
        assert_eq!(pairs[5].1.len(), 29);
        assert!(dec.table().is_empty());

        // 204 omits content-length per RFC 9110 section 8.6.
        buf.clear();
        encode_stateless_response_block(204, None, Some(0), std::iter::empty(), &mut buf);
        assert_strictly_stateless(&buf);
        dec.decode(&buf, 64 * 1024, &mut list).unwrap();
        let pairs204: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(pairs204.len(), 2);
        assert_eq!(pairs204[0], (&b":status"[..], &b"204"[..]));
        assert_eq!(pairs204[1].0, b"date");
    }
}
