//! Stateless QPACK field encoding (RFC 9204 sections 4.5.1, 4.5.2, 4.5.4,
//! 4.5.6, and 7.1.3).
//!
//! Because Caph operates with `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, every
//! encoded field section starts with [`STATELESS_PREFIX`] (`[0x00, 0x00]`,
//! Required Insert Count = 0 and Delta Base = 0) and uses only static-table
//! references (`T = 1`, indices `0..=98`) or string literals. Pre-encoded
//! response field bytes are therefore 100% stateless and reusable across every
//! connection and stream without synchronization.

use std::{
    cell::Cell,
    time::{SystemTime, UNIX_EPOCH},
};

use super::{STATIC, static_index};
use crate::hpack::{encode_int, encode_str, huffman};

/// RFC 9204 section 4.5.1 field section prefix for a zero-capacity dynamic
/// table: Required Insert Count = 0, Sign = 0, Delta Base = 0.
pub const STATELESS_PREFIX: [u8; 2] = [0x00, 0x00];

/// RFC 9204 Appendix A static table index for `date` (`STATIC[6]`).
const DATE_STATIC_INDEX: u8 = 6;

/// First RFC 9204 Appendix A static table index for `:status` (`STATIC[24]`).
const STATUS_STATIC_INDEX: u64 = 24;

/// Credential headers marked Never-Indexed (`N = 1`, RFC 9204 section 7.1.3).
const SENSITIVE: &[&[u8]] = &[
    b"set-cookie",
    b"authorization",
    b"proxy-authorization",
    b"cookie",
];

const DAY_NAMES: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
const MONTH_NAMES: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

fn is_sensitive(lower_name: &[u8]) -> bool {
    SENSITIVE.contains(&lower_name)
}

/// Encodes `:status` using only QPACK static-table opcodes (RFC 9204 sections
/// 4.5.2 and 4.5.4).
///
/// Emits a static Indexed Field Line (`0xc0`, 6-bit prefix) for all 14 status
/// codes present in RFC 9204 Appendix A (`100`, `103`, `200`, `204`, `206`,
/// `302`, `304`, `400`, `403`, `404`, `421`, `425`, `500`, `503`), or a
/// Literal Field Line With Static Name Reference (`0x50`, index 24 `:status`)
/// followed by the status code string otherwise.
pub fn encode_stateless_status(status: u16, out: &mut Vec<u8>) {
    let indexed = match status {
        103 => Some(24u64),
        200 => Some(25),
        304 => Some(26),
        404 => Some(27),
        503 => Some(28),
        100 => Some(63),
        204 => Some(64),
        206 => Some(65),
        302 => Some(66),
        400 => Some(67),
        403 => Some(68),
        421 => Some(69),
        425 => Some(70),
        500 => Some(71),
        _ => None,
    };
    if let Some(index) = indexed {
        // RFC 9204 section 4.5.2: Indexed Field Line with T=1 (static table).
        encode_int(out, 0xc0, 6, index);
        return;
    }
    // RFC 9204 section 4.5.4: Literal Field Line With Name Reference,
    // N=0, T=1 (static table), 4-bit prefix, index 24 (`:status`).
    encode_int(out, 0x50, 4, STATUS_STATIC_INDEX);
    let mut buf = [0u8; 5];
    let text = format_status(status, &mut buf);
    encode_str(out, 0, 7, text);
}

/// Encodes a single header field using only stateless QPACK opcodes (RFC 9204
/// sections 4.5.2, 4.5.4, 4.5.6, and 7.1.3).
///
/// Field names are lowercased per RFC 9114 section 4.2. Emits ONLY:
/// - Static Indexed Field Line (`0xc0`, 6-bit prefix, `T = 1`, index `0..=98`)
///   when `!sensitive`, not a credential field (`set-cookie`, `authorization`,
///   `proxy-authorization`, `cookie`), and an exact `(name, value)` entry
///   exists in RFC 9204 Appendix A;
/// - Literal Field Line With Static Name Reference (`0x70` when `sensitive` or
///   credential with `N = 1`, else `0x50` with `N = 0`; `T = 1`, 4-bit prefix)
///   when the field name exists in the static table;
/// - Literal Field Line With Literal Name (`0x30` when `sensitive` or
///   credential with `N = 1`, else `0x20` with `N = 0`; `H` at bit 3, 3-bit
///   prefix) otherwise.
///
/// String names and values are Huffman-encoded whenever shorter. Never emits
/// dynamic-table or post-Base references.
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
    if let Some((first, values)) = static_index().get(lower) {
        if !never_index && let Some(&(_, index)) = values.iter().find(|(v, _)| *v == value) {
            debug_assert!(index < STATIC.len());
            // RFC 9204 section 4.5.2: Indexed Field Line, T=1 (static), 6-bit prefix.
            encode_int(out, 0xc0, 6, index as u64);
            return;
        }
        debug_assert!(*first < STATIC.len());
        // RFC 9204 section 4.5.4: Literal Field Line With Name Reference,
        // T=1 (static), N=1 when sensitive (0x70) else N=0 (0x50), 4-bit prefix.
        let flags = if never_index { 0x70 } else { 0x50 };
        encode_int(out, flags, 4, *first as u64);
        encode_str(out, 0, 7, value);
    } else {
        // RFC 9204 section 4.5.6: Literal Field Line With Literal Name,
        // N=1 when sensitive (0x30) else N=0 (0x20), H at bit 3, 3-bit prefix.
        let flags = if never_index { 0x30 } else { 0x20 };
        encode_str(out, flags, 3, lower);
        encode_str(out, 0, 7, value);
    }
}

/// Current HTTP `date` header field pre-encoded as stateless QPACK bytes
/// (RFC 9204 section 4.5.4, Literal Field Line With Static Name Reference,
/// index 6 `date`), cached per thread for the current second with zero heap
/// allocation.
///
/// Returns `(buf, len)` where `&buf[..len]` is the complete QPACK field line
/// (without [`STATELESS_PREFIX`]).
pub fn http_date_qpack_field() -> ([u8; 40], usize) {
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
        let (fresh_buf, fresh_len) = encode_date_qpack_at(seconds);
        cell.set((seconds, fresh_buf, fresh_len));
        (fresh_buf, fresh_len)
    })
}

fn encode_date_qpack_at(seconds: i64) -> ([u8; 40], usize) {
    let imf = imf_fixdate_bytes(seconds);
    let mut buf = [0u8; 40];
    // RFC 9204 section 4.5.4: Literal Field Line With Name Reference,
    // N=0, T=1 (0x50), 4-bit prefix index 6 (`date`, fits in 1 byte: 0x56).
    const { assert!(DATE_STATIC_INDEX < 15) };
    buf[0] = 0x50 | DATE_STATIC_INDEX;
    let hlen = huffman::encoded_len(&imf);
    if hlen < imf.len() {
        buf[1] = 0x80 | (hlen as u8);
        let written = huffman::encode_into(&imf, &mut buf[2..]);
        debug_assert_eq!(written, hlen);
        (buf, 2 + written)
    } else {
        buf[1] = imf.len() as u8;
        buf[2..2 + imf.len()].copy_from_slice(&imf);
        (buf, 2 + imf.len())
    }
}

/// RFC 9114 section 4.2.2 per-field overhead in bytes.
const FIELD_OVERHEAD: usize = 32;

/// Encodes a complete stateless QPACK response field section (starting with
/// [`STATELESS_PREFIX`]) into `out` without clearing `out`: `:status`,
/// optional `content-type`, optional `content-length`, `extra` headers (with
/// connection-specific fields stripped and OWS trimmed), and the thread-local
/// 1-second cached `date` header.
///
/// Allocates nothing when `out` has capacity. Skips `content-length` for `1xx`
/// and `204` responses per RFC 9110 section 8.6. Returns the RFC 9114 section
/// 4.2.2 decoded field-section size so callers can enforce
/// `SETTINGS_MAX_FIELD_SECTION_SIZE`.
pub fn encode_stateless_response_section<'f>(
    status: u16,
    content_type: Option<&[u8]>,
    content_length: Option<usize>,
    extra: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    out: &mut Vec<u8>,
) -> usize {
    out.extend_from_slice(&STATELESS_PREFIX);
    encode_stateless_status(status, out);
    let mut status_buf = [0u8; 5];
    let status_len = format_status(status, &mut status_buf).len();
    let mut section_size = 7usize + status_len + FIELD_OVERHEAD; // ":status"

    if let Some(ct) = content_type {
        let ct = crate::h1::head::trim_ows(ct);
        encode_stateless_field(b"content-type", ct, false, out);
        section_size = section_size.saturating_add(12 + ct.len() + FIELD_OVERHEAD);
    }
    if status >= 200
        && status != 204
        && let Some(len) = content_length
    {
        let mut len_buf = [0u8; 20];
        let len_bytes = format_decimal(len, &mut len_buf);
        encode_stateless_field(b"content-length", len_bytes, false, out);
        section_size = section_size.saturating_add(14 + len_bytes.len() + FIELD_OVERHEAD);
    }
    for (name, value) in extra {
        if connection_specific(name) {
            continue;
        }
        let value = crate::h1::head::trim_ows(value);
        encode_stateless_field(name, value, false, out);
        section_size = section_size.saturating_add(name.len() + value.len() + FIELD_OVERHEAD);
    }
    let (date_buf, date_len) = http_date_qpack_field();
    out.extend_from_slice(&date_buf[..date_len]);
    // "date" (4) + 29-byte IMF-fixdate + 32 = 65.
    section_size.saturating_add(4 + 29 + FIELD_OVERHEAD)
}

#[inline]
fn connection_specific(name: &[u8]) -> bool {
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

fn format_status(mut status: u16, buf: &mut [u8; 5]) -> &[u8] {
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
    use super::super::{decode, encode};
    use super::*;
    use crate::hpack::{FieldList, decode_int, decode_str};

    /// Verifies that every instruction inside `fields_bytes` (without the
    /// 2-byte prefix) uses strictly static-table or literal QPACK opcodes:
    /// no dynamic indexed (`T = 0`), no dynamic name reference (`T = 0`), and
    /// no post-Base references (`0x00` / `0x10`).
    fn assert_strictly_stateless_fields(fields_bytes: &[u8]) {
        let mut pos = 0usize;
        let mut scratch = Vec::new();
        while pos < fields_bytes.len() {
            let b = fields_bytes[pos];
            if b & 0x80 != 0 {
                assert_ne!(b & 0x40, 0, "forbidden dynamic indexed field at {pos}");
                let (idx, used) = decode_int(&fields_bytes[pos..], 6).expect("indexed int");
                assert!(
                    idx < STATIC.len() as u64,
                    "static index {idx} out of range 0..{}",
                    STATIC.len()
                );
                pos += used;
            } else if b & 0x40 != 0 {
                assert_ne!(
                    b & 0x10,
                    0,
                    "forbidden dynamic name reference field at {pos}"
                );
                let (idx, used) = decode_int(&fields_bytes[pos..], 4).expect("name ref int");
                assert!(
                    idx < STATIC.len() as u64,
                    "static name index {idx} out of range 0..{}",
                    STATIC.len()
                );
                pos += used;
                scratch.clear();
                pos += decode_str(&fields_bytes[pos..], 7, &mut scratch).expect("literal value");
            } else if b & 0x20 != 0 {
                scratch.clear();
                pos += decode_str(&fields_bytes[pos..], 3, &mut scratch).expect("literal name");
                scratch.clear();
                pos += decode_str(&fields_bytes[pos..], 7, &mut scratch).expect("literal value");
            } else {
                panic!("forbidden post-Base dynamic opcode 0x{b:02x} at {pos}");
            }
        }
        assert_eq!(pos, fields_bytes.len());
    }

    #[test]
    fn static_table_constants_match_rfc_9204_appendix_a() {
        assert_eq!(STATIC[DATE_STATIC_INDEX as usize], ("date", ""));
        assert_eq!(STATIC[STATUS_STATIC_INDEX as usize].0, ":status");
        assert_eq!(STATELESS_PREFIX, [0x00, 0x00]);
    }

    #[test]
    fn stateless_status_covers_every_rfc_9204_static_entry_and_literals() {
        // Every `:status` entry in RFC 9204 Appendix A must emit a Static
        // Indexed Field Line matching its exact index.
        let mut static_statuses = 0usize;
        for (idx, &(name, val)) in STATIC.iter().enumerate() {
            if name != ":status" {
                continue;
            }
            static_statuses += 1;
            let status: u16 = val.parse().expect("numeric status");
            let mut field = Vec::new();
            encode_stateless_status(status, &mut field);
            assert_strictly_stateless_fields(&field);
            assert_eq!(field[0] & 0xc0, 0xc0, "status {status} must be indexed");
            let (decoded_idx, used) = decode_int(&field, 6).unwrap();
            assert_eq!(decoded_idx as usize, idx, "status {status}");
            assert_eq!(used, field.len(), "status {status}");
            if idx < 63 {
                assert_eq!(field, [0xc0 | (idx as u8)], "1-byte status {status}");
            }

            let mut block = STATELESS_PREFIX.to_vec();
            block.extend_from_slice(&field);
            let mut list = FieldList::default();
            decode(&block, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs, [(&b":status"[..], val.as_bytes())]);
        }
        assert_eq!(static_statuses, 14, "RFC 9204 has 14 static :status codes");

        // Spot-check `:status 200` is 1 byte `0xd9` (`0xc0 | 25`).
        let mut s200 = Vec::new();
        encode_stateless_status(200, &mut s200);
        assert_eq!(s200, [0xd9]);

        // Non-indexed statuses must emit Literal With Static Name Reference (`0x50`, idx 24).
        for status in [
            101u16, 201, 202, 301, 307, 308, 412, 416, 429, 431, 502, 504, 999,
        ] {
            let mut field = Vec::new();
            encode_stateless_status(status, &mut field);
            assert_strictly_stateless_fields(&field);
            assert_eq!(
                field[0] & 0xf0,
                0x50,
                "non-static status {status} uses 0x50"
            );
            let (name_idx, _) = decode_int(&field, 4).unwrap();
            assert_eq!(name_idx, STATUS_STATIC_INDEX);

            let mut block = STATELESS_PREFIX.to_vec();
            block.extend_from_slice(&field);
            let mut list = FieldList::default();
            decode(&block, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs, [(&b":status"[..], status.to_string().as_bytes())]);
        }
    }

    #[test]
    fn stateless_fields_round_trip_common_and_sensitive_headers() {
        let long_name = "X-".to_string() + &"a".repeat(150);
        let (date_buf, date_len) = http_date_qpack_field();
        assert_strictly_stateless_fields(&date_buf[..date_len]);

        let mut fields_only = Vec::new();
        encode_stateless_status(200, &mut fields_only);

        // Exact static-table matches (1-byte or 2-byte Indexed `0xc0 | idx`).
        let ct_pos = fields_only.len();
        encode_stateless_field(
            b"Content-Type",
            b"text/html; charset=utf-8",
            false,
            &mut fields_only,
        );
        assert_eq!(fields_only[ct_pos], 0xc0 | 52, "content-type html indexed");

        let cl0_pos = fields_only.len();
        encode_stateless_field(b"content-length", b"0", false, &mut fields_only);
        assert_eq!(fields_only[cl0_pos], 0xc0 | 4, "content-length 0 indexed");

        let br_pos = fields_only.len();
        encode_stateless_field(b"Content-Encoding", b"br", false, &mut fields_only);
        assert_eq!(
            fields_only[br_pos],
            0xc0 | 42,
            "content-encoding br indexed"
        );

        let vary_pos = fields_only.len();
        encode_stateless_field(b"Vary", b"accept-encoding", false, &mut fields_only);
        assert_eq!(
            fields_only[vary_pos],
            0xc0 | 59,
            "vary accept-encoding indexed"
        );

        let ar_pos = fields_only.len();
        encode_stateless_field(b"Accept-Ranges", b"bytes", false, &mut fields_only);
        assert_eq!(
            fields_only[ar_pos],
            0xc0 | 32,
            "accept-ranges bytes indexed"
        );

        let hsts_pos = fields_only.len();
        encode_stateless_field(
            b"Strict-Transport-Security",
            b"max-age=31536000",
            false,
            &mut fields_only,
        );
        assert_eq!(fields_only[hsts_pos], 0xc0 | 56, "hsts indexed");

        let altsvc_clear_pos = fields_only.len();
        encode_stateless_field(b"Alt-Svc", b"clear", false, &mut fields_only);
        assert_eq!(
            &fields_only[altsvc_clear_pos..altsvc_clear_pos + 2],
            &[0xff, 83 - 63],
            "alt-svc clear indexed (idx 83)"
        );

        // Static name reference with literal value (`0x50`).
        let cl_pos = fields_only.len();
        encode_stateless_field(b"content-length", b"16384", false, &mut fields_only);
        assert_eq!(fields_only[cl_pos], 0x50 | 4);

        let etag_pos = fields_only.len();
        encode_stateless_field(b"ETag", b"\"deadbeef-br\"", false, &mut fields_only);
        assert_eq!(fields_only[etag_pos], 0x50 | 7);

        let lm_pos = fields_only.len();
        encode_stateless_field(
            b"Last-Modified",
            b"Mon, 21 Oct 2013 20:13:21 GMT",
            false,
            &mut fields_only,
        );
        assert_eq!(fields_only[lm_pos], 0x50 | 10);

        let altsvc_val_pos = fields_only.len();
        encode_stateless_field(
            b"alt-svc",
            b"h3=\":443\"; ma=86400",
            false,
            &mut fields_only,
        );
        assert_eq!(fields_only[altsvc_val_pos] & 0xf0, 0x50);

        // Literal name + literal value (`0x20`), short and >128 bytes.
        let custom_pos = fields_only.len();
        encode_stateless_field(b"X-Custom-Header", b"plain-value", false, &mut fields_only);
        assert_eq!(fields_only[custom_pos] & 0xf0, 0x20);
        encode_stateless_field(long_name.as_bytes(), b"long-ok", false, &mut fields_only);

        // Sensitive / Never-Indexed headers (`N = 1`: `0x70` static name, `0x30` literal name).
        // 1. Explicit sensitive on an exact static match must NOT emit Indexed `0xc0`.
        let sens_exact_pos = fields_only.len();
        encode_stateless_field(b"content-type", b"application/json", true, &mut fields_only);
        assert_eq!(
            fields_only[sens_exact_pos] & 0xf0,
            0x70,
            "sensitive exact static match must use 0x70 (N=1, T=1)"
        );

        // 2. Explicit sensitive on a literal name must emit `0x30` (N=1).
        let sens_lit_pos = fields_only.len();
        encode_stateless_field(b"X-Api-Token", b"secret-123", true, &mut fields_only);
        assert_eq!(
            fields_only[sens_lit_pos] & 0xf0,
            0x30,
            "sensitive literal name must use 0x30 (N=1)"
        );

        // 3. Credential headers automatically set `N = 1` even when `sensitive == false`.
        let set_cookie_pos = fields_only.len();
        encode_stateless_field(b"Set-Cookie", b"sid=xyz; HttpOnly", false, &mut fields_only);
        assert_eq!(fields_only[set_cookie_pos], 0x70 | 14);

        let auth_pos = fields_only.len();
        encode_stateless_field(b"Authorization", b"Bearer tok", false, &mut fields_only);
        assert_eq!(fields_only[auth_pos] & 0xf0, 0x70);

        let proxy_auth_pos = fields_only.len();
        encode_stateless_field(
            b"Proxy-Authorization",
            b"Basic dXNlcjpwYXNz",
            false,
            &mut fields_only,
        );
        assert_eq!(fields_only[proxy_auth_pos] & 0xf0, 0x30);

        // 4. Empty credential value must STILL use `0x70`, never Indexed `0xc0`.
        let empty_cookie_pos = fields_only.len();
        encode_stateless_field(b"cookie", b"", false, &mut fields_only);
        assert_eq!(fields_only[empty_cookie_pos], 0x70 | 5);

        // Append thread-local cached QPACK `date` field.
        fields_only.extend_from_slice(&date_buf[..date_len]);

        assert_strictly_stateless_fields(&fields_only);

        let mut block = Vec::with_capacity(STATELESS_PREFIX.len() + fields_only.len());
        block.extend_from_slice(&STATELESS_PREFIX);
        block.extend_from_slice(&fields_only);

        let mut list = FieldList::default();
        decode(&block, 64 * 1024, &mut list).unwrap();
        let decoded: Vec<(&[u8], &[u8])> = list.iter().collect();
        let long_lower = long_name.to_ascii_lowercase();

        assert_eq!(decoded.len(), 21);
        assert_eq!(
            decoded[..20],
            [
                (&b":status"[..], &b"200"[..]),
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-length", b"0"),
                (b"content-encoding", b"br"),
                (b"vary", b"accept-encoding"),
                (b"accept-ranges", b"bytes"),
                (b"strict-transport-security", b"max-age=31536000"),
                (b"alt-svc", b"clear"),
                (b"content-length", b"16384"),
                (b"etag", b"\"deadbeef-br\""),
                (b"last-modified", b"Mon, 21 Oct 2013 20:13:21 GMT"),
                (b"alt-svc", b"h3=\":443\"; ma=86400"),
                (b"x-custom-header", b"plain-value"),
                (long_lower.as_bytes(), b"long-ok"),
                (b"content-type", b"application/json"),
                (b"x-api-token", b"secret-123"),
                (b"set-cookie", b"sid=xyz; HttpOnly"),
                (b"authorization", b"Bearer tok"),
                (b"proxy-authorization", b"Basic dXNlcjpwYXNz"),
                (b"cookie", b""),
            ]
        );
        assert_eq!(decoded[20].0, b"date");
        assert_eq!(decoded[20].1.len(), 29);
        assert!(decoded[20].1.ends_with(b" GMT"));
    }

    #[test]
    fn stateless_encoder_matches_qpack_encode_for_non_sensitive_fields() {
        let fields: &[(&[u8], &[u8])] = &[
            (b":status", b"200"),
            (b"content-type", b"application/javascript; charset=utf-8"),
            (b"content-encoding", b"br"),
            (b"etag", b"\"0123456789abcdef-br\""),
            (b"last-modified", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"vary", b"Accept-Encoding"),
            (b"accept-ranges", b"bytes"),
            (b"content-length", b"16384"),
            (b"strict-transport-security", b"max-age=31536000"),
            (b"alt-svc", b"h3=\":443\"; ma=86400"),
            (b"x-served-by", b"caph"),
        ];

        let mut via_encode = Vec::new();
        encode(fields.iter().copied(), &mut via_encode);

        let mut via_stateless = STATELESS_PREFIX.to_vec();
        encode_stateless_status(200, &mut via_stateless);
        for &(n, v) in &fields[1..] {
            encode_stateless_field(n, v, false, &mut via_stateless);
        }

        assert_eq!(via_stateless, via_encode);
        assert_strictly_stateless_fields(&via_stateless[2..]);
    }

    #[test]
    fn http_date_qpack_field_matches_known_vectors_and_stateless_encoder() {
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
            let (buf, len) = encode_date_qpack_at(secs);
            let slice = &buf[..len];
            assert_strictly_stateless_fields(slice);
            assert_eq!(slice[0], 0x56, "static name index 6 = date");
            let mut ref_out = Vec::new();
            encode_stateless_field(b"date", expected_date, false, &mut ref_out);
            assert_eq!(slice, ref_out.as_slice(), "secs={secs}");

            let mut block = STATELESS_PREFIX.to_vec();
            block.extend_from_slice(slice);
            let mut list = FieldList::default();
            decode(&block, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs, [(&b"date"[..], &expected_date[..])]);
        }

        // Live thread-local cached helper decodes to a valid 29-byte IMF-fixdate.
        let (buf1, len1) = http_date_qpack_field();
        let (buf2, len2) = http_date_qpack_field();
        for (buf, len) in [(buf1, len1), (buf2, len2)] {
            assert!(len > 2 && len <= 40);
            assert_eq!(buf[0], 0x56);
            assert_strictly_stateless_fields(&buf[..len]);
            let mut block = STATELESS_PREFIX.to_vec();
            block.extend_from_slice(&buf[..len]);
            let mut list = FieldList::default();
            decode(&block, 64 * 1024, &mut list).unwrap();
            let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
            assert_eq!(pairs.len(), 1);
            assert_eq!(pairs[0].0, b"date");
            assert_eq!(pairs[0].1.len(), 29);
            assert!(pairs[0].1.ends_with(b" GMT"));
        }
    }

    #[test]
    fn stateless_response_section_round_trips_and_reports_exact_section_size() {
        let mut buf = Vec::with_capacity(256);
        let cap = buf.capacity();
        let reported_size = encode_stateless_response_section(
            200,
            Some(b" application/json "),
            Some(128),
            [
                (&b"Cache-Control"[..], &b" public, max-age=60 "[..]),
                (b"Connection", b"close"),
                (b"Transfer-Encoding", b"chunked"),
                (b"TE", b"trailers"),
                (b"X-Mod", b"json"),
            ],
            &mut buf,
        );
        assert_eq!(
            buf.capacity(),
            cap,
            "zero reallocation within pre-sized buf"
        );
        assert_eq!(&buf[..2], &STATELESS_PREFIX);
        assert_strictly_stateless_fields(&buf[2..]);

        let mut list = FieldList::default();
        decode(&buf, reported_size, &mut list).expect("exact reported size must decode");
        assert_eq!(
            decode(&buf, reported_size - 1, &mut FieldList::default()),
            Err(super::super::QpackError::TooLarge),
            "reported_size must match RFC 9114 section 4.2.2 accounting to the byte"
        );
        let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(pairs.len(), 6);
        assert_eq!(
            pairs[..5],
            [
                (&b":status"[..], &b"200"[..]),
                (b"content-type", b"application/json"),
                (b"content-length", b"128"),
                (b"cache-control", b"public, max-age=60"),
                (b"x-mod", b"json"),
            ]
        );
        assert_eq!(pairs[5].0, b"date");
        assert_eq!(pairs[5].1.len(), 29);

        // 204 skips content-length per RFC 9110 section 8.6.
        buf.clear();
        let size_204 =
            encode_stateless_response_section(204, None, Some(0), std::iter::empty(), &mut buf);
        decode(&buf, size_204, &mut list).expect("204 section size exact");
        assert_eq!(
            decode(&buf, size_204 - 1, &mut FieldList::default()),
            Err(super::super::QpackError::TooLarge)
        );
        let pairs204: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(pairs204.len(), 2);
        assert_eq!(pairs204[0], (&b":status"[..], &b"204"[..]));
        assert_eq!(pairs204[1].0, b"date");
    }
}
