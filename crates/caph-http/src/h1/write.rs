//! Serializing HTTP/1.1 heads and chunk framing into a reusable buffer.
//!
//! These helpers write exactly what they are given; the caller decides which
//! fields to forward. Values come from our own parser (already free of CR, LF
//! and NUL) or from compiled config, so no escaping happens here. Debug builds
//! assert that invariant.

use super::head::Version;

pub const CRLF: &[u8] = b"\r\n";
/// The last chunk of a chunked body; trailers and a final CRLF follow it.
pub const LAST_CHUNK: &[u8] = b"0\r\n";

pub fn request_line(out: &mut Vec<u8>, method: &[u8], target: &[u8]) {
    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(target);
    // We always speak HTTP/1.1 to upstreams (RFC 9110 section 2.5).
    out.extend_from_slice(b" HTTP/1.1\r\n");
}

/// `version` is what the client spoke: an HTTP/1.0 client gets an HTTP/1.1
/// status line too (RFC 9110 section 2.5), but the caller must then avoid
/// chunked framing and 1xx responses.
pub fn status_line(out: &mut Vec<u8>, status: u16, reason: &[u8]) {
    if status == 200 && reason.is_empty() {
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        return;
    }
    let reason = if reason.is_empty() {
        crate::status::reason(status).as_bytes()
    } else {
        reason
    };
    if (100..=999).contains(&status) {
        let prefix = [
            b'H',
            b'T',
            b'T',
            b'P',
            b'/',
            b'1',
            b'.',
            b'1',
            b' ',
            b'0' + (status / 100) as u8,
            b'0' + ((status / 10) % 10) as u8,
            b'0' + (status % 10) as u8,
            b' ',
        ];
        out.extend_from_slice(&prefix);
    } else {
        // "HTTP/1.1 " (9) + up to 5 u16 decimal digits + " " (1) = 15 bytes.
        let mut buf = [0u8; 15];
        let mut i = 14;
        buf[14] = b' ';
        let mut n = status;
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let start = i - 9;
        buf[start..i].copy_from_slice(b"HTTP/1.1 ");
        out.extend_from_slice(&buf[start..]);
    }
    out.extend_from_slice(reason);
    out.extend_from_slice(CRLF);
}

pub fn header(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    debug_assert!(
        !name.is_empty() && name.iter().all(|&b| super::head::is_tchar(b)),
        "invalid field name"
    );
    debug_assert!(
        value.iter().all(|&b| super::head::is_field_vchar(b)),
        "invalid field value"
    );
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(CRLF);
}

#[inline]
pub fn content_length(out: &mut Vec<u8>, length: u64) {
    if length < 10 {
        let line = [
            b'C',
            b'o',
            b'n',
            b't',
            b'e',
            b'n',
            b't',
            b'-',
            b'L',
            b'e',
            b'n',
            b'g',
            b't',
            b'h',
            b':',
            b' ',
            b'0' + length as u8,
            b'\r',
            b'\n',
        ];
        out.extend_from_slice(&line);
        return;
    }
    if length < 100 {
        let n = length as u8;
        let line = [
            b'C',
            b'o',
            b'n',
            b't',
            b'e',
            b'n',
            b't',
            b'-',
            b'L',
            b'e',
            b'n',
            b'g',
            b't',
            b'h',
            b':',
            b' ',
            b'0' + (n / 10),
            b'0' + (n % 10),
            b'\r',
            b'\n',
        ];
        out.extend_from_slice(&line);
        return;
    }
    content_length_multi(out, length);
}

fn content_length_multi(out: &mut Vec<u8>, mut n: u64) {
    // "Content-Length: " (16) + up to 20 u64 decimal digits + "\r\n" (2) = 38 bytes.
    let mut buf = [0u8; 38];
    let mut i = 36;
    buf[36] = b'\r';
    buf[37] = b'\n';
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let start = i - 16;
    buf[start..i].copy_from_slice(b"Content-Length: ");
    out.extend_from_slice(&buf[start..]);
}

/// Appends `Content-Length: <length>\r\n\r\n` in a single slice copy, fusing
/// [`content_length`] and [`end_head`] on the response hot path.
#[inline]
pub fn content_length_end_head(out: &mut Vec<u8>, length: u64) {
    if length < 10 {
        let line = [
            b'C',
            b'o',
            b'n',
            b't',
            b'e',
            b'n',
            b't',
            b'-',
            b'L',
            b'e',
            b'n',
            b'g',
            b't',
            b'h',
            b':',
            b' ',
            b'0' + length as u8,
            b'\r',
            b'\n',
            b'\r',
            b'\n',
        ];
        out.extend_from_slice(&line);
        return;
    }
    if length < 100 {
        let n = length as u8;
        let line = [
            b'C',
            b'o',
            b'n',
            b't',
            b'e',
            b'n',
            b't',
            b'-',
            b'L',
            b'e',
            b'n',
            b'g',
            b't',
            b'h',
            b':',
            b' ',
            b'0' + (n / 10),
            b'0' + (n % 10),
            b'\r',
            b'\n',
            b'\r',
            b'\n',
        ];
        out.extend_from_slice(&line);
        return;
    }
    content_length_multi_end_head(out, length);
}

fn content_length_multi_end_head(out: &mut Vec<u8>, mut n: u64) {
    // "Content-Length: " (16) + up to 20 u64 decimal digits + "\r\n\r\n" (4) = 40 bytes.
    let mut buf = [0u8; 40];
    let mut i = 36;
    buf[36] = b'\r';
    buf[37] = b'\n';
    buf[38] = b'\r';
    buf[39] = b'\n';
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let start = i - 16;
    buf[start..i].copy_from_slice(b"Content-Length: ");
    out.extend_from_slice(&buf[start..]);
}

#[inline]
pub fn end_head(out: &mut Vec<u8>) {
    out.extend_from_slice(CRLF);
}

/// `{size in hex}\r\n` for one chunk, written into a stack buffer so the body
/// slice itself can be sent with a vectored write, without copying.
pub fn chunk_size_line(len: usize, buf: &mut [u8; 18]) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0u8; 16];
    let mut n = len;
    let mut count = 0;
    loop {
        digits[15 - count] = HEX[n & 0xf];
        count += 1;
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    buf[..count].copy_from_slice(&digits[16 - count..]);
    buf[count..count + 2].copy_from_slice(CRLF);
    &buf[..count + 2]
}

/// The version a client should see in feature decisions: chunked encoding and
/// 1xx responses are HTTP/1.1-only (RFC 9112 section 7, RFC 9110 section 15.2).
pub fn supports_chunked(version: Version) -> bool {
    version == Version::Http11
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_heads() {
        let mut out = Vec::new();
        request_line(&mut out, b"GET", b"/x?y");
        header(&mut out, b"Host", b"example.com");
        content_length(&mut out, 0);
        end_head(&mut out);
        assert_eq!(
            out,
            b"GET /x?y HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
        );

        out.clear();
        status_line(&mut out, 502, b"");
        assert_eq!(out, b"HTTP/1.1 502 Bad Gateway\r\n");
    }

    #[test]
    fn chunk_size_lines_are_lowercase_hex() {
        let mut buf = [0; 18];
        assert_eq!(chunk_size_line(0, &mut buf), b"0\r\n");
        assert_eq!(chunk_size_line(255, &mut buf), b"ff\r\n");
        assert_eq!(chunk_size_line(0x1_0000, &mut buf), b"10000\r\n");
        assert_eq!(chunk_size_line(usize::MAX, &mut buf).len(), 18);
    }

    #[test]
    fn direct_decimal_content_length_matches_fmt_across_edge_values() {
        let mut values: Vec<u64> = (0..=105).collect();
        let mut pow = 10u64;
        for _ in 0..19 {
            values.push(pow - 1);
            values.push(pow);
            values.push(pow + 1);
            pow = pow.saturating_mul(10);
        }
        values.extend_from_slice(&[
            u32::MAX as u64 - 1,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            u64::MAX - 1,
            u64::MAX,
        ]);

        let mut out = Vec::with_capacity(64);
        let cap = out.capacity();
        let ptr = out.as_ptr();
        for n in values {
            out.clear();
            out.extend_from_slice(b"PRE:");
            content_length(&mut out, n);
            let expected = format!("PRE:Content-Length: {n}\r\n");
            assert_eq!(out, expected.as_bytes(), "content_length mismatch for {n}");
            assert_eq!(out.capacity(), cap);
            assert_eq!(out.as_ptr(), ptr);

            out.clear();
            out.extend_from_slice(b"PRE:");
            content_length_end_head(&mut out, n);
            let expected_end = format!("PRE:Content-Length: {n}\r\n\r\n");
            assert_eq!(
                out,
                expected_end.as_bytes(),
                "content_length_end_head mismatch for {n}"
            );
            assert_eq!(out.capacity(), cap);
            assert_eq!(out.as_ptr(), ptr);
        }
    }

    #[test]
    fn direct_decimal_status_line_matches_fmt_across_all_http_and_u16_edges() {
        let mut out = Vec::with_capacity(128);
        for status in 100u16..=599 {
            out.clear();
            status_line(&mut out, status, b"");
            let expected = format!("HTTP/1.1 {status} {}\r\n", crate::status::reason(status));
            assert_eq!(out, expected.as_bytes(), "default reason status={status}");

            out.clear();
            status_line(&mut out, status, b"Custom");
            let expected_custom = format!("HTTP/1.1 {status} Custom\r\n");
            assert_eq!(
                out,
                expected_custom.as_bytes(),
                "custom reason status={status}"
            );
        }
        for edge in [0u16, 1, 9, 10, 99, 600, 999, 1000, 9999, 10000, u16::MAX] {
            out.clear();
            status_line(&mut out, edge, b"Edge");
            let expected = format!("HTTP/1.1 {edge} Edge\r\n");
            assert_eq!(out, expected.as_bytes(), "edge status={edge}");
        }
    }
}
