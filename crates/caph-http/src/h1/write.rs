//! Serializing HTTP/1.1 heads and chunk framing into a reusable buffer.
//!
//! These helpers write exactly what they are given; the caller decides which
//! fields to forward. Values come from our own parser (already free of CR, LF
//! and NUL) or from compiled config, so no escaping happens here. Debug builds
//! assert that invariant.

use std::io::Write as _;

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
    let reason = if reason.is_empty() {
        crate::status::reason(status).as_bytes()
    } else {
        reason
    };
    let _ = write!(out, "HTTP/1.1 {status} ");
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

pub fn content_length(out: &mut Vec<u8>, length: u64) {
    let _ = write!(out, "Content-Length: {length}\r\n");
}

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
}
