//! Zero-allocation RFC 9114 sections 4.2 and 4.3 inline request fast path
//! validator for HTTP/3 server connections.
//!
//! Right after QPACK-decoding a new request stream's `HEADERS` block with
//! `FIN` at a frame boundary, [`validate_fast_h3_request`] performs a single
//! zero-allocation pass enforcing every RFC 9114 sections 4.2/4.3 and
//! `RequestHead` validity rule (pseudo-header order/uniqueness, lowercase
//! token names, valid field values, no connection-specific fields, `te` only
//! `trailers`, valid and matching `host`/`:authority`, `content-length` absent
//! or `0`, no conditional/range/expectation headers, and at most one
//! `accept-encoding`).
//!
//! Any ineligible or malformed request returns `None` and falls seamlessly
//! through to `fields::to_http1`, which emits the exact RFC stream error
//! (`H3_MESSAGE_ERROR`) or normal [`Event::Request`](super::Event::Request).

use crate::hpack::FieldList;

/// Request methods eligible for the inline HTTP/3 static fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastH3Method {
    Get,
    Head,
}

impl FastH3Method {
    /// Wire bytes of the method (`b"GET"` or `b"HEAD"`).
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            FastH3Method::Get => b"GET",
            FastH3Method::Head => b"HEAD",
        }
    }

    /// True when the method is `HEAD` (responses carry no body).
    #[inline]
    pub const fn is_head(self) -> bool {
        matches!(self, FastH3Method::Head)
    }
}

/// Borrowed view of a validated RFC 9114 `GET`/`HEAD` request with no body,
/// sliced directly from a decoded QPACK [`FieldList`] with zero allocation.
///
/// `:path` is validated and split via [`crate::uri::split_canonical_origin`]
/// into canonical origin-form [`Self::path`] and RFC 3986 [`Self::query`]
/// slices without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastH3Request<'a> {
    pub method: FastH3Method,
    /// Full raw `:path` target (`path` or `path?query`), guaranteed canonical
    /// ASCII origin-form via [`crate::uri::split_canonical_origin`].
    pub raw_target: &'a [u8],
    /// Canonical origin-form path component (without `?query`, starts with `/`).
    pub path: &'a [u8],
    /// Canonical RFC 3986 query component after `?` (empty when absent or
    /// trailing `?`).
    pub query: &'a [u8],
    pub authority: &'a [u8],
    pub scheme: &'a [u8],
    pub accept_encoding: Option<&'a [u8]>,
    /// Borrowed decoded QPACK field list for zero-copy inline header access.
    pub fields: &'a FieldList,
    /// True when the request carried more than one `cookie` field (which
    /// RFC 9114 section 4.2 joins with `"; "` on the HTTP/1.1 slow path).
    pub has_multi_cookie: bool,
}

impl<'a> FastH3Request<'a> {
    /// True when the request method is `HEAD` (responses carry no body).
    #[inline]
    pub const fn is_head(&self) -> bool {
        self.method.is_head()
    }

    /// Wire bytes of the request method (`b"GET"` or `b"HEAD"`).
    #[inline]
    pub const fn method_bytes(&self) -> &'static [u8] {
        self.method.as_bytes()
    }

    /// True when the raw `:path` target contained a `?` query delimiter
    /// (including an empty trailing `?`).
    #[inline]
    pub const fn has_query(&self) -> bool {
        self.path.len() < self.raw_target.len()
    }
}

pub(super) trait FastHook {
    const ENABLED: bool;
    fn call(&mut self, stream: u64, req: &FastH3Request<'_>) -> bool;
}

pub(super) struct NoFastPath;

impl FastHook for NoFastPath {
    const ENABLED: bool = false;

    #[inline]
    fn call(&mut self, _stream: u64, _req: &FastH3Request<'_>) -> bool {
        false
    }
}

pub(super) struct WithFastPath<F>(pub(super) F);

impl<F> FastHook for WithFastPath<F>
where
    F: FnMut(u64, &FastH3Request<'_>) -> bool,
{
    const ENABLED: bool = true;

    #[inline]
    fn call(&mut self, stream: u64, req: &FastH3Request<'_>) -> bool {
        (self.0)(stream, req)
    }
}

/// Mirror of `crate::h1::Limits::default()` so requests that `RequestHead::parse`
/// would reject (414 / 431 -> `H3_MESSAGE_ERROR`) always bail to the slow path.
const MAX_FAST_TARGET_BYTES: usize = 8 * 1024;
const MAX_FAST_HEADERS: usize = 128;
const MAX_FAST_HEAD_BYTES: usize = 64 * 1024;

/// Lookup table equal to `crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase()`.
const LOWER_TCHAR: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        i += 1;
    }
    table
};

#[inline]
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| LOWER_TCHAR[usize::from(b)])
}

#[inline]
fn valid_value(value: &[u8]) -> bool {
    // RFC 9110 section 5.5 + RFC 9114 section 4.2: VCHAR, obs-text, SP and
    // HTAB (no NUL/CR/LF/controls), and never beginning or ending with SP/HTAB.
    value
        .iter()
        .all(|&b| (b >= 0x20 && b != 0x7f) || b == b'\t')
        && !value.first().is_some_and(|&b| b == b' ' || b == b'\t')
        && !value.last().is_some_and(|&b| b == b' ' || b == b'\t')
}

/// Validates a decoded QPACK request [`FieldList`] (with `end_stream == true`)
/// in one zero-allocation pass under RFC 9114 sections 4.2 and 4.3 and
/// `h1::Limits::default()`.
///
/// Returns `None` on any invalid header or any feature that must go through
/// the normal slow path (non-`GET`/`HEAD`, non-`http`/`https`, `:protocol`,
/// non-zero `content-length`, conditional/range/expectation headers, repeated
/// `accept-encoding`, or HTTP/1.1 head limits).
pub fn validate_fast_h3_request<'a>(fields: &'a FieldList) -> Option<FastH3Request<'a>> {
    let mut method: Option<FastH3Method> = None;
    let mut scheme: Option<&'a [u8]> = None;
    let mut authority: Option<&'a [u8]> = None;
    let mut target: Option<(&'a [u8], &'a [u8], &'a [u8])> = None;
    let mut host: Option<&'a [u8]> = None;
    let mut accept_encoding: Option<&'a [u8]> = None;
    let mut regular = false;
    let mut saw_cookie = false;
    let mut has_multi_cookie = false;
    let mut saw_cl = false;
    let mut h1_headers = 1usize; // synthesized `host` header line
    let mut regular_bytes = 0usize;

    for (name, value) in fields.iter() {
        if let Some(pseudo) = name.strip_prefix(b":") {
            // RFC 9114 section 4.3: pseudo-headers must precede regular fields.
            if regular || !valid_value(value) {
                return None;
            }
            match pseudo {
                b"method" => {
                    let parsed = match value {
                        b"GET" => FastH3Method::Get,
                        b"HEAD" => FastH3Method::Head,
                        _ => return None,
                    };
                    if method.replace(parsed).is_some() {
                        return None;
                    }
                }
                b"scheme" => {
                    if !matches!(value, b"http" | b"https") {
                        return None;
                    }
                    if scheme.replace(value).is_some() {
                        return None;
                    }
                }
                b"authority" => {
                    if !crate::h1::head::valid_host(value) {
                        return None;
                    }
                    if authority.replace(value).is_some() {
                        return None;
                    }
                }
                b"path" => {
                    // RFC 9114 section 4.3.1: non-empty canonical origin-form `:path`.
                    if value.len() > MAX_FAST_TARGET_BYTES {
                        return None;
                    }
                    let (split_path, split_query) = crate::uri::split_canonical_origin(value)?;
                    if target.replace((value, split_path, split_query)).is_some() {
                        return None;
                    }
                }
                // `:protocol` and unknown pseudo-headers bail to `to_http1`.
                _ => return None,
            }
            continue;
        }

        regular = true;
        if !valid_name(name) || !valid_value(value) {
            return None;
        }

        match name.len() {
            2 if name == b"te" => {
                // RFC 9114 section 4.2: `te` is only legal with `trailers`.
                if !value.eq_ignore_ascii_case(b"trailers") {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(2 + 4 + value.len());
            }
            4 if name == b"host" => {
                if !crate::h1::head::valid_host(value) || host.replace(value).is_some() {
                    return None;
                }
            }
            5 if name == b"range" => return None,
            6 if name == b"expect" => return None,
            6 if name == b"cookie" => {
                if !saw_cookie {
                    saw_cookie = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(6 + 4 + value.len());
                } else {
                    has_multi_cookie = true;
                    regular_bytes = regular_bytes.saturating_add(2 + value.len());
                }
            }
            7 if name == b"upgrade" => return None,
            8 if name == b"if-match" || name == b"if-range" => return None,
            10 if name == b"connection" || name == b"keep-alive" => return None,
            13 if name == b"if-none-match" => return None,
            14 if name == b"content-length" => {
                // `end_stream` is true: bail on invalid or non-zero length so
                // `to_http1` sends the exact RFC `H3_MESSAGE_ERROR` stream error.
                let n = crate::h1::head::parse_decimal(value)?;
                if n != 0 {
                    return None;
                }
                if !saw_cl {
                    saw_cl = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(14 + 4 + value.len());
                }
            }
            15 if name == b"accept-encoding" => {
                // Repeated list-valued `accept-encoding` falls back cleanly.
                if accept_encoding.replace(value).is_some() {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(15 + 4 + value.len());
            }
            16 if name == b"proxy-connection" => return None,
            17 if name == b"transfer-encoding" || name == b"if-modified-since" => return None,
            19 if name == b"if-unmodified-since" => return None,
            _ => {
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(name.len() + 4 + value.len());
            }
        }
    }

    let method = method?;
    let scheme = scheme?;
    let (raw_target, path, query) = target?;
    let authority = match (authority, host) {
        (Some(auth), Some(h)) => {
            if !crate::h1::head::same_authority(h, auth, Some(scheme)) {
                return None;
            }
            auth
        }
        (Some(auth), None) => auth,
        (None, Some(h)) => h,
        (None, None) => return None,
    };

    if h1_headers > MAX_FAST_HEADERS {
        return None;
    }
    let head_bytes = method
        .as_bytes()
        .len()
        .saturating_add(1)
        .saturating_add(raw_target.len())
        .saturating_add(11)
        .saturating_add(8)
        .saturating_add(authority.len())
        .saturating_add(regular_bytes)
        .saturating_add(2);
    if head_bytes >= MAX_FAST_HEAD_BYTES {
        return None;
    }

    Some(FastH3Request {
        method,
        raw_target,
        path,
        query,
        authority,
        scheme,
        accept_encoding,
        fields,
        has_multi_cookie,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::{
        fields::to_http1,
        h1::Framing,
        h3::{Action, Config, Connection, Event, code, frame, setting, stream_type},
        qpack,
    };

    #[test]
    fn char_class_helpers_match_h1_head_for_every_byte() {
        for b in 0..=255u8 {
            assert_eq!(
                LOWER_TCHAR[usize::from(b)],
                crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase(),
                "LOWER_TCHAR mismatch at byte 0x{b:02x}"
            );
            let single = [b];
            let expected_vchar = crate::h1::head::is_field_vchar(b) && b != b' ' && b != b'\t';
            assert_eq!(
                valid_value(&single),
                expected_vchar,
                "valid_value single-byte mismatch at 0x{b:02x}"
            );
            let interior = [b'a', b, b'z'];
            assert_eq!(
                valid_value(&interior),
                crate::h1::head::is_field_vchar(b),
                "valid_value interior mismatch at 0x{b:02x}"
            );
        }
    }

    fn make_list(pairs: &[(&[u8], &[u8])]) -> FieldList {
        let mut list = FieldList::default();
        for &(n, v) in pairs {
            list.push(n, v);
        }
        list
    }

    #[test]
    fn validate_fast_h3_request_strictly_implies_to_http1_with_identical_routing_fields() {
        let long_path_ok = format!("/{}", "a".repeat(MAX_FAST_TARGET_BYTES - 1));
        let long_path_over = format!("/{}", "a".repeat(MAX_FAST_TARGET_BYTES));

        type FieldPair<'a> = (&'a [u8], &'a [u8]);
        type ParityCase<'a> = (&'a str, &'a [FieldPair<'a>], bool);

        let cases: &[ParityCase<'_>] = &[
            (
                "minimal GET with authority",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", b"/index.html"),
                ],
                true,
            ),
            (
                "minimal HEAD with host only",
                &[
                    (b":method", b"HEAD"),
                    (b":scheme", b"http"),
                    (b":path", b"/app.js"),
                    (b"host", b"app.test:8080"),
                ],
                true,
            ),
            (
                "matching authority and host with default https port + case diff",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"App.Test:443"),
                    (b":path", b"/a/b?k=v"),
                    (b"host", b"app.test"),
                    (b"te", b"Trailers"),
                    (b"content-length", b"0"),
                    (b"content-length", b"00"),
                    (b"cookie", b"a=1"),
                    (b"cookie", b"b=2"),
                    (b"accept-encoding", b"br, gzip"),
                    (b"x-trace", b"ok\t1"),
                ],
                true,
            ),
            (
                "matching authority and host with default http port 80",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"http"),
                    (b":authority", b"app.test:80"),
                    (b":path", b"/"),
                    (b"host", b"APP.TEST"),
                ],
                true,
            ),
            (
                "matching IPv6 authority and host",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"[::1]:8443"),
                    (b":path", b"/v6"),
                    (b"host", b"[::1]:8443"),
                ],
                true,
            ),
            (
                "max allowed target length",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", long_path_ok.as_bytes()),
                ],
                true,
            ),
            (
                "overlong target bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.test"),
                    (b":path", long_path_over.as_bytes()),
                ],
                false,
            ),
            (
                "missing authority and host bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "missing method bails",
                &[
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "missing scheme bails",
                &[
                    (b":method", b"GET"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "missing path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                ],
                false,
            ),
            (
                "duplicate method bails",
                &[
                    (b":method", b"GET"),
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "duplicate host bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"host", b"a.test"),
                    (b"host", b"a.test"),
                ],
                false,
            ),
            (
                "POST method bails",
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "OPTIONS method bails",
                &[
                    (b":method", b"OPTIONS"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"*"),
                ],
                false,
            ),
            (
                "CONNECT method bails",
                &[(b":method", b"CONNECT"), (b":authority", b"a.test:443")],
                false,
            ),
            (
                "mismatched host and authority bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"host", b"b.test"),
                ],
                false,
            ),
            (
                "wrong default port for scheme bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test:80"),
                    (b":path", b"/"),
                    (b"host", b"a.test"),
                ],
                false,
            ),
            (
                "invalid host port leading zero bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test:0443"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "invalid host userinfo bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"u@a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "pseudo after regular bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b"x-a", b"1"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "unknown pseudo bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b":status", b"200"),
                ],
                false,
            ),
            (
                "protocol pseudo bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b":protocol", b"websocket"),
                ],
                false,
            ),
            (
                "ftp scheme bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"ftp"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "uppercase scheme bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"HTTPS"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                ],
                false,
            ),
            (
                "empty path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b""),
                ],
                false,
            ),
            (
                "asterisk path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"*"),
                ],
                false,
            ),
            (
                "absolute-form path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"https://b.test/"),
                ],
                false,
            ),
            (
                "space in path bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/a b"),
                ],
                false,
            ),
            (
                "uppercase header name bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"X-Upper", b"1"),
                ],
                false,
            ),
            (
                "leading space in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b" lead"),
                ],
                false,
            ),
            (
                "trailing tab in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b"trail\t"),
                ],
                false,
            ),
            (
                "CR/LF control in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b"a\r\nb"),
                ],
                false,
            ),
            (
                "NUL byte in value bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"x-a", b"a\0b"),
                ],
                false,
            ),
            (
                "non-zero content-length bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"content-length", b"1"),
                ],
                false,
            ),
            (
                "malformed content-length bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"content-length", b"+0"),
                ],
                false,
            ),
            (
                "te non-trailers bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"te", b"gzip"),
                ],
                false,
            ),
            (
                "connection header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"connection", b"keep-alive"),
                ],
                false,
            ),
            (
                "keep-alive header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"keep-alive", b"timeout=5"),
                ],
                false,
            ),
            (
                "proxy-connection header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"proxy-connection", b"keep-alive"),
                ],
                false,
            ),
            (
                "transfer-encoding header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"transfer-encoding", b"chunked"),
                ],
                false,
            ),
            (
                "upgrade header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"upgrade", b"websocket"),
                ],
                false,
            ),
            (
                "expect header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"expect", b"100-continue"),
                ],
                false,
            ),
            (
                "conditional if-match bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"if-match", b"\"abc\""),
                ],
                false,
            ),
            (
                "conditional if-none-match bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"if-none-match", b"\"abc\""),
                ],
                false,
            ),
            (
                "conditional if-modified-since bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"if-modified-since", b"Mon, 21 Oct 2013 20:13:21 GMT"),
                ],
                false,
            ),
            (
                "conditional if-unmodified-since bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"if-unmodified-since", b"Mon, 21 Oct 2013 20:13:21 GMT"),
                ],
                false,
            ),
            (
                "range header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"range", b"bytes=0-10"),
                ],
                false,
            ),
            (
                "if-range header bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"if-range", b"\"abc\""),
                ],
                false,
            ),
            (
                "duplicate accept-encoding bails",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/"),
                    (b"accept-encoding", b"br"),
                    (b"accept-encoding", b"gzip"),
                ],
                false,
            ),
            (
                "canonical query string accepted and split",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/add?a=13&b=42"),
                ],
                true,
            ),
            (
                "empty trailing query accepted",
                &[
                    (b":method", b"HEAD"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/json?"),
                ],
                true,
            ),
            (
                "dot segment traversal path bails to slow path",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/a/../b?x=1"),
                ],
                false,
            ),
            (
                "percent encoded path bails to slow path",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/a%20b"),
                ],
                false,
            ),
            (
                "percent encoded query bails to slow path",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/add?a=%31"),
                ],
                false,
            ),
            (
                "fragment in query bails to slow path",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/add?a=1#frag"),
                ],
                false,
            ),
            (
                "double slash path bails to slow path",
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.test"),
                    (b":path", b"/a//b"),
                ],
                false,
            ),
        ];

        let mut scratch = Vec::new();
        for &(label, pairs, expect_some) in cases {
            let list = make_list(pairs);
            let fast = validate_fast_h3_request(&list);
            assert_eq!(fast.is_some(), expect_some, "case mismatch: {label}");
            if let Some(req) = fast {
                let slow = to_http1(&list, true, true, &mut scratch).unwrap_or_else(|e| {
                    panic!("to_http1 rejected fast-accepted case {label}: {e:?}")
                });
                assert_eq!(slow.head.method(), req.method_bytes(), "{label}");
                assert_eq!(slow.head.target(), req.raw_target, "{label}");
                assert_eq!(slow.head.host(), Some(req.authority), "{label}");
                let parsed = crate::uri::parse_target_ref(slow.head.target()).expect("canonical");
                assert!(parsed.is_canonical(), "{label}");
                assert_eq!(parsed.path(), req.path, "{label}");
                assert_eq!(
                    parsed.query().unwrap_or("").as_bytes(),
                    req.query,
                    "{label}"
                );
                assert_eq!(parsed.query().is_some(), req.has_query(), "{label}");
                assert!(
                    matches!(slow.head.framing(), Framing::None | Framing::Length(0)),
                    "{label}"
                );
            }
        }

        // Exact header-count boundary: 127 regular + 1 synthesized host = 128 (ok);
        // 128 regular + 1 synthesized host = 129 (must bail to slow path).
        let mut at_limit = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a.test"),
            (b":path", b"/"),
        ]);
        for i in 0..127 {
            let name = format!("x-h{i}");
            at_limit.push(name.as_bytes(), b"1");
        }
        let fast_ok = validate_fast_h3_request(&at_limit).expect("128 headers allowed");
        let slow_ok = to_http1(&at_limit, true, true, &mut scratch).expect("to_http1 agrees");
        assert_eq!(slow_ok.head.host(), Some(fast_ok.authority));

        at_limit.push(b"x-overflow", b"1");
        assert!(
            validate_fast_h3_request(&at_limit).is_none(),
            "129 headers must bail"
        );

        // Multiple cookies collapse into one HTTP/1.1 `cookie` header line:
        // 126 regular + 1 synthesized host + 5 cookies = 128 lines (ok).
        let mut cookie_limit = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a.test"),
            (b":path", b"/"),
        ]);
        for i in 0..126 {
            let name = format!("x-c{i}");
            cookie_limit.push(name.as_bytes(), b"1");
        }
        for i in 0..5 {
            let val = format!("k{i}=v{i}");
            cookie_limit.push(b"cookie", val.as_bytes());
        }
        let fast_cookie = validate_fast_h3_request(&cookie_limit).expect("collapsed cookies ok");
        let slow_cookie = to_http1(&cookie_limit, true, true, &mut scratch).expect("to_http1 ok");
        assert_eq!(slow_cookie.head.host(), Some(fast_cookie.authority));
        cookie_limit.push(b"x-one-too-many", b"1");
        assert!(validate_fast_h3_request(&cookie_limit).is_none());

        // Head-bytes boundary: >= 64 KiB must bail to slow path.
        let mut big = make_list(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a.test"),
            (b":path", b"/"),
        ]);
        let val = vec![b'x'; 8000];
        for i in 0..9 {
            let name = format!("x-big-{i}");
            big.push(name.as_bytes(), &val);
        }
        assert!(
            validate_fast_h3_request(&big).is_none(),
            ">= 64 KiB head must bail"
        );
    }

    #[test]
    fn qpack_round_trip_into_validate_fast_h3_request() {
        let mut encoded = Vec::new();
        qpack::encode(
            [
                (&b":method"[..], &b"HEAD"[..]),
                (b":scheme", b"https"),
                (b":authority", b"static.example.test"),
                (b":path", b"/assets/app.js"),
                (b"accept-encoding", b"gzip, deflate, br"),
            ],
            &mut encoded,
        );
        let mut list = FieldList::default();
        qpack::decode_into(&encoded, 64 * 1024, &mut list).unwrap();
        let req = validate_fast_h3_request(&list).expect("valid HEAD");
        assert_eq!(req.method, FastH3Method::Head);
        assert!(req.is_head());
        assert!(req.method.is_head());
        assert_eq!(req.method_bytes(), b"HEAD");
        assert_eq!(req.scheme, b"https");
        assert_eq!(req.authority, b"static.example.test");
        assert_eq!(req.raw_target, b"/assets/app.js");
        assert_eq!(req.path, b"/assets/app.js");
        assert_eq!(req.query, b"");
        assert!(!req.has_query());
        assert_eq!(req.accept_encoding, Some(&b"gzip, deflate, br"[..]));

        // Query-carrying request splits zero-copy through QPACK decode.
        let mut q_encoded = Vec::new();
        qpack::encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"api.example.test"),
                (b":path", b"/add?a=13&b=42"),
            ],
            &mut q_encoded,
        );
        qpack::decode_into(&q_encoded, 64 * 1024, &mut list).unwrap();
        let q_req = validate_fast_h3_request(&list).expect("valid query GET");
        assert_eq!(q_req.method, FastH3Method::Get);
        assert!(!q_req.is_head());
        assert_eq!(q_req.raw_target, b"/add?a=13&b=42");
        assert_eq!(q_req.path, b"/add");
        assert_eq!(q_req.query, b"a=13&b=42");
        assert!(q_req.has_query());
    }

    fn h3_headers_frame(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut section = Vec::new();
        qpack::encode(fields.iter().copied(), &mut section);
        let (prefix, plen) = frame::encode_headers_frame_prefix(section.len());
        let mut out = Vec::with_capacity(plen + section.len());
        out.extend_from_slice(&prefix[..plen]);
        out.extend_from_slice(&section);
        out
    }

    fn live_h3_connection() -> Connection {
        let mut conn = Connection::new(Config::default());
        let mut control = vec![stream_type::CONTROL as u8];
        frame::write_settings(&mut control, &[(setting::MAX_FIELD_SECTION_SIZE, 1 << 16)]);
        conn.recv(2, &control, false).unwrap();
        conn
    }

    #[test]
    fn h3_connection_recv_at_with_fast_path_handles_accept_decline_and_fallbacks() {
        let now = Instant::now();
        let mut conn = live_h3_connection();

        let get_frame = h3_headers_frame(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"cdn.test"),
            (b":path", b"/bundle.js"),
            (b"accept-encoding", b"br"),
        ]);

        // 1. Single-packet complete GET accepted inline -> zero Event::Request, active_requests == 0.
        let mut seen = Vec::new();
        conn.recv_at_with_fast_path(0, &get_frame, true, now, |sid, req| {
            seen.push((sid, req.method, req.path.to_vec(), req.authority.to_vec()));
            true
        })
        .unwrap();
        assert_eq!(
            seen,
            [(
                0,
                FastH3Method::Get,
                b"/bundle.js".to_vec(),
                b"cdn.test".to_vec()
            )]
        );
        assert!(conn.poll_event().is_none());
        assert_eq!(conn.active_requests(), 0);
        // Late RESET_STREAM after FIN is ignored cleanly.
        conn.on_reset(0, code::REQUEST_CANCELLED, now).unwrap();
        assert!(conn.poll_action().is_none());

        // 2. Chunked byte-by-byte GET with FIN on last byte also fires fast path.
        let mut chunked_hits = 0usize;
        for (i, &b) in get_frame.iter().enumerate() {
            let fin = i + 1 == get_frame.len();
            conn.recv_at_with_fast_path(4, &[b], fin, now, |sid, req| {
                assert_eq!(sid, 4);
                assert_eq!(req.path, b"/bundle.js");
                chunked_hits += 1;
                true
            })
            .unwrap();
        }
        assert_eq!(chunked_hits, 1);
        assert!(conn.poll_event().is_none());
        assert_eq!(conn.active_requests(), 0);

        // 3. Callback declining (returning false) falls through seamlessly to Event::Request.
        conn.recv_at_with_fast_path(8, &get_frame, true, now, |_, _| false)
            .unwrap();
        assert!(matches!(
            conn.poll_event(),
            Some(Event::Request {
                stream: 8,
                end_stream: true,
                ..
            })
        ));
        assert_eq!(conn.active_requests(), 1);
        conn.request_done(8);
        assert_eq!(conn.active_requests(), 0);

        // 4. Conditional header or non-FIN request bypasses fast callback and emits Event::Request.
        let cond_frame = h3_headers_frame(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"cdn.test"),
            (b":path", b"/bundle.js"),
            (b"if-none-match", b"\"etag\""),
        ]);
        let mut called = false;
        conn.recv_at_with_fast_path(12, &cond_frame, true, now, |_, _| {
            called = true;
            true
        })
        .unwrap();
        assert!(!called, "conditional request must not enter fast hook");
        assert!(matches!(
            conn.poll_event(),
            Some(Event::Request {
                stream: 12,
                end_stream: true,
                ..
            })
        ));

        // 5. Malformed request bypasses fast hook and aborts with H3_MESSAGE_ERROR.
        let bad_frame = h3_headers_frame(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"cdn.test"),
            (b":path", b"/bundle.js"),
            (b"connection", b"keep-alive"),
        ]);
        conn.recv_at_with_fast_path(16, &bad_frame, true, now, |_, _| {
            called = true;
            true
        })
        .unwrap();
        assert!(!called, "malformed request must not enter fast hook");
        assert_eq!(
            conn.poll_action(),
            Some(Action::Abort {
                stream: 16,
                code: code::MESSAGE_ERROR,
            })
        );

        // 6. GET without FIN bypasses fast hook and emits Event::Request(end_stream: false).
        conn.recv_at_with_fast_path(20, &get_frame, false, now, |_, _| {
            called = true;
            true
        })
        .unwrap();
        assert!(!called, "non-FIN request must not enter fast hook");
        assert!(matches!(
            conn.poll_event(),
            Some(Event::Request {
                stream: 20,
                end_stream: false,
                ..
            })
        ));

        // 7. STOP_SENDING on fast-handled streams still drains the rapid-reset budget.
        let mut burst_conn = live_h3_connection();
        let mut exceeded = false;
        for i in 0..250u64 {
            let sid = i * 4;
            burst_conn
                .recv_at_with_fast_path(sid, &get_frame, true, now, |_, _| true)
                .unwrap();
            if let Err(err) = burst_conn.on_stop_sending(sid, code::REQUEST_CANCELLED, now) {
                assert_eq!(err.code, code::EXCESSIVE_LOAD);
                exceeded = true;
                break;
            }
        }
        assert!(
            exceeded,
            "rapid STOP_SENDING on fast-handled streams must trip H3_EXCESSIVE_LOAD"
        );

        // 8. Oversized QPACK section still answers 431 + StopReading and never enters fast hook.
        let mut small_conn = Connection::new(Config {
            max_field_section_size: 160,
        });
        // Decoded field size (> 200 B with 32 B/field overhead) exceeds 160 B,
        // while compressed QPACK payload stays well below 2 * 160 = 320 B.
        let big_val = vec![b'a'; 120];
        let huge_frame = h3_headers_frame(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"cdn.test"),
            (b":path", b"/"),
            (b"x-big", &big_val),
        ]);
        small_conn
            .recv_at_with_fast_path(0, &huge_frame, true, now, |_, _| {
                called = true;
                true
            })
            .unwrap();
        assert!(!called, "oversized field section must not enter fast hook");
        assert!(matches!(
            small_conn.poll_action(),
            Some(Action::Write {
                stream: 0,
                fin: true,
                ..
            })
        ));
        assert_eq!(
            small_conn.poll_action(),
            Some(Action::StopReading {
                stream: 0,
                code: code::NO_ERROR,
            })
        );

        // 9. Query-string GET enters fast path with split path + query;
        // non-canonical query (`%20`) bypasses cleanly to Event::Request.
        let query_frame = h3_headers_frame(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"cdn.test"),
            (b":path", b"/add?a=13&b=42"),
        ]);
        let mut saw_query = None;
        conn.recv_at_with_fast_path(24, &query_frame, true, now, |sid, req| {
            saw_query = Some((
                sid,
                req.raw_target.to_vec(),
                req.path.to_vec(),
                req.query.to_vec(),
                req.has_query(),
            ));
            true
        })
        .unwrap();
        assert_eq!(
            saw_query,
            Some((
                24,
                b"/add?a=13&b=42".to_vec(),
                b"/add".to_vec(),
                b"a=13&b=42".to_vec(),
                true,
            ))
        );
        assert!(conn.poll_event().is_none());

        let pct_query_frame = h3_headers_frame(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"cdn.test"),
            (b":path", b"/add?a=%20"),
        ]);
        let mut pct_called = false;
        conn.recv_at_with_fast_path(28, &pct_query_frame, true, now, |_, _| {
            pct_called = true;
            true
        })
        .unwrap();
        assert!(
            !pct_called,
            "percent-encoded query must fall back to slow path"
        );
        assert!(matches!(
            conn.poll_event(),
            Some(Event::Request {
                stream: 28,
                end_stream: true,
                ..
            })
        ));
    }
}
