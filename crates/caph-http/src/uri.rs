//! Request-target parsing and fail-closed path canonicalization
//! (RFC 9112 section 3.2, RFC 3986 sections 2 and 5.2.4).
//!
//! The path is percent-decoded exactly once, dot segments are resolved, empty
//! segments collapse, and the result is re-encoded. File lookup uses the
//! decoded form ([`Target::path`]), routing the same without path parameters
//! ([`Target::route_path`]), and upstreams receive the re-encoded form
//! ([`Target::encoded_path`]). Re-encoding keeps every octet that arrived
//! percent-encoded encoded, except unreserved ones (RFC 3986 sections 2.2 and
//! 6.2.2.2): `%3B` stays `%3B`, because to an upstream `a;b` and `a%3Bb` are
//! different paths. Because all three come from the same normalized value,
//! the proxy and the upstream can never disagree about which path was
//! requested.
//!
//! Path parameters (`;x` in a segment) are ignored for routing because Java
//! servers (Tomcat, Jetty) drop them before routing too: `/admin;x/secret`
//! must meet the guards of `/admin/*`.
//!
//! Fail closed: an encoded `/`, `\` or control byte, a raw backslash, any
//! `..` that would climb above `/`, and a dot segment with parameters (`..;`,
//! which climbs on a Java server while looking like a name here) are rejected
//! with 400, never repaired.

use std::{borrow::Cow, fmt::Write as _};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UriError(pub &'static str);

impl std::fmt::Display for UriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid request target: {}", self.0)
    }
}

impl std::error::Error for UriError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetForm {
    /// `/path?query`, the normal case.
    Origin,
    /// `http://host/path`: the authority replaces the Host header (RFC 9112 section 3.2.2).
    Absolute,
    /// `*`, only meaningful for `OPTIONS *`.
    Asterisk,
    /// `host:port`, only valid for CONNECT, which we refuse.
    Authority,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub form: TargetForm,
    /// Decoded, normalized path; starts with `/` in origin and absolute form
    /// (empty for `host:port`, `*` for `*`). May hold non-UTF-8 bytes that
    /// were percent-encoded in the request.
    pub path: Vec<u8>,
    /// `path` without path parameters (`;x` in each segment), for routing.
    pub route_path: Vec<u8>,
    /// The normalized path re-encoded for the upstream request line.
    pub encoded_path: String,
    /// Query string without the `?`, validated but otherwise untouched.
    pub query: Option<String>,
    /// Lowercased authority from an absolute-form target.
    pub authority: Option<String>,
}

impl Target {
    /// Path plus query, as sent to the upstream.
    pub fn forward_target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{}", self.encoded_path, query),
            None => self.encoded_path.clone(),
        }
    }
}

/// A parsed request target that borrows directly from the input slice when the
/// input is already canonical ASCII origin-form (zero heap allocations), and
/// falls back to the full normalized [`Target`] otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedTarget<'a> {
    Canonical {
        /// The entire raw target (`path` or `path?query`), already validated
        /// canonical ASCII origin-form.
        raw: &'a str,
        /// Byte length of the path prefix in `raw`. When `path_len < raw.len()`,
        /// `raw.as_bytes()[path_len] == b'?'` and the query starts at `path_len + 1`.
        path_len: usize,
    },
    Owned(Target),
}

impl ParsedTarget<'_> {
    pub fn form(&self) -> TargetForm {
        match self {
            ParsedTarget::Canonical { .. } => TargetForm::Origin,
            ParsedTarget::Owned(target) => target.form,
        }
    }

    pub fn path(&self) -> &[u8] {
        match self {
            ParsedTarget::Canonical { raw, path_len } => &raw.as_bytes()[..*path_len],
            ParsedTarget::Owned(target) => &target.path,
        }
    }

    pub fn route_path(&self) -> &[u8] {
        match self {
            ParsedTarget::Canonical { raw, path_len } => &raw.as_bytes()[..*path_len],
            ParsedTarget::Owned(target) => &target.route_path,
        }
    }

    pub fn encoded_path(&self) -> &str {
        match self {
            ParsedTarget::Canonical { raw, path_len } => &raw[..*path_len],
            ParsedTarget::Owned(target) => &target.encoded_path,
        }
    }

    pub fn query(&self) -> Option<&str> {
        match self {
            ParsedTarget::Canonical { raw, path_len } => {
                (*path_len < raw.len()).then(|| &raw[*path_len + 1..])
            }
            ParsedTarget::Owned(target) => target.query.as_deref(),
        }
    }

    pub fn authority(&self) -> Option<&str> {
        match self {
            ParsedTarget::Canonical { .. } => None,
            ParsedTarget::Owned(target) => target.authority.as_deref(),
        }
    }

    /// Path plus query, as sent to the upstream. Borrows with zero allocation
    /// for canonical origin-form targets and query-less owned targets.
    pub fn forward_target(&self) -> Cow<'_, str> {
        match self {
            ParsedTarget::Canonical { raw, .. } => Cow::Borrowed(raw),
            ParsedTarget::Owned(target) => match &target.query {
                Some(_) => Cow::Owned(target.forward_target()),
                None => Cow::Borrowed(&target.encoded_path),
            },
        }
    }

    pub fn is_canonical(&self) -> bool {
        matches!(self, ParsedTarget::Canonical { .. })
    }

    pub fn into_owned(self) -> Target {
        match self {
            ParsedTarget::Canonical { raw, path_len } => {
                let path = &raw[..path_len];
                let query = (path_len < raw.len()).then(|| raw[path_len + 1..].to_owned());
                Target {
                    form: TargetForm::Origin,
                    path: path.as_bytes().to_vec(),
                    route_path: path.as_bytes().to_vec(),
                    encoded_path: path.to_owned(),
                    query,
                    authority: None,
                }
            }
            ParsedTarget::Owned(target) => target,
        }
    }
}

/// Lookup table for RFC 3986 section 3.3 `pchar` bytes excluding `%` and `;`
/// (and `/`, which is handled separately). Every `true` entry is 7-bit ASCII
/// that passes decode, dot-segment removal (when not `.` immediately after `/`),
/// re-encoding, and parameter stripping unchanged.
pub(crate) const CANONICAL_PCHAR: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        table[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'='
                    | b':'
                    | b'@'
            );
        b += 1;
    }
    table
};

/// Returns `true` when `b` is an RFC 3986 section 3.3 `pchar` byte excluding
/// `%` and `;` (matching [`CANONICAL_PCHAR`]).
#[inline]
pub const fn is_canonical_pchar(b: u8) -> bool {
    CANONICAL_PCHAR[b as usize]
}

const CLS_SAFE_PCHAR: u8 = 1 << 0;
const CLS_QUERY: u8 = 1 << 1;
const CLS_RAW_QUERY: u8 = 1 << 2;

/// Unified 256-byte classifier derived directly from [`CANONICAL_PCHAR`] and
/// [`CANONICAL_QUERY_BYTE`] for single-table canonical origin scanning.
const ORIGIN_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        let mut bits = 0u8;
        if CANONICAL_PCHAR[b] && c != b'.' {
            bits |= CLS_SAFE_PCHAR;
        }
        if CANONICAL_QUERY_BYTE[b] {
            bits |= CLS_QUERY;
        }
        if matches!(c, 0x21..=0x7e) && c != b'#' {
            bits |= CLS_RAW_QUERY;
        }
        table[b] = bits;
        b += 1;
    }
    table
};

#[inline]
fn all_origin_class(bytes: &[u8], mask: u8) -> bool {
    let (chunks, tail) = bytes.as_chunks::<4>();
    for &[a, b, c, d] in chunks {
        if (ORIGIN_CLASS[usize::from(a)]
            & ORIGIN_CLASS[usize::from(b)]
            & ORIGIN_CLASS[usize::from(c)]
            & ORIGIN_CLASS[usize::from(d)]
            & mask)
            == 0
        {
            return false;
        }
    }
    let mut acc = mask;
    for &b in tail {
        acc &= ORIGIN_CLASS[usize::from(b)];
    }
    acc != 0
}

/// Scans the leading canonical ASCII origin-form path prefix of `raw` up to
/// the first `?` or end of input, returning the path byte length (`>= 1`).
///
/// Rejects any target not starting with `/`, or containing `//`, `/.`, `%`,
/// `;`, `\`, `#`, controls, whitespace, or non-ASCII bytes in the path.
#[inline]
fn scan_canonical_origin_path(raw: &[u8]) -> Option<usize> {
    if raw.first() != Some(&b'/') {
        return None;
    }
    let mut prev_slash = true;
    let mut i = 1usize;
    while i < raw.len() {
        while let Some(&[a, b, c, d]) = raw[i..].first_chunk::<4>() {
            if (ORIGIN_CLASS[usize::from(a)]
                & ORIGIN_CLASS[usize::from(b)]
                & ORIGIN_CLASS[usize::from(c)]
                & ORIGIN_CLASS[usize::from(d)]
                & CLS_SAFE_PCHAR)
                == 0
            {
                break;
            }
            prev_slash = false;
            i += 4;
        }
        while let Some(&b) = raw.get(i) {
            if ORIGIN_CLASS[usize::from(b)] & CLS_SAFE_PCHAR == 0 {
                break;
            }
            prev_slash = false;
            i += 1;
        }
        let Some(&b) = raw.get(i) else {
            break;
        };
        if b == b'?' {
            return Some(i);
        }
        if b == b'/' {
            if prev_slash {
                return None;
            }
            prev_slash = true;
            i += 1;
        } else if b == b'.' {
            if prev_slash {
                return None;
            }
            prev_slash = false;
            i += 1;
        } else {
            return None;
        }
    }
    Some(raw.len())
}

/// Fast-path scan for an already-canonical ASCII origin-form target.
///
/// Returns `Some((raw_str, path_len))` only when `raw` starts with `/`,
/// contains no `//`, `/.`, `%`, `;`, `\`, control bytes, or disallowed RFC 3986
/// bytes in the path, and any query after `?` contains only visible non-`#`
/// ASCII (`0x21..=0x7e`). Any other input returns `None` and falls back to the
/// full fail-closed RFC 3986 decoder and normalizer.
fn canonical_origin(raw: &[u8]) -> Option<(&str, usize)> {
    let path_len = scan_canonical_origin_path(raw)?;
    if path_len < raw.len() {
        let query = &raw[path_len + 1..];
        // RFC 3986 section 3.4 / RFC 9112 section 3.2: queries pass through
        // as-is, but never with fragments or control bytes.
        if !all_origin_class(query, CLS_RAW_QUERY) {
            return None;
        }
    }
    // Every byte in `raw` was verified above to be 7-bit ASCII.
    let text = std::str::from_utf8(raw).ok()?;
    Some((text, path_len))
}

/// Lookup table for RFC 3986 section 3.4 `query` bytes excluding
/// percent-encoding (`%`). Every `true` entry is 7-bit visible ASCII (`unreserved
/// / sub-delims / ":" / "@" / "/" / "?"`) that passes through `parse_target_ref`
/// unchanged as part of a canonical origin-form query.
pub(crate) const CANONICAL_QUERY_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        table[b] = CANONICAL_PCHAR[b] || matches!(c, b';' | b'/' | b'?');
        b += 1;
    }
    table
};

/// Returns `true` when `raw` is already a canonical queryless ASCII
/// origin-form path (starts with `/`, no `?`, `#`, `%`, `;`, `\`, `//`, `/.`,
/// spaces, controls, or non-ASCII bytes) without ever allocating or falling
/// back to [`parse_target_slow`].
#[inline]
pub fn is_canonical_origin_no_query(raw: &[u8]) -> bool {
    scan_canonical_origin_path(raw) == Some(raw.len())
}

/// Splits an already-canonical ASCII origin-form request target (`path` or
/// `path?query`) into `(path, query)` with zero heap allocation.
///
/// - If `raw` contains `?`, `path = &raw[..q]` and `query = &raw[q + 1..]`;
///   otherwise `path = raw` and `query = b""`.
/// - `path` must satisfy [`is_canonical_origin_no_query`] (starts with `/`, no
///   `//`, `/.`, `%`, `;`, `\`, `#`, spaces, controls, or non-ASCII bytes).
/// - `query` must consist solely of RFC 3986 section 3.4 query characters
///   without percent-encoding (`A-Za-z0-9-._~!$&'()*+,;=:@/?`), so any
///   percent-encoded or non-standard query falls safely back to
///   [`parse_target_ref`].
///
/// Every target accepted here is a strict subset of what [`parse_target_ref`]
/// accepts unchanged as [`ParsedTarget::Canonical`].
#[inline]
pub fn split_canonical_origin(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let path_len = scan_canonical_origin_path(raw)?;
    let path = &raw[..path_len];
    let query = if path_len < raw.len() {
        let q = &raw[path_len + 1..];
        if !all_origin_class(q, CLS_QUERY) {
            return None;
        }
        q
    } else {
        b""
    };
    Some((path, query))
}

/// Parses a request target, borrowing directly from `raw` with zero heap
/// allocations when `raw` is already canonical origin-form.
pub fn parse_target_ref(raw: &[u8]) -> Result<ParsedTarget<'_>, UriError> {
    if let Some((text, path_len)) = canonical_origin(raw) {
        return Ok(ParsedTarget::Canonical {
            raw: text,
            path_len,
        });
    }
    parse_target_slow(raw).map(ParsedTarget::Owned)
}

pub fn parse_target(raw: &[u8]) -> Result<Target, UriError> {
    parse_target_ref(raw).map(ParsedTarget::into_owned)
}

fn parse_target_slow(raw: &[u8]) -> Result<Target, UriError> {
    if raw == b"*" {
        return Ok(Target {
            form: TargetForm::Asterisk,
            path: b"*".to_vec(),
            route_path: b"*".to_vec(),
            encoded_path: "*".into(),
            query: None,
            authority: None,
        });
    }
    let (form, authority, rest) = if raw.first() == Some(&b'/') {
        (TargetForm::Origin, None, raw)
    } else if let Some(after) = strip_scheme(raw) {
        let end = after
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after.len());
        let authority = &after[..end];
        // RFC 9112 section 3.2.2 / RFC 3986 section 3.2: authority must match
        // the same host[:port] rules as Host (rejects userinfo, fragments,
        // non-numeric ports, backslashes and trailing junk after `]`).
        if !crate::h1::head::valid_host(authority) {
            return Err(UriError("invalid authority"));
        }
        (
            TargetForm::Absolute,
            Some(String::from_utf8_lossy(authority).to_ascii_lowercase()),
            &after[end..],
        )
    } else if raw.contains(&b':') && !raw.contains(&b'/') {
        if !crate::h1::head::valid_host(raw) {
            return Err(UriError("invalid authority"));
        }
        return Ok(Target {
            form: TargetForm::Authority,
            path: Vec::new(),
            route_path: Vec::new(),
            encoded_path: String::new(),
            query: None,
            authority: Some(String::from_utf8_lossy(raw).to_ascii_lowercase()),
        });
    } else {
        return Err(UriError("unsupported request target form"));
    };

    let (raw_path, raw_query) = match rest.iter().position(|&b| b == b'?') {
        Some(q) => (&rest[..q], Some(&rest[q + 1..])),
        None => (rest, None),
    };
    // An absolute-form target may have an empty path; it means `/`.
    let raw_path: &[u8] = if raw_path.is_empty() { b"/" } else { raw_path };

    let query = match raw_query {
        Some(q) => {
            // Queries pass through as-is, but never with a fragment or controls.
            if !q.iter().all(|&b| (0x21..=0x7e).contains(&b) && b != b'#') {
                return Err(UriError("invalid byte in query"));
            }
            Some(String::from_utf8_lossy(q).into_owned())
        }
        None => None,
    };

    let decoded = decode_path(raw_path)?;
    let normalized = remove_dot_segments(&decoded)?;
    let encoded_path = encode_path(&normalized);
    let route_path = without_parameters(&normalized);
    Ok(Target {
        form,
        path: normalized.bytes,
        route_path,
        encoded_path,
        query,
        authority,
    })
}

fn strip_scheme(raw: &[u8]) -> Option<&[u8]> {
    for scheme in [&b"http://"[..], b"https://"] {
        if raw.len() >= scheme.len() && raw[..scheme.len()].eq_ignore_ascii_case(scheme) {
            return Some(&raw[scheme.len()..]);
        }
    }
    None
}

/// unreserved / sub-delims / ":" / "@" (RFC 3986 section 3.3 `pchar` without pct-encoded).
fn is_pchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b)
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// A decoded path and, per byte, whether it arrived percent-encoded.
struct Decoded {
    bytes: Vec<u8>,
    encoded: Vec<bool>,
}

fn decode_path(raw: &[u8]) -> Result<Decoded, UriError> {
    let mut out = Decoded {
        bytes: Vec::with_capacity(raw.len()),
        encoded: Vec::with_capacity(raw.len()),
    };
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b == b'%' {
            let (Some(hi), Some(lo)) = (
                raw.get(i + 1).and_then(|&h| hex(h)),
                raw.get(i + 2).and_then(|&l| hex(l)),
            ) else {
                return Err(UriError("invalid percent-encoding"));
            };
            let decoded = hi << 4 | lo;
            match decoded {
                b'/' => return Err(UriError("encoded slash in path")),
                b'\\' => return Err(UriError("encoded backslash in path")),
                // RFC 3986 section 2.2: `%3F` (`?`) and `%23` (`#`) are
                // gen-delims whose decode-vs-forward ambiguity causes Web Cache
                // Deception and suffix route bypasses (`/account%3F.css`).
                b'?' => return Err(UriError("encoded question mark in path")),
                b'#' => return Err(UriError("encoded fragment delimiter in path")),
                0x00..=0x1f | 0x7f => return Err(UriError("encoded control byte in path")),
                _ => {
                    out.bytes.push(decoded);
                    out.encoded.push(true);
                }
            }
            i += 3;
        } else if b == b'/' || is_pchar(b) {
            out.bytes.push(b);
            out.encoded.push(false);
            i += 1;
        } else {
            // Raw backslashes, quotes, braces and the like are not valid in a path.
            return Err(UriError("invalid byte in path"));
        }
    }
    Ok(out)
}

/// RFC 3986 section 5.2.4 on an already decoded path, except that climbing
/// above the root is an error instead of being clamped, empty segments
/// collapse, and a dot segment carrying parameters is an error.
fn remove_dot_segments(decoded: &Decoded) -> Result<Decoded, UriError> {
    // Segments as index ranges into `decoded` (every `/` is a raw one:
    // encoded slashes were rejected).
    let mut segments: Vec<std::ops::Range<usize>> = Vec::new();
    let mut trailing_slash = false;
    let mut start = 1;
    for end in
        (1..=decoded.bytes.len()).filter(|&i| i == decoded.bytes.len() || decoded.bytes[i] == b'/')
    {
        let range = start..end;
        start = end + 1;
        let segment = &decoded.bytes[range.clone()];
        trailing_slash = false;
        match segment {
            b"" | b"." => trailing_slash = true,
            b".." => {
                if segments.pop().is_none() {
                    return Err(UriError("path climbs above the root"));
                }
                trailing_slash = true;
            }
            _ => {
                let name = segment.split(|&b| b == b';').next().unwrap_or_default();
                if matches!(name, b"." | b"..") {
                    return Err(UriError("dot segment with parameters"));
                }
                if name.is_empty() {
                    // `/admin/;x/secret` is `/admin//secret` to a Java
                    // server; nothing legitimate looks like this.
                    return Err(UriError("empty segment with parameters"));
                }
                segments.push(range);
            }
        }
    }
    let mut out = Decoded {
        bytes: Vec::with_capacity(decoded.bytes.len()),
        encoded: Vec::with_capacity(decoded.bytes.len()),
    };
    for range in segments {
        out.bytes.push(b'/');
        out.encoded.push(false);
        out.bytes.extend_from_slice(&decoded.bytes[range.clone()]);
        out.encoded.extend_from_slice(&decoded.encoded[range]);
    }
    if out.bytes.is_empty() || trailing_slash {
        out.bytes.push(b'/');
        out.encoded.push(false);
    }
    Ok(out)
}

/// unreserved (RFC 3986 section 2.3).
fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~".contains(&b)
}

/// Raw bytes stay raw; percent-encoded bytes stay encoded unless unreserved.
fn encode_path(path: &Decoded) -> String {
    let mut out = String::with_capacity(path.bytes.len());
    for (&b, &was_encoded) in path.bytes.iter().zip(&path.encoded) {
        let raw = if was_encoded {
            is_unreserved(b)
        } else {
            b == b'/' || is_pchar(b)
        };
        if raw {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The path with each segment's parameters (from its first raw `;`) removed.
///
/// RFC 3986 section 2.2: percent-encoded `%3B` is data rather than a parameter
/// delimiter, so only an unencoded `;` strips trailing segment parameters,
/// keeping `route_path` consistent with `encoded_path` (which keeps `%3B`
/// encoded) and upstream servers such as Tomcat/Jetty.
fn without_parameters(path: &Decoded) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.bytes.len());
    let mut in_parameters = false;
    for (&b, &was_encoded) in path.bytes.iter().zip(&path.encoded) {
        match b {
            b'/' => {
                in_parameters = false;
                out.push(b);
            }
            b';' if !was_encoded => in_parameters = true,
            _ if !in_parameters => out.push(b),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized(raw: &str) -> (String, String) {
        let target = parse_target(raw.as_bytes()).unwrap();
        (String::from_utf8(target.path).unwrap(), target.encoded_path)
    }

    fn rejected(raw: &str) {
        assert!(parse_target(raw.as_bytes()).is_err(), "accepted {raw:?}");
    }

    #[test]
    fn resolves_dot_segments_and_collapses_slashes() {
        assert_eq!(normalized("/a/b/../c/./d").0, "/a/c/d");
        assert_eq!(normalized("/a//b///c").0, "/a/b/c");
        assert_eq!(normalized("/a/b/..").0, "/a/");
        assert_eq!(normalized("/a/.").0, "/a/");
        assert_eq!(normalized("/").0, "/");
        assert_eq!(normalized("/a/").0, "/a/");
    }

    #[test]
    fn decodes_once_and_re_encodes() {
        let (path, encoded) = normalized("/caf%C3%A9/%41%20b");
        assert_eq!(path, "/café/A b");
        assert_eq!(encoded, "/caf%C3%A9/A%20b");
        // A literal percent sign stays literal: decoded once, encoded again.
        assert_eq!(
            normalized("/100%2525"),
            ("/100%25".into(), "/100%2525".into())
        );
    }

    #[test]
    fn reserved_octets_stay_encoded_for_the_upstream() {
        // RFC 3986 section 2.2: `a%3Bb` and `a;b` are different paths (a Java
        // server treats a raw `;` as the start of path parameters). Only
        // unreserved octets may be decoded (section 6.2.2.2).
        assert_eq!(
            normalized("/a%3Bb%3Dc%2Bd%40e"),
            ("/a;b=c+d@e".into(), "/a%3Bb%3Dc%2Bd%40e".into())
        );
        assert_eq!(normalized("/a;b=c").1, "/a;b=c", "raw stays raw");
        assert_eq!(
            normalized("/%7Euser/%2D%5F").1,
            "/~user/-_",
            "unreserved decoded"
        );
    }

    #[test]
    fn dot_segments_with_parameters_are_rejected() {
        // Tomcat and Jetty drop `;params` from each segment, so `..;` climbs
        // there while it looks like a name here: a path-guard bypass.
        rejected("/public/..;/admin");
        rejected("/public/..;x=1/admin");
        rejected("/a/.;x/b");
        rejected("/public/%2e%2e;/admin");
        rejected("/public/..%3B/admin");
        rejected("/admin/;x/secret");
    }

    #[test]
    fn routing_ignores_path_parameters() {
        let target = parse_target(b"/admin;jsessionid=1/secret;v=2").unwrap();
        assert_eq!(target.route_path, b"/admin/secret");
        assert_eq!(
            target.path, b"/admin;jsessionid=1/secret;v=2",
            "files and the upstream keep them"
        );
        assert_eq!(parse_target(b"/a/b/").unwrap().route_path, b"/a/b/");
        // RFC 3986 section 2.2: percent-encoded `%3B` stays encoded upstream
        // and is NOT a parameter delimiter, so `route_path` must not collapse
        // `/public%3Bfoo` into `/public` or `/public%3B/secret` into `/public/secret`.
        let encoded_semi = parse_target(b"/public%3Bfoo").unwrap();
        assert_eq!(encoded_semi.encoded_path, "/public%3Bfoo");
        assert_eq!(encoded_semi.route_path, b"/public;foo");
        let encoded_dir = parse_target(b"/public%3B/secret").unwrap();
        assert_eq!(encoded_dir.encoded_path, "/public%3B/secret");
        assert_eq!(encoded_dir.route_path, b"/public;/secret");
        // Mixed: raw `;` after encoded `%3B` still strips the raw parameter.
        let mixed = parse_target(b"/a%3Bb;p=1").unwrap();
        assert_eq!(mixed.route_path, b"/a;b");
        assert_eq!(mixed.encoded_path, "/a%3Bb;p=1");
    }

    #[test]
    fn encoded_query_and_fragment_delimiters_in_path_are_rejected() {
        // Prevents Web Cache Deception via `/account%3F.css` or `/account%23.css`.
        rejected("/account%3F.css");
        rejected("/account%3f.css");
        rejected("/account%23.css");
        rejected("/%3F");
        rejected("/%23");
        // Encoded `%3F` and `%23` remain valid inside the query string.
        let target = parse_target(b"/search?next=a%3Fb%23c").unwrap();
        assert_eq!(target.query.as_deref(), Some("next=a%3Fb%23c"));
    }

    #[test]
    fn encoded_dot_segments_are_dot_segments() {
        assert_eq!(normalized("/api/%2e%2e/admin").0, "/admin");
        assert_eq!(normalized("/api/.%2E/x").0, "/x");
    }

    #[test]
    fn fails_closed_on_traversal_and_hidden_separators() {
        rejected("/..");
        rejected("/a/../../etc/passwd");
        rejected("/%2e%2e/%2e%2e/etc/passwd");
        rejected("/a%2Fb");
        rejected("/a%5Cb");
        rejected("/a%00b");
        rejected("/a%0Ab");
        rejected("/a\\b");
        rejected("/a\"b");
        rejected("/a%zzb");
        rejected("/a%4");
    }

    #[test]
    fn queries_pass_through_but_never_fragments() {
        let target = parse_target(b"/search?q=a+b&x=%2F&y=[1]").unwrap();
        assert_eq!(target.query.as_deref(), Some("q=a+b&x=%2F&y=[1]"));
        assert_eq!(target.forward_target(), "/search?q=a+b&x=%2F&y=[1]");
        rejected("/a?b#frag");
    }

    #[test]
    fn absolute_form_carries_the_authority() {
        let target = parse_target(b"http://Example.COM:8080/x/../y?z").unwrap();
        assert_eq!(target.form, TargetForm::Absolute);
        assert_eq!(target.authority.as_deref(), Some("example.com:8080"));
        assert_eq!(target.forward_target(), "/y?z");
        assert_eq!(
            parse_target(b"https://example.com").unwrap().encoded_path,
            "/"
        );
        rejected("http://user@example.com/");
        rejected("http:///path");
        rejected("http://example.com:80.evil.com/");
        rejected("http://[example.com].evil.com/");
        rejected("http://example.com#frag");
        rejected("http://example.com:99999/");
        rejected("http://[]/");
    }

    #[test]
    fn other_forms() {
        assert_eq!(parse_target(b"*").unwrap().form, TargetForm::Asterisk);
        assert_eq!(
            parse_target(b"example.com:443").unwrap().form,
            TargetForm::Authority
        );
        rejected("example.com:evil");
        rejected("relative/path");
    }

    #[test]
    fn canonical_pchar_table_matches_pchar_without_semicolon() {
        for b in 0u8..=255 {
            assert_eq!(
                CANONICAL_PCHAR[b as usize],
                is_pchar(b) && b != b';',
                "mismatch for byte 0x{b:02x}"
            );
            if CANONICAL_PCHAR[b as usize] {
                assert!(b.is_ascii());
                assert!(!b.is_ascii_control());
                assert!(!matches!(b, b'/' | b'%' | b';' | b'\\' | b'?' | b'#'));
            }
        }
    }

    #[test]
    fn fast_path_matches_slow_path_on_edge_cases() {
        let cases: &[(&[u8], bool)] = &[
            // Canonical origin-form targets that hit the fast path.
            (b"/", true),
            (b"/?", true),
            (b"/a/b", true),
            (b"/a/b/", true),
            (b"/a/b?k=v", true),
            (b"/a/b?", true),
            (b"/api/v1/items", true),
            (b"/api/v1/items?a=b&c=%2F&d=[1]?e", true),
            (b"/a/b.", true),
            (b"/a/b..", true),
            (b"/a/file.tar.gz", true),
            (b"/v1.2/users:list/@me~-_!$&'()*+,=", true),
            // Non-canonical or non-origin inputs that must defer to the slow path.
            (b"/.", false),
            (b"/..", false),
            (b"/a/.", false),
            (b"/a/..", false),
            (b"/a/.b", false),
            (b"/.well-known/acme-challenge/token", false),
            (b"/a//b", false),
            (b"//", false),
            (b"/a/b//", false),
            (b"/a;p=1", false),
            (b"/a;p=1/b;q=2?k=v", false),
            (b"/..;x/admin", false),
            (b"/admin/;x/secret", false),
            (b"/%2e", false),
            (b"/%2e%2e", false),
            (b"/%3b", false),
            (b"/%2f", false),
            (b"/%5c", false),
            (b"/caf%C3%A9/a%20b", false),
            (b"/a\\b", false),
            (b"/a\x00b", false),
            (b"/a\x7fb", false),
            (b"/a b", false),
            (b"/a?b#frag", false),
            (b"/a?b c", false),
            (b"/a?b\x00c", false),
            (b"/a?b\x7fc", false),
            (b"*", false),
            (b"example.com:443", false),
            (b"http://Example.COM:8080/x/y?z=1", false),
            (b"https://example.com", false),
            (b"", false),
            (b"relative/path", false),
        ];
        for &(raw, expect_canonical) in cases {
            let fast_ref = parse_target_ref(raw);
            let fast_owned = parse_target(raw);
            let slow = parse_target_slow(raw);
            assert_eq!(
                fast_owned,
                slow,
                "parse_target diverged from slow path for {:?}",
                String::from_utf8_lossy(raw)
            );
            match (fast_ref, slow) {
                (Ok(parsed), Ok(expected)) => {
                    assert_eq!(
                        parsed.is_canonical(),
                        expect_canonical,
                        "unexpected fast/slow classification for {:?}",
                        String::from_utf8_lossy(raw)
                    );
                    assert_eq!(parsed.form(), expected.form);
                    assert_eq!(parsed.path(), expected.path.as_slice());
                    assert_eq!(parsed.route_path(), expected.route_path.as_slice());
                    assert_eq!(parsed.encoded_path(), expected.encoded_path.as_str());
                    assert_eq!(parsed.query(), expected.query.as_deref());
                    assert_eq!(parsed.authority(), expected.authority.as_deref());
                    assert_eq!(parsed.forward_target().as_ref(), expected.forward_target());
                    assert_eq!(parsed.into_owned(), expected);
                }
                (Err(e1), Err(e2)) => {
                    assert!(!expect_canonical);
                    assert_eq!(e1, e2);
                }
                (a, b) => panic!(
                    "fast/slow ok/err mismatch for {:?}: {a:?} vs {b:?}",
                    String::from_utf8_lossy(raw)
                ),
            }
        }
    }

    #[test]
    fn exhaustive_short_targets_match_slow_path() {
        // Every combination of tricky path/query delimiter bytes up to length 4
        // after `/` must produce identical results on fast and slow paths.
        const ALPHABET: &[u8] = b"/.a;%?#\\2e ";
        let mut buf = Vec::with_capacity(5);
        buf.push(b'/');
        fn check(raw: &[u8]) {
            let fast = parse_target_ref(raw);
            let slow = parse_target_slow(raw);
            match (fast, slow) {
                (Ok(parsed), Ok(expected)) => {
                    assert_eq!(parsed.forward_target().as_ref(), expected.forward_target());
                    assert_eq!(parsed.into_owned(), expected);
                }
                (Err(e1), Err(e2)) => assert_eq!(e1, e2),
                (a, b) => panic!("mismatch for {raw:?}: {a:?} vs {b:?}"),
            }
        }
        check(&buf);
        for &b1 in ALPHABET {
            buf.truncate(1);
            buf.push(b1);
            check(&buf);
            for &b2 in ALPHABET {
                buf.truncate(2);
                buf.push(b2);
                check(&buf);
                for &b3 in ALPHABET {
                    buf.truncate(3);
                    buf.push(b3);
                    check(&buf);
                }
            }
        }
    }

    #[test]
    fn canonical_parse_target_ref_borrows_directly_from_input() {
        for raw in [&b"/"[..], b"/api/v1/items", b"/api/v1/items?a=b"] {
            let parsed = parse_target_ref(raw).unwrap();
            assert!(parsed.is_canonical());
            let range = raw.as_ptr() as usize..raw.as_ptr() as usize + raw.len();
            assert!(range.contains(&(parsed.path().as_ptr() as usize)));
            assert!(range.contains(&(parsed.route_path().as_ptr() as usize)));
            assert!(range.contains(&(parsed.encoded_path().as_ptr() as usize)));
            let fwd = parsed.forward_target();
            assert!(matches!(fwd, Cow::Borrowed(_)));
            assert_eq!(fwd.as_ptr(), raw.as_ptr());
            if let Some(q) = parsed.query() {
                assert!(range.contains(&(q.as_ptr() as usize)));
            }
        }
    }

    #[test]
    fn canonical_query_table_matches_rfc_3986_query_without_percent() {
        for b in 0u8..=255 {
            let expected = is_pchar(b) || matches!(b, b'/' | b'?');
            assert_eq!(
                CANONICAL_QUERY_BYTE[usize::from(b)],
                expected,
                "mismatch for byte 0x{b:02x}"
            );
            if expected {
                assert!((0x21..=0x7e).contains(&b));
                assert!(!matches!(b, b'%' | b'#' | b'\\' | b' '));
            }
        }
    }

    #[test]
    fn split_canonical_origin_valid_and_security_edge_cases() {
        let valid: &[(&[u8], &[u8], &[u8])] = &[
            (b"/", b"/", b""),
            (b"/?", b"/", b""),
            (b"/add?a=13&b=42", b"/add", b"a=13&b=42"),
            (b"/json?m=3", b"/json", b"m=3"),
            (b"/a/b?", b"/a/b", b""),
            (
                b"/a/b?k=v;x=1&y=a/b?c:@-._~!$'()*+,=",
                b"/a/b",
                b"k=v;x=1&y=a/b?c:@-._~!$'()*+,=",
            ),
            (b"/v1.2/file.tar.gz", b"/v1.2/file.tar.gz", b""),
            (b"/a/b..", b"/a/b..", b""),
        ];
        for &(raw, expect_path, expect_query) in valid {
            let (path, query) = split_canonical_origin(raw)
                .unwrap_or_else(|| panic!("expected Some for {:?}", String::from_utf8_lossy(raw)));
            assert_eq!(path, expect_path);
            assert_eq!(query, expect_query);
            assert!(is_canonical_origin_no_query(path));

            // Strict subset invariant: parse_target_ref accepts unchanged as Canonical.
            let parsed = parse_target_ref(raw).expect("parse_target_ref must accept");
            assert!(parsed.is_canonical());
            assert_eq!(parsed.form(), TargetForm::Origin);
            assert_eq!(parsed.path(), path);
            assert_eq!(parsed.route_path(), path);
            assert_eq!(parsed.encoded_path().as_bytes(), path);
            assert_eq!(parsed.query().unwrap_or("").as_bytes(), query);

            // Zero-copy pointer check: path (and non-empty query) borrow directly from `raw`.
            let start = raw.as_ptr() as usize;
            let end = start + raw.len();
            assert_eq!(path.as_ptr() as usize, start);
            if !query.is_empty() {
                assert!((start..end).contains(&(query.as_ptr() as usize)));
            }
        }

        let rejected: &[&[u8]] = &[
            b"",
            b"?",
            b"?a=1",
            b"*",
            b"relative/path",
            b"http://example.com/a",
            // Path traversal / dot segments / empty segments / params / pct-encoding
            b"/.",
            b"/..",
            b"/a/.",
            b"/a/..",
            b"/a/.hidden",
            b"/a/../b?x=1",
            b"/a//b",
            b"//",
            b"/a//b?x=1",
            b"/a;p=1",
            b"/a;p=1?x=1",
            b"/%2e",
            b"/%2f",
            b"/a%20b?x=1",
            b"/a\\b",
            b"/a#frag",
            b"/a b",
            b"/a\x00b",
            b"/a\r\nb",
            b"/a\x7fb",
            b"/caf\xc3\xa9",
            // Disallowed query bytes (percent-encoding, fragment, space, controls, backslash, brackets, non-ASCII)
            b"/a?x=%20",
            b"/a?x=%2F",
            b"/a?x=1#frag",
            b"/a?#",
            b"/a?x=1 2",
            b"/a?x=1\t2",
            b"/a?x=1\x002",
            b"/a?x=1\r\n2",
            b"/a?x=1\x7f2",
            b"/a?x=a\\b",
            b"/a?x=[1]",
            b"/a?x=\"q\"",
            b"/a?x={1}",
            b"/a?x=\xc3\xa9",
        ];
        for &raw in rejected {
            assert_eq!(
                split_canonical_origin(raw),
                None,
                "expected None for {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn split_canonical_origin_is_strict_subset_of_parse_target_ref_exhaustively() {
        const ALPHABET: &[u8] = b"/.a;%?#\\2e ";
        let mut buf = Vec::with_capacity(5);
        buf.push(b'/');
        fn check(raw: &[u8]) {
            if let Some((path, query)) = split_canonical_origin(raw) {
                assert!(is_canonical_origin_no_query(path));
                let parsed = parse_target_ref(raw).expect("canonical split must parse");
                assert!(
                    parsed.is_canonical(),
                    "must hit canonical fast path: {raw:?}"
                );
                assert_eq!(parsed.path(), path);
                assert_eq!(parsed.query().unwrap_or("").as_bytes(), query);
                let slow = parse_target_slow(raw).expect("slow path must agree");
                assert_eq!(slow.form, TargetForm::Origin);
                assert_eq!(slow.path, path);
                assert_eq!(slow.route_path, path);
                assert_eq!(slow.encoded_path.as_bytes(), path);
                assert_eq!(slow.query.as_deref().unwrap_or("").as_bytes(), query);
            }
        }
        check(&buf);
        for &b1 in ALPHABET {
            buf.truncate(1);
            buf.push(b1);
            check(&buf);
            for &b2 in ALPHABET {
                buf.truncate(2);
                buf.push(b2);
                check(&buf);
                for &b3 in ALPHABET {
                    buf.truncate(3);
                    buf.push(b3);
                    check(&buf);
                }
            }
        }
    }

    #[test]
    fn origin_class_and_chunked_boundaries_reject_every_invalid_offset() {
        for b in 0u8..=255 {
            let cls = ORIGIN_CLASS[usize::from(b)];
            assert_eq!(
                cls & CLS_SAFE_PCHAR != 0,
                CANONICAL_PCHAR[usize::from(b)] && b != b'.'
            );
            assert_eq!(cls & CLS_QUERY != 0, CANONICAL_QUERY_BYTE[usize::from(b)]);
            assert_eq!(
                cls & CLS_RAW_QUERY != 0,
                (0x21..=0x7e).contains(&b) && b != b'#'
            );
        }

        // Verify 4-byte skip boundaries across path lengths 1..=16 and query lengths 0..=12.
        for plen in 1..=16usize {
            let mut path = vec![b'a'; plen];
            path[0] = b'/';
            assert_eq!(
                split_canonical_origin(&path),
                Some((path.as_slice(), &b""[..]))
            );
            assert!(is_canonical_origin_no_query(&path));
            // Inject invalid byte at every offset 1..plen.
            for bad_pos in 1..plen {
                for &bad in &[b'%', b';', b'\\', b'#', b' ', 0x00, 0x7f, 0x80] {
                    let mut mutated = path.clone();
                    mutated[bad_pos] = bad;
                    assert_eq!(split_canonical_origin(&mutated), None);
                    assert!(!is_canonical_origin_no_query(&mutated));
                }
            }
            // Inject `//` and `/.` at every offset after a valid segment.
            for slash_pos in 1..plen {
                if slash_pos + 1 < plen {
                    let mut dbl = path.clone();
                    dbl[slash_pos] = b'/';
                    dbl[slash_pos + 1] = b'/';
                    assert_eq!(split_canonical_origin(&dbl), None);

                    let mut dot = path.clone();
                    dot[slash_pos] = b'/';
                    dot[slash_pos + 1] = b'.';
                    assert_eq!(split_canonical_origin(&dot), None);
                }
            }
        }

        for qlen in 0..=12usize {
            let mut full = b"/baseline2?".to_vec();
            full.extend(std::iter::repeat_n(b'1', qlen));
            assert_eq!(
                split_canonical_origin(&full),
                Some((&full[..10], &full[11..]))
            );
            for bad_pos in 0..qlen {
                for &bad in &[b'%', b'#', b' ', b'\\', b'[', 0x00, 0x7f, 0xc3] {
                    let mut mutated = full.clone();
                    mutated[11 + bad_pos] = bad;
                    assert_eq!(split_canonical_origin(&mutated), None);
                }
            }
        }
    }
}
