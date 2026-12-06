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

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UriError(pub &'static str);

impl std::fmt::Display for UriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid request target: {}", self.0)
    }
}

impl std::error::Error for UriError {}

#[derive(Clone, Debug, PartialEq, Eq)]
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

pub fn parse_target(raw: &[u8]) -> Result<Target, UriError> {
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
    let route_path = without_parameters(&normalized.bytes);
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

/// The path with each segment's parameters (from its first `;`) removed.
fn without_parameters(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    let mut in_parameters = false;
    for &b in path {
        match b {
            b'/' => {
                in_parameters = false;
                out.push(b);
            }
            b';' => in_parameters = true,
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
}
