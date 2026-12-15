//! A request's field section from HTTP/2 or HTTP/3, validated (RFC 9113
//! sections 8.2 and 8.3; RFC 9114 sections 4.2 and 4.3 state the same
//! rules) and rebuilt as an HTTP/1.1 head, so routing and header handling
//! see one representation and the strict HTTP/1.1 parser checks it again.
//!
//! Section numbers below are RFC 9113's. What makes a request malformed
//! here (a stream error, section 8.1.1):
//! pseudo-header fields that are unknown, repeated, after a regular field,
//! or missing; an empty `:path`; field names with uppercase, controls,
//! space, colon or bytes above 0x7e; values with NUL, CR or LF or with
//! leading or trailing whitespace; connection-specific fields (section
//! 8.2.2); `te` other than `trailers`; a `host` naming another authority
//! than `:authority`; and `content-length` on a request that already ended.
//!
//! The rebuilt head carries `host` from `:authority`, joins split `cookie`
//! fields with "; " (section 8.2.3), and says how the body is framed: its
//! `content-length`, or `transfer-encoding: chunked` for "a body of unknown
//! length follows". The body itself never goes through HTTP/1.1 framing.
//!
//! Where the server advertised SETTINGS_ENABLE_CONNECT_PROTOCOL, an extended
//! CONNECT with `:protocol` `websocket` (RFC 8441 for HTTP/2, RFC 9220 for
//! HTTP/3) is the WebSocket opening handshake: it is rebuilt as the HTTP/1.1
//! upgrade request it replaces (`GET` with `upgrade: websocket`), so routing
//! and forwarding treat both alike, and the stream's DATA is the tunnel.

use crate::{
    h1::{Limits, RequestHead},
    hpack::FieldList,
};

/// A request head, and what the body that follows must add up to.
pub struct Request {
    pub head: RequestHead,
    pub content_length: Option<u64>,
    /// An extended CONNECT for WebSocket: the stream's DATA is the tunnel.
    pub websocket: bool,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &String::from_utf8_lossy(self.head.method()))
            .field("target", &String::from_utf8_lossy(self.head.target()))
            .field("content_length", &self.content_length)
            .finish()
    }
}

/// Why a field section is malformed, for logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

const CONNECTION_SPECIFIC: &[&[u8]] = &[
    b"connection",
    b"proxy-connection",
    b"keep-alive",
    b"transfer-encoding",
    b"upgrade",
];

/// Section 8.2.1's minimal checks, plus the token grammar of RFC 9110
/// section 5.1 that the HTTP/1.1 parser would apply anyway.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&b| crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase())
}

fn valid_value(value: &[u8]) -> bool {
    // RFC 9110 section 5.5 + RFC 9113 section 8.2.1: field values carry only
    // visible ASCII, obs-text, SP and HTAB (no controls/CR/LF/NUL), and never
    // begin or end with SP/HTAB.
    value.iter().all(|&b| crate::h1::head::is_field_vchar(b))
        && !value.first().is_some_and(|&b| b == b' ' || b == b'\t')
        && !value.last().is_some_and(|&b| b == b' ' || b == b'\t')
}

/// Validates `fields` and rebuilds them as an HTTP/1.1 head. `end_stream`
/// is set when the request ended with its header section (no body).
/// `extended_connect` says we advertised SETTINGS_ENABLE_CONNECT_PROTOCOL.
/// `scratch` is reused for the head's bytes.
pub fn to_http1(
    fields: &FieldList,
    end_stream: bool,
    extended_connect: bool,
    scratch: &mut Vec<u8>,
) -> Result<Request, Malformed> {
    let (mut method, mut scheme, mut authority, mut path) = (None, None, None, None);
    let mut protocol = None;
    let mut regular = false;
    let mut host = None;
    let mut content_length = None;
    let mut ws_version_count = 0usize;
    let mut ws_version_13 = false;
    let mut has_ws_key = false;
    for (name, value) in fields.iter() {
        if let Some(pseudo) = name.strip_prefix(b":") {
            if regular {
                return Err(Malformed("pseudo-header field after a regular field"));
            }
            // RFC 9113 section 8.2.1 / RFC 9114 section 4.2: pseudo-header
            // values follow the same field-value restrictions (no CR/LF/NUL,
            // controls, or leading/trailing whitespace).
            if !valid_value(value) {
                return Err(Malformed("invalid pseudo-header value"));
            }
            let slot = match pseudo {
                b"method" => &mut method,
                b"scheme" => &mut scheme,
                b"authority" => &mut authority,
                b"path" => &mut path,
                // RFC 8441 section 3: without our opt-in, a peer sending it
                // makes a malformed request.
                b"protocol" if extended_connect => &mut protocol,
                _ => return Err(Malformed("unknown pseudo-header field")),
            };
            if slot.replace(value).is_some() {
                return Err(Malformed("repeated pseudo-header field"));
            }
            continue;
        }
        regular = true;
        if !valid_name(name) {
            return Err(Malformed("invalid field name"));
        }
        if !valid_value(value) {
            return Err(Malformed("invalid field value"));
        }
        if CONNECTION_SPECIFIC.contains(&name) {
            return Err(Malformed("connection-specific field"));
        }
        match name {
            b"te" if !value.eq_ignore_ascii_case(b"trailers") => {
                return Err(Malformed("te other than trailers"));
            }
            b"host" => {
                if host.replace(value).is_some() {
                    return Err(Malformed("repeated host"));
                }
            }
            b"content-length" => {
                let n = crate::h1::head::parse_decimal(value)
                    .ok_or(Malformed("invalid content-length"))?;
                if content_length
                    .replace(n)
                    .is_some_and(|previous| previous != n)
                {
                    return Err(Malformed("conflicting content-length"));
                }
            }
            b"sec-websocket-version" => {
                ws_version_count += 1;
                ws_version_13 = value == b"13";
            }
            b"sec-websocket-key" => {
                has_ws_key = true;
            }
            _ => {}
        }
    }

    let method = method.ok_or(Malformed("missing :method"))?;
    if method.is_empty() || !method.iter().all(|&b| crate::h1::head::is_tchar(b)) {
        return Err(Malformed("invalid :method"));
    }
    let connect = method == b"CONNECT";
    let websocket = protocol.is_some();
    if let Some(protocol) = protocol {
        // RFC 8441 section 4 / RFC 9220 section 3: :protocol is only valid on
        // CONNECT, and :authority, :scheme, and :path are all required;
        // section 5: "websocket" with scheme http or https. Other protocols
        // are not ours to tunnel.
        if !connect {
            return Err(Malformed(":protocol on a method other than CONNECT"));
        }
        if !protocol.eq_ignore_ascii_case(b"websocket") {
            return Err(Malformed("unsupported :protocol"));
        }
        if authority.is_none()
            || !matches!(scheme, Some(b"https" | b"http"))
            || path.is_none_or(|p| !p.starts_with(b"/"))
        {
            return Err(Malformed(
                "extended CONNECT without :authority, :scheme, or :path",
            ));
        }
        if end_stream || content_length.is_some() {
            return Err(Malformed("extended CONNECT with content"));
        }
        // RFC 8441 section 5 / RFC 6455 section 4.1: WebSocket extended CONNECT
        // carries a single `sec-websocket-version: 13` and omits the HTTP/1.1
        // `sec-websocket-key` handshake field.
        if ws_version_count != 1 || !ws_version_13 {
            return Err(Malformed(
                "extended CONNECT without sec-websocket-version: 13",
            ));
        }
        if has_ws_key {
            return Err(Malformed("extended CONNECT with sec-websocket-key"));
        }
    }
    let target = if connect && !websocket {
        // Section 8.5: CONNECT names only an authority.
        if scheme.is_some() || path.is_some() {
            return Err(Malformed("CONNECT with :scheme or :path"));
        }
        authority.ok_or(Malformed("CONNECT without :authority"))?
    } else {
        let scheme = scheme.ok_or(Malformed("missing :scheme"))?;
        if scheme.is_empty()
            || !scheme[0].is_ascii_alphabetic()
            || !scheme
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        {
            return Err(Malformed("invalid :scheme"));
        }
        let path = path.ok_or(Malformed("missing :path"))?;
        if path.is_empty() || !path.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
            return Err(Malformed("invalid :path"));
        }
        // RFC 9113 section 8.3.1 / RFC 9114 section 4.3.1: require origin-form
        // :path (starts with "/") or "*" for OPTIONS on all non-CONNECT requests
        // so neither http/https nor custom schemes can smuggle an absolute-form
        // target that overrides :authority in routing.
        if !(path.starts_with(b"/") || (!websocket && method == b"OPTIONS" && path == b"*")) {
            return Err(Malformed("invalid :path"));
        }
        path
    };
    if let Some(authority) = authority {
        if !crate::h1::head::valid_host(authority) {
            return Err(Malformed("invalid :authority"));
        }
        if let Some(host) = host
            && !same_authority(host, authority, scheme)
        {
            return Err(Malformed("host differs from :authority"));
        }
    }
    if end_stream && content_length.is_some_and(|n| n != 0) {
        return Err(Malformed("content-length without content"));
    }

    scratch.clear();
    // The WebSocket handshake this CONNECT replaces (RFC 8441 section 5).
    scratch.extend_from_slice(if websocket { b"GET" } else { method });
    scratch.push(b' ');
    scratch.extend_from_slice(target);
    scratch.extend_from_slice(b" HTTP/1.1\r\n");
    // RFC 9113 section 8.3.1: :authority replaces any host field.
    if let Some(value) = authority.or(host) {
        line(scratch, b"host", value);
    }
    let mut cookies: Option<Vec<u8>> = None;
    let mut length_written = false;
    for (name, value) in fields.iter() {
        match name {
            _ if name.starts_with(b":") => {}
            b"host" => {}
            // RFC 9110 section 8.6: repeats of the same value (checked
            // above) collapse into a single instance, never two lines.
            b"content-length" if std::mem::replace(&mut length_written, true) => {}
            b"cookie" => {
                let joined = cookies.get_or_insert_with(Vec::new);
                if !joined.is_empty() {
                    joined.extend_from_slice(b"; ");
                }
                joined.extend_from_slice(value);
            }
            _ => line(scratch, name, value),
        }
    }
    if let Some(cookies) = cookies {
        line(scratch, b"cookie", &cookies);
    }
    if websocket {
        line(scratch, b"upgrade", b"websocket");
        line(scratch, b"connection", b"upgrade");
    } else if !end_stream && content_length.is_none() {
        line(scratch, b"transfer-encoding", b"chunked");
    }
    scratch.extend_from_slice(b"\r\n");

    let mut head = RequestHead::new();
    match head.parse(scratch, &Limits::default()) {
        Ok(Some(n)) if n == scratch.len() => Ok(Request {
            head,
            content_length,
            websocket,
        }),
        _ => Err(Malformed("rejected by the HTTP/1.1 parser")),
    }
}

fn line(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// RFC 3986 section 6.2.3 scheme-based normalization, as section 8.3.1
/// requires: case-insensitive, and the scheme's default port is implied.
fn same_authority(a: &[u8], b: &[u8], scheme: Option<&[u8]>) -> bool {
    let default = match scheme {
        Some(s) if s.eq_ignore_ascii_case(b"http") => Some(&b":80"[..]),
        Some(s) if s.eq_ignore_ascii_case(b"https") => Some(&b":443"[..]),
        _ => None,
    };
    let strip = |v: &'_ [u8]| -> Vec<u8> {
        let v = v.to_ascii_lowercase();
        match default {
            Some(port) if v.ends_with(port) => v[..v.len() - port.len()].to_vec(),
            _ => v,
        }
    };
    strip(a) == strip(b)
}

/// Validates a trailer section (no pseudo-header fields, section 8.1) and
/// renders it as `name: value\r\n` lines.
pub fn trailers(fields: &FieldList, out: &mut Vec<u8>) -> Result<(), Malformed> {
    out.clear();
    for (name, value) in fields.iter() {
        if name.starts_with(b":") {
            return Err(Malformed("pseudo-header field in trailers"));
        }
        if !valid_name(name) || !valid_value(value) {
            return Err(Malformed("invalid trailer field"));
        }
        // RFC 9113 section 8.2.2: connection-specific fields and TE are
        // forbidden in trailers; Content-Length cannot override framing.
        if CONNECTION_SPECIFIC.contains(&name) || name == b"te" || name == b"content-length" {
            return Err(Malformed("connection-specific trailer field"));
        }
        // RFC 9110 section 6.5.1: drop routing/auth/control trailer fields
        // rather than forwarding them onto HTTP/1.1 upstreams.
        if crate::h1::body::TRAILER_FORBIDDEN.contains(&name) {
            continue;
        }
        line(out, name, value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h1::Framing;

    fn list(fields: &[(&str, &str)]) -> FieldList {
        let mut list = FieldList::default();
        for (n, v) in fields {
            list.push(n.as_bytes(), v.as_bytes());
        }
        list
    }

    fn get(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut fields = vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/a?b=1"),
        ];
        fields.extend_from_slice(extra);
        fields
    }

    #[test]
    fn a_request_becomes_an_http1_head() {
        let fields = list(&get(&[
            ("accept", "*/*"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
        ]));
        let mut scratch = Vec::new();
        let request = to_http1(&fields, true, false, &mut scratch).unwrap();
        assert_eq!(request.head.method(), b"GET");
        assert_eq!(request.head.target(), b"/a?b=1");
        assert_eq!(request.head.host(), Some(&b"example.com"[..]));
        assert_eq!(request.head.header(b"cookie"), Some(&b"a=1; b=2"[..]));
        assert_eq!(request.head.framing(), Framing::None);

        let post = list(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/upload"),
        ]);
        let request = to_http1(&post, false, false, &mut scratch).unwrap();
        assert_eq!(request.head.framing(), Framing::Chunked, "unknown length");
        let sized = list(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/upload"),
            ("content-length", "5"),
        ]);
        let request = to_http1(&sized, false, false, &mut scratch).unwrap();
        assert_eq!(request.head.framing(), Framing::Length(5));
        assert_eq!(request.content_length, Some(5));
    }

    #[test]
    fn repeated_identical_content_length_becomes_one_line() {
        let fields = list(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/upload"),
            ("content-length", "0"),
            ("x-a", "1"),
            ("content-length", "0"),
        ]);
        let mut scratch = Vec::new();
        let request = to_http1(&fields, true, false, &mut scratch).unwrap();
        let lengths = request
            .head
            .headers()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-length"))
            .count();
        assert_eq!(lengths, 1);
        assert_eq!(request.content_length, Some(0));
        assert_eq!(request.head.header(b"x-a"), Some(&b"1"[..]));
    }

    fn websocket_connect(
        extra: &[(&'static str, &'static str)],
    ) -> Vec<(&'static str, &'static str)> {
        let mut fields = vec![
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat?room=1"),
            (":authority", "example.com"),
        ];
        fields.extend_from_slice(extra);
        fields
    }

    #[test]
    fn extended_connect_becomes_the_websocket_upgrade_it_replaces() {
        // RFC 8441 section 5 (RFC 9220 for HTTP/3).
        let mut scratch = Vec::new();
        let fields = list(&websocket_connect(&[
            ("sec-websocket-version", "13"),
            ("sec-websocket-protocol", "chat"),
        ]));
        let request = to_http1(&fields, false, true, &mut scratch).unwrap();
        assert!(request.websocket);
        let head = &request.head;
        assert_eq!(head.method(), b"GET");
        assert_eq!(head.target(), b"/chat?room=1");
        assert_eq!(head.header(b"host"), Some(&b"example.com"[..]));
        assert!(head.upgrade().is_some_and(|u| u == b"websocket"));
        assert_eq!(head.header(b"sec-websocket-protocol"), Some(&b"chat"[..]));
        assert_eq!(
            head.framing(),
            Framing::None,
            "the stream's DATA is the tunnel"
        );
    }

    #[test]
    fn extended_connect_needs_our_opt_in_and_its_own_rules() {
        let mut scratch = Vec::new();
        let valid = list(&websocket_connect(&[("sec-websocket-version", "13")]));
        // RFC 8441 section 3: without SETTINGS_ENABLE_CONNECT_PROTOCOL.
        assert!(to_http1(&valid, false, false, &mut scratch).is_err());
        let bad: Vec<Vec<(&str, &str)>> = vec![
            // :protocol on another method.
            vec![
                (":method", "GET"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "a.test"),
                ("sec-websocket-version", "13"),
            ],
            // Another protocol.
            vec![
                (":method", "CONNECT"),
                (":protocol", "connect-udp"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "a.test"),
                ("sec-websocket-version", "13"),
            ],
            // Section 4: :authority, :scheme, and :path are all required.
            vec![
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":authority", "a.test"),
                ("sec-websocket-version", "13"),
            ],
            vec![
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", "a.test"),
                ("sec-websocket-version", "13"),
            ],
            vec![
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "ftp"),
                (":path", "/"),
                (":authority", "a.test"),
                ("sec-websocket-version", "13"),
            ],
            // Section 5: missing, wrong, or duplicate sec-websocket-version,
            // or forbidden HTTP/1.1 sec-websocket-key.
            websocket_connect(&[]),
            websocket_connect(&[("sec-websocket-version", "8")]),
            websocket_connect(&[
                ("sec-websocket-version", "13"),
                ("sec-websocket-version", "13"),
            ]),
            websocket_connect(&[
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ]),
        ];
        for fields in bad {
            assert!(
                to_http1(&list(&fields), false, true, &mut scratch).is_err(),
                "{fields:?}"
            );
        }
        // A tunnel cannot end with its request, nor carry a sized body.
        assert!(to_http1(&valid, true, true, &mut scratch).is_err());
        let sized = list(&websocket_connect(&[
            ("sec-websocket-version", "13"),
            ("content-length", "5"),
        ]));
        assert!(to_http1(&sized, false, true, &mut scratch).is_err());
        // Plain CONNECT keeps its own rules (authority only).
        let plain = list(&[(":method", "CONNECT"), (":authority", "a.test:443")]);
        assert!(
            !to_http1(&plain, false, true, &mut scratch)
                .unwrap()
                .websocket
        );
    }

    #[test]
    fn host_must_match_the_authority() {
        let mut scratch = Vec::new();
        assert!(
            to_http1(
                &list(&get(&[("host", "EXAMPLE.com:443")])),
                true,
                false,
                &mut scratch
            )
            .is_ok()
        );
        assert!(
            to_http1(
                &list(&get(&[("host", "evil.com")])),
                true,
                false,
                &mut scratch
            )
            .is_err()
        );
        let only_host = list(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("host", "h.test"),
        ]);
        let request = to_http1(&only_host, true, false, &mut scratch).unwrap();
        assert_eq!(request.head.host(), Some(&b"h.test"[..]));
    }

    #[test]
    fn malformed_requests_are_refused() {
        let mut scratch = Vec::new();
        let cases: Vec<Vec<(&str, &str)>> = vec![
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":path", "/"),
            ],
            vec![(":method", "GET"), (":scheme", "https"), (":path", "")],
            vec![(":method", "GET"), (":path", "/")],
            vec![(":scheme", "https"), (":path", "/")],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":status", "200"),
            ],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":protocol", "websocket"),
            ],
            vec![
                (":method", "GET"),
                ("accept", "*/*"),
                (":scheme", "https"),
                (":path", "/"),
            ],
            get(&[("Accept", "x")]),
            get(&[("connection", "keep-alive")]),
            get(&[("transfer-encoding", "chunked")]),
            get(&[("upgrade", "h2c")]),
            get(&[("te", "gzip")]),
            get(&[("x-evil", "a\r\nb: c")]),
            get(&[("x-space", " leading")]),
            get(&[("x-nul", "a\0b")]),
            get(&[("bad name", "x")]),
            get(&[("content-length", "5")]),
            get(&[("content-length", "1"), ("content-length", "2")]),
            vec![
                (":method", "CONNECT"),
                (":authority", "a.test:443"),
                (":path", "/"),
            ],
            vec![(":method", "CONNECT")],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "u@h.test"),
                (":path", "/"),
            ],
        ];
        for fields in cases {
            assert!(
                to_http1(&list(&fields), true, false, &mut scratch).is_err(),
                "{fields:?}"
            );
        }
        assert!(
            to_http1(
                &list(&get(&[("te", "Trailers")])),
                true,
                false,
                &mut scratch
            )
            .is_ok()
        );
        let connect = list(&[(":method", "CONNECT"), (":authority", "a.test:443")]);
        assert!(to_http1(&connect, false, false, &mut scratch).is_ok());
    }

    #[test]
    fn trailers_have_no_pseudo_headers() {
        let mut out = Vec::new();
        trailers(&list(&[("grpc-status", "0")]), &mut out).unwrap();
        assert_eq!(out, b"grpc-status: 0\r\n");
        assert!(trailers(&list(&[(":status", "200")]), &mut out).is_err());
        assert!(trailers(&list(&[("x", "a\nb")]), &mut out).is_err());
        assert!(trailers(&list(&[("x", "a\x0bb")]), &mut out).is_err());
        assert!(trailers(&list(&[("te", "trailers")]), &mut out).is_err());
        assert!(trailers(&list(&[("content-length", "5")]), &mut out).is_err());
        trailers(
            &list(&[
                ("host", "evil.test"),
                ("authorization", "Bearer x"),
                ("grpc-message", "ok"),
            ]),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out, b"grpc-message: ok\r\n",
            "forbidden trailer fields are never forwarded"
        );
    }

    #[test]
    fn pseudo_headers_cannot_inject_lines_or_override_authority() {
        let mut scratch = Vec::new();
        let attacks: Vec<Vec<(&str, &str)>> = vec![
            // Framing desync / header injection via :authority
            vec![
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "a.test\r\nContent-Length: 50"),
                (":path", "/"),
            ],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a.test\r\nX-Injected: 1"),
                (":path", "/"),
            ],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", " a.test "),
                (":path", "/"),
            ],
            // Request-line hijacking via :method or :path
            vec![
                (":method", "GET /admin HTTP/1.1\r\nX-Pad:"),
                (":scheme", "https"),
                (":authority", "a.test"),
                (":path", "/"),
            ],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a.test"),
                (":path", "/admin HTTP/1.1\r\nX-Injected: 1"),
            ],
            // Absolute-form :path overriding :authority (RFC 9113 section 8.3.1)
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "site-a.example"),
                (":path", "http://site-b.example/admin"),
            ],
            // Asterisk :path on non-OPTIONS
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a.test"),
                (":path", "*"),
            ],
            // Control byte in regular field value
            get(&[("x-ctl", "a\x0bb")]),
        ];
        for fields in attacks {
            assert!(
                to_http1(&list(&fields), true, false, &mut scratch).is_err(),
                "accepted attack {fields:?}"
            );
        }
        // OPTIONS * remains valid.
        let options = list(&[
            (":method", "OPTIONS"),
            (":scheme", "https"),
            (":authority", "a.test"),
            (":path", "*"),
        ]);
        assert!(to_http1(&options, true, false, &mut scratch).is_ok());
    }
}
