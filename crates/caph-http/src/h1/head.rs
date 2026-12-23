//! HTTP/1.1 message heads: the request line or status line plus the header
//! section, parsed strictly per RFC 9112.
//!
//! A head is parsed once into a reusable [`RequestHead`] / [`ResponseHead`]
//! whose buffer and vectors are recycled across keep-alive requests, so the
//! hot path does not allocate after warm-up. Field names and values are
//! [`Span`]s into the head's own copy of the bytes.
//!
//! Security posture: a reverse proxy is only safe if it and the upstream agree
//! on where each message ends, so everything ambiguous is rejected rather than
//! repaired (RFC 9112 section 11.2): bare CR or LF, obs-fold, whitespace before
//! a colon, conflicting Content-Length values, Transfer-Encoding with
//! Content-Length, a non-final `chunked`, and Transfer-Encoding on HTTP/1.0.

use std::num::NonZeroU32;

use super::HeadError;

/// Caps on untrusted input. Exceeding one maps to 414 or 431, never to a crash.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_head_bytes: usize,
    pub max_headers: usize,
    pub max_target_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_head_bytes: 64 * 1024,
            max_headers: 128,
            max_target_bytes: 8 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Version::Http10 => b"HTTP/1.0",
            Version::Http11 => b"HTTP/1.1",
        }
    }
}

/// Byte range into a head's buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    start: u32,
    end: u32,
}

impl Span {
    fn new(start: usize, end: usize) -> Span {
        // Heads are capped far below 4 GiB by `Limits::max_head_bytes`.
        Span {
            start: start as u32,
            end: end as u32,
        }
    }

    fn get(self, buf: &[u8]) -> &[u8] {
        &buf[self.start as usize..self.end as usize]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub name: Span,
    pub value: Span,
}

/// How the message body is delimited (RFC 9112 section 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Only for responses: the body ends when the upstream closes.
    UntilClose,
}

/// Header names that belong to one connection and are never forwarded
/// (RFC 9110 section 7.6.1, RFC 9113 section 3.2). `content-length` is
/// re-derived by us instead.
const HOP_BY_HOP: &[&[u8]] = &[
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
    b"http2-settings",
    b"content-length",
];

/// Names a `Connection` header may never remove (RFC 9110 section 7.6.1 lets
/// senders list only hop-by-hop fields; honouring these would drop framing,
/// authentication, caching, CORS, security policy, or trusted forwarding
/// semantics).
///
/// Note: WebSocket handshake tokens (`sec-websocket-key`, `sec-websocket-version`,
/// `sec-websocket-accept`) are deliberately NOT listed here so `forward.rs` and
/// `websocket.rs` continue to fail closed (`400`/`502`) when a peer lists them
/// in `Connection`.
const PROTECTED: &[&[u8]] = &[
    b"host",
    b"content-length",
    b"transfer-encoding",
    b"origin",
    b"authorization",
    b"proxy-authorization",
    b"cookie",
    b"set-cookie",
    b"cache-control",
    b"vary",
    b"etag",
    b"last-modified",
    b"expires",
    b"age",
    b"if-none-match",
    b"if-modified-since",
    b"if-match",
    b"if-unmodified-since",
    b"range",
    b"if-range",
    b"content-type",
    b"content-encoding",
    b"content-security-policy",
    b"strict-transport-security",
    b"x-frame-options",
    b"x-content-type-options",
    b"access-control-allow-origin",
    b"access-control-allow-credentials",
    b"x-real-ip",
    b"forwarded",
    b"x-forwarded-for",
    b"x-forwarded-host",
    b"x-forwarded-proto",
];

/// Returns `true` for end-to-end framing, authentication, caching, security,
/// CORS, representation, and forwarding identity fields that a `Connection`
/// header must never strip (RFC 9110 section 7.6.1).
pub fn is_protected_header(name: &[u8]) -> bool {
    PROTECTED.iter().any(|p| name.eq_ignore_ascii_case(p))
}

/// Fields common to requests and responses.
#[derive(Clone, Debug, Default)]
struct Fields {
    buf: Vec<u8>,
    headers: Vec<Header>,
    connection_tokens: Vec<Span>,
    content_length: Option<u64>,
    transfer_encoding: bool,
    chunked_final: bool,
    /// A transfer coding other than `chunked` (gzip, deflate, ...), which we
    /// cannot decode and therefore never forward.
    other_coding: bool,
    close: bool,
    keep_alive: bool,
    upgrade_token: bool,
    upgrade: Option<Span>,
    keep_alive_timeout: Option<u64>,
}

impl Fields {
    fn clear(&mut self) {
        self.buf.clear();
        self.headers.clear();
        self.connection_tokens.clear();
        self.content_length = None;
        self.transfer_encoding = false;
        self.chunked_final = false;
        self.other_coding = false;
        self.close = false;
        self.keep_alive = false;
        self.upgrade_token = false;
        self.upgrade = None;
        self.keep_alive_timeout = None;
    }

    fn has_capacity(&self) -> bool {
        self.buf.capacity() > 0
            || self.headers.capacity() > 0
            || self.connection_tokens.capacity() > 0
    }

    fn compact(&mut self) {
        self.buf.shrink_to_fit();
        self.headers.shrink_to_fit();
        self.connection_tokens.shrink_to_fit();
    }

    fn shrink_to(
        &mut self,
        max_buf_bytes: usize,
        max_headers: usize,
        max_connection_tokens: usize,
    ) {
        self.clear();
        if self.buf.capacity() > max_buf_bytes {
            self.buf.shrink_to(max_buf_bytes);
        }
        if self.headers.capacity() > max_headers {
            self.headers.shrink_to(max_headers);
        }
        if self.connection_tokens.capacity() > max_connection_tokens {
            self.connection_tokens.shrink_to(max_connection_tokens);
        }
    }

    fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|h| h.name.get(&self.buf).eq_ignore_ascii_case(name))
            .map(|h| h.value.get(&self.buf))
    }

    fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        self.headers
            .iter()
            .map(|h| (h.name.get(&self.buf), h.value.get(&self.buf)))
    }

    fn is_hop_by_hop(&self, name: &[u8]) -> bool {
        HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
            || self
                .connection_tokens
                .iter()
                .any(|t| t.get(&self.buf).eq_ignore_ascii_case(name))
    }
}

/// Clone copies the head's own buffer: a cache's background revalidation
/// keeps the request after its client is answered.
#[derive(Clone, Debug, Default)]
pub struct RequestHead {
    fields: Fields,
    /// Bytes of the pending input already validated by `find_head_end`, so a
    /// client dripping one byte at a time costs O(n), not O(n^2).
    scanned: usize,
    method: Span,
    target: Span,
    version: Option<Version>,
    host: Option<Span>,
    expect_continue: bool,
    framing: Option<Framing>,
    /// Byte length of the path prefix inside `target` when `target` was proven
    /// during [`Self::parse`] to be a canonical ASCII origin-form target
    /// matching [`crate::uri::split_canonical_origin`]. Always `>= 1` when
    /// `Some` (canonical origin paths start with `/`).
    canonical_path_len: Option<NonZeroU32>,
}

impl RequestHead {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears parsed state and incremental scan progress while keeping
    /// allocated buffers for reuse on another request.
    pub fn reset(&mut self) {
        self.fields.clear();
        self.scanned = 0;
        self.method = Span::default();
        self.target = Span::default();
        self.version = None;
        self.host = None;
        self.expect_continue = false;
        self.framing = None;
        self.canonical_path_len = None;
    }

    /// True when any internal storage vector holds a heap allocation.
    pub fn has_capacity(&self) -> bool {
        self.fields.has_capacity()
    }

    /// Clears parsed state and shrinks retained buffer capacity down to at most
    /// `max_cap` bytes so large header requests do not pin memory across idle
    /// keep alive connections.
    ///
    /// Passing `0` releases all internal heap allocations. Non zero values cap
    /// retained header slots at `64` and connection token slots at `16`.
    pub fn shrink_to(&mut self, max_cap: usize) {
        let (max_headers, max_tokens) = if max_cap == 0 { (0, 0) } else { (64, 16) };
        self.shrink_parts_to(max_cap, max_headers, max_tokens);
    }

    /// Clears parsed state and caps retained capacities of
    /// `(buf, headers, connection_tokens)` individually, mirroring
    /// [`ResponseHead::shrink_to`].
    pub fn shrink_parts_to(
        &mut self,
        max_buf_bytes: usize,
        max_headers: usize,
        max_connection_tokens: usize,
    ) {
        self.reset();
        self.fields
            .shrink_to(max_buf_bytes, max_headers, max_connection_tokens);
    }

    /// Releases unused excess capacity in `buf`, `headers`, and
    /// `connection_tokens` without clearing parsed spans or header fields.
    ///
    /// Useful before entering long lived tunnels (such as WebSockets) where no
    /// further HTTP request heads will be parsed on this connection, while
    /// post close access logging still reads method, target, host, and headers.
    pub fn compact(&mut self) {
        self.fields.compact();
    }

    /// Retained capacities of `(buf, headers, connection_tokens)`.
    pub fn capacities(&self) -> (usize, usize, usize) {
        (
            self.fields.buf.capacity(),
            self.fields.headers.capacity(),
            self.fields.connection_tokens.capacity(),
        )
    }

    /// Parses a complete request head from the start of `input`.
    ///
    /// Returns `Ok(None)` when more bytes are needed, or the number of bytes the
    /// head occupied (including any skipped leading empty lines).
    ///
    /// Call it again with the same, grown input after `Ok(None)`; validation
    /// resumes where it stopped. After `Ok(Some(_))` the next call starts fresh.
    pub fn parse(&mut self, input: &[u8], limits: &Limits) -> Result<Option<usize>, HeadError> {
        // RFC 9112 section 2.2: ignore at least one empty line before the request-line.
        let mut skip = 0;
        while input[skip..].starts_with(b"\r\n") && skip < 8 {
            skip += 2;
        }
        let resume = self.scanned.saturating_sub(skip);
        let found = find_head_end(&input[skip..], resume, limits);
        self.scanned = skip + input[skip..].len();
        let Some(end) = found? else { return Ok(None) };
        *self = RequestHead {
            fields: std::mem::take(&mut self.fields),
            ..Default::default()
        };
        self.fields.clear();
        self.fields.buf.extend_from_slice(&input[skip..skip + end]);
        let buf = &self.fields.buf;

        let line_end = find_crlf(buf, 0).ok_or(HeadError::bad("missing request line"))?;
        let line = &buf[..line_end];
        let method_end = find_byte(line, b' ').ok_or(HeadError::bad("malformed request line"))?;
        if method_end == 0 || !all_tchar(&line[..method_end]) {
            return Err(HeadError::bad("invalid method"));
        }
        let rest = &line[method_end + 1..];
        let target_len = find_byte(rest, b' ').ok_or(HeadError::bad("malformed request line"))?;
        if target_len == 0 {
            return Err(HeadError::bad("empty request target"));
        }
        if target_len > limits.max_target_bytes {
            return Err(HeadError::new(414, "request target too long"));
        }
        let target = &rest[..target_len];
        let canonical_path_len = validate_target_and_canonical_hint(target)?;
        let version = match &rest[target_len + 1..] {
            b"HTTP/1.1" => Version::Http11,
            b"HTTP/1.0" => Version::Http10,
            v if v.starts_with(b"HTTP/")
                && v.len() == 8
                && v[5].is_ascii_digit()
                && v[6] == b'.'
                && v[7].is_ascii_digit() =>
            {
                return Err(HeadError::new(505, "HTTP version not supported"));
            }
            _ => return Err(HeadError::bad("invalid HTTP version")),
        };
        self.method = Span::new(0, method_end);
        self.target = Span::new(method_end + 1, method_end + 1 + target_len);
        self.version = Some(version);
        self.canonical_path_len = canonical_path_len;

        let mut host_count = 0;
        let mut host = None;
        let mut expect_continue = false;
        let mut expect_other = false;
        parse_fields(
            &mut self.fields,
            line_end + 2,
            limits,
            |fields, name, value| {
                let name = name.get(&fields.buf);
                match name.len() {
                    4 if name.eq_ignore_ascii_case(b"host") => {
                        host_count += 1;
                        host = Some(value);
                        if !valid_host(value.get(&fields.buf)) {
                            return Err(HeadError::bad("invalid Host header"));
                        }
                    }
                    6 if name.eq_ignore_ascii_case(b"expect") => {
                        if value.get(&fields.buf).eq_ignore_ascii_case(b"100-continue") {
                            expect_continue = true;
                        } else {
                            expect_other = true;
                        }
                    }
                    _ => {}
                }
                Ok(())
            },
        )?;
        self.host = host;
        self.expect_continue = expect_continue;

        let f = &self.fields;
        if expect_other {
            // RFC 9110 section 10.1.1: unknown expectations may be refused with 417.
            return Err(HeadError::new(417, "unsupported expectation"));
        }
        if host_count > 1 {
            return Err(HeadError::bad("multiple Host headers"));
        }
        if version == Version::Http11 && host_count == 0 {
            // RFC 9112 section 3.2: a server MUST respond 400 to HTTP/1.1 without Host.
            return Err(HeadError::bad("missing Host header"));
        }
        // RFC 9112 section 3.2.2: when a request-target uses absolute-form
        // (`http://` or `https://`), validate its authority and fail closed if
        // the `Host` header disagrees with it. Canonical origin-form targets
        // always start with `/`, so they can never carry a scheme.
        if self.canonical_path_len.is_none() {
            let target_bytes = self.target.get(&f.buf);
            if let Some((scheme, after_scheme)) = split_http_scheme(target_bytes) {
                let auth_end = after_scheme
                    .iter()
                    .position(|&b| b == b'/' || b == b'?')
                    .unwrap_or(after_scheme.len());
                let authority = &after_scheme[..auth_end];
                if !valid_host(authority) {
                    return Err(HeadError::bad("invalid absolute-URI authority"));
                }
                if let Some(host_span) = self.host {
                    let host_bytes = host_span.get(&f.buf);
                    if !same_authority(host_bytes, authority, Some(scheme)) {
                        return Err(HeadError::bad(
                            "Host header differs from absolute-URI authority",
                        ));
                    }
                }
            }
        }
        self.framing = Some(if f.transfer_encoding {
            if f.content_length.is_some() {
                // RFC 9112 section 6.3 (3): both present is a smuggling attempt.
                return Err(HeadError::bad("Transfer-Encoding with Content-Length"));
            }
            if version == Version::Http10 {
                // RFC 9112 section 6.1: Transfer-Encoding on HTTP/1.0 is faulty.
                return Err(HeadError::bad("Transfer-Encoding on HTTP/1.0"));
            }
            if f.other_coding && f.chunked_final {
                // RFC 9112 section 6.1: a coding we do not understand gets 501.
                // Forwarding it re-chunked would hand the upstream coded bytes
                // with no Transfer-Encoding to say so.
                return Err(HeadError::new(501, "unsupported transfer coding"));
            }
            if !f.chunked_final {
                // RFC 9112 section 6.3 (4): a request whose final coding is not
                // chunked cannot be delimited.
                return Err(HeadError::bad("final transfer coding is not chunked"));
            }
            Framing::Chunked
        } else if let Some(length) = f.content_length {
            Framing::Length(length)
        } else {
            Framing::None
        });
        Ok(Some(skip + end))
    }

    pub fn method(&self) -> &[u8] {
        self.method.get(&self.fields.buf)
    }

    pub fn target(&self) -> &[u8] {
        self.target.get(&self.fields.buf)
    }

    /// Returns `Some((path, query))` in O(1) without re-scanning when the
    /// parsed target was proven during [`Self::parse`] to be a canonical ASCII
    /// origin-form target matching [`crate::uri::split_canonical_origin`].
    #[inline]
    pub fn canonical_origin(&self) -> Option<(&[u8], &[u8])> {
        let path_len = self.canonical_path_len?.get() as usize;
        let raw = self.target();
        let path = &raw[..path_len];
        let query = if path_len < raw.len() {
            &raw[path_len + 1..]
        } else {
            b""
        };
        Some((path, query))
    }

    pub fn version(&self) -> Version {
        self.version.unwrap_or(Version::Http11)
    }

    pub fn host(&self) -> Option<&[u8]> {
        self.host.map(|s| s.get(&self.fields.buf))
    }

    pub fn framing(&self) -> Framing {
        self.framing.unwrap_or(Framing::None)
    }

    pub fn expect_continue(&self) -> bool {
        self.expect_continue
    }

    /// Whether the client allows reusing the connection after this exchange.
    pub fn keep_alive(&self) -> bool {
        match self.version() {
            Version::Http11 => !self.fields.close,
            Version::Http10 => self.fields.keep_alive && !self.fields.close,
        }
    }

    /// The `Upgrade` value, only when `Connection` also carries the `upgrade`
    /// token (RFC 9110 section 7.8).
    pub fn upgrade(&self) -> Option<&[u8]> {
        if self.fields.upgrade_token {
            self.fields.upgrade.map(|s| s.get(&self.fields.buf))
        } else {
            None
        }
    }

    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.fields.header(name)
    }

    pub fn headers(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        self.fields.iter()
    }

    /// True for fields that must not be forwarded: the static hop-by-hop set,
    /// Content-Length (re-derived), and names listed in `Connection`.
    pub fn is_hop_by_hop(&self, name: &[u8]) -> bool {
        self.fields.is_hop_by_hop(name)
    }

    /// Safe methods plus PUT, DELETE and QUERY (RFC 9110 section 9.2.2, RFC 10008).
    pub fn is_idempotent(&self) -> bool {
        matches!(
            self.method(),
            b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE" | b"PUT" | b"DELETE" | b"QUERY"
        )
    }
}

#[derive(Debug, Default)]
pub struct ResponseHead {
    fields: Fields,
    scanned: usize,
    status: u16,
    reason: Span,
    version: Option<Version>,
}

impl ResponseHead {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears parsed state and incremental scan progress while keeping
    /// allocated buffers for reuse on another response.
    pub fn reset(&mut self) {
        self.fields.clear();
        self.scanned = 0;
        self.status = 0;
        self.reason = Span::default();
        self.version = None;
    }

    /// True when any internal storage vector holds a heap allocation.
    pub fn has_capacity(&self) -> bool {
        self.fields.has_capacity()
    }

    /// Clears parsed state and caps retained capacities for pool reuse.
    pub fn shrink_to(
        &mut self,
        max_buf_bytes: usize,
        max_headers: usize,
        max_connection_tokens: usize,
    ) {
        self.reset();
        self.fields
            .shrink_to(max_buf_bytes, max_headers, max_connection_tokens);
    }

    /// Retained capacities of `(buf, headers, connection_tokens)`.
    pub fn capacities(&self) -> (usize, usize, usize) {
        (
            self.fields.buf.capacity(),
            self.fields.headers.capacity(),
            self.fields.connection_tokens.capacity(),
        )
    }

    /// Parses a complete response head; see [`RequestHead::parse`].
    pub fn parse(&mut self, input: &[u8], limits: &Limits) -> Result<Option<usize>, HeadError> {
        let found = find_head_end(input, self.scanned, limits);
        self.scanned = input.len();
        let Some(end) = found? else { return Ok(None) };
        *self = ResponseHead {
            fields: std::mem::take(&mut self.fields),
            ..Default::default()
        };
        self.fields.clear();
        self.fields.buf.extend_from_slice(&input[..end]);
        let buf = &self.fields.buf;
        let line_end = find_crlf(buf, 0).ok_or(HeadError::bad("missing status line"))?;
        let line = &buf[..line_end];
        let version = match line.get(..9) {
            Some(b"HTTP/1.1 ") => Version::Http11,
            Some(b"HTTP/1.0 ") => Version::Http10,
            _ => return Err(HeadError::bad("invalid status line")),
        };
        let code = line
            .get(9..12)
            .ok_or(HeadError::bad("invalid status code"))?;
        if !code.iter().all(u8::is_ascii_digit) || code[0] == b'0' {
            return Err(HeadError::bad("invalid status code"));
        }
        self.status = code
            .iter()
            .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
        // RFC 9112 section 4: `SP [ reason-phrase ]`; tolerate a missing SP when
        // the reason is empty, since some servers omit it.
        let reason_start = match line.get(12) {
            None => 12,
            Some(b' ') => 13,
            Some(_) => return Err(HeadError::bad("invalid status line")),
        };
        if !all_field_vchar(&line[reason_start..]) {
            return Err(HeadError::bad("invalid reason phrase"));
        }
        self.reason = Span::new(reason_start, line_end);
        self.version = Some(version);
        parse_fields(&mut self.fields, line_end + 2, limits, |_, _, _| Ok(()))?;
        Ok(Some(end))
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn reason(&self) -> &[u8] {
        self.reason.get(&self.fields.buf)
    }

    pub fn version(&self) -> Version {
        self.version.unwrap_or(Version::Http11)
    }

    /// Parsed `Content-Length` value (collapsed when identical comma-separated
    /// or repeated values appeared, RFC 9110 section 8.6).
    pub fn content_length(&self) -> Option<u64> {
        self.fields.content_length
    }

    /// Body framing, which depends on the request (RFC 9112 section 6.3).
    pub fn framing(&self, request_method: &[u8]) -> Result<Framing, HeadError> {
        let f = &self.fields;
        if f.transfer_encoding {
            // RFC 9112 section 6.1: 1xx and 204 responses MUST NOT carry
            // Transfer-Encoding, and HTTP/1.0 has no Transfer-Encoding.
            // Section 6.3: Transfer-Encoding alongside Content-Length is
            // ambiguous, and we only decode plain `chunked` (stripping any
            // other coding while forwarding raw bytes would desync framing).
            if (100..200).contains(&self.status)
                || self.status == 204
                || self.version() == Version::Http10
                || f.content_length.is_some()
                || f.other_coding
                || !f.chunked_final
            {
                return Err(HeadError::new(
                    502,
                    "invalid or unsupported Transfer-Encoding from upstream",
                ));
            }
        }
        if request_method == b"HEAD"
            || (100..200).contains(&self.status)
            || self.status == 204
            || self.status == 304
        {
            return Ok(Framing::None);
        }
        if f.transfer_encoding {
            return Ok(Framing::Chunked);
        }
        Ok(match f.content_length {
            Some(length) => Framing::Length(length),
            None => Framing::UntilClose,
        })
    }

    /// Whether the upstream connection may be pooled after this response.
    pub fn keep_alive(&self) -> bool {
        let f = &self.fields;
        let reusable = match self.version() {
            Version::Http11 => !f.close,
            Version::Http10 => f.keep_alive && !f.close,
        };
        // Transfer-Encoding with Content-Length or on HTTP/1.0 is a sign of a
        // confused peer and must never be pooled.
        reusable
            && !(f.transfer_encoding
                && (f.content_length.is_some() || self.version() == Version::Http10))
    }

    /// `timeout=N` from a `Keep-Alive` header: how long the upstream keeps an
    /// idle connection. The pool stays below it to avoid stale-connection races.
    pub fn keep_alive_timeout(&self) -> Option<u64> {
        self.fields.keep_alive_timeout
    }

    pub fn upgrade(&self) -> Option<&[u8]> {
        if self.fields.upgrade_token {
            self.fields.upgrade.map(|s| s.get(&self.fields.buf))
        } else {
            None
        }
    }

    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.fields.header(name)
    }

    pub fn headers(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        self.fields.iter()
    }

    pub fn is_hop_by_hop(&self, name: &[u8]) -> bool {
        self.fields.is_hop_by_hop(name)
    }
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_M7F: u64 = 0x7f7f_7f7f_7f7f_7f7f;
const SWAR_ADD60: u64 = 0x6060_6060_6060_6060;
const SWAR_ADD5F: u64 = 0x5f5f_5f5f_5f5f_5f5f;

/// Sets bit `8*k + 7` for the lowest zero byte lane `k` (zero iff no lane is
/// zero). Higher lanes may reflect borrows after the first match, so only
/// `mask == 0` and `mask.trailing_zeros() >> 3` are observed.
#[inline(always)]
const fn has_zero_mask(x: u64) -> u64 {
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline(always)]
const fn has_byte_mask(word: u64, byte: u8) -> u64 {
    has_zero_mask(word ^ (SWAR_LO * byte as u64))
}

/// Exact per lane zero byte mask with zero cross lane carries: bit `8*k + 7` is
/// set iff lane `k` equals `0`, independently for all 8 lanes.
#[inline(always)]
const fn exact_zero_mask(x: u64) -> u64 {
    !(((x & SWAR_M7F) + SWAR_M7F) | x) & SWAR_HI
}

#[inline(always)]
const fn exact_byte_mask(word: u64, byte: u8) -> u64 {
    exact_zero_mask(word ^ (SWAR_LO * byte as u64))
}

/// SWAR word at a time single byte search.
#[inline]
fn find_byte(buf: &[u8], needle: u8) -> Option<usize> {
    let splat = SWAR_LO * u64::from(needle);
    let (chunks, tail) = buf.as_chunks::<8>();
    let mut base = 0usize;
    for &chunk in chunks {
        let word = u64::from_le_bytes(chunk);
        let mask = has_zero_mask(word ^ splat);
        if mask != 0 {
            return Some(base + (mask.trailing_zeros() >> 3) as usize);
        }
        base += 8;
    }
    for (idx, &b) in tail.iter().enumerate() {
        if b == needle {
            return Some(base + idx);
        }
    }
    None
}

/// Finds the end of the head (the index just past the blank line), validating
/// line endings as it goes so malformed input fails early instead of waiting
/// for the size limit.
fn find_head_end(input: &[u8], resume: usize, limits: &Limits) -> Result<Option<usize>, HeadError> {
    let scan = input.len().min(limits.max_head_bytes);
    // Back up three bytes so a CRLFCRLF split across reads is still seen.
    let mut i = resume.saturating_sub(3);
    'outer: while i < scan {
        let (chunks, _) = input[i..scan].as_chunks::<8>();
        for &chunk in chunks {
            let word = u64::from_le_bytes(chunk);
            let mask =
                has_zero_mask(word) | has_byte_mask(word, b'\r') | has_byte_mask(word, b'\n');
            if mask == 0 {
                i += 8;
                continue;
            }
            i += (mask.trailing_zeros() >> 3) as usize;
            match input[i] {
                b'\n' => {
                    if i == 0 || input[i - 1] != b'\r' {
                        return Err(HeadError::bad("bare LF"));
                    }
                    if i >= 3 && &input[i - 3..=i] == b"\r\n\r\n" {
                        return Ok(Some(i + 1));
                    }
                    i += 1;
                }
                b'\r' => {
                    if i + 1 < input.len() && input[i + 1] != b'\n' {
                        return Err(HeadError::bad("bare CR"));
                    }
                    if i + 1 < scan && input[i + 1] == b'\n' {
                        if i >= 2 && &input[i - 2..=i + 1] == b"\r\n\r\n" {
                            return Ok(Some(i + 2));
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                0 => return Err(HeadError::bad("NUL in head")),
                _ => unreachable!(),
            }
            continue 'outer;
        }
        while i < scan {
            match input[i] {
                b'\n' => {
                    if i == 0 || input[i - 1] != b'\r' {
                        return Err(HeadError::bad("bare LF"));
                    }
                    if i >= 3 && &input[i - 3..=i] == b"\r\n\r\n" {
                        return Ok(Some(i + 1));
                    }
                }
                b'\r' if i + 1 < input.len() && input[i + 1] != b'\n' => {
                    return Err(HeadError::bad("bare CR"));
                }
                0 => return Err(HeadError::bad("NUL in head")),
                _ => {}
            }
            i += 1;
        }
    }
    if input.len() >= limits.max_head_bytes {
        return Err(HeadError::new(431, "header section too large"));
    }
    Ok(None)
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    if buf.len().saturating_sub(from) < 2 {
        return None;
    }
    let end = buf.len() - 1;
    let mut i = from;
    'outer: while i < end {
        let (chunks, _) = buf[i..end].as_chunks::<8>();
        for &chunk in chunks {
            let word = u64::from_le_bytes(chunk);
            let mask = has_byte_mask(word, b'\r');
            if mask == 0 {
                i += 8;
                continue;
            }
            let pos = i + (mask.trailing_zeros() >> 3) as usize;
            if buf[pos + 1] == b'\n' {
                return Some(pos);
            }
            i = pos + 1;
            continue 'outer;
        }
        while i < end {
            if buf[i] == b'\r' && buf[i + 1] == b'\n' {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

/// Parses header lines starting at `pos` until the terminating blank line,
/// recording the fields every message shares and calling `extra` for each.
fn parse_fields<F>(
    fields: &mut Fields,
    mut pos: usize,
    limits: &Limits,
    mut extra: F,
) -> Result<(), HeadError>
where
    F: FnMut(&Fields, Span, Span) -> Result<(), HeadError>,
{
    loop {
        let line_end = find_crlf(&fields.buf, pos).ok_or(HeadError::bad("unterminated header"))?;
        if line_end == pos {
            return Ok(());
        }
        let line = &fields.buf[pos..line_end];
        if line[0] == b' ' || line[0] == b'\t' {
            // RFC 9112 section 5.2: obs-fold; a proxy must reject or unfold it.
            return Err(HeadError::bad("obsolete line folding"));
        }
        let colon = find_byte(line, b':').ok_or(HeadError::bad("header without colon"))?;
        let name = &line[..colon];
        if name.is_empty() || !all_tchar(name) {
            // RFC 9112 section 5.1: whitespace between name and colon MUST be rejected.
            return Err(HeadError::bad("invalid header name"));
        }
        let mut value = line.get(colon + 1..).unwrap_or(&[]);
        let mut leading = 0usize;
        while let Some((&(b' ' | b'\t'), rest)) = value.split_first() {
            value = rest;
            leading += 1;
        }
        while let Some((&(b' ' | b'\t'), rest)) = value.split_last() {
            value = rest;
        }
        if !all_field_vchar(value) {
            return Err(HeadError::bad("invalid byte in header value"));
        }
        if fields.headers.len() == limits.max_headers {
            return Err(HeadError::new(431, "too many headers"));
        }
        let value_start = colon + 1 + leading;
        let value_end = value_start + value.len();
        let name_span = Span::new(pos, pos + colon);
        let value_span = Span::new(pos + value_start, pos + value_end);
        fields.headers.push(Header {
            name: name_span,
            value: value_span,
        });
        record_framing(fields, name_span, value_span)?;
        extra(fields, name_span, value_span)?;
        pos = line_end + 2;
    }
}

#[inline]
fn record_framing(fields: &mut Fields, name: Span, value: Span) -> Result<(), HeadError> {
    let name_bytes = name.get(&fields.buf);
    match name_bytes.len() {
        7 if name_bytes.eq_ignore_ascii_case(b"upgrade") => {
            fields.upgrade = Some(value);
        }
        10 if name_bytes.eq_ignore_ascii_case(b"connection") => {
            let value_bytes = value.get(&fields.buf);
            for token in value_bytes.split(|&b| b == b',') {
                let token = trim_ows(token);
                if token.is_empty() {
                    continue;
                }
                if !all_tchar(token) {
                    return Err(HeadError::bad("invalid Connection token"));
                }
                if token.eq_ignore_ascii_case(b"close") {
                    fields.close = true;
                } else if token.eq_ignore_ascii_case(b"keep-alive") {
                    fields.keep_alive = true;
                } else if token.eq_ignore_ascii_case(b"upgrade") {
                    fields.upgrade_token = true;
                } else if !is_protected_header(token) {
                    let offset = token.as_ptr() as usize - fields.buf.as_ptr() as usize;
                    fields
                        .connection_tokens
                        .push(Span::new(offset, offset + token.len()));
                }
            }
        }
        10 if name_bytes.eq_ignore_ascii_case(b"keep-alive") => {
            let value_bytes = value.get(&fields.buf);
            for param in value_bytes.split(|&b| b == b',') {
                let param = trim_ows(param);
                if param.len() > 8 && param[..8].eq_ignore_ascii_case(b"timeout=") {
                    fields.keep_alive_timeout = parse_decimal(&param[8..]);
                }
            }
        }
        14 if name_bytes.eq_ignore_ascii_case(b"content-length") => {
            // RFC 9110 section 8.6: a list of identical values may be collapsed;
            // anything else is invalid.
            let value_bytes = value.get(&fields.buf);
            for item in value_bytes.split(|&b| b == b',') {
                let length = parse_decimal(trim_ows(item))
                    .ok_or(HeadError::bad("invalid Content-Length"))?;
                match fields.content_length {
                    Some(existing) if existing != length => {
                        return Err(HeadError::bad("conflicting Content-Length"));
                    }
                    _ => fields.content_length = Some(length),
                }
            }
        }
        17 if name_bytes.eq_ignore_ascii_case(b"transfer-encoding") => {
            fields.transfer_encoding = true;
            let value_bytes = value.get(&fields.buf);
            for coding in value_bytes.split(|&b| b == b',') {
                let coding = trim_ows(coding);
                if coding.is_empty() {
                    continue;
                }
                if fields.chunked_final {
                    // RFC 9112 section 7.1: chunked is applied once and must be last.
                    return Err(HeadError::bad("coding after chunked"));
                }
                if coding.eq_ignore_ascii_case(b"chunked") {
                    fields.chunked_final = true;
                } else if !all_tchar(coding) {
                    return Err(HeadError::bad("invalid transfer coding"));
                } else {
                    // A coding we cannot decode (gzip, deflate, ...): see the 501
                    // in `RequestHead::parse` and the fallbacks in `ResponseHead::framing`.
                    fields.other_coding = true;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Strict decimal: DIGITs only (no sign, no whitespace), no overflow.
/// `str::parse` would accept a leading `+`, which peers may disagree on.
pub fn parse_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 19 {
        return None;
    }
    bytes.iter().try_fold(0u64, |acc, &b| {
        if b.is_ascii_digit() {
            acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        } else {
            None
        }
    })
}

pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

const TCHAR_TABLE: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_alphanumeric()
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
            )
        {
            table[i] = 1;
        }
        i += 1;
    }
    table
};

/// RFC 9110 section 5.6.2 `tchar`.
#[inline]
pub fn is_tchar(b: u8) -> bool {
    TCHAR_TABLE[b as usize] != 0
}

/// Validates that every byte in `bytes` is an RFC 9110 `tchar`.
#[inline]
pub fn all_tchar(bytes: &[u8]) -> bool {
    let (chunks, tail) = bytes.as_chunks::<4>();
    for &[a, b, c, d] in chunks {
        if (TCHAR_TABLE[a as usize]
            & TCHAR_TABLE[b as usize]
            & TCHAR_TABLE[c as usize]
            & TCHAR_TABLE[d as usize])
            == 0
        {
            return false;
        }
    }
    tail.iter().all(|&b| TCHAR_TABLE[b as usize] != 0)
}

/// Bytes allowed inside a field value: VCHAR, obs-text, SP and HTAB. Excludes
/// every control character, so CR, LF and NUL can never be smuggled through.
#[inline]
pub fn is_field_vchar(b: u8) -> bool {
    b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80
}

/// SWAR word at a time validation of [`is_field_vchar`] across `bytes`.
///
/// Formally equivalent to `bytes.iter().all(|&b| is_field_vchar(b))`: rejects
/// `0x00..=0x08`, `0x0a..=0x1f`, and `0x7f` while accepting `0x09` (HTAB),
/// `0x20..=0x7e`, and `0x80..=0xff`.
#[inline]
pub fn all_field_vchar(bytes: &[u8]) -> bool {
    let (chunks, tail) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_le_bytes(chunk);
        let lo = word & SWAR_M7F;
        // Flags every lane with `b < 0x20 || b == 0x7f` with zero cross lane carries.
        let suspect = (!(lo + SWAR_ADD60) | (lo + SWAR_LO)) & !word & SWAR_HI;
        if suspect != 0 && (suspect & !exact_byte_mask(word, b'\t')) != 0 {
            return false;
        }
    }
    tail.iter().all(|&b| is_field_vchar(b))
}

const TARGET_BIT_VCHAR: u8 = 1;
const TARGET_BIT_PCHAR: u8 = 2;
const TARGET_BIT_QCHAR: u8 = 4;

/// Single-table byte classifier for request-target validation and conservative
/// canonical origin-form detection, derived directly from
/// [`crate::uri::CANONICAL_PCHAR`] and [`crate::uri::CANONICAL_QUERY_BYTE`] so
/// the byte tables can never drift.
const TARGET_BYTE_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        let mut bits = 0u8;
        if matches!(c, 0x21..=0x7e) {
            bits |= TARGET_BIT_VCHAR;
        }
        if crate::uri::CANONICAL_PCHAR[b] {
            bits |= TARGET_BIT_PCHAR;
        }
        if crate::uri::CANONICAL_QUERY_BYTE[b] {
            bits |= TARGET_BIT_QCHAR;
        }
        table[b] = bits;
        b += 1;
    }
    table
};

#[cold]
#[inline(never)]
fn finish_non_canonical_target(rest: &[u8]) -> Result<Option<NonZeroU32>, HeadError> {
    if all_target_vchar(rest) {
        Ok(None)
    } else {
        Err(HeadError::bad("invalid byte in request target"))
    }
}

/// Validates that every byte of `target` is a visible ASCII target byte
/// (`0x21..=0x7e`) and, in the same pass, proves whether `target` is a
/// canonical ASCII origin-form target (`path` or `path?query`) matching
/// [`crate::uri::split_canonical_origin`]. Returns `Ok(Some(path_len))` ONLY
/// when strictly canonical; any `//`, `/.`, `%`, `;`, `#`, `\`, or non-origin
/// form returns `Ok(None)` without relaxing target byte validation.
#[inline]
fn validate_target_and_canonical_hint(target: &[u8]) -> Result<Option<NonZeroU32>, HeadError> {
    if target.first() != Some(&b'/') {
        return finish_non_canonical_target(target);
    }
    let mut prev_slash = true;
    let mut i = 1usize;
    while i < target.len() {
        let b = target[i];
        let cls = TARGET_BYTE_CLASS[b as usize];
        if (cls & TARGET_BIT_VCHAR) == 0 {
            return Err(HeadError::bad("invalid byte in request target"));
        }
        if (cls & TARGET_BIT_PCHAR) != 0 {
            if b == b'.' && prev_slash {
                return finish_non_canonical_target(&target[i + 1..]);
            }
            prev_slash = false;
        } else if b == b'/' {
            if prev_slash {
                return finish_non_canonical_target(&target[i + 1..]);
            }
            prev_slash = true;
        } else if b == b'?' {
            let mut q = i + 1;
            while q < target.len() {
                let qcls = TARGET_BYTE_CLASS[target[q] as usize];
                if (qcls & TARGET_BIT_VCHAR) == 0 {
                    return Err(HeadError::bad("invalid byte in request target"));
                }
                if (qcls & TARGET_BIT_QCHAR) == 0 {
                    return finish_non_canonical_target(&target[q + 1..]);
                }
                q += 1;
            }
            return Ok(u32::try_from(i).ok().and_then(NonZeroU32::new));
        } else {
            return finish_non_canonical_target(&target[i + 1..]);
        }
        i += 1;
    }
    Ok(u32::try_from(target.len()).ok().and_then(NonZeroU32::new))
}

/// SWAR word at a time validation that every byte is a visible ASCII character
/// in `0x21..=0x7e` (valid HTTP/1.1 request target bytes).
#[inline]
pub fn all_target_vchar(bytes: &[u8]) -> bool {
    let (chunks, tail) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_le_bytes(chunk);
        let lo = word & SWAR_M7F;
        // Flags every lane with `b <= 0x20 || b >= 0x7f` with zero cross lane carries.
        let bad = (word | (lo + SWAR_LO) | !(lo + SWAR_ADD5F)) & SWAR_HI;
        if bad != 0 {
            return false;
        }
    }
    tail.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

/// Splits an absolute-form HTTP/HTTPS target into `(scheme, rest_after_scheme_sep)`.
fn split_http_scheme(target: &[u8]) -> Option<(&[u8], &[u8])> {
    if !matches!(target.first(), Some(b'h' | b'H')) {
        return None;
    }
    if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
        return Some((&target[..4], &target[7..]));
    }
    if target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://") {
        return Some((&target[..5], &target[8..]));
    }
    None
}

/// Whether two validated `host[:port]` authorities match under RFC 3986
/// section 6.2.3 scheme-based normalization (case-insensitive, with the
/// scheme's default port implied). Allocates nothing.
pub fn same_authority(a: &[u8], b: &[u8], scheme: Option<&[u8]>) -> bool {
    let default = match scheme {
        Some(s) if s.eq_ignore_ascii_case(b"http") => Some(&b":80"[..]),
        Some(s) if s.eq_ignore_ascii_case(b"https") => Some(&b":443"[..]),
        _ => None,
    };
    let a = default.and_then(|port| a.strip_suffix(port)).unwrap_or(a);
    let b = default.and_then(|port| b.strip_suffix(port)).unwrap_or(b);
    a.eq_ignore_ascii_case(b)
}

/// `uri-host [ ":" port ]` with a conservative character set: registered
/// names, IPv4, and bracketed IPv6 (RFC 9110 section 7.2, RFC 3986 section 3.2).
/// Rejects empty labels (leading `.`, consecutive `..`, multiple trailing `.`),
/// invalid IPv6 literals, port `0`, and leading-zero ports (`:00443`); anything
/// ambiguous could confuse routing or cache keys.
pub fn valid_host(host: &[u8]) -> bool {
    let len = host.len();
    if len == 0 || len > 255 {
        return false;
    }
    if host[0] == b'[' {
        let Some(close) = host.iter().position(|&b| b == b']') else {
            return false;
        };
        let inside = &host[1..close];
        if std::str::from_utf8(inside)
            .ok()
            .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
            .is_none()
        {
            return false;
        }
        return valid_optional_port(&host[close + 1..]);
    }
    // Single-pass DNS host + optional `:port` check (RFC 9110 section 7.2,
    // RFC 1035 section 2.3.4): allows at most one trailing DNS root dot,
    // requires every label to be 1..=63 bytes of ASCII alphanumeric / `-` / `_`,
    // total host (without optional trailing dot) <= 253 bytes.
    let mut i = 0usize;
    let mut label_len = 0usize;
    while i < len {
        let b = host[i];
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            label_len += 1;
            if label_len > 63 {
                return false;
            }
            i += 1;
        } else if b == b'.' {
            if label_len == 0 {
                return false;
            }
            label_len = 0;
            i += 1;
        } else if b == b':' {
            break;
        } else {
            return false;
        }
    }
    // `i` is the byte length of the host part before `:port` (or end).
    if i == 0 {
        return false;
    }
    // Host length excluding an optional single trailing dot must be 1..=253.
    let host_len = if label_len == 0 { i - 1 } else { i };
    if host_len == 0 || host_len > 253 {
        return false;
    }
    valid_optional_port(&host[i..])
}

#[inline]
fn valid_optional_port(port: &[u8]) -> bool {
    if port.is_empty() {
        return true;
    }
    let digits = &port[1..];
    // Reject `:`, `:0`, `:00443`, non-digits, and ports > 65535.
    if port[0] != b':' || digits.is_empty() || digits.len() > 5 || digits[0] == b'0' {
        return false;
    }
    let mut val = 0u32;
    for &b in digits {
        if !b.is_ascii_digit() {
            return false;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    val >= 1 && val <= u32::from(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(text: &str) -> Result<RequestHead, HeadError> {
        let mut head = RequestHead::new();
        match head.parse(text.as_bytes(), &Limits::default())? {
            Some(n) => {
                assert_eq!(n, text.len(), "head length");
                Ok(head)
            }
            None => panic!("incomplete: {text:?}"),
        }
    }

    fn rejects(text: &str, status: u16) {
        match request(text) {
            Err(e) => assert_eq!(e.status, status, "{text:?}: {}", e.reason),
            Ok(_) => panic!("accepted {text:?}"),
        }
    }

    #[test]
    fn target_byte_class_matches_uri_canonical_tables() {
        for b in 0u8..=255 {
            let cls = TARGET_BYTE_CLASS[b as usize];
            assert_eq!(
                (cls & TARGET_BIT_VCHAR) != 0,
                (0x21..=0x7e).contains(&b),
                "VCHAR mismatch for 0x{b:02x}"
            );
            assert_eq!(
                (cls & TARGET_BIT_PCHAR) != 0,
                crate::uri::CANONICAL_PCHAR[b as usize],
                "PCHAR mismatch for 0x{b:02x}"
            );
            assert_eq!(
                (cls & TARGET_BIT_PCHAR) != 0,
                crate::uri::is_canonical_pchar(b),
                "is_canonical_pchar mismatch for 0x{b:02x}"
            );
            assert_eq!(
                (cls & TARGET_BIT_QCHAR) != 0,
                crate::uri::CANONICAL_QUERY_BYTE[b as usize],
                "QCHAR mismatch for 0x{b:02x}"
            );
        }
    }

    #[test]
    fn parses_a_simple_get() {
        let head =
            request("GET /a?b=c HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n").unwrap();
        assert_eq!(head.method(), b"GET");
        assert_eq!(head.target(), b"/a?b=c");
        assert_eq!(head.version(), Version::Http11);
        assert_eq!(head.host(), Some(&b"example.com"[..]));
        assert_eq!(head.framing(), Framing::None);
        assert!(head.keep_alive());
        assert_eq!(head.header(b"ACCEPT"), Some(&b"*/*"[..]));
    }

    #[test]
    fn waits_for_the_blank_line() {
        let mut head = RequestHead::new();
        assert_eq!(
            head.parse(b"GET / HTTP/1.1\r\nHost: a\r\n", &Limits::default())
                .unwrap(),
            None
        );
        assert_eq!(
            head.parse(b"GET / HTTP/1.1\r\nHost: a\r\n\r", &Limits::default())
                .unwrap(),
            None
        );
    }

    #[test]
    fn skips_leading_empty_lines() {
        let mut head = RequestHead::new();
        let text = b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(
            head.parse(text, &Limits::default()).unwrap(),
            Some(text.len())
        );
    }

    #[test]
    fn trims_optional_whitespace_around_values() {
        let head = request("GET / HTTP/1.1\r\nHost:  a  \r\nX-Test:\tv \t\r\n\r\n").unwrap();
        assert_eq!(head.host(), Some(&b"a"[..]));
        assert_eq!(head.header(b"x-test"), Some(&b"v"[..]));
    }

    #[test]
    fn content_length_and_chunked_framing() {
        let head = request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 42\r\n\r\n").unwrap();
        assert_eq!(head.framing(), Framing::Length(42));
        let head =
            request("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert_eq!(head.framing(), Framing::Chunked);
        let head = request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\n").unwrap();
        assert_eq!(head.framing(), Framing::Length(5));
    }

    // One test per smuggling vector, so a regression names the attack.

    #[test]
    fn smuggling_te_with_cl() {
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
        );
    }

    #[test]
    fn smuggling_conflicting_content_length() {
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4, 5\r\n\r\n",
            400,
        );
    }

    #[test]
    fn smuggling_signed_or_spaced_content_length() {
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +4\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4 4\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x4\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n",
            400,
        );
    }

    #[test]
    fn smuggling_non_final_chunked() {
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            400,
        );
    }

    #[test]
    fn smuggling_obfuscated_transfer_encoding() {
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \"chunked\"\r\n\r\n",
            400,
        );
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n x\r\n\r\n",
            400,
        );
    }

    #[test]
    fn unsupported_transfer_coding_is_501() {
        rejects(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            501,
        );
    }

    #[test]
    fn drip_fed_head_resumes_scanning() {
        let text = b"GET /slow HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n";
        let mut head = RequestHead::new();
        for end in 1..text.len() {
            assert_eq!(
                head.parse(&text[..end], &Limits::default()).unwrap(),
                None,
                "at {end}"
            );
        }
        assert_eq!(
            head.parse(text, &Limits::default()).unwrap(),
            Some(text.len())
        );
        assert_eq!(head.target(), b"/slow");
        // The next request on the connection starts a fresh scan.
        let next = b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(
            head.parse(next, &Limits::default()).unwrap(),
            Some(next.len())
        );
    }

    #[test]
    fn smuggling_te_on_http10() {
        rejects("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", 400);
    }

    #[test]
    fn smuggling_bare_line_endings() {
        rejects("GET / HTTP/1.1\nHost: a\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a\rX: b\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a\r\nX: b\n\r\n", 400);
    }

    #[test]
    fn smuggling_obs_fold() {
        rejects("GET / HTTP/1.1\r\nHost: a\r\nX: b\r\n c\r\n\r\n", 400);
    }

    #[test]
    fn smuggling_control_bytes_in_values() {
        rejects("GET / HTTP/1.1\r\nHost: a\r\nX: b\x00c\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a\r\nX: b\x7fc\r\n\r\n", 400);
    }

    #[test]
    fn host_rules() {
        rejects("GET / HTTP/1.1\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a b\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a/b\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: a:99999x\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: [::1]:0\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com:00000\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: .\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: ..\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: ..:80\r\n\r\n", 400);
        assert!(request("GET / HTTP/1.1\r\nHost: example.com.\r\n\r\n").is_ok());
        assert!(request("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n").is_ok());
        assert!(request("GET / HTTP/1.0\r\n\r\n").is_ok());
    }

    #[test]
    fn request_line_rules() {
        rejects("GET  / HTTP/1.1\r\nHost: a\r\n\r\n", 400);
        rejects("GET / HTTP/1.1 \r\nHost: a\r\n\r\n", 400);
        rejects("G(T / HTTP/1.1\r\nHost: a\r\n\r\n", 400);
        let mut head = RequestHead::new();
        let err = head
            .parse(b"GET /\x80 HTTP/1.1\r\nHost: a\r\n\r\n", &Limits::default())
            .unwrap_err();
        assert_eq!(err.status, 400);
        rejects("GET / HTTP/2.0\r\nHost: a\r\n\r\n", 505);
        rejects("GET / FOO/1.1\r\nHost: a\r\n\r\n", 400);
    }

    #[test]
    fn limits_map_to_414_and_431() {
        let long_target = format!("GET /{} HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(9000));
        rejects(&long_target, 414);
        let many = format!(
            "GET / HTTP/1.1\r\nHost: a\r\n{}\r\n",
            "X: y\r\n".repeat(200)
        );
        rejects(&many, 431);
        let mut head = RequestHead::new();
        let huge = format!("GET / HTTP/1.1\r\nHost: a\r\nX: {}", "y".repeat(70_000));
        assert_eq!(
            head.parse(huge.as_bytes(), &Limits::default())
                .unwrap_err()
                .status,
            431
        );
    }

    #[test]
    fn expectations() {
        let head = request(
            "PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n",
        )
        .unwrap();
        assert!(head.expect_continue());
        rejects("PUT / HTTP/1.1\r\nHost: a\r\nExpect: magic\r\n\r\n", 417);
    }

    #[test]
    fn connection_tokens_and_keep_alive() {
        let head = request(
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: close, X-Secret, Host\r\nX-Secret: 1\r\n\r\n",
        )
        .unwrap();
        assert!(!head.keep_alive());
        assert!(head.is_hop_by_hop(b"x-secret"));
        assert!(head.is_hop_by_hop(b"Transfer-Encoding"));
        assert!(
            head.is_hop_by_hop(b"HTTP2-Settings"),
            "HTTP2-Settings must be stripped even without Connection nomination"
        );
        assert!(
            !head.is_hop_by_hop(b"host"),
            "Connection must not remove Host"
        );
        let head = request("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").unwrap();
        assert!(head.keep_alive());
        let head = request("GET / HTTP/1.0\r\n\r\n").unwrap();
        assert!(!head.keep_alive());
    }

    #[test]
    fn upgrade_requires_the_connection_token() {
        let head = request(
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .unwrap();
        assert_eq!(head.upgrade(), Some(&b"websocket"[..]));
        let head = request("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n").unwrap();
        assert_eq!(head.upgrade(), None);
    }

    #[test]
    fn reuses_buffers_across_requests() {
        let mut head = RequestHead::new();
        head.parse(
            b"GET /one HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n",
            &Limits::default(),
        )
        .unwrap();
        head.parse(b"GET /two HTTP/1.1\r\nHost: b\r\n\r\n", &Limits::default())
            .unwrap();
        assert_eq!(head.target(), b"/two");
        assert_eq!(head.header(b"x"), None);
    }

    fn response(text: &str) -> ResponseHead {
        let mut head = ResponseHead::new();
        assert_eq!(
            head.parse(text.as_bytes(), &Limits::default()).unwrap(),
            Some(text.len())
        );
        head
    }

    #[test]
    fn response_framing_follows_rfc_9112_section_6_3() {
        let head = response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap(), Framing::Length(3));
        assert_eq!(head.framing(b"HEAD").unwrap(), Framing::None);
        let head = response("HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap(), Framing::None);
        let head = response("HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap(), Framing::UntilClose);
        let head = response("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        let head = response("HTTP/1.1 200 OK\r\nTransfer-Encoding: deflate\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        let head = response("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        let head =
            response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        assert_eq!(head.framing(b"HEAD").unwrap_err().status, 502);
        assert!(!head.keep_alive(), "a confused upstream is never pooled");
        let head = response("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        assert!(!head.keep_alive());
        let head = response("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        let head = response("HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap_err().status, 502);
        let head = response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(head.framing(b"GET").unwrap(), Framing::Chunked);
        assert_eq!(head.framing(b"HEAD").unwrap(), Framing::None);
        let head = response("HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n");
        assert_eq!(head.content_length(), Some(5));
        assert_eq!(head.framing(b"HEAD").unwrap(), Framing::None);
    }

    #[test]
    fn host_hardening_rejects_multidot_leading_zero_ports_bad_ipv6_and_abs_uri_mismatch() {
        // Multi-dot, leading-dot, trailing double-dot, and overlong label.
        rejects("GET / HTTP/1.1\r\nHost: .example.com\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example..com\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com..\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com...\r\n\r\n", 400);
        let long_label = format!("GET / HTTP/1.1\r\nHost: {}.com\r\n\r\n", "a".repeat(64));
        rejects(&long_label, 400);
        // Leading-zero and malformed ports.
        rejects("GET / HTTP/1.1\r\nHost: example.com:080\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com:00443\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: [::1]:00443\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: example.com:65536\r\n\r\n", 400);
        // Malformed IPv6 literals.
        rejects("GET / HTTP/1.1\r\nHost: [::1::2]\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: [gggg::1]\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: [::1]junk\r\n\r\n", 400);
        rejects("GET / HTTP/1.1\r\nHost: []\r\n\r\n", 400);
        assert!(request("GET / HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n").is_ok());

        // RFC 9112 section 3.2.2: absolute-URI authority vs Host header match.
        assert!(
            request("GET http://example.com/a HTTP/1.1\r\nHost: EXAMPLE.COM:80\r\n\r\n").is_ok()
        );
        assert!(
            request("GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok()
        );
        assert!(request("GET http://[::1]:80/ HTTP/1.1\r\nHost: [::1]\r\n\r\n").is_ok());
        assert!(request("GET http://example.com/ HTTP/1.0\r\n\r\n").is_ok());
        rejects(
            "GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n",
            400,
        );
        rejects(
            "GET http://a.example:8080/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
            400,
        );
        rejects(
            "GET http://a.example/ HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
            400,
        );
        rejects(
            "GET http://a.example./ HTTP/1.1\r\nHost: a.example\r\n\r\n",
            400,
        );
        rejects(
            "GET http://user@a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
            400,
        );
        rejects(
            "GET http://a..example/ HTTP/1.1\r\nHost: a..example\r\n\r\n",
            400,
        );
    }

    #[test]
    fn connection_header_cannot_strip_protected_end_to_end_headers() {
        let protected = [
            "Origin",
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "Cache-Control",
            "Vary",
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Real-IP",
            "Forwarded",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "Host",
            "X-Frame-Options",
            "Access-Control-Allow-Origin",
            "ETag",
        ];
        let conn_line = format!(
            "Connection: close, {}, X-Disposable\r\n",
            protected.join(", ")
        );
        let req = request(&format!(
            "GET / HTTP/1.1\r\nHost: a.test\r\n{conn_line}\r\n"
        ))
        .unwrap();
        for name in protected {
            assert!(
                !req.is_hop_by_hop(name.as_bytes()),
                "request Connection: must not strip {name}"
            );
        }
        assert!(req.is_hop_by_hop(b"x-disposable"));

        let resp = response(&format!("HTTP/1.1 200 OK\r\n{conn_line}\r\n"));
        for name in protected {
            assert!(
                !resp.is_hop_by_hop(name.as_bytes()),
                "response Connection: must not strip {name}"
            );
        }
        assert!(resp.is_hop_by_hop(b"x-disposable"));
    }

    #[test]
    fn response_status_line_variants() {
        let head = response("HTTP/1.1 404\r\n\r\n");
        assert_eq!(head.status(), 404);
        assert_eq!(head.reason(), b"");
        let head =
            response("HTTP/1.1 503 Service Unavailable\r\nKeep-Alive: timeout=5, max=100\r\n\r\n");
        assert_eq!(head.keep_alive_timeout(), Some(5));
        let mut head = ResponseHead::new();
        assert!(
            head.parse(b"HTTP/1.1 20 OK\r\n\r\n", &Limits::default())
                .is_err()
        );
        assert!(
            head.parse(b"HTTP/1.1 200OK\r\n\r\n", &Limits::default())
                .is_err()
        );
        assert!(
            head.parse(b"ICY 200 OK\r\n\r\n", &Limits::default())
                .is_err()
        );
    }

    #[test]
    fn strict_decimal() {
        assert_eq!(parse_decimal(b"0"), Some(0));
        assert_eq!(parse_decimal(b"18446744073709551615"), None); // 20 digits
        assert_eq!(parse_decimal(b"9223372036854775807"), Some(i64::MAX as u64));
        assert_eq!(parse_decimal(b"+1"), None);
        assert_eq!(parse_decimal(b""), None);
    }

    #[test]
    fn response_head_reset_reuses_buffers_with_zero_allocations_after_warmup() {
        let limits = Limits::default();
        let sample_a = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 42\r\n",
            "Connection: keep-alive, X-Hop-A\r\n",
            "Keep-Alive: timeout=15\r\n",
            "X-Request-Id: req-alpha-123456\r\n",
            "\r\n",
        );
        let sample_b = concat!(
            "HTTP/1.1 201 Created\r\n",
            "Content-Type: text/plain\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: X-Hop-B\r\n",
            "\r\n",
        );

        let mut head = ResponseHead::new();
        assert!(!head.has_capacity());
        assert_eq!(
            head.parse(sample_a.as_bytes(), &limits).unwrap(),
            Some(sample_a.len())
        );
        assert!(head.has_capacity());

        let buf_ptr = head.fields.buf.as_ptr();
        let headers_ptr = head.fields.headers.as_ptr();
        let tokens_ptr = head.fields.connection_tokens.as_ptr();
        let caps = head.capacities();
        assert!(caps.0 >= sample_a.len());
        assert!(caps.1 >= 5);
        assert!(caps.2 >= 1);

        for i in 0..200 {
            head.reset();
            assert_eq!(head.scanned, 0);
            assert_eq!(head.status(), 0);
            assert!(head.headers().next().is_none());
            assert_eq!(head.fields.buf.as_ptr(), buf_ptr);
            assert_eq!(head.fields.headers.as_ptr(), headers_ptr);
            assert_eq!(head.fields.connection_tokens.as_ptr(), tokens_ptr);
            assert_eq!(head.capacities(), caps);

            if i % 2 == 0 {
                assert_eq!(
                    head.parse(sample_b.as_bytes(), &limits).unwrap(),
                    Some(sample_b.len())
                );
                assert_eq!(head.status(), 201);
                assert_eq!(head.reason(), b"Created");
                assert_eq!(head.framing(b"GET").unwrap(), Framing::Chunked);
                assert_eq!(head.keep_alive_timeout(), None);
                assert!(head.is_hop_by_hop(b"x-hop-b"));
                assert!(!head.is_hop_by_hop(b"x-hop-a"));
                assert_eq!(head.header(b"x-request-id"), None);
            } else {
                assert_eq!(
                    head.parse(sample_a.as_bytes(), &limits).unwrap(),
                    Some(sample_a.len())
                );
                assert_eq!(head.status(), 200);
                assert_eq!(head.reason(), b"OK");
                assert_eq!(head.framing(b"GET").unwrap(), Framing::Length(42));
                assert_eq!(head.keep_alive_timeout(), Some(15));
                assert!(head.is_hop_by_hop(b"x-hop-a"));
                assert!(!head.is_hop_by_hop(b"x-hop-b"));
                assert_eq!(head.header(b"x-request-id"), Some(&b"req-alpha-123456"[..]));
            }

            assert_eq!(head.fields.buf.as_ptr(), buf_ptr);
            assert_eq!(head.fields.headers.as_ptr(), headers_ptr);
            assert_eq!(head.fields.connection_tokens.as_ptr(), tokens_ptr);
            assert_eq!(head.capacities(), caps);
        }
    }

    #[test]
    fn response_head_shrink_to_caps_oversized_buffers_and_resets_state() {
        let limits = Limits::default();
        let mut raw = String::from("HTTP/1.1 200 OK\r\n");
        let tokens: Vec<String> = (0..24).map(|i| format!("X-Tok-{i}")).collect();
        raw.push_str(&format!("Connection: {}\r\n", tokens.join(", ")));
        let big_val = "v".repeat(160);
        for i in 0..90 {
            raw.push_str(&format!("X-H-{i}: {big_val}\r\n"));
        }
        raw.push_str("\r\n");
        assert!(raw.len() > 8 * 1024);

        let mut head = ResponseHead::new();
        assert_eq!(
            head.parse(raw.as_bytes(), &limits).unwrap(),
            Some(raw.len())
        );
        let (buf_cap, headers_cap, tokens_cap) = head.capacities();
        assert!(buf_cap > 8 * 1024);
        assert!(headers_cap > 64);
        assert!(tokens_cap > 16);

        head.shrink_to(8 * 1024, 64, 16);
        let (buf_cap, headers_cap, tokens_cap) = head.capacities();
        assert!(buf_cap <= 8 * 1024 && buf_cap > 0);
        assert!(headers_cap <= 64 && headers_cap > 0);
        assert!(tokens_cap <= 16 && tokens_cap > 0);
        assert_eq!(head.scanned, 0);
        assert_eq!(head.status(), 0);
        assert!(head.headers().next().is_none());

        let small =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX-Ok: 1\r\n\r\n";
        let buf_ptr = head.fields.buf.as_ptr();
        let headers_ptr = head.fields.headers.as_ptr();
        assert_eq!(head.parse(small, &limits).unwrap(), Some(small.len()));
        assert_eq!(head.fields.buf.as_ptr(), buf_ptr);
        assert_eq!(head.fields.headers.as_ptr(), headers_ptr);
        assert_eq!(head.header(b"x-ok"), Some(&b"1"[..]));
    }

    #[test]
    fn response_head_reset_clears_partial_and_malformed_state() {
        let limits = Limits::default();
        let mut head = ResponseHead::new();
        let partial = b"HTTP/1.1 200 OK\r\nX-Long-Header: 0123456789abcdefghijklmnopqrstuvwxyz\r\n";
        assert_eq!(head.parse(partial, &limits).unwrap(), None);
        assert_eq!(head.scanned, partial.len());

        head.reset();
        assert_eq!(head.scanned, 0);
        let short = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(head.parse(short, &limits).unwrap(), Some(short.len()));
        assert_eq!(head.status(), 204);

        let bad = b"HTTP/1.1 200 OK\r\nX-Valid: 1\r\nBad Header: 2\r\n\r\n";
        assert!(head.parse(bad, &limits).is_err());

        head.reset();
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(head.parse(ok, &limits).unwrap(), Some(ok.len()));
        assert_eq!(head.header(b"x-valid"), None);
        assert_eq!(head.framing(b"GET").unwrap(), Framing::Length(0));
    }

    #[test]
    fn request_head_shrink_to_caps_oversized_buffers_and_resets_state() {
        let limits = Limits::default();
        let mut raw = String::from("GET /large HTTP/1.1\r\nHost: example.com\r\n");
        let tokens: Vec<String> = (0..24).map(|i| format!("X-Tok-{i}")).collect();
        raw.push_str(&format!("Connection: {}\r\n", tokens.join(", ")));
        let big_val = "v".repeat(200);
        for i in 0..80 {
            raw.push_str(&format!("X-H-{i}: {big_val}\r\n"));
        }
        raw.push_str("\r\n");
        assert!(raw.len() > 16 * 1024);

        let mut head = RequestHead::new();
        assert!(!head.has_capacity());
        assert_eq!(
            head.parse(raw.as_bytes(), &limits).unwrap(),
            Some(raw.len())
        );
        assert!(head.has_capacity());
        let (buf_cap, headers_cap, tokens_cap) = head.capacities();
        assert!(buf_cap > 4 * 1024);
        assert!(headers_cap > 64);
        assert!(tokens_cap > 16);

        head.shrink_to(4 * 1024);
        let (buf_cap, headers_cap, tokens_cap) = head.capacities();
        assert!(buf_cap <= 4 * 1024 && buf_cap > 0);
        assert!(headers_cap <= 64 && headers_cap > 0);
        assert!(tokens_cap <= 16 && tokens_cap > 0);
        assert_eq!(head.scanned, 0);
        assert_eq!(head.method(), b"");
        assert_eq!(head.target(), b"");
        assert_eq!(head.host(), None);
        assert_eq!(head.framing(), Framing::None);
        assert!(head.headers().next().is_none());

        // Subsequent small requests reuse the shrunk buffer with zero reallocation.
        let small = b"GET /ok HTTP/1.1\r\nHost: a.test\r\nX-Ok: 1\r\n\r\n";
        let buf_ptr = head.fields.buf.as_ptr();
        let headers_ptr = head.fields.headers.as_ptr();
        assert_eq!(head.parse(small, &limits).unwrap(), Some(small.len()));
        assert_eq!(head.fields.buf.as_ptr(), buf_ptr);
        assert_eq!(head.fields.headers.as_ptr(), headers_ptr);
        assert_eq!(head.target(), b"/ok");
        assert_eq!(head.header(b"x-ok"), Some(&b"1"[..]));

        // Shrinking when already below max_cap keeps allocations intact without reallocating.
        head.shrink_to(4 * 1024);
        assert_eq!(head.fields.buf.as_ptr(), buf_ptr);
        assert_eq!(head.fields.headers.as_ptr(), headers_ptr);

        // Passing 0 releases every heap allocation.
        head.shrink_to(0);
        assert!(!head.has_capacity());
        assert_eq!(head.capacities(), (0, 0, 0));
        assert_eq!(head.parse(small, &limits).unwrap(), Some(small.len()));
        assert_eq!(head.target(), b"/ok");
    }

    #[test]
    fn request_head_compact_preserves_parsed_fields_and_trims_excess_capacity() {
        let limits = Limits::default();
        let mut head = RequestHead::new();

        // Compacting an empty head is a safe no-op.
        head.compact();
        assert_eq!(head.capacities(), (0, 0, 0));

        // Grow buf, headers, and connection_tokens with a large request first.
        let mut big = String::from("GET /large HTTP/1.1\r\nHost: example.com\r\n");
        let tokens: Vec<String> = (0..24).map(|i| format!("X-Tok-{i}")).collect();
        big.push_str(&format!("Connection: {}\r\n", tokens.join(", ")));
        let big_val = "v".repeat(200);
        for i in 0..80 {
            big.push_str(&format!("X-H-{i}: {big_val}\r\n"));
        }
        big.push_str("\r\n");
        assert_eq!(
            head.parse(big.as_bytes(), &limits).unwrap(),
            Some(big.len())
        );
        let (big_buf_cap, big_hdr_cap, big_tok_cap) = head.capacities();
        assert!(big_buf_cap > 16 * 1024);
        assert!(big_hdr_cap > 64);
        assert!(big_tok_cap > 16);

        // Parse a small WebSocket upgrade request into the same reused RequestHead.
        let ws = concat!(
            "GET /ws/chat?token=secret HTTP/1.1\r\n",
            "Host: ws.example.com:8443\r\n",
            "User-Agent: CaphAgent/1.0\r\n",
            "Referer: https://app.example.com/room/7\r\n",
            "Connection: Upgrade, X-Custom-Hop\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "\r\n"
        );
        assert_eq!(head.parse(ws.as_bytes(), &limits).unwrap(), Some(ws.len()));
        assert_eq!(
            head.capacities(),
            (big_buf_cap, big_hdr_cap, big_tok_cap),
            "reused buffers retain excess capacity prior to compact"
        );

        // Compact trims excess capacity without clearing any parsed spans.
        head.compact();
        let (buf_cap, hdr_cap, tok_cap) = head.capacities();
        assert!(
            buf_cap >= ws.len() && buf_cap < big_buf_cap,
            "expected compacted buf capacity below {big_buf_cap}, got {buf_cap}"
        );
        assert!(
            hdr_cap < big_hdr_cap && hdr_cap >= 7,
            "expected compacted headers capacity below {big_hdr_cap}, got {hdr_cap}"
        );
        assert!(
            tok_cap < big_tok_cap && tok_cap >= 1,
            "expected compacted connection_tokens capacity below {big_tok_cap}, got {tok_cap}"
        );

        assert_eq!(head.method(), b"GET");
        assert_eq!(head.target(), b"/ws/chat?token=secret");
        assert_eq!(head.version(), Version::Http11);
        assert_eq!(head.host(), Some(&b"ws.example.com:8443"[..]));
        assert_eq!(head.header(b"user-agent"), Some(&b"CaphAgent/1.0"[..]));
        assert_eq!(
            head.header(b"referer"),
            Some(&b"https://app.example.com/room/7"[..])
        );
        assert_eq!(head.upgrade(), Some(&b"websocket"[..]));
        assert!(head.is_hop_by_hop(b"upgrade"));
        assert!(head.is_hop_by_hop(b"x-custom-hop"));
    }

    // Scalar reference implementations for exhaustive SWAR differential tests.

    fn scalar_find_head_end(
        input: &[u8],
        resume: usize,
        limits: &Limits,
    ) -> Result<Option<usize>, HeadError> {
        let scan = input.len().min(limits.max_head_bytes);
        for i in resume.saturating_sub(3)..scan {
            match input[i] {
                b'\n' => {
                    if i == 0 || input[i - 1] != b'\r' {
                        return Err(HeadError::bad("bare LF"));
                    }
                    if i >= 3 && &input[i - 3..=i] == b"\r\n\r\n" {
                        return Ok(Some(i + 1));
                    }
                }
                b'\r' if i + 1 < input.len() && input[i + 1] != b'\n' => {
                    return Err(HeadError::bad("bare CR"));
                }
                0 => return Err(HeadError::bad("NUL in head")),
                _ => {}
            }
        }
        if input.len() >= limits.max_head_bytes {
            return Err(HeadError::new(431, "header section too large"));
        }
        Ok(None)
    }

    fn scalar_find_crlf(buf: &[u8], from: usize) -> Option<usize> {
        if from > buf.len() {
            return None;
        }
        buf[from..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| from + p)
    }

    fn scalar_is_tchar(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    }

    fn scalar_is_field_vchar(b: u8) -> bool {
        b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80
    }

    #[test]
    fn swar_char_predicates_match_scalar_across_all_bytes_alignments_and_pairs() {
        // Every single byte 0..=255.
        for b in 0u8..=255 {
            assert_eq!(is_tchar(b), scalar_is_tchar(b), "is_tchar({b:#x})");
            assert_eq!(
                is_field_vchar(b),
                scalar_is_field_vchar(b),
                "is_field_vchar({b:#x})"
            );
        }

        // Every byte placed at every offset 0..=23 inside buffers of lengths 1..=24,
        // covering every alignment 0..=15 and multi word boundaries.
        for len in 1..=24 {
            for pos in 0..len {
                for b in 0u8..=255 {
                    let mut buf = vec![b'a'; len];
                    buf[pos] = b;
                    assert_eq!(
                        all_field_vchar(&buf),
                        buf.iter().all(|&x| scalar_is_field_vchar(x)),
                        "all_field_vchar len={len} pos={pos} b={b:#x}"
                    );
                    assert_eq!(
                        all_target_vchar(&buf),
                        buf.iter().all(|&x| (0x21..=0x7e).contains(&x)),
                        "all_target_vchar len={len} pos={pos} b={b:#x}"
                    );
                    assert_eq!(
                        all_tchar(&buf),
                        buf.iter().all(|&x| scalar_is_tchar(x)),
                        "all_tchar len={len} pos={pos} b={b:#x}"
                    );
                    assert_eq!(
                        find_byte(&buf, b),
                        buf.iter().position(|&x| x == b),
                        "find_byte len={len} pos={pos} b={b:#x}"
                    );
                }
            }
        }

        // Adjacent byte pairs across every byte combination (all 65536 pairs) in
        // an 8 byte word to catch any possible cross lane carry interaction.
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                let word = [b'X', a, b, b'\t', 0x80, 0x7e, b' ', 0xff];
                assert_eq!(
                    all_field_vchar(&word),
                    word.iter().all(|&x| scalar_is_field_vchar(x)),
                    "field_vchar pair ({a:#x}, {b:#x})"
                );
                let target_word = [b'/', a, b, b'z', b'!', b'~', b'0', b'-'];
                assert_eq!(
                    all_target_vchar(&target_word),
                    target_word.iter().all(|&x| (0x21..=0x7e).contains(&x)),
                    "target_vchar pair ({a:#x}, {b:#x})"
                );
            }
        }
    }

    #[test]
    fn swar_find_crlf_matches_scalar_across_alignments_and_edge_cases() {
        // Test every alignment 0..=15 for CRLF placement, bare CRs, bare LFs, NULs,
        // and carry prone follow bytes (0x0e right after 0x0d).
        for prefix in 0..=16 {
            for suffix in 0..=16 {
                let mut buf = vec![b'A'; prefix];
                buf.extend_from_slice(b"\r\n");
                buf.extend(std::iter::repeat_n(b'B', suffix));
                for from in 0..=buf.len() {
                    assert_eq!(
                        find_crlf(&buf, from),
                        scalar_find_crlf(&buf, from),
                        "plain crlf prefix={prefix} suffix={suffix} from={from}"
                    );
                }

                // Bare CR followed by every tricky byte before the real CRLF.
                for &after_cr in &[0x00u8, 0x01, 0x09, 0x0c, 0x0d, 0x0e, b' ', 0x7f, 0xff] {
                    let mut tricky = vec![b'x'; prefix];
                    tricky.push(b'\r');
                    tricky.push(after_cr);
                    tricky.extend(std::iter::repeat_n(b'y', suffix));
                    tricky.extend_from_slice(b"\r\n");
                    for from in 0..=tricky.len() {
                        assert_eq!(
                            find_crlf(&tricky, from),
                            scalar_find_crlf(&tricky, from),
                            "bare cr after={after_cr:#x} prefix={prefix} suffix={suffix} from={from}"
                        );
                    }
                }
            }
        }

        // Truncated and no CRLF buffers of lengths 0..=24.
        for len in 0..=24 {
            let mut buf = vec![b'k'; len];
            assert_eq!(find_crlf(&buf, 0), scalar_find_crlf(&buf, 0));
            if len > 0 {
                buf[len - 1] = b'\r';
                assert_eq!(find_crlf(&buf, 0), scalar_find_crlf(&buf, 0));
                buf[len - 1] = b'\n';
                assert_eq!(find_crlf(&buf, 0), scalar_find_crlf(&buf, 0));
            }
        }
    }

    #[test]
    fn swar_find_head_end_matches_scalar_across_bytes_alignments_splits_and_limits() {
        let default_limits = Limits::default();

        // 1. Valid heads across alignments 0..=15 and every split resume 0..=len.
        for pad in 0..=15 {
            let mut input = b"GET /".to_vec();
            input.extend(std::iter::repeat_n(b'p', pad));
            input.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\nX-Obs: \x80\xff\t \r\n\r\nBODY");
            for trunc in 0..=input.len() {
                let slice = &input[..trunc];
                for resume in 0..=slice.len() {
                    assert_eq!(
                        find_head_end(slice, resume, &default_limits),
                        scalar_find_head_end(slice, resume, &default_limits),
                        "valid pad={pad} trunc={trunc} resume={resume}"
                    );
                }
            }
        }

        // 2. Every single byte 0..=255 injected at every alignment 0..=15 before CRLFCRLF,
        // checking exact error status/reason parity with scalar reference.
        for pos in 0..=15 {
            for b in 0u8..=255 {
                let mut input = vec![b'A'; 16];
                input[pos] = b;
                input.extend_from_slice(b"\r\n\r\n");
                for resume in [0, pos, pos.saturating_add(1), input.len()] {
                    let r = resume.min(input.len());
                    assert_eq!(
                        find_head_end(&input, r, &default_limits),
                        scalar_find_head_end(&input, r, &default_limits),
                        "inject pos={pos} b={b:#x} resume={r}"
                    );
                }
            }
        }

        // 3. Smuggling & carry prone sequences (bare LF, bare CR, NUL, \r\r\n, \r\x0e,
        // \n\x0b, \x00\x01, obs text, leading CRLFCRLF) at every alignment and split.
        let patterns: &[&[u8]] = &[
            b"\r\n\r\n",
            b"\r\n\r\nEXTRA",
            b"\n",
            b"\r",
            b"\rX",
            b"\r\x0e\r\n\r\n",
            b"\n\x0b\r\n\r\n",
            b"\x00\x01\r\n\r\n",
            b"\r\r\n\r\n",
            b"\r\n\n\r\n",
            b"\r\n\x00\r\n\r\n",
            b"\r\n\r\x00\r\n\r\n",
            b"\r\n\r",
            b"\x80\xfe\xff\r\n\r\n",
        ];
        for &pat in patterns {
            for prefix in 0..=15 {
                let mut input = vec![b'h'; prefix];
                input.extend_from_slice(pat);
                for trunc in 0..=input.len() {
                    let slice = &input[..trunc];
                    for resume in 0..=slice.len() {
                        assert_eq!(
                            find_head_end(slice, resume, &default_limits),
                            scalar_find_head_end(slice, resume, &default_limits),
                            "pattern={pat:?} prefix={prefix} trunc={trunc} resume={resume}"
                        );
                    }
                }
            }
        }

        // 4. Exact `max_head_bytes` boundary parity (including CR at `scan - 1`
        // followed by LF vs non LF at `scan`).
        for max_head in 1..=24 {
            let lim = Limits {
                max_head_bytes: max_head,
                ..default_limits
            };
            for &tail in &[b"\r\n\r\n" as &[u8], b"\rX\r\n", b"\r\n\rX", b"\r\x00\r\n"] {
                for prefix in 0..=16 {
                    let mut input = vec![b'Z'; prefix];
                    input.extend_from_slice(tail);
                    for resume in 0..=input.len() {
                        assert_eq!(
                            find_head_end(&input, resume, &lim),
                            scalar_find_head_end(&input, resume, &lim),
                            "limit={max_head} prefix={prefix} tail={tail:?} resume={resume}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn swar_full_request_parse_handles_obs_text_tabs_and_every_split_point() {
        let raw = b"POST /api/v1/items?k=1&v=2 HTTP/1.1\r\nHost: example.com:8443\r\nX-Tab: a\tb\tc\r\nX-Obs: \x80\xfe\xff\r\nContent-Length: 5\r\n\r\nhello";
        let head_len = raw.len() - 5;
        let limits = Limits::default();

        // Single split at every possible byte boundary 0..=head_len.
        for split in 0..=head_len {
            let mut head = RequestHead::new();
            if split < head_len {
                assert_eq!(head.parse(&raw[..split], &limits).unwrap(), None);
            }
            assert_eq!(head.parse(raw, &limits).unwrap(), Some(head_len));
            assert_eq!(head.method(), b"POST");
            assert_eq!(head.target(), b"/api/v1/items?k=1&v=2");
            assert_eq!(head.host(), Some(&b"example.com:8443"[..]));
            assert_eq!(head.header(b"x-tab"), Some(&b"a\tb\tc"[..]));
            assert_eq!(head.header(b"x-obs"), Some(&b"\x80\xfe\xff"[..]));
            assert_eq!(head.framing(), Framing::Length(5));
        }

        // Control bytes 0x00..=0x1f except HTAB (0x09) and DEL (0x7f) must all fail.
        for b in 0u8..=255 {
            let mut req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Val: 0123456789".to_vec();
            req.push(b);
            req.extend_from_slice(b"abcdefgh\r\n\r\n");
            let mut head = RequestHead::new();
            let res = head.parse(&req, &limits);
            if scalar_is_field_vchar(b) {
                assert!(res.is_ok(), "expected byte {b:#x} to be accepted");
            } else {
                assert_eq!(
                    res.unwrap_err().status,
                    400,
                    "expected byte {b:#x} to be rejected with 400"
                );
            }
        }
    }

    #[test]
    fn canonical_origin_hint_matches_split_canonical_origin_with_zero_false_positives() {
        let limits = Limits::default();

        // 1. Verify default/reset RequestHead reports None.
        let mut head = RequestHead::new();
        assert_eq!(head.canonical_origin(), None);

        // 2. Canonical and non-canonical target corpus, including all tricky
        //    security vectors (`/..`, `/.`, `//`, `%2f`, `;`, `#`, controls).
        let targets: &[&[u8]] = &[
            b"/",
            b"/?",
            b"/baseline11?a=13&b=42",
            b"/a/b/c",
            b"/a/b.txt",
            b"/a/b..",
            b"/a/b?k=v&x=y/z;p?q",
            b"/v1.2/users:list/@me~-_!$&'()*+,=",
            // Non-canonical targets that MUST return None (zero false positives).
            b"/.",
            b"/..",
            b"/a/.",
            b"/a/..",
            b"/a/.hidden",
            b"/.well-known/acme-challenge/tok",
            b"//",
            b"/a//b",
            b"/a/b//",
            b"/%2f",
            b"/a%2fb",
            b"/a%20b",
            b"/a;p=1",
            b"/..;x/admin",
            b"/a\\b",
            b"/a#frag",
            b"/a?k=v#frag",
            b"/a?k=%20",
            b"/a?k=[1]",
            b"http://localhost/baseline11?a=1",
            b"*",
            b"localhost:8080",
        ];

        for &target in targets {
            let mut raw = Vec::new();
            raw.extend_from_slice(b"GET ");
            raw.extend_from_slice(target);
            raw.extend_from_slice(b" HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let parsed_len = head.parse(&raw, &limits).unwrap();
            assert_eq!(parsed_len, Some(raw.len()));
            assert_eq!(
                head.canonical_origin(),
                crate::uri::split_canonical_origin(target),
                "canonical_origin mismatch for {:?}",
                String::from_utf8_lossy(target)
            );
        }

        head.reset();
        assert_eq!(head.canonical_origin(), None);

        // 3. Exhaustive single-byte check across all 256 byte values in both
        //    path position (`/X`, `/a/X`, `/aX`) and query position (`/a?X`, `/a?k=X`).
        for b in 0u8..=255 {
            for pattern in [
                vec![b'/', b],
                vec![b'/', b'a', b'/', b],
                vec![b'/', b'a', b],
                vec![b'/', b'a', b'?', b],
                vec![b'/', b'a', b'?', b'k', b'=', b],
                vec![b'/', b'.', b],
                vec![b'/', b'/', b],
            ] {
                let valid_vchar = pattern.iter().all(|&x| (0x21..=0x7e).contains(&x));
                let res = validate_target_and_canonical_hint(&pattern);
                if !valid_vchar {
                    assert!(
                        res.is_err(),
                        "invalid target byte {b:#x} in {pattern:?} must fail"
                    );
                } else {
                    let hint = res.unwrap().map(|n| {
                        let n = n.get() as usize;
                        let q = if n < pattern.len() {
                            &pattern[n + 1..]
                        } else {
                            &[][..]
                        };
                        (&pattern[..n], q)
                    });
                    assert_eq!(
                        hint,
                        crate::uri::split_canonical_origin(&pattern),
                        "hint mismatch for b={b:#x} pattern={pattern:?}"
                    );
                }
            }
        }
    }
}
