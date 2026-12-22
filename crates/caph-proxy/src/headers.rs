//! Which header fields cross the proxy, and how.
//!
//! Upstream-bound requests: hop-by-hop fields and fields named by `Connection`
//! are dropped (RFC 9110 section 7.6.1), `X-Forwarded-*` are overwritten
//! unless the peer is a trusted proxy, other claims about the client's
//! address or scheme are dropped from untrusted peers, names with `_` and
//! `Proxy` never pass, `Via` gets our hop, framing is written by us, and
//! `header_up` rules apply (a `Host` rule replaces ours). Client-bound responses: the same
//! hop-by-hop filtering, then `header_down` rules, then the site's `header`
//! rules (a site rule wins over a proxy rule for the same field).

use caph_config::{HeaderAction, HeaderOp, RequestVars};
use caph_http::h1::{Framing, write};

use crate::downstream::FieldSink;

/// Our hop in `Via` (RFC 9110 section 7.6.3), a pseudonym rather than a version.
const VIA: &[u8] = b"1.1 caph";

/// Fields we always generate ourselves on requests to upstreams.
const REGENERATED_UP: &[&[u8]] = &[
    b"host",
    b"x-forwarded-for",
    b"x-forwarded-proto",
    b"x-forwarded-host",
    b"via",
    b"expect",
];

/// Client-sent fields that claim to describe the client, its connection
/// (address, scheme, port), or an alternate target host/path. Frameworks and
/// web servers trust them as if a proxy had set them (Rack, Spring's
/// ForwardedHeaderFilter, Symfony, IIS/ASP.NET, gunicorn), so from anyone but
/// a trusted proxy they are forgeries that can poison shared caches or bypass
/// path/host rules: our own `X-Forwarded-*` are then the only such facts the
/// upstream sees.
const CLIENT_CLAIMS: &[&[u8]] = &[
    b"forwarded", // RFC 7239
    b"forwarded-for",
    b"x-forwarded",
    b"x-forwarded-ssl",
    b"x-forwarded-scheme",
    b"x-forwarded-port",
    b"x-forwarded-server",
    b"x-forwarded-prefix",
    b"x-original-forwarded-for",
    b"x-original-url",
    b"x-rewrite-url",
    b"x-host",
    b"x-http-host-override",
    b"x-original-host",
    b"x-url-scheme",
    b"front-end-https",
    b"x-real-ip",
    b"x-client-ip",
    b"client-ip",
    b"true-client-ip",
    b"x-cluster-client-ip",
    b"cf-connecting-ip",
    b"fastly-client-ip",
    b"x-forwarded-protocol",
    b"x-forwarded-uri",
    b"x-original-uri",
    b"x-http-destinationurl",
    b"x-custom-ip-authorization",
    b"x-envoy-external-address",
    b"fly-client-ip",
    b"x-azure-clientip",
    b"x-vercel-forwarded-for",
];

/// Whether a client field never reaches an upstream, trusted peer or not.
/// `Proxy` is httpoxy (CVE-2016-5385: CGI turns it into HTTP_PROXY). A name
/// with `_` collides with its `-` spelling in CGI and WSGI environments
/// (`X_Forwarded_For` and `X-Forwarded-For` both become
/// HTTP_X_FORWARDED_FOR), so it could shadow a field we set; nginx drops
/// these by default for the same reason.
fn never_forwarded(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"proxy") || name.contains(&b'_')
}

/// Whether a client request header is stripped before forwarding to an
/// upstream: RFC 9110 section 7.6.1 hop-by-hop fields, `Proxy`/underscore
/// names, or forged forwarding/routing claims from an untrusted peer. Shared
/// with the cache so `Vary` keys match the headers the upstream actually sees.
pub(crate) fn is_stripped_client_header(name: &[u8], trusted: bool, is_hop_by_hop: bool) -> bool {
    is_hop_by_hop
        || never_forwarded(name)
        || (!trusted
            && (CLIENT_CLAIMS.iter().any(|c| name.eq_ignore_ascii_case(c))
                || is_regenerated_forwarding(name)))
}

/// Forwarding headers Caph always regenerates for upstream requests.
pub(crate) fn is_regenerated_forwarding(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"x-forwarded-for")
        || name.eq_ignore_ascii_case(b"x-forwarded-proto")
        || name.eq_ignore_ascii_case(b"x-forwarded-host")
}

/// Computes the exact `(X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host)`
/// values Caph will send upstream. Shared by `write_upstream_request` and the
/// response cache so `Vary` evaluation matches the upstream-visible headers
/// (RFC 9111 section 4.1). Allocates nothing for untrusted peers or when a
/// trusted peer sent no `X-Forwarded-For` header.
pub(crate) fn effective_forwarding<'h, 'a>(
    client_headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone,
    is_hop_by_hop: impl Fn(&[u8]) -> bool,
    trusted: bool,
    client_ip: &'a [u8],
    scheme: &'a [u8],
    host: &'a [u8],
    xff_buf: &'a mut Vec<u8>,
) -> (&'a [u8], &'a [u8], &'a [u8])
where
    'h: 'a,
{
    let existing = |target: &'static [u8]| {
        let hop = &is_hop_by_hop;
        client_headers
            .clone()
            .filter(move |(n, _)| !hop(n) && n.eq_ignore_ascii_case(target))
            .map(|(_, v)| v)
    };
    let xff = if trusted && existing(b"x-forwarded-for").next().is_some() {
        xff_buf.clear();
        for value in existing(b"x-forwarded-for") {
            xff_buf.extend_from_slice(value);
            xff_buf.extend_from_slice(b", ");
        }
        xff_buf.extend_from_slice(client_ip);
        xff_buf.as_slice()
    } else {
        client_ip
    };
    let xfp = if trusted {
        existing(b"x-forwarded-proto").next().unwrap_or(scheme)
    } else {
        scheme
    };
    let xfh = if trusted {
        existing(b"x-forwarded-host").next().unwrap_or(host)
    } else {
        host
    };
    (xff, xfp, xfh)
}

/// Header rules in application order; later rules override earlier ones.
pub struct Rules<'a> {
    sets: [&'a [HeaderOp]; 2],
}

impl<'a> Rules<'a> {
    pub fn new(first: &'a [HeaderOp], second: &'a [HeaderOp]) -> Rules<'a> {
        Rules {
            sets: [first, second],
        }
    }

    fn ops(&self) -> impl Iterator<Item = &'a HeaderOp> {
        self.sets.into_iter().flatten()
    }

    /// True when a Set or Remove rule replaces every incoming field of this name.
    pub(crate) fn overrides(&self, name: &[u8]) -> bool {
        self.ops().any(|op| {
            matches!(op.action, HeaderAction::Set | HeaderAction::Remove)
                && name.eq_ignore_ascii_case(op.name.as_bytes())
        })
    }

    /// Marks the `?Name` rules whose field the message already carries (bit
    /// `i` for the `i`th rule), so [`Self::write`] leaves them out.
    pub(crate) fn mark_present(&self, name: &[u8], present: &mut u64) {
        for (i, op) in self.ops().enumerate().take(64) {
            if op.action == HeaderAction::Default && name.eq_ignore_ascii_case(op.name.as_bytes()) {
                *present |= 1 << i;
            }
        }
    }

    /// Writes the rules' own fields: the last Set per name, every Add, and a
    /// `?Name` field only where the message and the other rules have none.
    pub(crate) fn write(
        &self,
        out: &mut dyn FieldSink,
        vars: &RequestVars<'_>,
        scratch: &mut String,
        present: u64,
    ) {
        let ops: Vec<&HeaderOp> = self.ops().collect();
        for (i, op) in ops.iter().enumerate() {
            let same = |other: &&&HeaderOp| other.name.eq_ignore_ascii_case(&op.name);
            let skip = match op.action {
                HeaderAction::Remove => true,
                HeaderAction::Set => ops[i + 1..]
                    .iter()
                    .filter(same)
                    .any(|later| matches!(later.action, HeaderAction::Set | HeaderAction::Remove)),
                HeaderAction::Add => false,
                HeaderAction::Default => {
                    i >= 64
                        || present & (1 << i) != 0
                        || ops
                            .iter()
                            .filter(same)
                            .any(|other| other.action != HeaderAction::Default)
                        || ops[i + 1..].iter().any(|later| same(&later))
                }
            };
            if skip {
                continue;
            }
            scratch.clear();
            op.value.render(vars, scratch);
            out.field(op.name.as_bytes(), scratch.as_bytes());
        }
    }
}

/// HTTP/1 header lines into a buffer.
pub struct Lines<'a>(pub &'a mut Vec<u8>);

impl FieldSink for Lines<'_> {
    fn field(&mut self, name: &[u8], value: &[u8]) {
        write::header(self.0, name, value);
    }
}

/// Where an upstream request head goes: HTTP/1.1 bytes ([`Lines`]) or
/// HTTP/2 fields (`crate::h2up::RequestFields`). The `Host` field arrives
/// through [`FieldSink::field`] like any other; HTTP/2 turns it into
/// `:authority`.
pub trait RequestSink: FieldSink {
    fn request_line(&mut self, method: &[u8], target: &[u8]);
    /// The body's framing, which each protocol expresses its own way.
    fn framing(&mut self, framing: Framing);
    /// `Connection: upgrade` and `Upgrade: websocket` (HTTP/1.1 only).
    fn websocket(&mut self);
    fn end(&mut self);
}

impl RequestSink for Lines<'_> {
    fn request_line(&mut self, method: &[u8], target: &[u8]) {
        write::request_line(self.0, method, target);
    }

    fn framing(&mut self, framing: Framing) {
        match framing {
            Framing::Length(n) => write::content_length(self.0, n),
            Framing::Chunked => write::header(self.0, b"Transfer-Encoding", b"chunked"),
            Framing::None | Framing::UntilClose => {}
        }
    }

    fn websocket(&mut self) {
        write::header(self.0, b"Connection", b"upgrade");
        write::header(self.0, b"Upgrade", b"websocket");
    }

    fn end(&mut self) {
        write::end_head(self.0);
    }
}

pub struct UpstreamRequest<'a> {
    pub method: &'a [u8],
    /// Encoded canonical path plus query.
    pub target: &'a str,
    /// Host header value to send (the client's, port included).
    pub host: &'a [u8],
    pub client_ip: &'a str,
    pub scheme: &'a str,
    /// Whether the peer is a trusted proxy whose forwarding headers we extend.
    pub trusted: bool,
    pub framing: Framing,
    /// Send `Connection: upgrade` and `Upgrade: websocket`.
    pub websocket: bool,
    /// A `Sec-WebSocket-Key` of ours, for a client whose protocol has none
    /// (an HTTP/2 or HTTP/3 extended CONNECT); replaces any it sent.
    pub websocket_key: Option<&'a [u8]>,
}

/// Writes the request head for the upstream from the client's head.
pub fn write_upstream_request<'h, S: RequestSink>(
    out: &mut S,
    request: &UpstreamRequest<'_>,
    client_headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone,
    is_hop_by_hop: impl Fn(&[u8]) -> bool,
    rules: &Rules<'_>,
    vars: &RequestVars<'_>,
) {
    out.request_line(request.method, request.target.as_bytes());
    let mut present = 0;
    // A `header_up Host` rule's value is written with the rules below.
    write_unless_overridden(out, rules, b"Host", request.host, &mut present);
    let mut forwarded_for = Vec::new();
    let (xff, xfp, xfh) = if request.trusted {
        effective_forwarding(
            client_headers.clone(),
            &is_hop_by_hop,
            true,
            request.client_ip.as_bytes(),
            request.scheme.as_bytes(),
            request.host,
            &mut forwarded_for,
        )
    } else {
        (
            request.client_ip.as_bytes(),
            request.scheme.as_bytes(),
            request.host,
        )
    };
    let mut via = Vec::new();
    for (name, value) in client_headers {
        if is_hop_by_hop(name) {
            continue;
        }
        if name.eq_ignore_ascii_case(b"via") {
            via.extend_from_slice(value);
            via.extend_from_slice(b", ");
            continue;
        }
        if never_forwarded(name)
            || REGENERATED_UP.iter().any(|r| name.eq_ignore_ascii_case(r))
            || (!request.trusted && CLIENT_CLAIMS.iter().any(|c| name.eq_ignore_ascii_case(c)))
            || (request.websocket_key.is_some() && name.eq_ignore_ascii_case(b"sec-websocket-key"))
            || rules.overrides(name)
        {
            continue;
        }
        // Only headers actually forwarded count as present for `?Name default`
        // rules, so untrusted clients cannot suppress defaults via Connection:.
        rules.mark_present(name, &mut present);
        out.field(name, value);
    }

    // X-Forwarded-*: share one helper with cache Vary evaluation and respect
    // `is_hop_by_hop` consistently across both paths.
    write_unless_overridden(out, rules, b"X-Forwarded-For", xff, &mut present);
    write_unless_overridden(out, rules, b"X-Forwarded-Proto", xfp, &mut present);
    write_unless_overridden(out, rules, b"X-Forwarded-Host", xfh, &mut present);

    rules.mark_present(b"Via", &mut present);
    if via.is_empty() {
        out.field(b"Via", VIA);
    } else {
        via.extend_from_slice(VIA);
        out.field(b"Via", &via);
    }

    if request.websocket {
        out.websocket();
        if let Some(key) = request.websocket_key {
            out.field(b"Sec-WebSocket-Key", key);
        }
    }
    out.framing(request.framing);
    rules.write(out, vars, &mut String::new(), present);
    out.end();
}

fn write_unless_overridden(
    out: &mut dyn FieldSink,
    rules: &Rules<'_>,
    name: &[u8],
    value: &[u8],
    present: &mut u64,
) {
    if !rules.overrides(name) {
        rules.mark_present(name, present);
        out.field(name, value);
    }
}

/// Writes the fields of a client-bound response, whatever the protocol:
/// upstream fields minus hop-by-hop ones and those a rule replaces, our `Via`
/// hop when relaying, then the rules' own fields. Framing and connection
/// fields are the protocol's job (`Downstream::start`).
pub fn response_fields<'h>(
    out: &mut dyn FieldSink,
    via: bool,
    upstream_headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    is_hop_by_hop: impl Fn(&[u8]) -> bool,
    rules: &Rules<'_>,
    vars: &RequestVars<'_>,
) {
    let mut chain = Vec::new();
    let mut present = 0;
    for (name, value) in upstream_headers {
        if via && name.eq_ignore_ascii_case(b"via") {
            chain.extend_from_slice(value);
            chain.extend_from_slice(b", ");
            rules.mark_present(name, &mut present);
            continue;
        }
        // An upstream's Alt-Svc advertises the upstream's own endpoints, not
        // ours (RFC 7838); we add our own HTTP/3 advertisement per port.
        if is_hop_by_hop(name)
            || rules.overrides(name)
            || (via && name.eq_ignore_ascii_case(b"alt-svc"))
        {
            continue;
        }
        rules.mark_present(name, &mut present);
        out.field(name, value);
    }
    if via {
        if chain.is_empty() {
            out.field(b"Via", VIA);
        } else {
            chain.extend_from_slice(VIA);
            out.field(b"Via", &chain);
        }
    }
    rules.write(out, vars, &mut String::new(), present);
}

/// Whether every site response header rule is static (literal value, no
/// `{var}` request placeholders) and does not replace or remove `Date`
/// (which static fast paths emit from the 1-second thread-local cache).
pub(crate) fn is_static_response_rules(site_rules: &[HeaderOp]) -> bool {
    site_rules.iter().all(|op| {
        op.value.as_literal().is_some()
            && !(matches!(op.action, HeaderAction::Set | HeaderAction::Remove)
                && op.name.eq_ignore_ascii_case("date"))
    })
}

/// Trims leading and trailing SP/HTAB (RFC 9110 section 5.5, RFC 9113
/// section 8.2.1), matching `mux.rs::trim_ows` and `h2::Connection`.
pub(crate) fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// Connection-specific fields forbidden in HTTP/2 and HTTP/3 responses
/// (RFC 9113 section 8.2.2, RFC 9114 section 4.2), matching `mux.rs`.
pub(crate) fn is_h2_connection_specific(name: &[u8]) -> bool {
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

/// Runs [`response_fields`] with static-only `site_rules` (no `Via`, no
/// hop-by-hop filtering) using empty request variables. Callers must verify
/// [`is_static_response_rules`] first.
pub(crate) fn write_static_response_fields(
    out: &mut dyn FieldSink,
    base_fields: &[(&[u8], &[u8])],
    site_rules: &[HeaderOp],
) {
    debug_assert!(is_static_response_rules(site_rules));
    const EMPTY_VARS: RequestVars<'static> = RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme: "",
        remote_host: "",
    };
    let rules = Rules::new(&[], site_rules);
    response_fields(
        out,
        false,
        base_fields.iter().copied(),
        |_| false,
        &rules,
        &EMPTY_VARS,
    );
}

/// True when `site_rules` contains a `Set` or `Remove` rule for `name`.
#[inline]
pub(crate) fn site_overrides(site_rules: &[HeaderOp], name: &[u8]) -> bool {
    site_rules.iter().any(|op| {
        matches!(op.action, HeaderAction::Set | HeaderAction::Remove)
            && name.eq_ignore_ascii_case(op.name.as_bytes())
    })
}

/// Marks any `?Name` (`Default`) rules in `site_rules` matching `name` as
/// already present in the response so [`iter_static_site_rules`] skips them.
#[inline]
pub(crate) fn mark_default_present(site_rules: &[HeaderOp], name: &[u8], present: &mut u64) {
    for (i, op) in site_rules.iter().enumerate().take(64) {
        if op.action == HeaderAction::Default && name.eq_ignore_ascii_case(op.name.as_bytes()) {
            *present |= 1 << i;
        }
    }
}

/// Iterates the effective literal `(name, value)` fields added by static
/// `site_rules` (`is_static_response_rules(site_rules)`) given the `?Name`
/// `present` bitmask, with zero heap allocation.
pub(crate) fn iter_static_site_rules(
    site_rules: &[HeaderOp],
    present: u64,
) -> impl Iterator<Item = (&[u8], &[u8])> {
    site_rules.iter().enumerate().filter_map(move |(i, op)| {
        let same = |other: &HeaderOp| other.name.eq_ignore_ascii_case(&op.name);
        let skip = match op.action {
            HeaderAction::Remove => true,
            HeaderAction::Set => site_rules[i + 1..]
                .iter()
                .filter(|o| same(o))
                .any(|later| matches!(later.action, HeaderAction::Set | HeaderAction::Remove)),
            HeaderAction::Add => false,
            HeaderAction::Default => {
                i >= 64
                    || (present & (1 << i)) != 0
                    || site_rules
                        .iter()
                        .filter(|o| same(o))
                        .any(|other| other.action != HeaderAction::Default)
                    || site_rules[i + 1..].iter().any(same)
            }
        };
        if skip {
            return None;
        }
        op.value
            .as_literal()
            .map(|literal| (op.name.as_bytes(), literal.as_bytes()))
    })
}

/// Applies static-only `site_rules` (`is_static_response_rules(site_rules)`)
/// over `base_fields` with zero heap allocations, treating `Date` as already
/// present so `?Date` rules never duplicate the cached date line.
pub(crate) fn apply_static_response_rules<'a>(
    base_fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    site_rules: &'a [HeaderOp],
    mut emit: impl FnMut(&[u8], &[u8]),
) {
    debug_assert!(is_static_response_rules(site_rules));
    if site_rules.is_empty() {
        for (name, value) in base_fields {
            emit(name, value);
        }
        return;
    }
    let mut present: u64 = 0;
    mark_default_present(site_rules, b"date", &mut present);
    for (name, value) in base_fields {
        if site_overrides(site_rules, name) {
            continue;
        }
        mark_default_present(site_rules, name, &mut present);
        emit(name, value);
    }
    for (name, value) in iter_static_site_rules(site_rules, present) {
        emit(name, value);
    }
}

#[cfg(test)]
mod tests;
