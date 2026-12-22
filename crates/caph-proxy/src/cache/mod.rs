//! The `cache` directive in front of a site's proxy routes. What may be
//! stored and served is decided by `caph-cache` (RFC 9111); this module
//! applies those decisions to one request.
//!
//! [`proxy`] looks the request up through a borrowed header view first so
//! cache hits, `only-if-cached` rejections and stale-while-revalidate hits
//! avoid copying request headers or creating [`Hooks`] and reload guards:
//! - a hit is sent by [`serve`] exactly as a relayed response would be:
//!   header rules, `Via`, compression (using lazily cached compressed body
//!   derivatives once reused) and framing for this client;
//! - `only-if-cached` with nothing stored gets 504 (RFC 9111 section 5.2.1.7);
//! - a miss while another request fetches the same key waits for that fetch
//!   (request collapsing), then looks again;
//! - anything else copies the request's fields once (the exchange writes to
//!   the client while the cache still reads them) and forwards with [`Hooks`],
//!   which `forward::exchange` calls when the response head arrives (store it,
//!   refresh a stale entry on 304, serve stale on a 5xx, invalidate after an
//!   unsafe method), on every body chunk (the stored copy) and when the
//!   upstream fails (stale-if-error, RFC 5861 section 4).
//!
//! Within `stale-while-revalidate` (RFC 5861 section 3) the stale response
//! is sent at once and one background task refreshes it
//! ([`background::revalidate`]).
//!
//! Only cached routes come here, through a boxed future, so requests on
//! other routes keep their size. Both upstream protocols run the hooks: the
//! HTTP/1.1 exchange in `forward.rs` and the HTTP/2 one in `h2up/exchange.rs`.

mod background;

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use caph_cache::{
    Cache, Conditional, Encoding, Fill, Lookup, Promote, Served, Stale, Status, Text, Writer,
};
use caph_config::{Coding, ProxySpec};
use caph_http::{buf::Scratch, h1::Framing};
use tokio::sync::watch;

use crate::{
    downstream::{BodyFailure, BodyLength, BodySource, Downstream, FieldSink, Next, ResponseStart},
    encode::{self, Adjusted},
    forward::{self, Outcome, Request},
    headers::{Rules, response_fields},
    local::{self, Local},
    pump::{PumpError, pump},
    runtime::ProxyRuntime,
};

/// Request headers kept on the stack during borrowed cache lookups so hits
/// Header pairs kept on the stack when building a borrowed cache lookup
/// request. Sized above 64 so a 64-header request plus regenerated forwarding
/// headers allocates nothing on the proxy side.
const INLINE_HEADERS: usize = 72;

/// Maximum bytes per downstream write when serving a cached compressed body.
const COMPRESSED_CHUNK: usize = 256 * 1024;

#[cfg(test)]
thread_local! {
    static TEST_ENCODE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_PROMOTE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Request headers that ask backend frameworks (Rails, Spring, Symfony,
/// Express, ASP.NET) to reinterpret a `GET` or `HEAD` as another HTTP method.
/// Requests carrying one bypass cache lookup and storage so they cannot poison
/// the cache under the plain URI key.
const METHOD_OVERRIDES: &[&[u8]] = &[
    b"x-http-method-override",
    b"x-method-override",
    b"x-http-method",
];

fn has_method_override(head: &caph_http::h1::RequestHead) -> bool {
    head.headers().any(|(name, _)| {
        METHOD_OVERRIDES
            .iter()
            .any(|override_name| name.eq_ignore_ascii_case(override_name))
    })
}

/// Collects rendered `header_up` fields into a contiguous scratch buffer so
/// `caph_cache::Request` sees the exact headers sent upstream (RFC 9111 §4.1).
struct RuleSink<'a> {
    bytes: &'a mut Vec<u8>,
    spans: &'a mut Vec<(usize, usize, usize)>,
}

impl FieldSink for RuleSink<'_> {
    fn field(&mut self, name: &[u8], value: &[u8]) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(name);
        let mid = self.bytes.len();
        self.bytes.extend_from_slice(value);
        let end = self.bytes.len();
        self.spans.push((start, mid, end));
    }
}

/// Runs `f` with a borrowed `caph_cache::Request` view of `d.head()`, keeping
/// up to [`INLINE_HEADERS`] pairs on the stack and never crossing an `.await`.
/// Strips hop-by-hop, `Proxy`/underscore, and untrusted client-claim fields,
/// injects Caph's regenerated `X-Forwarded-*` values, and applies `header_up`
/// rules so `Vary` evaluation matches the exact headers the upstream receives
/// (RFC 9111 section 4.1).
fn push_borrowed_header<'a>(
    inline: &mut [(&'a [u8], &'a [u8]); INLINE_HEADERS],
    len: &mut usize,
    overflow: &mut Option<Vec<(&'a [u8], &'a [u8])>>,
    pair: (&'a [u8], &'a [u8]),
) {
    if let Some(vec) = overflow.as_mut() {
        vec.push(pair);
    } else if *len < INLINE_HEADERS {
        inline[*len] = pair;
        *len += 1;
    } else {
        let mut vec = Vec::with_capacity(INLINE_HEADERS * 2);
        vec.extend_from_slice(inline);
        vec.push(pair);
        *overflow = Some(vec);
    }
}

fn with_borrowed_request<D: Downstream, R>(
    d: &D,
    spec: &ProxySpec,
    request: &Request<'_>,
    now: SystemTime,
    f: impl FnOnce(&caph_cache::Request<'_>) -> R,
) -> R {
    let mut xff_buf = Vec::new();
    let (xff, xfp, xfh) = crate::headers::effective_forwarding(
        d.head().headers(),
        |name| d.head().is_hop_by_hop(name),
        request.trusted,
        d.info().remote.as_bytes(),
        d.info().scheme().as_bytes(),
        request.host_header,
        &mut xff_buf,
    );
    let mut inline: [(&[u8], &[u8]); INLINE_HEADERS] = [(b"", b""); INLINE_HEADERS];
    let mut len = 0usize;
    let mut overflow: Option<Vec<(&[u8], &[u8])>> = None;
    let rules = Rules::new(&spec.header_up, &[]);
    let has_rules = !spec.header_up.is_empty();
    let mut present = 0u64;
    for (name, v) in d.head().headers() {
        let hop = d.head().is_hop_by_hop(name);
        if crate::headers::is_stripped_client_header(name, request.trusted, hop)
            || crate::headers::is_regenerated_forwarding(name)
            || (has_rules && rules.overrides(name))
        {
            continue;
        }
        if has_rules {
            rules.mark_present(name, &mut present);
        }
        push_borrowed_header(&mut inline, &mut len, &mut overflow, (name, v));
    }
    for (name, value) in [
        (&b"x-forwarded-for"[..], xff),
        (&b"x-forwarded-proto"[..], xfp),
        (&b"x-forwarded-host"[..], xfh),
    ] {
        if !has_rules || !rules.overrides(name) {
            if has_rules {
                rules.mark_present(name, &mut present);
            }
            push_borrowed_header(&mut inline, &mut len, &mut overflow, (name, value));
        }
    }
    let mut rule_bytes = Vec::new();
    let mut rule_spans = Vec::new();
    if has_rules {
        let mut sink = RuleSink {
            bytes: &mut rule_bytes,
            spans: &mut rule_spans,
        };
        rules.write(&mut sink, request.vars, &mut String::new(), present);
    }
    // Re-bind with lifetime spanning `rule_bytes` if rules added any fields.
    if rule_spans.is_empty() {
        let headers = match &overflow {
            Some(vec) => vec.as_slice(),
            None => &inline[..len],
        };
        let req = caph_cache::Request {
            method: d.head().method(),
            scheme: d.info().scheme().as_bytes(),
            authority: request.host_header,
            target: request.target.as_bytes(),
            headers,
            now,
        };
        return f(&req);
    }
    let base = match &overflow {
        Some(vec) => vec.as_slice(),
        None => &inline[..len],
    };
    let mut combined = Vec::with_capacity(base.len() + rule_spans.len());
    combined.extend_from_slice(base);
    for &(start, mid, end) in &rule_spans {
        combined.push((&rule_bytes[start..mid], &rule_bytes[mid..end]));
    }
    let req = caph_cache::Request {
        method: d.head().method(),
        scheme: d.info().scheme().as_bytes(),
        authority: request.host_header,
        target: request.target.as_bytes(),
        headers: &combined,
        now,
    };
    f(&req)
}

pub(crate) async fn proxy<D: Downstream>(
    d: &mut D,
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    request: &Request<'_>,
    cache: &Cache,
) -> io::Result<Outcome> {
    if forward::is_websocket(d) || d.is_extended_connect() {
        return forward::exchange(d, spec, runtime, request, None).await;
    }
    let cacheable_method = matches!(d.head().method(), b"GET" | b"HEAD");
    // RFC 9110 section 9.3.1 / RFC 9111 section 3: a GET or HEAD carrying body
    // framing (fat GET) or a framework method-override header cannot safely
    // share the plain URI cache key. Still honor `Cache-Control: only-if-cached`
    // (RFC 9111 section 5.2.1.7) before bypassing so we answer 504 instead of
    // contacting the origin; unsafe methods (POST, PUT, DELETE) still enter
    // `Hooks` below for RFC 9111 section 4.4 invalidation.
    if cacheable_method && (d.head().framing() != Framing::None || has_method_override(d.head())) {
        if with_borrowed_request(d, spec, request, SystemTime::UNIX_EPOCH, |req| {
            caph_cache::requests_only_if_cached(req.headers)
        }) {
            return only_if_cached(d, request).await;
        }
        return forward::exchange(d, spec, runtime, request, None).await;
    }
    let mut now = SystemTime::now();
    let mut lookup = with_borrowed_request(d, spec, request, now, |req| cache.lookup(req));
    if let Lookup::Wait(mut wait) = lookup {
        // Bounded like waiting for the upstream's own head; afterwards the
        // request is forwarded on its own, without storing.
        let started = Instant::now();
        lookup = if cache.wait(&mut wait, spec.timeouts.response_header).await {
            // Re-evaluate freshness against the post-wait clock (RFC 9111
            // section 4.2.3) and tag hits as collapsed (RFC 9211 section 2.6).
            now = now.checked_add(started.elapsed()).unwrap_or(now);
            with_borrowed_request(d, spec, request, now, |req| {
                let mut next = cache.lookup(req);
                if let Lookup::Hit(served) = &mut next {
                    served.status = Status::Collapsed;
                }
                next
            })
        } else {
            Lookup::Bypass
        };
    }

    let (stale, fill, status) = match lookup {
        Lookup::Hit(served) => return serve_inner(d, &served, spec, request, Some(runtime)).await,
        Lookup::OnlyIfCached => return only_if_cached(d, request).await,
        Lookup::Stale(stale, fill) => {
            // RFC 5861 section 3: within stale-while-revalidate the stale
            // response answers now. The request holding the fill slot
            // hands the refresh to a background task; the others were
            // beaten to it and only answer.
            let swr_served =
                with_borrowed_request(d, spec, request, now, |req| stale.while_revalidating(req));
            if let Some(mut served) = swr_served {
                // Nothing was forwarded for this client: a hit, whose
                // negative ttl says it is stale (RFC 9211 section 2.2).
                served.status = Status::Hit;
                let get = d.head().method() == b"GET" && d.head().framing() == Framing::None;
                if let Some(fill) = fill.filter(|_| get) {
                    background::revalidate(d, request, runtime, stale, fill);
                }
                return serve_inner(d, &served, spec, request, Some(runtime)).await;
            }
            (Some(stale), fill, Some(Status::ForwardStale))
        }
        Lookup::Fill(fill) => (None, Some(fill), Some(Status::ForwardMiss)),
        Lookup::Bypass | Lookup::Wait(_) => (None, None, None),
    };

    // Slow path (miss, synchronous revalidation, bypass/unsafe method): copy
    // method and effective upstream-visible fields (including regenerated
    // X-Forwarded-* and header_up rules) into one pooled buffer so `Hooks`
    // matches what the upstream actually receives (RFC 9111 section 4.1).
    let mut bytes = Scratch::take();
    bytes.clear();
    bytes.extend_from_slice(d.head().method());
    let method_end = bytes.len();
    let rules = Rules::new(&spec.header_up, &[]);
    let has_rules = !spec.header_up.is_empty();
    let mut present = 0u64;
    let mut spans: Vec<(usize, usize, usize)> = Vec::new();
    for (name, v) in d.head().headers() {
        let hop = d.head().is_hop_by_hop(name);
        if crate::headers::is_stripped_client_header(name, request.trusted, hop)
            || crate::headers::is_regenerated_forwarding(name)
            || (has_rules && rules.overrides(name))
        {
            continue;
        }
        if has_rules {
            rules.mark_present(name, &mut present);
        }
        let start = bytes.len();
        bytes.extend_from_slice(name);
        let mid = bytes.len();
        bytes.extend_from_slice(v);
        spans.push((start, mid, bytes.len()));
    }
    let mut xff_buf = Vec::new();
    let (xff, xfp, xfh) = crate::headers::effective_forwarding(
        d.head().headers(),
        |name| d.head().is_hop_by_hop(name),
        request.trusted,
        d.info().remote.as_bytes(),
        d.info().scheme().as_bytes(),
        request.host_header,
        &mut xff_buf,
    );
    for (name, value) in [
        (&b"x-forwarded-for"[..], xff),
        (&b"x-forwarded-proto"[..], xfp),
        (&b"x-forwarded-host"[..], xfh),
    ] {
        if !has_rules || !rules.overrides(name) {
            if has_rules {
                rules.mark_present(name, &mut present);
            }
            let start = bytes.len();
            bytes.extend_from_slice(name);
            let mid = bytes.len();
            bytes.extend_from_slice(value);
            spans.push((start, mid, bytes.len()));
        }
    }
    if has_rules {
        let mut sink = RuleSink {
            bytes: &mut bytes,
            spans: &mut spans,
        };
        rules.write(&mut sink, request.vars, &mut String::new(), present);
    }
    let fields: Vec<(&[u8], &[u8])> = spans
        .iter()
        .map(|&(start, mid, end)| (&bytes[start..mid], &bytes[mid..end]))
        .collect();
    let req = caph_cache::Request {
        method: &bytes[..method_end],
        scheme: d.info().scheme().as_bytes(),
        authority: request.host_header,
        target: request.target.as_bytes(),
        headers: &fields,
        now,
    };
    let mut hooks = Hooks::new(cache, req);
    match runtime.owner.upgrade() {
        Some(owner) => hooks.guard(owner.reloads(), owner.generation, owner.shutdown_signal()),
        None => hooks.mark_cancelled(),
    }
    if let Some(stale) = stale {
        hooks.revalidating(stale, fill);
    } else {
        hooks.fill = fill;
        hooks.status = status;
    }
    forward::exchange(d, spec, runtime, request, Some(&mut hooks)).await
}

/// What the cache does with one forwarded request, called by
/// `forward::exchange` at fixed points.
pub(crate) struct Hooks<'c> {
    cache: &'c Cache,
    req: caph_cache::Request<'c>,
    /// The fill slot this request holds, until the response head decides.
    fill: Option<Fill<'c>>,
    /// Receives the body while it is relayed, when the response is stored.
    writer: Option<Writer<'c>>,
    /// The stale entry being revalidated.
    stale: Option<Stale>,
    /// This cache's `Cache-Status` for a relayed response, and the field's
    /// text once the head is known.
    status: Option<Status>,
    member: Option<Text>,
    /// When the request went upstream (RFC 9111 section 4.2.3).
    request_time: Option<SystemTime>,
    /// Guards positive cache mutations against racing a config reload or
    /// process shutdown.
    guard: ReloadGuard,
}

#[derive(Default)]
struct ReloadGuard {
    reloads: Option<(watch::Receiver<u64>, u64)>,
    shutdown: Option<watch::Receiver<bool>>,
    forced_cancel: bool,
}

impl ReloadGuard {
    fn guard(
        &mut self,
        reloads: watch::Receiver<u64>,
        generation: u64,
        shutdown: watch::Receiver<bool>,
    ) {
        self.reloads = Some((reloads, generation));
        self.shutdown = Some(shutdown);
    }

    fn mark_cancelled(&mut self) {
        self.forced_cancel = true;
    }

    fn is_live(&self) -> bool {
        if self.forced_cancel {
            return false;
        }
        if self
            .reloads
            .as_ref()
            .is_some_and(|(rx, generation)| *rx.borrow() > *generation)
        {
            return false;
        }
        if self.shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
            return false;
        }
        true
    }

    /// Runs `f` while holding `reloads`'s watch read lock (and `shutdown`'s)
    /// when this generation is still live. Holding the watch read lock across
    /// the synchronous cache commit serializes it with `Shared::reload`'s
    /// `reloads.send_replace(...)` write lock (lock order `current.write ->
    /// watch.write` vs `watch.read -> shard.lock` is cycle-free and never
    /// crosses an `.await`).
    fn if_live<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        if self.forced_cancel {
            return None;
        }
        let reload = self
            .reloads
            .as_ref()
            .map(|(rx, generation)| (rx.borrow(), *generation));
        if reload
            .as_ref()
            .is_some_and(|(guard, generation)| **guard > *generation)
        {
            return None;
        }
        let shutdown = self.shutdown.as_ref().map(watch::Receiver::borrow);
        if shutdown.as_ref().is_some_and(|guard| **guard) {
            return None;
        }
        let out = f();
        drop(shutdown);
        drop(reload);
        Some(out)
    }
}

/// What `forward::exchange` does with the upstream's response head.
pub(crate) enum AtHead {
    /// Relay it, with [`Hooks::cache_status`] added.
    Relay,
    /// Send this stored response instead.
    Serve(Served),
    /// The upstream answered a cache-generated conditional request with an
    /// incompatible 304 that must never be relayed to an unconditional client.
    BadUpstream,
}

impl<'c> Hooks<'c> {
    fn new(cache: &'c Cache, req: caph_cache::Request<'c>) -> Self {
        Hooks {
            cache,
            req,
            fill: None,
            writer: None,
            stale: None,
            status: None,
            member: None,
            request_time: None,
            guard: ReloadGuard::default(),
        }
    }

    pub(super) fn guard(
        &mut self,
        reloads: watch::Receiver<u64>,
        generation: u64,
        shutdown: watch::Receiver<bool>,
    ) {
        self.guard.guard(reloads, generation, shutdown);
    }

    fn mark_cancelled(&mut self) {
        self.guard.mark_cancelled();
    }

    /// Forwarding to revalidate `stale`, holding the fill slot if given.
    fn revalidating(&mut self, stale: Stale, fill: Option<Fill<'c>>) {
        self.stale = Some(stale);
        self.fill = fill;
        self.status = Some(Status::ForwardStale);
    }

    /// Sent upstream instead of the client's own conditionals while
    /// revalidating a stale entry (RFC 9111 section 4.3.1).
    pub(crate) fn validators(&self) -> Option<&Conditional> {
        self.stale.as_ref().map(|s| &s.conditional)
    }

    /// The request is about to go upstream.
    pub(crate) fn sending(&mut self) {
        self.request_time = Some(SystemTime::now());
    }

    /// The `Cache-Status` field for a relayed response.
    pub(crate) fn cache_status(&self) -> Option<(&'static [u8], &[u8])> {
        let member = self.member.as_ref()?;
        Some((b"Cache-Status", member.as_bytes()))
    }

    /// The final response head (`status`, `fields`) arrived; nothing has
    /// reached the client yet.
    pub(crate) fn head<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
    ) -> AtHead {
        let fields: Vec<(&[u8], &[u8])> = fields.collect();
        let response_time = SystemTime::now();
        let head = caph_cache::ResponseHead {
            status,
            headers: &fields,
            request_time: self.request_time.unwrap_or(response_time),
            response_time,
        };
        // RFC 9111 section 4.4: unsafe methods must invalidate the target URI
        // even if a config reload retained this site's cache while the request
        // was in flight.
        self.cache.invalidate(&self.req, head.status, &fields);
        // RFC 9111 section 4.3.5: positive cache updates after a HEAD (and
        // refreshes/fills below) are serialized with `Shared::reload` via
        // `ReloadGuard::if_live`.
        let observed = self.guard.if_live(|| {
            self.cache.observe_head(&self.req, &head);
        });
        if observed.is_none() {
            self.fill = None;
            self.writer = None;
        }
        if let Some(stale) = &self.stale {
            if head.status == 304 {
                // RFC 9111 section 4.3.4: still valid; the 304's fields
                // update the stored ones. Hold the reload watch read lock
                // across `refresh_304` so a concurrent reload cannot race
                // between check and commit; only wake collapsed waiters as
                // refreshed when the updated entry was actually stored.
                if let Some(Some(served)) = self.guard.if_live(|| {
                    let served = self.cache.refresh_304(&self.req, &stale.entry, &head);
                    if served.is_some()
                        && let Some(fill) = self.fill.take()
                    {
                        fill.refreshed();
                    }
                    served
                }) {
                    return AtHead::Serve(served);
                }
                self.fill = None;
                if let Some(served) = stale.entry.merged_for_304(&self.req, &head) {
                    return AtHead::Serve(served);
                }
                // Never relay a bare 304 to an unconditional client when our
                // cache injected the revalidation validators (RFC 9111 §4.3.4).
                let client_conditional = self.req.headers.iter().any(|(n, _)| {
                    n.eq_ignore_ascii_case(b"if-none-match")
                        || n.eq_ignore_ascii_case(b"if-modified-since")
                });
                if client_conditional {
                    self.member = self.status.map(|s| s.member(None));
                    return AtHead::Relay;
                }
                if let Some(served) = stale.on_error(&self.req, Some(502)) {
                    return AtHead::Serve(served);
                }
                return AtHead::BadUpstream;
            }
            if let Some(served) = stale.on_error(&self.req, Some(head.status)) {
                self.fill = None;
                return AtHead::Serve(served);
            }
        }
        if let Some(fill) = self.fill.take() {
            self.writer = self
                .guard
                .if_live(|| fill.begin(&self.req, &head))
                .flatten();
        }
        self.member = self.status.map(|s| s.member(None));
        AtHead::Relay
    }

    /// Where the relayed body is copied, while the response is being stored.
    pub(crate) fn writer(&mut self) -> Option<&mut Writer<'c>> {
        self.writer.as_mut()
    }

    /// The whole body arrived intact: store the response if this generation is
    /// still live, serialized against `Shared::reload` via `ReloadGuard`.
    pub(crate) fn complete(&mut self) {
        if let Some(writer) = self.writer.take() {
            let _ = self.guard.if_live(|| {
                writer.finish();
            });
        }
    }

    /// A stale entry to answer with instead of an upstream that failed
    /// before responding (RFC 5861 section 4).
    pub(crate) fn fallback(&mut self) -> Option<Served> {
        let served = self.stale.as_ref()?.on_error(&self.req, None)?;
        self.fill = None;
        Some(served)
    }
}

fn cache_encoding(coding: Coding) -> Encoding {
    match coding {
        Coding::Zstd => Encoding::Zstd,
        Coding::Br => Encoding::Br,
        Coding::Gzip => Encoding::Gzip,
        Coding::Deflate => Encoding::Deflate,
    }
}

fn trim_ows(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
        b = &b[1..];
    }
    while b.last().is_some_and(|c| *c == b' ' || *c == b'\t') {
        b = &b[..b.len() - 1];
    }
    b
}

/// Weak ETag comparison (RFC 9110 section 8.8.3.2) against `stored_etag`,
/// applying `encode::encoded_etag`'s `-<coding>` suffix to strong ETags
/// without allocating.
fn weak_eq_selected_etag(candidate: &[u8], stored_etag: &[u8], coding: Option<Coding>) -> bool {
    let candidate = candidate.strip_prefix(b"W/").unwrap_or(candidate);
    if let Some(c) = coding
        && let Some(open) = stored_etag.strip_suffix(b"\"")
        && stored_etag.starts_with(b"\"")
        && stored_etag.len() >= 2
    {
        let Some(cand_open) = candidate.strip_suffix(b"\"") else {
            return false;
        };
        let Some(cand_base) = cand_open
            .strip_suffix(c.token().as_bytes())
            .and_then(|s| s.strip_suffix(b"-"))
        else {
            return false;
        };
        return cand_base == open;
    }
    candidate == stored_etag.strip_prefix(b"W/").unwrap_or(stored_etag)
}

/// Evaluates client conditional headers against the exact representation
/// selected for this request (RFC 9110 sections 13.1.2, 13.1.3 and 15.4.5).
fn client_not_modified_for_representation<D: Downstream>(
    d: &D,
    served: &Served,
    selected_coding: Option<Coding>,
) -> bool {
    let entry = &served.entry;
    if entry.status != 200 {
        return false;
    }
    let mut saw_inm = false;
    let etag = entry.headers.get(b"etag");
    for (name, raw) in d.head().headers() {
        if !name.eq_ignore_ascii_case(b"if-none-match") {
            continue;
        }
        saw_inm = true;
        if raw.split(|&b| b == b',').any(|v| {
            let v = trim_ows(v);
            v == b"*" || etag.is_some_and(|tag| weak_eq_selected_etag(v, tag, selected_coding))
        }) {
            return true;
        }
    }
    if saw_inm {
        // RFC 9110 section 13.1.3: If-None-Match takes precedence over If-Modified-Since.
        return false;
    }
    // No If-None-Match: reuse `caph-cache`'s If-Modified-Since verdict.
    served.not_modified
}

fn compress_entry_body(coding: Coding, chunks: &[Arc<[u8]>], body_length: u64) -> Vec<u8> {
    #[cfg(test)]
    {
        TEST_ENCODE_CALLS.with(|n| n.set(n.get() + 1));
        TEST_PROMOTE_CALLS.with(|n| n.set(n.get() + 1));
    }
    // Always compress through `encode::Stream::new(coding, Some(body_length))`
    // so promoted derivatives produce the exact same wire bytes as Hit 1's
    // streamed output under the same strong ETag (RFC 9110 section 8.8.1).
    let mut stream = encode::Stream::new(coding, Some(body_length));
    let mut out = Vec::new();
    for chunk in chunks {
        if !chunk.is_empty() {
            out.extend_from_slice(stream.write(chunk));
        }
    }
    out.extend_from_slice(stream.finish());
    out
}

/// Sends a stored response the way a relayed one goes: the route's header
/// rules, `Via`, compression and framing for this client.
pub(crate) async fn serve<D: Downstream>(
    d: &mut D,
    served: &Served,
    spec: &ProxySpec,
    request: &Request<'_>,
) -> io::Result<Outcome> {
    serve_inner(d, served, spec, request, None).await
}

async fn serve_inner<D: Downstream>(
    d: &mut D,
    served: &Served,
    spec: &ProxySpec,
    request: &Request<'_>,
    runtime: Option<&ProxyRuntime>,
) -> io::Result<Outcome> {
    let keep_alive = request.keep_alive && d.discard_body().await;
    let entry = &served.entry;
    let head_request = d.head().method() == b"HEAD";
    let body_length: u64 = entry.body_len();
    let req_info = encode::RequestInfo {
        method: d.head().method(),
        streams: d.can_stream(),
        accept_encoding: d.head().header(b"accept-encoding"),
    };
    let content_encoding = if entry.has_content_encoding() {
        Some(b"encoded".as_slice())
    } else {
        None
    };
    // Decide whether the full stored representation would be compressed for
    // this client; that determines both the representation's ETag for
    // conditional validation and whether a 200 carries Content-Encoding.
    let full_decision = if entry.no_transform() {
        // RFC 9111 section 5.2.2.6: never transform or vary a no-transform response.
        encode::Decision::Identity { vary: false }
    } else {
        encode::decide(
            request.encode,
            req_info,
            encode::ResponseInfo {
                status: entry.status,
                content_type: entry.headers.get(b"content-type"),
                content_encoding,
                cache_control: entry.headers.get(b"cache-control"),
                length: Some(body_length),
            },
        )
    };
    let selected_coding = full_decision.coding();
    let not_modified = client_not_modified_for_representation(d, served, selected_coding);
    let status = if not_modified { 304 } else { entry.status };
    // RFC 9110 sections 9.3.2, 15.3.5 and 15.4.5: no content.
    let bodiless = head_request || matches!(status, 204 | 304);
    // RFC 9110 section 15.4.5: a 304 repeats the ETag and Vary that a 200 to
    // the same request would carry.
    let (decision, etag_coding_for_304) = if status == 304 {
        match selected_coding {
            Some(c) => (encode::Decision::Identity { vary: true }, Some(c)),
            None => (encode::Decision::Identity { vary: false }, None),
        }
    } else {
        (full_decision, None)
    };
    let coding = decision.coding().filter(|_| !bodiless);
    let cached_encoded: Option<Arc<[u8]>> = if let Some(c) = coding {
        let enc = cache_encoding(c);
        if let Some(hit) = entry.encoded(enc) {
            Some(hit)
        } else if let Some(cache) = request.cache
            && let Some(rt) = runtime
            && entry.encoded_eligible()
            && entry.try_claim_encoded_promotion(enc) == Promote::Claimed
        {
            // Only the rare one-shot promotion path touches `runtime.owner` and
            // `ReloadGuard::if_live`; steady-state hits stay lock-free and
            // avoid watch receiver clones.
            if let Some(owner) = rt.owner.upgrade() {
                let mut guard = ReloadGuard::default();
                guard.guard(owner.reloads(), owner.generation, owner.shutdown_signal());
                if guard.is_live() {
                    let compressed: Arc<[u8]> =
                        compress_entry_body(c, &entry.body, body_length).into();
                    if guard
                        .if_live(|| cache.store_encoded(entry, enc, Arc::clone(&compressed)))
                        .is_none()
                    {
                        entry.release_encoded_promotion(enc);
                    }
                    Some(compressed)
                } else {
                    entry.release_encoded_promotion(enc);
                    None
                }
            } else {
                entry.release_encoded_promotion(enc);
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let length = if bodiless {
        BodyLength::None
    } else if let Some(body) = &cached_encoded {
        BodyLength::Known(body.len() as u64)
    } else if coding.is_some() {
        BodyLength::Unknown
    } else {
        BodyLength::Known(body_length)
    };
    let keep_client = keep_alive && (length != BodyLength::Unknown || d.can_stream());
    // A HEAD answer states the length a GET would get; 204 and 304 must omit
    // Content-Length (RFC 9110 section 8.6), and comma lists are canonicalized.
    let mut length_text = Text::default();
    let mut cl_buf = [0u8; 20];
    let bodiless_length = match entry.headers.get(b"content-length") {
        _ if !head_request || status == 304 || status == 204 => None,
        Some(stored) => forward::canonical_content_length(stored, &mut cl_buf),
        None => {
            length_text.number(body_length);
            Some(length_text.as_bytes())
        }
    };
    let start = ResponseStart {
        status,
        reason: b"",
        length,
        bodiless_length,
        keep_alive: keep_client,
        upgrade: None,
        flush: false,
    };
    let rules = Rules::new(&spec.header_down, request.site_rules);
    let computed = served.computed();
    // Stored fields are what the origin sent minus its hop-by-hop ones; the
    // framing is this response's own.
    let hop = |name: &[u8]| {
        name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"http2-settings")
    };
    let write_idle = spec.timeouts.idle;
    if decision != (encode::Decision::Identity { vary: false }) {
        let (adjusted, kept) = Adjusted::apply(decision, served.fields(&computed));
        let rewritten_etag = etag_coding_for_304.and_then(|c| {
            kept.iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(b"etag"))
                .map(|(_, v)| encode::encoded_etag(v, c))
        });
        let write_fields = |sink: &mut dyn FieldSink| {
            let base = kept.iter().copied().map(|(n, v)| {
                if let Some(etag) = rewritten_etag.as_deref()
                    && n.eq_ignore_ascii_case(b"etag")
                {
                    (n, etag)
                } else {
                    (n, v)
                }
            });
            response_fields(
                sink,
                true,
                base.chain(adjusted.fields()),
                hop,
                &rules,
                request.vars,
            );
        };
        tokio::time::timeout(write_idle, d.start(&start, &write_fields))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
    } else {
        let write_fields = |sink: &mut dyn FieldSink| {
            response_fields(
                sink,
                true,
                served.fields(&computed),
                hop,
                &rules,
                request.vars,
            );
        };
        tokio::time::timeout(write_idle, d.start(&start, &write_fields))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
    }
    let pumped = if bodiless {
        match tokio::time::timeout(write_idle, d.end(b"")).await {
            Ok(Ok(())) => Ok(0),
            Ok(Err(e)) => Err(PumpError::sink(e)),
            Err(_) => Err(PumpError::sink("write timed out")),
        }
    } else if let Some(compressed) = cached_encoded {
        let mut total = 0u64;
        let mut write_res = Ok(());
        for chunk in compressed.chunks(COMPRESSED_CHUNK) {
            match tokio::time::timeout(write_idle, d.data(chunk)).await {
                Ok(Ok(())) => total += chunk.len() as u64,
                Ok(Err(e)) => {
                    write_res = Err(PumpError::sink(e));
                    break;
                }
                Err(_) => {
                    write_res = Err(PumpError::sink("write timed out"));
                    break;
                }
            }
        }
        match write_res {
            Ok(()) => match tokio::time::timeout(write_idle, d.end(b"")).await {
                Ok(Ok(())) => Ok(total),
                Ok(Err(e)) => Err(PumpError::sink(e)),
                Err(_) => Err(PumpError::sink("write timed out")),
            },
            Err(e) => Err(e),
        }
    } else {
        #[cfg(test)]
        if coding.is_some() {
            TEST_ENCODE_CALLS.with(|n| n.set(n.get() + 1));
        }
        let mut compressor = coding.map(|c| encode::Stream::new(c, Some(body_length)));
        let mut source = StoredBody {
            chunks: &entry.body,
            next: 0,
        };
        pump(&mut source, d, write_idle, compressor.as_mut()).await
    };
    let (bytes_out, body_ok) = match pumped {
        Ok(bytes) => (bytes, true),
        Err(_) => (0, false),
    };
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: keep_client && body_ok,
        upstream: None,
    })
}

/// RFC 9111 section 5.2.1.7: nothing stored, and the client forbids asking
/// the origin.
async fn only_if_cached<D: Downstream>(d: &mut D, request: &Request<'_>) -> io::Result<Outcome> {
    let keep_alive = request.keep_alive && d.discard_body().await;
    let bytes_out = local::send_with_timeout(
        d,
        &Local::error(504, None),
        request.site_rules,
        request.vars,
        keep_alive,
        request.body_idle,
    )
    .await?;
    Ok(Outcome {
        status: 504,
        bytes_out,
        keep_alive,
        upstream: None,
    })
}

/// A stored body as a [`BodySource`]: its chunks, never waiting.
struct StoredBody<'a> {
    chunks: &'a [Arc<[u8]>],
    next: usize,
}

impl BodySource for StoredBody<'_> {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        while let Some(chunk) = self.chunks.get(self.next) {
            self.next += 1;
            if !chunk.is_empty() {
                return Ok(Next::Data(chunk));
            }
        }
        Ok(Next::End)
    }

    async fn fill(&mut self, _idle: Duration) -> Result<(), BodyFailure> {
        Ok(())
    }

    fn trailers(&self) -> &[u8] {
        b""
    }
}

/// An upstream body that is also copied into the response being stored.
pub(crate) struct Tee<'w, 'c, S> {
    pub(crate) inner: S,
    writer: Option<&'w mut Writer<'c>>,
}

impl<'w, 'c, S> Tee<'w, 'c, S> {
    pub(crate) fn new(inner: S, writer: Option<&'w mut Writer<'c>>) -> Self {
        Tee { inner, writer }
    }
}

impl<S: BodySource> BodySource for Tee<'_, '_, S> {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        let next = self.inner.try_next()?;
        if let Next::Data(bytes) = &next {
            // Past the entry limit the writer frees its chunks and wakes
            // collapsed waiters immediately; drop our handle so later chunks
            // skip it altogether while the relay carries on.
            let keep = match self.writer.as_deref_mut() {
                Some(writer) => writer.push(bytes),
                None => false,
            };
            if !keep {
                self.writer = None;
            }
        }
        Ok(next)
    }

    fn fill(
        &mut self,
        idle: Duration,
    ) -> impl std::future::Future<Output = Result<(), BodyFailure>> + Send {
        self.inner.fill(idle)
    }

    fn trailers(&self) -> &[u8] {
        self.inner.trailers()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(method: &'a [u8], target: &'a [u8], now: SystemTime) -> caph_cache::Request<'a> {
        caph_cache::Request {
            method,
            scheme: b"http",
            authority: b"app.test:8080",
            target,
            headers: &[],
            now,
        }
    }

    #[test]
    fn reload_guard_serializes_commits_with_send_replace() {
        let (reloads_tx, reloads_rx) = watch::channel(1u64);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut guard = ReloadGuard::default();
        guard.guard(reloads_rx, 1, shutdown_rx);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (reloaded_tx, reloaded_rx) = std::sync::mpsc::channel();

        std::thread::scope(|scope| {
            let reloader = scope.spawn(move || {
                entered_rx.recv().unwrap();
                reloads_tx.send_replace(2);
                reloaded_tx.send(()).unwrap();
            });

            let ran = guard.if_live(|| {
                entered_tx.send(()).unwrap();
                // While `if_live` holds the watch read lock across the
                // synchronous cache commit, `send_replace(2)` must block.
                assert!(
                    reloaded_rx.recv_timeout(Duration::from_millis(60)).is_err(),
                    "send_replace must wait until live cache commit drops watch read lock"
                );
                let _ = release_tx.send(());
                42
            });
            assert_eq!(ran, Some(42));
            release_rx.recv().unwrap();
            reloaded_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("send_replace completes once commit releases watch read lock");
            reloader.join().unwrap();
        });

        // Once generation 2 is published, generation 1 can no longer commit.
        assert_eq!(guard.if_live(|| 99), None);
    }

    #[test]
    fn reload_blocks_full_insert_and_304_refresh_while_allowing_unsafe_invalidation() {
        let cache = Cache::new(64 << 10, 8 << 10, 1);
        let now = SystemTime::now();
        let (reloads_tx, reloads_rx) = watch::channel(1u64);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        // 1. Full-response insert started before reload must NOT commit after reload.
        let r_full = req(b"GET", b"/full", now);
        let Lookup::Fill(fill) = cache.lookup(&r_full) else {
            panic!("expected fill for /full");
        };
        let mut hooks = Hooks::new(&cache, r_full);
        hooks.guard(reloads_rx.clone(), 1, shutdown_rx.clone());
        hooks.fill = Some(fill);
        hooks.sending();
        assert!(matches!(
            hooks.head(
                200,
                [(b"cache-control".as_slice(), b"max-age=60".as_slice())].into_iter()
            ),
            AtHead::Relay
        ));
        assert!(hooks.writer().unwrap().push(b"from-gen-1"));
        reloads_tx.send_replace(2);
        hooks.complete();
        assert!(
            matches!(cache.lookup(&req(b"GET", b"/full", now)), Lookup::Fill(_)),
            "post-reload complete() must not commit full response from old generation"
        );

        // 2. Stale 304 revalidation at gen 2: reload to gen 3 before head(304)
        // must still serve the client safely via merged_for_304 without updating
        // the stored entry in the reused cache.
        let r_stale = req(b"GET", b"/stale", now);
        let Lookup::Fill(fill) = cache.lookup(&r_stale) else {
            panic!("expected fill for /stale");
        };
        let mut writer = fill
            .begin(
                &r_stale,
                &caph_cache::ResponseHead {
                    status: 200,
                    headers: &[(b"cache-control", b"max-age=0"), (b"etag", b"\"v1\"")],
                    request_time: now,
                    response_time: now,
                },
            )
            .unwrap();
        assert!(writer.push(b"v1-body"));
        assert!(writer.finish());

        let Lookup::Stale(stale, fill) = cache.lookup(&req(b"GET", b"/stale", now)) else {
            panic!("expected stale entry for /stale");
        };
        let mut hooks = Hooks::new(&cache, req(b"GET", b"/stale", now));
        hooks.guard(reloads_rx.clone(), 2, shutdown_rx.clone());
        hooks.revalidating(stale, fill);
        hooks.sending();
        reloads_tx.send_replace(3);
        let at_head = hooks.head(
            304,
            [
                (b"etag".as_slice(), b"\"v1\"".as_slice()),
                (b"cache-control".as_slice(), b"max-age=600".as_slice()),
            ]
            .into_iter(),
        );
        assert!(
            matches!(at_head, AtHead::Serve(_)),
            "cancelled 304 revalidation must still serve merged response to unconditional client"
        );
        assert!(
            matches!(
                cache.lookup(&req(b"GET", b"/stale", now)),
                Lookup::Stale(_, _)
            ),
            "post-reload 304 must NOT refresh the entry in the reused cache"
        );

        // 3. Unsafe-method invalidation (RFC 9111 §4.4) must STILL invalidate
        // a retained cache even after reload bumped the generation.
        let r_item = req(b"GET", b"/item", now);
        let Lookup::Fill(fill) = cache.lookup(&r_item) else {
            panic!("expected fill for /item");
        };
        let mut writer = fill
            .begin(
                &r_item,
                &caph_cache::ResponseHead {
                    status: 200,
                    headers: &[(b"cache-control", b"max-age=60")],
                    request_time: now,
                    response_time: now,
                },
            )
            .unwrap();
        assert!(writer.push(b"cached-item"));
        assert!(writer.finish());
        assert!(matches!(
            cache.lookup(&req(b"GET", b"/item", now)),
            Lookup::Hit(_)
        ));

        let mut post_hooks = Hooks::new(&cache, req(b"POST", b"/item", now));
        post_hooks.guard(reloads_rx, 3, shutdown_rx);
        post_hooks.sending();
        reloads_tx.send_replace(4);
        assert!(matches!(
            post_hooks.head(204, std::iter::empty()),
            AtHead::Relay
        ));
        assert!(
            matches!(cache.lookup(&req(b"GET", b"/item", now)), Lookup::Fill(_)),
            "in-flight POST after reload must still invalidate the retained cache entry"
        );
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct CaptureDownstream {
        head: caph_http::h1::RequestHead,
        info: crate::downstream::ConnInfo,
        status: u16,
        length: BodyLength,
        bodiless_length: Option<Vec<u8>>,
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        body: Vec<u8>,
    }

    impl CaptureDownstream {
        fn parse(raw: &[u8]) -> Self {
            let mut head = caph_http::h1::RequestHead::new();
            head.parse(raw, &caph_http::h1::Limits::default())
                .expect("valid request head")
                .expect("complete request head");
            Self {
                head,
                info: crate::downstream::ConnInfo::new(
                    "127.0.0.1:40000".parse().unwrap(),
                    8080,
                    false,
                    None,
                ),
                status: 0,
                length: BodyLength::None,
                bodiless_length: None,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }

        fn header(&self, name: &[u8]) -> Option<&[u8]> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_slice())
        }
    }

    struct CaptureSink<'a>(&'a mut Vec<(Vec<u8>, Vec<u8>)>);

    impl FieldSink for CaptureSink<'_> {
        fn field(&mut self, name: &[u8], value: &[u8]) {
            self.0.push((name.to_vec(), value.to_vec()));
        }
    }

    impl BodySource for CaptureDownstream {
        fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
            Ok(Next::End)
        }

        async fn fill(&mut self, _idle: Duration) -> Result<(), BodyFailure> {
            Ok(())
        }

        fn trailers(&self) -> &[u8] {
            b""
        }
    }

    impl crate::downstream::BodySink for CaptureDownstream {
        async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.body.extend_from_slice(bytes);
            Ok(())
        }

        async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }

    impl Downstream for CaptureDownstream {
        type Body = crate::downstream::NoBody;

        fn detach_body(&mut self) -> Option<Self::Body> {
            None
        }

        fn head(&self) -> &caph_http::h1::RequestHead {
            &self.head
        }

        fn info(&self) -> &crate::downstream::ConnInfo {
            &self.info
        }

        fn protocol(&self) -> crate::downstream::Protocol {
            crate::downstream::Protocol::Http11
        }

        async fn continue_100(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn discard_body(&mut self) -> bool {
            true
        }

        async fn interim(
            &mut self,
            _status: u16,
            _fields: crate::downstream::Fields<'_>,
        ) -> io::Result<()> {
            Ok(())
        }

        async fn start(
            &mut self,
            response: &ResponseStart<'_>,
            fields: crate::downstream::Fields<'_>,
        ) -> io::Result<()> {
            self.status = response.status;
            self.length = response.length;
            self.bodiless_length = response.bodiless_length.map(<[u8]>::to_vec);
            self.headers.clear();
            let mut sink = CaptureSink(&mut self.headers);
            fields(&mut sink);
            Ok(())
        }
    }

    fn dummy_spec_and_runtime() -> (ProxySpec, ProxyRuntime) {
        let cfg = caph_config::load_str(
            "Caphfile",
            "http://app.test:8080 {\n  proxy 127.0.0.1:9\n}\n",
            &|_| None,
        )
        .unwrap();
        let caph_config::Handler::Proxy(spec) = cfg
            .sites
            .into_iter()
            .next()
            .unwrap()
            .routes
            .into_iter()
            .next()
            .unwrap()
            .handler
        else {
            panic!("expected proxy handler");
        };
        let runtime = ProxyRuntime {
            upstreams: Vec::new(),
            cursor: std::sync::atomic::AtomicUsize::new(0),
            schedule: Vec::new(),
            checks: Box::default(),
            owner: std::sync::Weak::new(),
            site: 0,
            route: 0,
        };
        (spec, runtime)
    }

    fn store_entry(
        cache: &Cache,
        target: &[u8],
        req_headers: &[(&[u8], &[u8])],
        resp_headers: &[(&[u8], &[u8])],
        chunks: &[&[u8]],
    ) {
        let now = SystemTime::now();
        let r = caph_cache::Request {
            method: b"GET",
            scheme: b"http",
            authority: b"app.test:8080",
            target,
            headers: req_headers,
            now,
        };
        let Lookup::Fill(fill) = cache.lookup(&r) else {
            panic!("expected fill for {}", String::from_utf8_lossy(target));
        };
        let mut w = fill
            .begin(
                &r,
                &caph_cache::ResponseHead {
                    status: 200,
                    headers: resp_headers,
                    request_time: now,
                    response_time: now,
                },
            )
            .expect("storable");
        for chunk in chunks {
            assert!(w.push(chunk));
        }
        assert!(w.finish());
    }

    fn raw_get(target: &str, extra_headers: &[(String, String)]) -> Vec<u8> {
        let mut raw = format!("GET {target} HTTP/1.1\r\nHost: app.test:8080\r\n");
        for (name, val) in extra_headers {
            raw.push_str(name);
            raw.push_str(": ");
            raw.push_str(val);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        raw.into_bytes()
    }

    #[test]
    fn borrowed_hit_fast_path_handles_4_to_80_headers_vary_304_and_only_if_cached() {
        block_on(async {
            let cache = Cache::new(1 << 20, 64 << 10, 2);
            let (spec, runtime) = dummy_spec_and_runtime();
            let text = "compressible varied payload ".repeat(40);
            store_entry(
                &cache,
                b"/page",
                &[(b"accept-language", b"en")],
                &[
                    (b"cache-control", b"max-age=60"),
                    (b"content-type", b"text/plain"),
                    (b"etag", b"\"v1\""),
                    (b"vary", b"Accept-Language"),
                ],
                &[text.as_bytes()],
            );
            store_entry(
                &cache,
                b"/page",
                &[(b"accept-language", b"fr")],
                &[
                    (b"cache-control", b"max-age=60"),
                    (b"content-type", b"text/plain"),
                    (b"etag", b"\"v1-fr\""),
                    (b"vary", b"Accept-Language"),
                ],
                &[b"bonjour"],
            );
            let vars = caph_config::RequestVars {
                path: "/page",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let request = Request {
                target: "/page",
                host_header: b"app.test:8080",
                vars: &vars,
                site_rules: &[],
                trusted: false,
                body_idle: Duration::from_secs(5),
                min_body_rate: None,
                keep_alive: true,
                encode: None,
                cache: Some(&cache),
            };

            // 4, 16, 64 (exact inline cap), and 80 (overflow spill) headers all hit cleanly.
            for total_headers in [4usize, 16, INLINE_HEADERS, INLINE_HEADERS + 16] {
                let mut headers = vec![("Accept-Language".to_owned(), "en".to_owned())];
                for i in 0..(total_headers - 2) {
                    headers.push((format!("X-Custom-{i}"), format!("val-{i}")));
                }
                let mut d = CaptureDownstream::parse(&raw_get("/page", &headers));
                let out = proxy(&mut d, &spec, &runtime, &request, &cache)
                    .await
                    .unwrap();
                assert_eq!(out.status, 200);
                assert_eq!(d.body, text.as_bytes());
                assert_eq!(d.length, BodyLength::Known(text.len() as u64));
            }

            // Vary selects the French variant.
            let mut d_fr = CaptureDownstream::parse(&raw_get(
                "/page",
                &[("Accept-Language".to_owned(), "fr".to_owned())],
            ));
            let out_fr = proxy(&mut d_fr, &spec, &runtime, &request, &cache)
                .await
                .unwrap();
            assert_eq!(out_fr.status, 200);
            assert_eq!(d_fr.body, b"bonjour");

            // Plain 304 hit.
            let mut d_304 = CaptureDownstream::parse(&raw_get(
                "/page",
                &[
                    ("Accept-Language".to_owned(), "en".to_owned()),
                    ("If-None-Match".to_owned(), "\"v1\"".to_owned()),
                ],
            ));
            let out_304 = proxy(&mut d_304, &spec, &runtime, &request, &cache)
                .await
                .unwrap();
            assert_eq!(out_304.status, 304);
            assert_eq!(d_304.length, BodyLength::None);
            assert!(d_304.body.is_empty());
            assert_eq!(d_304.header(b"etag"), Some(b"\"v1\"".as_slice()));

            // Encoded-ETag 304 hit matches selected representation ETag and returns encoded ETag.
            let enc = caph_config::Encode {
                codings: vec![Coding::Gzip],
                minimum_length: 128,
            };
            let enc_request = Request {
                encode: Some(&enc),
                ..request
            };
            let mut d_enc_304 = CaptureDownstream::parse(&raw_get(
                "/page",
                &[
                    ("Accept-Language".to_owned(), "en".to_owned()),
                    ("Accept-Encoding".to_owned(), "gzip".to_owned()),
                    ("If-None-Match".to_owned(), "\"v1-gzip\"".to_owned()),
                ],
            ));
            let out_enc_304 = proxy(&mut d_enc_304, &spec, &runtime, &enc_request, &cache)
                .await
                .unwrap();
            assert_eq!(out_enc_304.status, 304);
            assert_eq!(d_enc_304.length, BodyLength::None);
            assert!(d_enc_304.body.is_empty());
            assert_eq!(d_enc_304.header(b"etag"), Some(b"\"v1-gzip\"".as_slice()));
            assert!(d_enc_304.header(b"content-encoding").is_none());
            assert!(
                d_enc_304
                    .header(b"vary")
                    .is_some_and(|v| std::str::from_utf8(v).unwrap().contains("Accept-Encoding"))
            );

            // Client holding identity `"v1"` asking for gzip gets 200 gzipped, NOT 304.
            let mut d_identity_inm = CaptureDownstream::parse(&raw_get(
                "/page",
                &[
                    ("Accept-Language".to_owned(), "en".to_owned()),
                    ("Accept-Encoding".to_owned(), "gzip".to_owned()),
                    ("If-None-Match".to_owned(), "\"v1\"".to_owned()),
                ],
            ));
            let out_identity_inm =
                proxy(&mut d_identity_inm, &spec, &runtime, &enc_request, &cache)
                    .await
                    .unwrap();
            assert_eq!(out_identity_inm.status, 200);
            assert_eq!(
                d_identity_inm.header(b"content-encoding"),
                Some(b"gzip".as_slice())
            );
            assert_eq!(
                d_identity_inm.header(b"etag"),
                Some(b"\"v1-gzip\"".as_slice())
            );

            // Client sending `"v1-fr-gzip"` for a too-small (uncompressed) entry gets 200, NOT 304.
            let mut d_small_enc_inm = CaptureDownstream::parse(&raw_get(
                "/page",
                &[
                    ("Accept-Language".to_owned(), "fr".to_owned()),
                    ("Accept-Encoding".to_owned(), "gzip".to_owned()),
                    ("If-None-Match".to_owned(), "\"v1-fr-gzip\"".to_owned()),
                ],
            ));
            let out_small_enc_inm =
                proxy(&mut d_small_enc_inm, &spec, &runtime, &enc_request, &cache)
                    .await
                    .unwrap();
            assert_eq!(out_small_enc_inm.status, 200);
            assert_eq!(d_small_enc_inm.body, b"bonjour");
            assert_eq!(
                d_small_enc_inm.header(b"etag"),
                Some(b"\"v1-fr\"".as_slice())
            );

            // only-if-cached miss answers 504 on fast path without touching upstream.
            let missing_req = Request {
                target: "/absent",
                ..request
            };
            let mut d_oic = CaptureDownstream::parse(&raw_get(
                "/absent",
                &[("Cache-Control".to_owned(), "only-if-cached".to_owned())],
            ));
            let out_oic = proxy(&mut d_oic, &spec, &runtime, &missing_req, &cache)
                .await
                .unwrap();
            assert_eq!(out_oic.status, 504);
        });
    }

    #[test]
    fn compressed_cache_hits_are_reuse_gated_and_skip_reencoding() {
        block_on(async {
            let caphfile = "http://app.test:8080 {\n  cache 1MiB {\n    max_entry 64KiB\n  }\n  proxy 127.0.0.1:9\n}\n";
            let shared = crate::runtime::Shared::new(
                caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap(),
            )
            .unwrap();
            let rt_arc = shared.current();
            let caph_config::Handler::Proxy(spec) = &rt_arc.config.sites[0].routes[0].handler
            else {
                panic!("expected proxy handler");
            };
            let runtime = rt_arc.proxy(0, 0).unwrap();
            let cache = rt_arc.cache(0).unwrap();

            let part1 = "hot compressible cached payload. ".repeat(40);
            let part2 = "second chunk of cached payload. ".repeat(40);
            let full = format!("{part1}{part2}");
            store_entry(
                cache,
                b"/hot",
                &[],
                &[
                    (b"cache-control", b"max-age=60"),
                    (b"content-type", b"text/plain"),
                    (b"etag", b"\"e1\""),
                ],
                &[part1.as_bytes(), part2.as_bytes()],
            );
            let enc = caph_config::Encode {
                codings: vec![Coding::Zstd, Coding::Gzip],
                minimum_length: 128,
            };
            let vars = caph_config::RequestVars {
                path: "/hot",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let request = Request {
                target: "/hot",
                host_header: b"app.test:8080",
                vars: &vars,
                site_rules: &[],
                trusted: false,
                body_idle: Duration::from_secs(5),
                min_body_rate: None,
                keep_alive: true,
                encode: Some(&enc),
                cache: Some(cache),
            };

            TEST_ENCODE_CALLS.with(|n| n.set(0));
            TEST_PROMOTE_CALLS.with(|n| n.set(0));

            // Hit #1 (gzip): below threshold -> streams, stores 0 derivative bytes.
            let mut d1 = CaptureDownstream::parse(&raw_get(
                "/hot",
                &[("Accept-Encoding".to_owned(), "gzip".to_owned())],
            ));
            let out1 = proxy(&mut d1, spec, runtime, &request, cache)
                .await
                .unwrap();
            assert_eq!(out1.status, 200);
            assert_eq!(d1.length, BodyLength::Unknown);
            assert_eq!(d1.header(b"content-encoding"), Some(b"gzip".as_slice()));
            assert_eq!(d1.header(b"etag"), Some(b"\"e1-gzip\"".as_slice()));
            assert_eq!(cache.encoded_bytes(), 0);
            assert_eq!(TEST_ENCODE_CALLS.with(std::cell::Cell::get), 1);

            // Hit #2 (gzip): reaches threshold -> compresses once, caches derivative,
            // matches Hit #1 byte-for-byte under the same strong ETag, and serves
            // with exact Content-Length.
            let mut d2 = CaptureDownstream::parse(&raw_get(
                "/hot",
                &[("Accept-Encoding".to_owned(), "gzip".to_owned())],
            ));
            let out2 = proxy(&mut d2, spec, runtime, &request, cache)
                .await
                .unwrap();
            assert_eq!(out2.status, 200);
            assert_eq!(d2.length, BodyLength::Known(d2.body.len() as u64));
            assert_eq!(
                d2.body, d1.body,
                "promoted bytes must match streamed Hit #1"
            );
            assert_eq!(cache.encoded_bytes(), d2.body.len());
            assert_eq!(TEST_ENCODE_CALLS.with(std::cell::Cell::get), 2);
            let cached_gzip = d2.body.clone();

            // Hits #3..#12 (gzip): served directly from cached derivative with 0 encoder calls!
            for _ in 0..10 {
                let mut dn = CaptureDownstream::parse(&raw_get(
                    "/hot",
                    &[("Accept-Encoding".to_owned(), "gzip".to_owned())],
                ));
                let out = proxy(&mut dn, spec, runtime, &request, cache)
                    .await
                    .unwrap();
                assert_eq!(out.status, 200);
                assert_eq!(dn.length, BodyLength::Known(cached_gzip.len() as u64));
                assert_eq!(dn.body, cached_gzip);
                assert_eq!(dn.header(b"content-encoding"), Some(b"gzip".as_slice()));
                assert_eq!(dn.header(b"etag"), Some(b"\"e1-gzip\"".as_slice()));
            }
            assert_eq!(
                TEST_ENCODE_CALLS.with(std::cell::Cell::get),
                2,
                "repeated gzip hits must skip re-encoding completely"
            );

            // Plain uncompressed client still gets authoritative uncompressed body.
            let mut d_plain = CaptureDownstream::parse(&raw_get("/hot", &[]));
            let out_plain = proxy(&mut d_plain, spec, runtime, &request, cache)
                .await
                .unwrap();
            assert_eq!(out_plain.status, 200);
            assert_eq!(d_plain.body, full.as_bytes());
            assert_eq!(d_plain.header(b"etag"), Some(b"\"e1\"".as_slice()));
            assert!(d_plain.header(b"content-encoding").is_none());

            // HEAD stays uncompressed and never invokes the encoder.
            let mut d_head = CaptureDownstream::parse(
                b"HEAD /hot HTTP/1.1\r\nHost: app.test:8080\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            let out_head = proxy(&mut d_head, spec, runtime, &request, cache)
                .await
                .unwrap();
            assert_eq!(out_head.status, 200);
            assert!(d_head.body.is_empty());
            assert!(d_head.header(b"content-encoding").is_none());
            assert_eq!(
                d_head.bodiless_length.as_deref(),
                Some(full.len().to_string().as_bytes())
            );
            assert_eq!(TEST_ENCODE_CALLS.with(std::cell::Cell::get), 2);

            // One-hit entries must never store compressed derivatives.
            let before_one_hits = cache.encoded_bytes();
            for i in 0..10 {
                let target = format!("/once-{i}");
                store_entry(
                    cache,
                    target.as_bytes(),
                    &[],
                    &[
                        (b"cache-control", b"max-age=60"),
                        (b"content-type", b"text/plain"),
                    ],
                    &[full.as_bytes()],
                );
                let req_once = Request {
                    target: &target,
                    ..request
                };
                let mut d = CaptureDownstream::parse(&raw_get(
                    &target,
                    &[("Accept-Encoding".to_owned(), "gzip".to_owned())],
                ));
                let out = proxy(&mut d, spec, runtime, &req_once, cache)
                    .await
                    .unwrap();
                assert_eq!(out.status, 200);
                assert_eq!(d.length, BodyLength::Unknown);
            }
            assert_eq!(
                cache.encoded_bytes(),
                before_one_hits,
                "one-hit compressible entries must waste zero extra derivative RAM"
            );

            // Stale reload generation must NOT attach a derivative to the reused
            // cache, and must release the claim so the new generation can promote.
            store_entry(
                cache,
                b"/reload-enc",
                &[],
                &[
                    (b"cache-control", b"max-age=60"),
                    (b"content-type", b"text/plain"),
                    (b"etag", b"\"r1\""),
                ],
                &[full.as_bytes()],
            );
            let req_reload = Request {
                target: "/reload-enc",
                ..request
            };
            // Hit #1 on generation 1.
            let mut dr1 = CaptureDownstream::parse(&raw_get(
                "/reload-enc",
                &[("Accept-Encoding".to_owned(), "zstd".to_owned())],
            ));
            assert_eq!(
                proxy(&mut dr1, spec, runtime, &req_reload, cache)
                    .await
                    .unwrap()
                    .status,
                200
            );
            let before_reload_bytes = cache.encoded_bytes();
            // Reload config (reusing the same Cache instance) before Hit #2 on old gen.
            shared
                .reload(caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap())
                .unwrap();
            let mut dr2_old = CaptureDownstream::parse(&raw_get(
                "/reload-enc",
                &[("Accept-Encoding".to_owned(), "zstd".to_owned())],
            ));
            assert_eq!(
                proxy(&mut dr2_old, spec, runtime, &req_reload, cache)
                    .await
                    .unwrap()
                    .status,
                200
            );
            assert_eq!(
                cache.encoded_bytes(),
                before_reload_bytes,
                "stale reload generation must not commit a derivative to reused cache"
            );
            assert_eq!(dr2_old.length, BodyLength::Unknown);

            // Now a hit on the new live generation promotes cleanly.
            let rt_new = shared.current();
            let caph_config::Handler::Proxy(spec_new) = &rt_new.config.sites[0].routes[0].handler
            else {
                panic!("expected proxy handler");
            };
            let runtime_new = rt_new.proxy(0, 0).unwrap();
            let cache_new = rt_new.cache(0).unwrap();
            let req_new = Request {
                cache: Some(cache_new),
                ..req_reload
            };
            let mut dr3_new = CaptureDownstream::parse(&raw_get(
                "/reload-enc",
                &[("Accept-Encoding".to_owned(), "zstd".to_owned())],
            ));
            assert_eq!(
                proxy(&mut dr3_new, spec_new, runtime_new, &req_new, cache_new)
                    .await
                    .unwrap()
                    .status,
                200
            );
            assert_eq!(dr3_new.body, dr1.body);
            assert_eq!(dr3_new.length, BodyLength::Known(dr3_new.body.len() as u64));
            assert_eq!(
                cache_new.encoded_bytes(),
                before_reload_bytes + dr3_new.body.len()
            );

            // A rejected promotion (entry near max_entry so derivative cannot fit)
            // must settle without retrying `compress_entry_body` on hits 3+.
            let tight_cfg = "http://app.test:8080 {\n  cache 64KiB {\n    max_entry 4KiB\n  }\n  proxy 127.0.0.1:9\n}\n";
            let tight_shared = crate::runtime::Shared::new(
                caph_config::load_str("Caphfile", tight_cfg, &|_| None).unwrap(),
            )
            .unwrap();
            let tight_rt = tight_shared.current();
            let caph_config::Handler::Proxy(tight_spec) =
                &tight_rt.config.sites[0].routes[0].handler
            else {
                panic!("expected proxy handler");
            };
            let tight_proxy = tight_rt.proxy(0, 0).unwrap();
            let tight_cache = tight_rt.cache(0).unwrap();
            // Fill ~3.7 KiB incompressible-ish text (random LCG hex) so compressed
            // size (~1.9 KiB) pushes `base + encoded > 4 KiB` (`max_entry`).
            let mut state = 0x1234_5678_9abc_def0u64;
            let mut near_max = String::with_capacity(3_600);
            while near_max.len() < 3_600 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                near_max.push_str(&format!("{:016x}", state));
            }
            store_entry(
                tight_cache,
                b"/tight",
                &[],
                &[
                    (b"cache-control", b"max-age=60"),
                    (b"content-type", b"text/plain"),
                ],
                &[near_max.as_bytes()],
            );
            let tight_req = Request {
                target: "/tight",
                cache: Some(tight_cache),
                ..request
            };
            TEST_PROMOTE_CALLS.with(|n| n.set(0));
            for hit_idx in 0..6 {
                let mut d = CaptureDownstream::parse(&raw_get(
                    "/tight",
                    &[("Accept-Encoding".to_owned(), "gzip".to_owned())],
                ));
                let out = proxy(&mut d, tight_spec, tight_proxy, &tight_req, tight_cache)
                    .await
                    .unwrap();
                assert_eq!(out.status, 200);
                if hit_idx == 1 {
                    // Hit #2 attempted promotion once and still served the body.
                    assert_eq!(d.length, BodyLength::Known(d.body.len() as u64));
                } else {
                    // Hit #1 and Hits #3..6 stream via `pump` without retrying promotion.
                    assert_eq!(d.length, BodyLength::Unknown);
                }
            }
            assert_eq!(tight_cache.encoded_bytes(), 0);
            assert_eq!(
                TEST_PROMOTE_CALLS.with(std::cell::Cell::get),
                1,
                "rejected promotion must settle and never retry on hits 3+"
            );
        });
    }
}
