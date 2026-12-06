//! The `cache` directive in front of a site's proxy routes. What may be
//! stored and served is decided by `caph-cache` (RFC 9111); this module
//! applies those decisions to one request.
//!
//! [`proxy`] copies the request's fields once (the exchange writes to the
//! client while the cache still reads them) and looks the request up:
//! - a hit is sent by [`serve`] exactly as a relayed response would be:
//!   header rules, `Via`, compression and framing for this client;
//! - `only-if-cached` with nothing stored gets 504 (RFC 9111 section 5.2.1.7);
//! - a miss while another request fetches the same key waits for that fetch
//!   (request collapsing), then looks again;
//! - anything else is forwarded with [`Hooks`], which `forward::exchange`
//!   calls when the response head arrives (store it, refresh a stale entry
//!   on 304, serve stale on a 5xx, invalidate after an unsafe method), on
//!   every body chunk (the stored copy) and when the upstream fails
//!   (stale-if-error, RFC 5861 section 4).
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
    time::{Duration, SystemTime},
};

use caph_cache::{Cache, Conditional, Fill, Lookup, Served, Stale, Status, Text, Writer};
use caph_config::ProxySpec;
use caph_http::{buf::Scratch, h1::Framing};

use crate::{
    downstream::{BodyFailure, BodyLength, BodySource, Downstream, FieldSink, Next, ResponseStart},
    encode::{self, Adjusted},
    forward::{self, Outcome, Request},
    headers::{Rules, response_fields},
    local::{self, Local},
    pump::{PumpError, pump},
    runtime::ProxyRuntime,
};

pub(crate) async fn proxy<D: Downstream>(
    d: &mut D,
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    request: &Request<'_>,
    cache: &Cache,
) -> io::Result<Outcome> {
    if forward::is_websocket(d) {
        return forward::exchange(d, spec, runtime, request, None).await;
    }
    // The method and fields, copied into one pooled buffer.
    let origin_inm = forward::origin_if_none_match(d, request);
    let value = |name: &[u8], value: &'_ [u8]| -> usize {
        match &origin_inm {
            Some(plain) if name.eq_ignore_ascii_case(b"if-none-match") => plain.len(),
            _ => value.len(),
        }
    };
    let mut bytes = Scratch::take();
    bytes.clear();
    bytes.extend_from_slice(d.head().method());
    for (name, v) in d.head().headers() {
        bytes.extend_from_slice(name);
        match &origin_inm {
            Some(plain) if name.eq_ignore_ascii_case(b"if-none-match") => {
                bytes.extend_from_slice(plain)
            }
            _ => bytes.extend_from_slice(v),
        }
    }
    let method_end = d.head().method().len();
    let mut fields = Vec::with_capacity(d.head().headers().count());
    let mut at = method_end;
    for (name, v) in d.head().headers() {
        let (name_end, value_end) = (at + name.len(), at + name.len() + value(name, v));
        fields.push((&bytes[at..name_end], &bytes[name_end..value_end]));
        at = value_end;
    }
    let req = caph_cache::Request {
        method: &bytes[..method_end],
        scheme: d.info().scheme().as_bytes(),
        authority: request.host_header,
        target: request.target.as_bytes(),
        headers: &fields,
        now: SystemTime::now(),
    };

    let mut lookup = cache.lookup(&req);
    if let Lookup::Wait(wait) = lookup {
        // Bounded like waiting for the upstream's own head; afterwards the
        // request is forwarded on its own, without storing.
        lookup = cache
            .resume(wait, &req, spec.timeouts.response_header)
            .await
            .unwrap_or(Lookup::Bypass);
    }
    let mut hooks = Hooks::new(cache, req);
    match lookup {
        Lookup::Hit(served) => return serve(d, &served, spec, request).await,
        Lookup::OnlyIfCached => return only_if_cached(d, request).await,
        Lookup::Bypass | Lookup::Wait(_) => {}
        Lookup::Fill(fill) => {
            hooks.fill = Some(fill);
            hooks.status = Some(Status::ForwardMiss);
        }
        Lookup::Stale(stale, fill) => {
            // RFC 5861 section 3: within stale-while-revalidate the stale
            // response answers now. The request holding the fill slot
            // hands the refresh to a background task; the others were
            // beaten to it and only answer.
            if let Some(mut served) = stale.while_revalidating(&hooks.req) {
                // Nothing was forwarded for this client: a hit, whose
                // negative ttl says it is stale (RFC 9211 section 2.2).
                served.status = Status::Hit;
                let get = d.head().method() == b"GET" && d.head().framing() == Framing::None;
                if let Some(fill) = fill.filter(|_| get) {
                    background::revalidate(d, request, runtime, stale, fill);
                }
                return serve(d, &served, spec, request).await;
            }
            hooks.revalidating(stale, fill);
        }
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
        }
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
        // RFC 9111 section 4.4 after an unsafe method; section 4.3.5 after a
        // HEAD. Both return at once for other requests.
        self.cache.invalidate(&self.req, head.status, &fields);
        self.cache.observe_head(&self.req, &head);
        if let Some(stale) = &self.stale {
            if head.status == 304 {
                // RFC 9111 section 4.3.4: still valid; the 304's fields
                // update the stored ones. Only wake collapsed waiters as
                // refreshed when the updated entry was actually stored.
                if let Some(served) = self.cache.refresh_304(&self.req, &stale.entry, &head) {
                    if let Some(fill) = self.fill.take() {
                        fill.refreshed();
                    }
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
            self.writer = fill.begin(&self.req, &head);
        }
        self.member = self.status.map(|s| s.member(None));
        AtHead::Relay
    }

    /// Where the relayed body is copied, while the response is being stored.
    pub(crate) fn writer(&mut self) -> Option<&mut Writer<'c>> {
        self.writer.as_mut()
    }

    /// The whole body arrived intact: store the response.
    pub(crate) fn complete(&mut self) {
        if let Some(writer) = self.writer.take() {
            writer.finish();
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

/// Sends a stored response the way a relayed one goes: the route's header
/// rules, `Via`, compression and framing for this client.
pub(crate) async fn serve<D: Downstream>(
    d: &mut D,
    served: &Served,
    spec: &ProxySpec,
    request: &Request<'_>,
) -> io::Result<Outcome> {
    let keep_alive = request.keep_alive && d.discard_body().await;
    let entry = &served.entry;
    let status = served.status_code();
    let head_request = d.head().method() == b"HEAD";
    // RFC 9110 sections 9.3.2, 15.3.5 and 15.4.5: no content.
    let bodiless = head_request || matches!(status, 204 | 304);
    let body_length: u64 = entry.body.iter().map(|c| c.len() as u64).sum();
    let decision = encode::decide(
        request.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status,
            content_type: entry.headers.get(b"content-type"),
            content_encoding: entry.headers.get(b"content-encoding"),
            cache_control: entry.headers.get(b"cache-control"),
            length: Some(if bodiless { 0 } else { body_length }),
        },
    );
    let coding = decision.coding().filter(|_| !bodiless);
    let length = match () {
        _ if bodiless => BodyLength::None,
        _ if coding.is_some() => BodyLength::Unknown,
        _ => BodyLength::Known(body_length),
    };
    let keep_client = keep_alive && (length != BodyLength::Unknown || d.can_stream());
    // A HEAD answer states the length a GET would get.
    let mut length_text = Text::default();
    let bodiless_length = match entry.headers.get(b"content-length") {
        _ if !head_request || status == 304 => None,
        Some(stored) => Some(stored),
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
    };
    if request.encode.is_some() {
        let (adjusted, kept) = Adjusted::apply(decision, served.fields(&computed));
        let write_fields = |sink: &mut dyn FieldSink| {
            response_fields(
                sink,
                true,
                kept.iter().copied().chain(adjusted.fields()),
                hop,
                &rules,
                request.vars,
            );
        };
        d.start(&start, &write_fields).await?;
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
        d.start(&start, &write_fields).await?;
    }
    let pumped = if bodiless {
        d.end(b"").await.map(|()| 0).map_err(PumpError::sink)
    } else {
        let mut compressor = coding.map(|c| encode::Stream::new(c, Some(body_length)));
        let mut source = StoredBody {
            chunks: &entry.body,
            next: 0,
        };
        pump(&mut source, d, spec.timeouts.idle, compressor.as_mut()).await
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
    let bytes_out = local::send(
        d,
        &Local::error(504, None),
        request.site_rules,
        request.vars,
        keep_alive,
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
        if let (Next::Data(bytes), Some(writer)) = (&next, self.writer.as_deref_mut()) {
            // Past the entry limit the writer stops storing by itself; the
            // relay carries on.
            writer.push(bytes);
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
