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
    match runtime.owner.upgrade() {
        Some(owner) => hooks.guard(owner.reloads(), owner.generation, owner.shutdown_signal()),
        None => hooks.mark_cancelled(),
    }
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
    let write_idle = spec.timeouts.idle;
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
    } else {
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
}
