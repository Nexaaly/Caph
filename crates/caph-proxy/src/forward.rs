//! The `proxy` handler: forward one request to an upstream and relay the reply.
//!
//! 1. Pick an upstream with the route's balancer; on a connect failure try
//!    another, up to `retry` extra attempts.
//! 2. Take a pooled connection (liveness-probed) or dial a new one.
//! 3. Send our re-serialized head, then stream the request body. We answer
//!    `Expect: 100-continue` ourselves (RFC 9110 section 10.1.1) instead of
//!    forwarding it, so a client never waits on an upstream that ignores it.
//! 4. Read the response head: 100 is skipped, 103 relayed to HTTP/1.1
//!    clients, 101 tunnels a WebSocket.
//! 5. Stream the response body, re-framed for this client (chunked for
//!    HTTP/1.1, close-delimited for HTTP/1.0).
//! 6. Pool the upstream connection only if both messages completed cleanly
//!    and the upstream allows keep-alive, for less than its own idle timeout.
//!
//! A reused connection that turns out to be dead (the upstream closed it
//! while idle) is retried once on a fresh connection, but only if no response
//! byte arrived and the request is replayable: no body, and an idempotent
//! method or an `Idempotency-Key` header.

use std::{io, sync::Arc, time::Duration};

use crate::{
    acquire::{acquire, balance_key, gateway_failed, redial, status_reason},
    cache::{AtHead, Hooks, Tee},
    downstream::{
        BodyLength, BodySource, Downstream, FieldSink, H1Source, Protocol, ResponseStart,
    },
    encode::{self, Adjusted},
    h1up::{ReadFailure, SendFailure, read_final_head, send_request},
    headers::{
        Lines, RequestSink, Rules, UpstreamRequest, response_fields, write_upstream_request,
    },
    local::{self, Local},
    pump::{PumpError, Side, pump, splice_body},
    runtime::ProxyRuntime,
    splice, websocket,
};
use caph_config::{Balance, Encode, HeaderOp, ProxySpec, RequestVars, Transport};
use caph_http::{
    buf::{RecvBuf, Scratch},
    h1::{Decoder, Framing, HeadError, ResponseHead},
    io::{Either, race},
};

pub struct Outcome {
    pub status: u16,
    pub bytes_out: u64,
    /// Whether the client connection may serve another request.
    pub keep_alive: bool,
    pub upstream: Option<Arc<str>>,
}

/// What routing already decided for this request.
pub struct Request<'a> {
    /// Encoded canonical path plus query, as sent upstream.
    pub target: &'a str,
    /// The Host value forwarded upstream (the client's, port included).
    pub host_header: &'a [u8],
    pub vars: &'a RequestVars<'a>,
    pub site_rules: &'a [HeaderOp],
    pub trusted: bool,
    pub body_idle: Duration,
    /// The client allows keep-alive and we are not shutting down.
    pub keep_alive: bool,
    /// The site's `encode` settings.
    pub encode: Option<&'a Encode>,
    /// The site's response cache (`cache`).
    pub cache: Option<&'a caph_cache::Cache>,
}

pub async fn proxy<D: Downstream>(
    d: &mut D,
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    request: &Request<'_>,
) -> io::Result<Outcome> {
    // A cancelled HTTP/2 or HTTP/3 request stops at once: dropping the
    // exchange closes its upstream connection (never pooled mid-request)
    // and frees the stream slot, instead of waiting out the upstream.
    // Cancel safety: nothing of the exchange outlives it.
    let cancellation = d.cancellation();
    let outcome = match request.cache {
        // Boxed, like other cold paths: its state stays out of the futures
        // of routes without a cache.
        Some(cache) => {
            let cached = Box::pin(crate::cache::proxy(d, spec, runtime, request, cache));
            race(cached, cancellation.wait()).await
        }
        None => {
            race(
                exchange(d, spec, runtime, request, None),
                cancellation.wait(),
            )
            .await
        }
    };
    match outcome {
        Either::Left(outcome) => outcome,
        Either::Right(()) => Ok(Outcome {
            status: CLIENT_CLOSED_REQUEST,
            bytes_out: 0,
            keep_alive: false,
            upstream: None,
        }),
    }
}

/// Logged for a request the client cancelled before its response ended
/// (nginx's convention; never sent to anyone).
const CLIENT_CLOSED_REQUEST: u16 = 499;

/// Forwards one request. `hooks` is the cache's part on a cached route
/// (`cache.rs`): validators to send, and what to do at the response head,
/// with the body, and on failure.
pub(crate) async fn exchange<D: Downstream>(
    d: &mut D,
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    request: &Request<'_>,
    mut hooks: Option<&mut Hooks<'_>>,
) -> io::Result<Outcome> {
    if spec.upstreams[0].transport == Transport::Http2 {
        // Boxed: inline, its state would size every HTTP/1.1 request's
        // future (async fn states are a union), costing memory and cache
        // on the hot path for a branch HTTP/1.1 routes never take.
        return Box::pin(crate::h2up::exchange::exchange(
            d, spec, runtime, request, hooks,
        ))
        .await;
    }
    let framing = d.head().framing();
    let websocket = is_websocket(d);
    let has_body = !matches!(framing, Framing::None | Framing::Length(0));
    let replayable =
        !has_body && (d.head().is_idempotent() || d.head().header(b"idempotency-key").is_some());
    // An HTTP/2 or HTTP/3 WebSocket (extended CONNECT) comes without a key;
    // the HTTP/1.1 upstream needs one, and we check its answer.
    let websocket_key = (websocket && d.protocol() != Protocol::Http11).then(websocket::new_key);

    let mut head = Scratch::take();
    upstream_head(
        &mut Lines(&mut head),
        d,
        spec,
        request,
        websocket,
        websocket_key.as_deref().map(str::as_bytes),
        hooks.as_deref().and_then(Hooks::validators),
    );

    let key = balance_key(&spec.balance, d, request);
    let (upstream, mut stream, mut reused, _in_flight) = match acquire(spec, runtime, key).await {
        Ok(found) => found,
        Err((status, error)) => {
            return fail_or_stale(d, request, spec, status, error, None, &mut hooks).await;
        }
    };
    let label = Some(upstream.label.clone());

    let mut up_buf = RecvBuf::default();
    let sent = std::time::Instant::now();
    if let Some(hooks) = hooks.as_deref_mut() {
        hooks.sending();
    }
    let mut response = ResponseHead::new();
    let mut request_complete = true;
    let mut stale_retry = true;
    loop {
        match send_request(d, &mut stream, &head, framing, request.body_idle).await {
            Ok(()) => {}
            Err(SendFailure::HeadWrite) if reused && stale_retry => {
                // The pooled connection was dead before anything was sent: safe to redo.
                stale_retry = false;
                (stream, reused) = match redial(&upstream, spec).await {
                    Ok(s) => (s, false),
                    Err((status, error)) => {
                        return fail_or_stale(d, request, spec, status, error, label, &mut hooks)
                            .await;
                    }
                };
                continue;
            }
            Err(SendFailure::HeadWrite) => {
                gateway_failed(&upstream, "closed before the request");
                let error = "connection_terminated";
                return fail_or_stale(d, request, spec, 502, error, label, &mut hooks).await;
            }
            // The upstream stopped reading mid-body; it may still have answered (for
            // example 413), so try to read a response before giving up.
            Err(SendFailure::BodyWrite) => request_complete = false,
            Err(SendFailure::Client(status)) => {
                return client_failed(d, request, status, label).await;
            }
        }
        match read_final_head(d, &mut stream, &mut up_buf, &mut response, spec, request).await {
            Ok(()) => {
                if matches!(spec.balance, Balance::P2cEwma) {
                    upstream.latency.observe(sent.elapsed());
                }
                // RFC 9110 section 15.6: 502, 503 and 504 are the upstream
                // itself failing (or its own upstream); anything else, even
                // a 500, means it serves.
                match response.status() {
                    status @ (502..=504) => gateway_failed(&upstream, status_reason(status)),
                    _ => {
                        if upstream.health.responded() {
                            caph_obs::info!("upstream {} is serving again", upstream.label);
                        }
                    }
                }
                break;
            }
            Err(ReadFailure::ClosedEarly)
                if reused && stale_retry && replayable && request_complete =>
            {
                stale_retry = false;
                up_buf = RecvBuf::default();
                (stream, reused) = match redial(&upstream, spec).await {
                    Ok(s) => (s, false),
                    Err((status, error)) => {
                        return fail_or_stale(d, request, spec, status, error, label, &mut hooks)
                            .await;
                    }
                };
            }
            Err(failure) => {
                let (status, error) = failure.status();
                if matches!(failure, ReadFailure::Client) {
                    return fail(d, request, status, error, label).await;
                }
                gateway_failed(&upstream, error);
                return fail_or_stale(d, request, spec, status, error, label, &mut hooks).await;
            }
        }
    }

    if response.status() == 101 {
        // Boxed: a tunnel is rare and long-lived, and inline its 1 KiB state
        // was the largest of every request's future.
        return Box::pin(websocket::tunnel(
            d,
            stream,
            up_buf,
            &response,
            websocket,
            websocket_key.as_deref(),
            spec,
            request,
            label,
        ))
        .await;
    }

    let upstream_framing = match response.framing(d.head().method()) {
        Ok(f) => f,
        Err(HeadError { .. }) => {
            let error = "http_protocol_error";
            return fail_or_stale(d, request, spec, 502, error, label, &mut hooks).await;
        }
    };
    if let Some(hooks) = hooks.as_deref_mut() {
        match hooks.head(response.status(), response.headers()) {
            AtHead::Relay => {}
            AtHead::Serve(served) => {
                // A 304 has no body to skip, so its connection is reusable.
                if upstream_framing == Framing::None
                    && response.keep_alive()
                    && request_complete
                    && up_buf.is_empty()
                {
                    let keep =
                        keep_duration(spec.timeouts.keepalive, response.keep_alive_timeout());
                    upstream.checkin(stream, keep);
                }
                return Box::pin(crate::cache::serve(d, &served, spec, request)).await;
            }
            AtHead::BadUpstream => {
                return fail(d, request, 502, "http_protocol_error", label).await;
            }
        }
    }
    // This cache's Cache-Status member, kept in the hooks so no request
    // future carries it.
    let cache_field = || hooks.as_deref().and_then(Hooks::cache_status);
    let decision = encode::decide(
        request.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status: response.status(),
            content_type: response.header(b"content-type"),
            content_encoding: response.header(b"content-encoding"),
            cache_control: response.header(b"cache-control"),
            length: match upstream_framing {
                Framing::Length(n) => Some(n),
                Framing::None => Some(0),
                Framing::Chunked | Framing::UntilClose => None,
            },
        },
    );
    let coding = decision
        .coding()
        .filter(|_| upstream_framing != Framing::None);
    let length = match upstream_framing {
        Framing::None => BodyLength::None,
        _ if coding.is_some() => BodyLength::Unknown,
        Framing::Length(n) => BodyLength::Known(n),
        Framing::Chunked | Framing::UntilClose => BodyLength::Unknown,
    };
    let keep_client =
        request.keep_alive && request_complete && (length != BodyLength::Unknown || d.can_stream());

    let start = ResponseStart {
        status: response.status(),
        reason: response.reason(),
        length,
        bodiless_length: (upstream_framing == Framing::None)
            .then(|| response.header(b"content-length"))
            .flatten(),
        keep_alive: keep_client,
        upgrade: None,
        // The head goes out at once only when no body bytes came with it: a
        // slow upstream's client should see the head, but a body already
        // read leaves in the same write (one send, not two).
        flush: up_buf.is_empty(),
    };
    let rules = Rules::new(&spec.header_down, request.site_rules);
    let hop = |name: &[u8]| response.is_hop_by_hop(name);
    if request.encode.is_some() {
        let (adjusted, kept) = Adjusted::apply(decision, response.headers().chain(cache_field()));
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
            let fields = response.headers().chain(cache_field());
            response_fields(sink, true, fields, hop, &rules, request.vars);
        };
        d.start(&start, &write_fields).await?;
    }

    let upstream_length = match upstream_framing {
        Framing::Length(n) => Some(n),
        _ => None,
    };
    let mut compressor = coding.map(|c| encode::Stream::new(c, upstream_length));
    // The copy of the body the cache is storing, if any.
    let writer = hooks.as_deref_mut().and_then(Hooks::writer);
    let (pumped, decoder_done, no_trailers) = match upstream_length {
        // A large plain body to a plain HTTP/1.x client: zero-copy (unless
        // the cache needs the bytes).
        Some(n)
            if compressor.is_none()
                && writer.is_none()
                && n >= up_buf.len() as u64 + splice::MIN_BODY
                && stream.as_tcp().is_some()
                && d.can_splice() =>
        {
            let upstream_socket = stream.as_tcp().expect("checked above");
            let pumped = splice_body(d, upstream_socket, &mut up_buf, n, spec.timeouts.idle).await;
            let done = pumped.is_ok();
            (pumped, done, true)
        }
        _ => {
            let mut source = Tee::new(
                H1Source::new(&mut stream, &mut up_buf, Decoder::new(upstream_framing)),
                writer,
            );
            let pumped = if upstream_framing == Framing::None {
                d.end(b"").await.map(|()| 0).map_err(PumpError::sink)
            } else {
                pump(&mut source, d, spec.timeouts.idle, compressor.as_mut()).await
            };
            (
                pumped,
                source.inner.decoder.is_done(),
                source.trailers().is_empty(),
            )
        }
    };
    let status = response.status();
    let (bytes_out, body_ok) = match pumped {
        Ok(bytes) => (bytes, true),
        Err(e) => {
            if e.side == Side::Source {
                caph_obs::warn!(
                    "upstream {} broke off a response: {}",
                    upstream.label,
                    e.detail
                );
            }
            (0, false)
        }
    };
    if body_ok
        && decoder_done
        && no_trailers
        && let Some(hooks) = hooks.as_mut()
    {
        hooks.complete();
    }
    let reusable = body_ok
        && request_complete
        && response.keep_alive()
        && upstream_framing != Framing::UntilClose
        && decoder_done
        && up_buf.is_empty();
    if reusable {
        upstream.checkin(
            stream,
            keep_duration(spec.timeouts.keepalive, response.keep_alive_timeout()),
        );
    }
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: keep_client && body_ok,
        upstream: label,
    })
}

/// A response we generate: status and RFC 9209 Proxy-Status error.
pub(crate) type Failure = (u16, &'static str);

/// A WebSocket opening handshake: an HTTP/1.1 upgrade, or an HTTP/2 or
/// HTTP/3 extended CONNECT, which `caph_http::fields` rebuilds as one (a
/// regular HTTP/2 or HTTP/3 request cannot carry `upgrade`).
pub(crate) fn is_websocket<D: Downstream>(d: &D) -> bool {
    d.protocol() != Protocol::Http10
        && d.head()
            .upgrade()
            .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"))
}

/// Writes the request head sent upstream, in either protocol's form.
pub(crate) fn upstream_head<D: Downstream, S: RequestSink>(
    out: &mut S,
    d: &D,
    spec: &ProxySpec,
    request: &Request<'_>,
    websocket: bool,
    websocket_key: Option<&[u8]>,
    validators: Option<&caph_cache::Conditional>,
) {
    let origin_inm = origin_if_none_match(d, request);
    // Revalidating a stored response sends its validators instead of the
    // client's (RFC 9111 section 4.3.1); the client's are then answered
    // from the refreshed entry.
    let conditional = |name: &[u8]| {
        name.eq_ignore_ascii_case(b"if-none-match")
            || name.eq_ignore_ascii_case(b"if-modified-since")
    };
    let ours = validators.into_iter().flat_map(|v| {
        let inm = v
            .if_none_match
            .as_deref()
            .map(|t| (&b"If-None-Match"[..], t));
        let ims = v
            .if_modified_since
            .as_deref()
            .map(|t| (&b"If-Modified-Since"[..], t));
        inm.into_iter().chain(ims)
    });
    let client_headers = d
        .head()
        .headers()
        .filter(|(name, _)| validators.is_none() || !conditional(name))
        .map(|(name, value)| match &origin_inm {
            Some(plain) if name.eq_ignore_ascii_case(b"if-none-match") => (name, plain.as_slice()),
            _ => (name, value),
        })
        .chain(ours);
    write_upstream_request(
        out,
        &UpstreamRequest {
            method: d.head().method(),
            target: request.target,
            host: request.host_header,
            client_ip: &d.info().remote,
            scheme: d.info().scheme(),
            trusted: request.trusted,
            framing: d.head().framing(),
            websocket,
            websocket_key,
        },
        client_headers,
        |name| d.head().is_hop_by_hop(name),
        &Rules::new(&spec.header_up, &[]),
        request.vars,
    );
}

/// Caddy's encode: an If-None-Match carrying the ETag suffix we add for the
/// coding this client will get goes upstream (and into the cache) without
/// it, so the origin's own validator still matches and can answer 304.
pub(crate) fn origin_if_none_match<D: Downstream>(d: &D, request: &Request<'_>) -> Option<Vec<u8>> {
    let settings = request.encode?;
    let coding = encode::negotiate(&settings.codings, d.head().header(b"accept-encoding"))?;
    encode::origin_if_none_match(d.head().header(b"if-none-match")?, coding)
}

/// Stay below the upstream's own idle timeout, so we never reuse a connection
/// it is about to close.
fn keep_duration(configured: Duration, upstream_timeout: Option<u64>) -> Duration {
    match upstream_timeout {
        Some(seconds) => configured.min(Duration::from_secs(seconds.saturating_sub(1))),
        None => configured,
    }
}

pub(crate) async fn fail<D: Downstream>(
    d: &mut D,
    request: &Request<'_>,
    status: u16,
    error: &'static str,
    upstream: Option<Arc<str>>,
) -> io::Result<Outcome> {
    // Any unread request body is abandoned, so the connection closes.
    let bytes_out = local::send(
        d,
        &Local::error(status, Some(error)),
        request.site_rules,
        request.vars,
        false,
    )
    .await?;
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: false,
        upstream,
    })
}

/// `fail`, unless a stale stored response may answer instead (RFC 5861
/// section 4); the upstream was unreachable, timed out or broke off.
pub(crate) async fn fail_or_stale<D: Downstream>(
    d: &mut D,
    request: &Request<'_>,
    spec: &ProxySpec,
    status: u16,
    error: &'static str,
    upstream: Option<Arc<str>>,
    hooks: &mut Option<&mut Hooks<'_>>,
) -> io::Result<Outcome> {
    if let Some(served) = hooks.as_deref_mut().and_then(Hooks::fallback) {
        return Box::pin(crate::cache::serve(d, &served, spec, request)).await;
    }
    fail(d, request, status, error, upstream).await
}

pub(crate) async fn client_failed<D: Downstream>(
    d: &mut D,
    request: &Request<'_>,
    status: u16,
    upstream: Option<Arc<str>>,
) -> io::Result<Outcome> {
    // Best effort: the client may already be gone.
    let bytes_out = local::send(
        d,
        &Local::error(status, None),
        request.site_rules,
        request.vars,
        false,
    )
    .await
    .unwrap_or(0);
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: false,
        upstream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_stays_below_the_upstream_keep_alive() {
        let configured = Duration::from_secs(30);
        assert_eq!(keep_duration(configured, None), configured);
        assert_eq!(keep_duration(configured, Some(5)), Duration::from_secs(4));
        assert_eq!(
            keep_duration(configured, Some(1)),
            Duration::ZERO,
            "too short to pool"
        );
        assert_eq!(keep_duration(configured, Some(300)), configured);
    }
}
