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
    h1up::{PooledResponseHead, ReadFailure, SendFailure, read_final_head, send_request},
    headers::{
        Lines, RequestSink, Rules, UpstreamRequest, response_fields, write_upstream_request,
    },
    local::{self, Local},
    pump::{PumpError, Side, pump, splice_body},
    runtime::ProxyRuntime,
    slow::RateWatch,
    splice, websocket,
};
use caph_config::{Balance, Encode, HeaderOp, ProxySpec, RequestVars, Transport};
use caph_http::{
    buf::{RecvBuf, Scratch},
    h1::{Decoder, Framing, HeadError, head::parse_decimal},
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
    /// Global minimum sustained client body rate (`None` disables rate checks).
    pub min_body_rate: Option<u64>,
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
    // A cancelled HTTP/2 or HTTP/3 request stops at once: polling cancellation
    // on the left of `race` avoids dialing or cache lookup for streams already
    // reset, and dropping the exchange closes its upstream connection (never
    // pooled mid-request) and frees the stream slot.
    // Cancel safety: nothing of the exchange outlives it.
    let cancellation = d.cancellation();
    let outcome = match request.cache {
        // Boxed, like other cold paths: its state stays out of the futures
        // of routes without a cache.
        Some(cache) => {
            let cached = Box::pin(crate::cache::proxy(d, spec, runtime, request, cache));
            race(cancellation.wait(), cached).await
        }
        None => {
            race(
                cancellation.wait(),
                exchange(d, spec, runtime, request, None),
            )
            .await
        }
    };
    match outcome {
        Either::Left(()) => Ok(Outcome {
            status: CLIENT_CLOSED_REQUEST,
            bytes_out: 0,
            keep_alive: false,
            upstream: None,
        }),
        Either::Right(outcome) => outcome,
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
    if websocket && d.protocol() == Protocol::Http11 && d.near_rekey_limit() {
        // Decline new HTTP/1.1 WebSocket upgrades when a non rekey Linux kTLS
        // socket is draining before KEY_UPDATE_RECORD_LIMIT so the client
        // opens a fresh TLS session instead of entering a long lived tunnel.
        return fail(d, request, 503, "ktls_rekey_drain", None).await;
    }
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
    let mut response = PooledResponseHead::take();
    let mut request_complete = true;
    let mut stale_retry = true;
    loop {
        let mut interims = 0u8;
        let upload_rate = RateWatch::for_body_idle(request.min_body_rate, request.body_idle);
        match send_request(
            d,
            &mut stream,
            &mut up_buf,
            &mut response,
            &mut interims,
            &head,
            framing,
            spec,
            request,
            upload_rate,
        )
        .await
        {
            Ok(()) => {}
            Err(SendFailure::HeadNotSent) if reused && stale_retry => {
                // Plain socket failed on byte 0: nothing left the process.
                stale_retry = false;
                (stream, reused) = match redial(&upstream, spec).await {
                    Ok(s) => (s, false),
                    Err((status, error)) => {
                        drop(head);
                        drop(response);
                        return fail_or_stale(d, request, spec, status, error, label, &mut hooks)
                            .await;
                    }
                };
                continue;
            }
            Err(SendFailure::HeadWrite) if reused && stale_retry && replayable => {
                // RFC 9110 section 9.2.2: bytes may have reached the upstream,
                // so only replayable requests may retry on a fresh connection.
                stale_retry = false;
                (stream, reused) = match redial(&upstream, spec).await {
                    Ok(s) => (s, false),
                    Err((status, error)) => {
                        drop(head);
                        drop(response);
                        return fail_or_stale(d, request, spec, status, error, label, &mut hooks)
                            .await;
                    }
                };
                continue;
            }
            Err(SendFailure::HeadNotSent | SendFailure::HeadWrite) => {
                gateway_failed(&upstream, "closed before the request");
                let error = "connection_terminated";
                drop(head);
                drop(response);
                return fail_or_stale(d, request, spec, 502, error, label, &mut hooks).await;
            }
            // The upstream stopped reading mid-body; it may still have answered (for
            // example 413), so try to read a response before giving up.
            Err(SendFailure::BodyWrite) => request_complete = false,
            Err(SendFailure::Client(status)) => {
                drop(head);
                drop(response);
                return client_failed(d, request, status, label).await;
            }
            Err(SendFailure::ClientGone) => {
                // Writing `100 Continue` failed or timed out: partial interim
                // bytes may already be on the wire, so close without writing a
                // second HTTP/1.1 response.
                return Ok(Outcome {
                    status: CLIENT_CLOSED_REQUEST,
                    bytes_out: 0,
                    keep_alive: false,
                    upstream: label,
                });
            }
        }
        match read_final_head(
            d,
            &mut stream,
            &mut up_buf,
            &mut response,
            &mut interims,
            spec,
            request,
        )
        .await
        {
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
                response.reset();
                (stream, reused) = match redial(&upstream, spec).await {
                    Ok(s) => (s, false),
                    Err((status, error)) => {
                        drop(head);
                        drop(response);
                        return fail_or_stale(d, request, spec, status, error, label, &mut hooks)
                            .await;
                    }
                };
            }
            Err(ReadFailure::Client) => {
                // Writing `103 Early Hints` failed or timed out: partial
                // interim bytes may already be on the wire, so close without
                // writing a second HTTP/1.1 response.
                return Ok(Outcome {
                    status: CLIENT_CLOSED_REQUEST,
                    bytes_out: 0,
                    keep_alive: false,
                    upstream: label,
                });
            }
            Err(failure) => {
                let (status, error) = failure.status();
                gateway_failed(&upstream, error);
                drop(head);
                drop(response);
                return fail_or_stale(d, request, spec, status, error, label, &mut hooks).await;
            }
        }
    }
    drop(head);

    if response.status() == 101 {
        // Boxed: a tunnel is rare and long-lived, and inline its 1 KiB state
        // was the largest of every request's future.
        return Box::pin(websocket::tunnel(
            d,
            stream,
            up_buf,
            response,
            websocket,
            websocket_key.as_deref().map(str::as_bytes),
            spec,
            request,
            label,
        ))
        .await;
    }

    if d.is_extended_connect() && (200..300).contains(&response.status()) {
        // RFC 8441 section 4 / RFC 9220: any 2xx response to an extended
        // CONNECT signals an open WebSocket tunnel. Never relay an upstream's
        // non-101 2xx HTTP reply (or compress its body) as 2xx.
        drop(response);
        return fail(d, request, 502, "http_upgrade_failed", label).await;
    }

    let upstream_framing = match response.framing(d.head().method()) {
        Ok(f) => f,
        Err(HeadError { .. }) => {
            let error = "http_protocol_error";
            drop(response);
            return fail_or_stale(d, request, spec, 502, error, label, &mut hooks).await;
        }
    };
    if let Some(hooks) = hooks.as_deref_mut() {
        match hooks.head(response.status(), response.headers()) {
            AtHead::Relay => {}
            AtHead::Serve(served) => {
                // A 304 has no body to skip, so its connection is reusable if
                // no unexpected upstream bytes are already queued on the wire.
                if upstream_framing == Framing::None
                    && response.keep_alive()
                    && request_complete
                    && up_buf.is_empty()
                    && stream.idle_and_open()
                {
                    let keep =
                        keep_duration(spec.timeouts.keepalive, response.keep_alive_timeout());
                    upstream.checkin(stream, keep);
                }
                drop(response);
                return Box::pin(crate::cache::serve(d, &served, spec, request)).await;
            }
            AtHead::BadUpstream => {
                drop(response);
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

    // RFC 9110 section 8.6: 1xx and 204 MUST NOT emit Content-Length.
    // RFC 9113 section 8.1.1 / RFC 9114 section 4.1.2: collapse comma-separated
    // identical Content-Length lists (e.g. `5, 5`) into one canonical decimal.
    let mut cl_buf = [0u8; 20];
    let bodiless_length = if upstream_framing == Framing::None
        && response.status() != 204
        && !(100..200).contains(&response.status())
    {
        response
            .header(b"content-length")
            .and_then(|raw| canonical_content_length(raw, &mut cl_buf))
    } else {
        None
    };
    let start = ResponseStart {
        status: response.status(),
        reason: response.reason(),
        length,
        bodiless_length,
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
        caph_http::io::timeout(spec.timeouts.idle, d.start(&start, &write_fields)).await??;
    } else {
        let write_fields = |sink: &mut dyn FieldSink| {
            let fields = response.headers().chain(cache_field());
            response_fields(sink, true, fields, hop, &rules, request.vars);
        };
        caph_http::io::timeout(spec.timeouts.idle, d.start(&start, &write_fields)).await??;
    }

    let status = response.status();
    let response_keep_alive = response.keep_alive();
    let response_keep_alive_timeout = response.keep_alive_timeout();
    drop(response);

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
            let write_watch = RateWatch::for_body_idle(request.min_body_rate, request.body_idle);
            let pumped = splice_body(
                d,
                upstream_socket,
                &mut up_buf,
                n,
                spec.timeouts.idle,
                write_watch,
            )
            .await;
            let done = pumped.is_ok();
            (pumped, done, true)
        }
        _ => {
            let mut source = Tee::new(
                H1Source::new(&mut stream, &mut up_buf, Decoder::new(upstream_framing)),
                writer,
            );
            let pumped = if upstream_framing == Framing::None {
                match tokio::time::timeout(spec.timeouts.idle, d.end(b"")).await {
                    Ok(Ok(())) => Ok(0),
                    Ok(Err(e)) => Err(PumpError::sink(e)),
                    Err(_) => Err(PumpError::sink("write timed out")),
                }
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
        && response_keep_alive
        && upstream_framing != Framing::UntilClose
        && decoder_done
        && up_buf.is_empty()
        && stream.idle_and_open();
    if reusable {
        upstream.checkin(
            stream,
            keep_duration(spec.timeouts.keepalive, response_keep_alive_timeout),
        );
    }
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: keep_client && body_ok,
        upstream: label,
    })
}

/// Parses a single `Content-Length` value or collapses an identical
/// comma-separated list (`5, 5`) into a canonical ASCII decimal integer inside
/// `buf` (RFC 9110 section 8.6, RFC 9113 section 8.1.1, RFC 9114 section 4.1.2).
pub(crate) fn canonical_content_length<'b>(raw: &[u8], buf: &'b mut [u8; 20]) -> Option<&'b [u8]> {
    let mut parsed: Option<u64> = None;
    for part in raw.split(|&b| b == b',') {
        let mut s = part;
        while let [b' ' | b'\t', rest @ ..] = s {
            s = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = s {
            s = rest;
        }
        let n = parse_decimal(s)?;
        match parsed {
            None => parsed = Some(n),
            Some(prev) if prev == n => {}
            Some(_) => return None,
        }
    }
    let mut n = parsed?;
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return Some(&buf[i..]);
        }
    }
}

/// A response we generate: status and RFC 9209 Proxy-Status error.
pub(crate) type Failure = (u16, &'static str);

/// A WebSocket opening handshake: an RFC 6455 HTTP/1.1 upgrade, or an
/// HTTP/2 or HTTP/3 extended CONNECT, which `caph_http::fields` rebuilds
/// as one (a regular HTTP/2 or HTTP/3 request cannot carry `upgrade`).
pub(crate) fn is_websocket<D: Downstream>(d: &D) -> bool {
    match d.protocol() {
        Protocol::Http10 => return false,
        Protocol::Http11 => {}
        Protocol::Http2 | Protocol::Http3 => {
            if !d.is_extended_connect() {
                return false;
            }
        }
    }
    let head = d.head();
    if !head
        .upgrade()
        .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"))
    {
        return false;
    }
    // RFC 6455 section 4.1 / RFC 9931: an opening handshake must be a bodiless
    // GET with a single `Upgrade: websocket` and `Sec-WebSocket-Version: 13`;
    // HTTP/1.1 upgrades must also carry a single valid 16-byte base64
    // `Sec-WebSocket-Key` not marked hop-by-hop in `Connection`.
    if head.method() != b"GET" || head.framing() != Framing::None {
        return false;
    }
    let single = |name: &[u8]| {
        let mut values = head
            .headers()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v);
        let first = values.next()?;
        values.next().is_none().then_some(first)
    };
    if !single(b"upgrade").is_some_and(|u| u.eq_ignore_ascii_case(b"websocket")) {
        return false;
    }
    if head.is_hop_by_hop(b"sec-websocket-version")
        || single(b"sec-websocket-version") != Some(b"13")
    {
        return false;
    }
    if d.protocol() == Protocol::Http11 {
        !head.is_hop_by_hop(b"sec-websocket-key")
            && single(b"sec-websocket-key").is_some_and(websocket::is_valid_key)
    } else {
        true
    }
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
    let bytes_out = local::send_with_timeout(
        d,
        &Local::error(status, Some(error)),
        request.site_rules,
        request.vars,
        false,
        request.body_idle,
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
    let bytes_out = local::send_with_timeout(
        d,
        &Local::error(status, None),
        request.site_rules,
        request.vars,
        false,
        request.body_idle,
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
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tokio::{net::TcpListener, sync::mpsc};

    use super::*;
    use crate::{
        downstream::ConnInfo,
        mux::{MuxStream, Shared as MuxShared},
        runtime::Shared as Server,
    };

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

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

    #[test]
    fn pre_cancelled_mux_stream_skips_upstream_dial() {
        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&accepts);
            let acceptor = tokio::spawn(async move {
                while listener.accept().await.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            });

            let caphfile = format!("http://app.test:8080 {{\n  proxy {addr}\n}}\n");
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();
            let runtime = server.current();
            let caph_config::Handler::Proxy(spec) = &runtime.config.sites[0].routes[0].handler
            else {
                panic!("expected proxy route");
            };
            let proxy_rt = runtime.proxy(0, 0).unwrap();

            let shared = Arc::new(MuxShared::default());
            shared.reset(0x8);
            let (tx, _rx) = mpsc::unbounded_channel();
            let mut head = caph_http::h1::RequestHead::new();
            head.parse(
                b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n",
                &caph_http::h1::Limits::default(),
            )
            .unwrap();
            let info = Arc::new(ConnInfo::new(
                "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            ));
            let mut stream = MuxStream::new(Protocol::Http2, 1, head, false, info, shared, tx);
            let vars = RequestVars {
                path: "/",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let req = Request {
                target: "/",
                host_header: b"app.test",
                vars: &vars,
                site_rules: &[],
                trusted: false,
                body_idle: Duration::from_secs(5),
                min_body_rate: None,
                keep_alive: true,
                encode: None,
                cache: None,
            };
            let outcome = proxy(&mut stream, spec, proxy_rt, &req).await.unwrap();
            assert_eq!(outcome.status, CLIENT_CLOSED_REQUEST);
            tokio::time::sleep(Duration::from_millis(30)).await;
            acceptor.abort();
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                0,
                "pre-cancelled stream must not dial upstream"
            );
        });
    }

    #[derive(Clone, Copy)]
    enum InterimBehavior {
        Stall,
        Error,
    }

    struct MockInterimDownstream {
        head: caph_http::h1::RequestHead,
        info: ConnInfo,
        continue_behavior: InterimBehavior,
        interim_behavior: InterimBehavior,
        interims_attempted: Arc<AtomicUsize>,
        final_starts: Arc<AtomicUsize>,
    }

    impl BodySource for MockInterimDownstream {
        fn try_next(
            &mut self,
        ) -> Result<crate::downstream::Next<'_>, crate::downstream::BodyFailure> {
            Ok(crate::downstream::Next::End)
        }

        async fn fill(&mut self, _idle: Duration) -> Result<(), crate::downstream::BodyFailure> {
            Ok(())
        }

        fn trailers(&self) -> &[u8] {
            b""
        }
    }

    impl crate::downstream::BodySink for MockInterimDownstream {
        async fn data(&mut self, _bytes: &[u8]) -> io::Result<()> {
            Ok(())
        }

        async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }

    impl Downstream for MockInterimDownstream {
        type Body = crate::downstream::NoBody;

        fn detach_body(&mut self) -> Option<Self::Body> {
            None
        }

        fn head(&self) -> &caph_http::h1::RequestHead {
            &self.head
        }

        fn info(&self) -> &ConnInfo {
            &self.info
        }

        fn protocol(&self) -> Protocol {
            Protocol::Http11
        }

        async fn continue_100(&mut self) -> io::Result<()> {
            self.interims_attempted.fetch_add(1, Ordering::SeqCst);
            match self.continue_behavior {
                InterimBehavior::Stall => std::future::pending().await,
                InterimBehavior::Error => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            }
        }

        async fn discard_body(&mut self) -> bool {
            false
        }

        async fn interim(
            &mut self,
            _status: u16,
            _fields: crate::downstream::Fields<'_>,
        ) -> io::Result<()> {
            self.interims_attempted.fetch_add(1, Ordering::SeqCst);
            match self.interim_behavior {
                InterimBehavior::Stall => std::future::pending().await,
                InterimBehavior::Error => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            }
        }

        async fn start(
            &mut self,
            _response: &ResponseStart<'_>,
            _fields: crate::downstream::Fields<'_>,
        ) -> io::Result<()> {
            self.final_starts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn failed_or_timed_out_interim_writes_never_emit_second_response() {
        use caph_http::io::{read_buf, write_all};

        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let upstream_task = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match read_buf(&mut sock, &mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                        }
                        if buf.starts_with(b"GET ") {
                            let _ = write_all(
                                &mut sock,
                                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                            )
                            .await;
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    });
                }
            });

            // `response_header` is short (120ms) while `idle` is long (5s) so
            // stalling `interim(103)` also proves `103` is bounded by remaining
            // `response_header` deadline rather than `idle`.
            let caphfile = format!(
                "http://app.test:8080 {{\n  proxy {addr} {{\n    timeout {{\n      response_header 120ms\n      idle 5s\n    }}\n  }}\n}}\n"
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let server = Server::new(config).unwrap();
            let runtime = server.current();
            let caph_config::Handler::Proxy(spec) = &runtime.config.sites[0].routes[0].handler
            else {
                panic!("expected proxy route");
            };
            let proxy_rt = runtime.proxy(0, 0).unwrap();
            let vars = RequestVars {
                path: "/",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let info = ConnInfo::new(
                "127.0.0.1:50001".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );

            // 1. Stalling and erroring `continue_100()` must close cleanly (499)
            //    without calling `start()` to emit a second HTTP/1.1 response.
            for behavior in [InterimBehavior::Stall, InterimBehavior::Error] {
                let mut head = caph_http::h1::RequestHead::new();
                head.parse(
                    b"POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
                    &caph_http::h1::Limits::default(),
                )
                .unwrap();
                let attempted = Arc::new(AtomicUsize::new(0));
                let starts = Arc::new(AtomicUsize::new(0));
                let mut d = MockInterimDownstream {
                    head,
                    info: info.clone(),
                    continue_behavior: behavior,
                    interim_behavior: InterimBehavior::Error,
                    interims_attempted: Arc::clone(&attempted),
                    final_starts: Arc::clone(&starts),
                };
                let req = Request {
                    target: "/",
                    host_header: b"app.test",
                    vars: &vars,
                    site_rules: &[],
                    trusted: false,
                    body_idle: Duration::from_millis(80),
                    min_body_rate: None,
                    keep_alive: true,
                    encode: None,
                    cache: None,
                };
                let outcome = exchange(&mut d, spec, proxy_rt, &req, None).await.unwrap();
                assert_eq!(outcome.status, CLIENT_CLOSED_REQUEST);
                assert!(!outcome.keep_alive);
                assert_eq!(
                    attempted.load(Ordering::SeqCst),
                    1,
                    "test must actually exercise continue_100()"
                );
                assert_eq!(
                    starts.load(Ordering::SeqCst),
                    0,
                    "failed/timed-out continue_100 must never emit a second HTTP/1.1 response"
                );
            }

            // 2. Stalling and erroring `interim(103)` must close cleanly (499)
            //    without emitting a second response, bounded by `response_header`.
            for behavior in [InterimBehavior::Stall, InterimBehavior::Error] {
                let mut head = caph_http::h1::RequestHead::new();
                head.parse(
                    b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n",
                    &caph_http::h1::Limits::default(),
                )
                .unwrap();
                let attempted = Arc::new(AtomicUsize::new(0));
                let starts = Arc::new(AtomicUsize::new(0));
                let mut d = MockInterimDownstream {
                    head,
                    info: info.clone(),
                    continue_behavior: InterimBehavior::Error,
                    interim_behavior: behavior,
                    interims_attempted: Arc::clone(&attempted),
                    final_starts: Arc::clone(&starts),
                };
                let req = Request {
                    target: "/",
                    host_header: b"app.test",
                    vars: &vars,
                    site_rules: &[],
                    trusted: false,
                    body_idle: Duration::from_secs(5),
                    min_body_rate: None,
                    keep_alive: true,
                    encode: None,
                    cache: None,
                };
                let started = std::time::Instant::now();
                let outcome = exchange(&mut d, spec, proxy_rt, &req, None).await.unwrap();
                assert_eq!(outcome.status, CLIENT_CLOSED_REQUEST);
                assert!(!outcome.keep_alive);
                assert_eq!(
                    attempted.load(Ordering::SeqCst),
                    1,
                    "test must actually exercise interim(103)"
                );
                assert_eq!(
                    starts.load(Ordering::SeqCst),
                    0,
                    "failed/timed-out interim(103) must never emit a second HTTP/1.1 response"
                );
                assert!(
                    started.elapsed() < Duration::from_secs(1),
                    "stalled 103 must be bounded by response_header (120ms), not idle (5s)"
                );
            }

            upstream_task.abort();
        });
    }

    #[test]
    fn is_websocket_enforces_rfc_6455_handshake_invariants() {
        struct ProtoDown {
            head: caph_http::h1::RequestHead,
            info: ConnInfo,
            protocol: Protocol,
            extended_connect: bool,
        }
        impl BodySource for ProtoDown {
            fn try_next(
                &mut self,
            ) -> Result<crate::downstream::Next<'_>, crate::downstream::BodyFailure> {
                Ok(crate::downstream::Next::End)
            }
            async fn fill(&mut self, _: Duration) -> Result<(), crate::downstream::BodyFailure> {
                Ok(())
            }
            fn trailers(&self) -> &[u8] {
                b""
            }
        }
        impl crate::downstream::BodySink for ProtoDown {
            async fn data(&mut self, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
            async fn end(&mut self, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }
        impl Downstream for ProtoDown {
            type Body = crate::downstream::NoBody;
            fn detach_body(&mut self) -> Option<Self::Body> {
                None
            }
            fn head(&self) -> &caph_http::h1::RequestHead {
                &self.head
            }
            fn is_extended_connect(&self) -> bool {
                self.extended_connect
            }
            fn info(&self) -> &ConnInfo {
                &self.info
            }
            fn protocol(&self) -> Protocol {
                self.protocol
            }
            async fn continue_100(&mut self) -> io::Result<()> {
                Ok(())
            }
            async fn discard_body(&mut self) -> bool {
                true
            }
            async fn interim(
                &mut self,
                _: u16,
                _: crate::downstream::Fields<'_>,
            ) -> io::Result<()> {
                Ok(())
            }
            async fn start(
                &mut self,
                _: &ResponseStart<'_>,
                _: crate::downstream::Fields<'_>,
            ) -> io::Result<()> {
                Ok(())
            }
        }

        let make = |raw: &[u8], protocol: Protocol, extended_connect: bool| {
            let mut head = caph_http::h1::RequestHead::new();
            head.parse(raw, &caph_http::h1::Limits::default()).unwrap();
            ProtoDown {
                head,
                info: ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, false, None),
                protocol,
                extended_connect,
            }
        };

        let valid_h1 = b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert!(is_websocket(&make(valid_h1, Protocol::Http11, false)));
        assert!(!is_websocket(&make(valid_h1, Protocol::Http10, false)));

        // Extended CONNECT (H2/H3) omits Sec-WebSocket-Key, requires the
        // `extended_connect` flag, and still validates.
        let valid_h2 = b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n";
        assert!(is_websocket(&make(valid_h2, Protocol::Http2, true)));
        assert!(is_websocket(&make(valid_h2, Protocol::Http3, true)));
        assert!(!is_websocket(&make(valid_h2, Protocol::Http2, false)));
        assert!(!is_websocket(&make(valid_h2, Protocol::Http3, false)));
        assert!(!is_websocket(&make(valid_h2, Protocol::Http11, false)));

        // Non-GET, body framing, wrong/missing/duplicate version or key,
        // Connection-stripped key/version, and duplicate Upgrade are all rejected.
        for bad in [
            &b"POST /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"[..],
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nContent-Length: 0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: k\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade, Sec-WebSocket-Key\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        ] {
            assert!(
                !is_websocket(&make(bad, Protocol::Http11, false)),
                "accepted invalid handshake: {}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
