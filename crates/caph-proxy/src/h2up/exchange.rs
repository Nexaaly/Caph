//! The `proxy` flow for an HTTP/2 upstream (`h2c://`, or `transport http2`).
//!
//! As in `forward.rs`, but the request is one stream of a pooled,
//! multiplexed connection. When the client's protocol keeps the request body
//! apart from the response (HTTP/2, HTTP/3), both bodies flow at once, so
//! gRPC client, server and bidirectional streaming work; an HTTP/1 client's
//! body goes up first. Trailers pass both ways, and a response that ends
//! with its head (a gRPC "trailers-only" error) stays one HEADERS frame.
//!
//! A stream the upstream refused without processing it (REFUSED_STREAM, or
//! above a GOAWAY's last stream; RFC 9113 section 8.7) is retried on another
//! connection when it had no body. Nothing else is retried once sent.
//!
//! On a cached route the cache's hooks run at the same points as in
//! `forward::exchange`: validators on the request, the decision at the
//! response head, the body copy, and the stale fallback on failure.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};

use caph_config::ProxySpec;
use caph_http::{
    h1::{Framing, head::parse_decimal},
    h2::ErrorCode,
    io::{Either, race},
};

use super::{
    Ending, H2Conn, Head, RequestFields,
    stream::{Answer, H2Stream},
};
use crate::{
    acquire::{attempts, balance_key, connect_failed, connected, gateway_failed, status_reason},
    balance::{self, Key},
    cache::{AtHead, Hooks, Tee},
    downstream::{BodyLength, BodySource, Downstream, FieldSink, ResponseStart},
    encode::{self, Adjusted},
    forward::{
        Failure, Outcome, Request, canonical_content_length, client_failed, fail, fail_or_stale,
        is_websocket, upstream_head,
    },
    headers::{Rules, response_fields},
    pump::{PumpError, Side, pump, pump_with_rate},
    runtime::ProxyRuntime,
    slow::RateWatch,
    upstream::{Dial, InFlight, Upstream},
};

pub(crate) async fn exchange<D: Downstream>(
    d: &mut D,
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    request: &Request<'_>,
    mut hooks: Option<&mut Hooks<'_>>,
) -> io::Result<Outcome> {
    if is_websocket(d) || d.is_extended_connect() {
        // RFC 8441 would carry it over HTTP/2; until then an HTTP/2 upstream
        // cannot take an HTTP/1.1 upgrade.
        return fail(d, request, 502, "http_upgrade_failed", None).await;
    }
    let framing = d.head().framing();
    let has_body = !matches!(framing, Framing::None | Framing::Length(0));
    let mut fields = RequestFields::new();
    let validators = hooks.as_deref().and_then(Hooks::validators);
    upstream_head(&mut fields, d, spec, request, false, None, validators);
    // gRPC servers want `te: trailers` (RFC 9113 section 8.2.2 lets it through).
    fields.te_trailers = d.head().headers().any(|(name, value)| {
        name.eq_ignore_ascii_case(b"te")
            && value
                .split(|&b| b == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"trailers"))
    });
    let key = balance_key(&spec.balance, d, request);
    if let Some(hooks) = hooks.as_deref_mut() {
        hooks.sending();
    }
    let (mut upstream, mut stream, mut in_flight) =
        match open(spec, runtime, key, &fields, !has_body).await {
            Ok(opened) => opened,
            Err((400, error)) => return fail(d, request, 400, error, None).await,
            Err((status, error)) => {
                return fail_or_stale(d, request, spec, status, error, None, &mut hooks).await;
            }
        };
    let no_error = ClientError::default();

    if !has_body {
        // A refused stream was not processed (RFC 9113 section 8.7) and had
        // no body to lose: try once more, on another connection.
        let mut retry = true;
        loop {
            let (waited, elapsed) = wait_head(
                d,
                &stream,
                request,
                spec.timeouts.response_header,
                spec.timeouts.idle,
                None,
            )
            .await;
            match waited {
                Waited::Failed(Some(Ending::Reset(ErrorCode::RefusedStream))) if retry => {
                    retry = false;
                    drop((stream, in_flight));
                    (upstream, stream, in_flight) =
                        match open(spec, runtime, key, &fields, true).await {
                            Ok(opened) => opened,
                            Err((status, error)) => {
                                return fail_or_stale(
                                    d, request, spec, status, error, None, &mut hooks,
                                )
                                .await;
                            }
                        };
                }
                waited => {
                    let outcome = conclude(
                        d, &stream, waited, elapsed, spec, request, &upstream, &no_error, true,
                        hooks,
                    )
                    .await;
                    drop(in_flight);
                    return outcome;
                }
            }
        }
    }
    let label = Some(Arc::clone(&upstream.label));
    match tokio::time::timeout(request.body_idle, d.continue_100()).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => {
            // Partial `100 Continue` bytes may already be on the wire: reset
            // the upstream stream and close without writing a second response.
            stream.abort(ErrorCode::Cancel);
            drop(in_flight);
            return Ok(gone(label));
        }
    }
    let idle = request.body_idle;
    let upload_rate = RateWatch::for_body_idle(request.min_body_rate, idle);
    let outcome = match d.detach_body() {
        // Full duplex: the body goes up while the response comes down.
        Some(mut body) => {
            let client_error = ClientError::default();
            let upload_state = UploadState::default();
            let upload = std::pin::pin!(async {
                if let Err(status) = send_body(&mut body, &stream, idle, upload_rate).await {
                    client_error.set(status);
                }
                upload_state.finish();
                std::future::pending::<()>().await
            });
            let respond = respond(
                d,
                &stream,
                spec,
                request,
                &upstream,
                Some(&upload_state),
                &client_error,
                true,
                hooks,
            );
            match race(respond, upload).await {
                Either::Left(outcome) => outcome,
                Either::Right(()) => unreachable!("the upload never ends the race"),
            }
        }
        // HTTP/1: the body first, then the response.
        None => match send_body(d, &stream, idle, upload_rate).await {
            Err(status) => client_failed(d, request, status, label).await,
            Ok(request_complete) => {
                let (up, error) = (&upstream, &no_error);
                respond(
                    d,
                    &stream,
                    spec,
                    request,
                    up,
                    None,
                    error,
                    request_complete,
                    hooks,
                )
                .await
            }
        },
    };
    drop(in_flight);
    outcome
}

/// Streams the request body up. Returns `Ok(true)` when the whole client body
/// was consumed, `Ok(false)` when the upstream stopped reading early (leaving
/// unread request bytes on an HTTP/1 connection), or `Err(status)` when the
/// client's body broke (400, or 408 for a timeout), resetting the upstream.
async fn send_body<S: BodySource + ?Sized>(
    body: &mut S,
    stream: &H2Stream,
    idle: Duration,
    rate: RateWatch,
) -> Result<bool, u16> {
    match pump_with_rate(body, &mut stream.upload(), idle, rate, None).await {
        Ok(_) => Ok(true),
        Err(PumpError {
            side: Side::Sink, ..
        }) => Ok(false),
        Err(e) => {
            stream.abort(ErrorCode::Cancel);
            Err(if e.timed_out { 408 } else { 400 })
        }
    }
}

/// Signals `wait_head` once a full-duplex upload finishes so `response_header`
/// does not falsely expire during a legitimate long client-streaming upload.
#[derive(Default)]
struct UploadState {
    done: AtomicBool,
    notify: tokio::sync::Notify,
}

impl UploadState {
    fn finish(&self) {
        self.done.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_done() {
                return;
            }
            notified.await;
        }
    }
}

fn header_deadline(limit: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(limit)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 86_400))
}

/// The status a broken client body earned (400, 408), set by the upload
/// while the response side waits.
#[derive(Default)]
struct ClientError(AtomicU16);

impl ClientError {
    fn set(&self, status: u16) {
        self.0.store(status, Ordering::Relaxed);
    }

    fn get(&self) -> Option<u16> {
        Some(self.0.load(Ordering::Relaxed)).filter(|&s| s != 0)
    }
}

/// What waiting for the response head found.
enum Waited {
    Head(Head),
    /// The stream ended first, or the deadline passed (`None`).
    Failed(Option<Ending>),
    /// The client left while an interim response was relayed.
    ClientGone,
}

/// Waits for the final response head, relaying 103 Early Hints.
/// Returns the head outcome and how long the upstream took once ready to reply.
async fn wait_head<D: Downstream>(
    d: &mut D,
    stream: &H2Stream,
    request: &Request<'_>,
    response_header: Duration,
    idle: Duration,
    upload: Option<&UploadState>,
) -> (Waited, Duration) {
    let mut started = tokio::time::Instant::now();
    let mut deadline = upload.is_none().then(|| header_deadline(response_header));
    loop {
        if deadline.is_none()
            && let Some(upload) = upload
            && upload.is_done()
        {
            started = tokio::time::Instant::now();
            deadline = Some(header_deadline(response_header));
        }
        let next = match (deadline, upload) {
            (Some(deadline), _) => stream.head(deadline).await,
            (None, Some(upload)) => {
                // Cancel safety: `H2Stream::head` does not pop `slot.interim`
                // or `slot.head` until it returns `Ok`, so dropping it when
                // `upload.wait()` completes loses nothing.
                let far = header_deadline(Duration::from_secs(365 * 86_400));
                match race(stream.head(far), upload.wait()).await {
                    Either::Left(result) => result,
                    Either::Right(()) => {
                        started = tokio::time::Instant::now();
                        deadline = Some(header_deadline(response_header));
                        continue;
                    }
                }
            }
            (None, None) => unreachable!("deadline set when upload is None"),
        };
        match next {
            Ok(Answer::Final(head)) => return (Waited::Head(head), started.elapsed()),
            Ok(Answer::Interim(103, fields)) => {
                let limit = match deadline {
                    Some(dl) => {
                        let Some(left) = dl.checked_duration_since(tokio::time::Instant::now())
                        else {
                            return (Waited::Failed(None), started.elapsed());
                        };
                        if left.is_zero() {
                            return (Waited::Failed(None), started.elapsed());
                        }
                        idle.min(left)
                    }
                    None => idle,
                };
                let rules = Rules::new(&[], &[]);
                let write_fields = |sink: &mut dyn FieldSink| {
                    response_fields(
                        sink,
                        false,
                        fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
                        |name| name.eq_ignore_ascii_case(b"http2-settings"),
                        &rules,
                        request.vars,
                    );
                };
                if !matches!(
                    tokio::time::timeout(limit, d.interim(103, &write_fields)).await,
                    Ok(Ok(()))
                ) {
                    return (Waited::ClientGone, started.elapsed());
                }
            }
            Ok(Answer::Interim(..)) => {}
            Err(ending) => return (Waited::Failed(ending), started.elapsed()),
        }
    }
}

/// Waits for the response head and relays the response.
#[allow(clippy::too_many_arguments)]
async fn respond<D: Downstream>(
    d: &mut D,
    stream: &H2Stream,
    spec: &ProxySpec,
    request: &Request<'_>,
    upstream: &Upstream,
    upload: Option<&UploadState>,
    client_error: &ClientError,
    request_complete: bool,
    hooks: Option<&mut Hooks<'_>>,
) -> io::Result<Outcome> {
    let (waited, elapsed) = wait_head(
        d,
        stream,
        request,
        spec.timeouts.response_header,
        spec.timeouts.idle,
        upload,
    )
    .await;
    conclude(
        d,
        stream,
        waited,
        elapsed,
        spec,
        request,
        upstream,
        client_error,
        request_complete,
        hooks,
    )
    .await
}

/// Answers the client from what waiting for the head found, and teaches the
/// upstream's circuit breaker.
#[allow(clippy::too_many_arguments)]
async fn conclude<D: Downstream>(
    d: &mut D,
    stream: &H2Stream,
    waited: Waited,
    elapsed: Duration,
    spec: &ProxySpec,
    request: &Request<'_>,
    upstream: &Upstream,
    client_error: &ClientError,
    request_complete: bool,
    mut hooks: Option<&mut Hooks<'_>>,
) -> io::Result<Outcome> {
    let label = Some(Arc::clone(&upstream.label));
    let head = match waited {
        Waited::Head(head) => head,
        Waited::ClientGone => return Ok(gone(label)),
        // The client's body broke (and we reset the stream): the client's
        // fault, not the upstream's.
        Waited::Failed(_) if client_error.get().is_some() => {
            let status = client_error.get().expect("checked");
            return client_failed(d, request, status, label).await;
        }
        Waited::Failed(ending) => {
            let (status, error) = head_failure(ending);
            if !matches!(ending, Some(Ending::Reset(ErrorCode::RefusedStream))) {
                gateway_failed(upstream, error);
            }
            return fail_or_stale(d, request, spec, status, error, label, &mut hooks).await;
        }
    };
    if matches!(spec.balance, caph_config::Balance::P2cEwma) {
        upstream.latency.observe(elapsed);
    }
    match head.status {
        status @ 502..=504 => gateway_failed(upstream, status_reason(status)),
        _ => {
            if upstream.health.responded() {
                caph_obs::info!("upstream {} is serving again", upstream.label);
            }
        }
    }
    if let Some(hooks) = hooks.as_deref_mut() {
        let fields = head
            .fields
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()));
        match hooks.head(head.status, fields) {
            AtHead::Relay => {}
            AtHead::Serve(served) => {
                // The stream is dropped unread; the pooled connection resets it.
                return Box::pin(crate::cache::serve(d, &served, spec, request)).await;
            }
            AtHead::BadUpstream => {
                return fail(d, request, 502, "http_protocol_error", label).await;
            }
        }
    }
    relay(
        d,
        stream,
        head,
        spec,
        request,
        label,
        client_error,
        request_complete,
        hooks,
    )
    .await
}

/// Sends the response head and body to the client.
#[allow(clippy::too_many_arguments)]
async fn relay<D: Downstream>(
    d: &mut D,
    stream: &H2Stream,
    head: Head,
    spec: &ProxySpec,
    request: &Request<'_>,
    label: Option<Arc<str>>,
    client_error: &ClientError,
    request_complete: bool,
    mut hooks: Option<&mut Hooks<'_>>,
) -> io::Result<Outcome> {
    let status = head.status;
    let field = |name: &[u8]| {
        head.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    };
    // This cache's Cache-Status member rides along, on a cached route.
    let headers = || {
        head.fields
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .chain(hooks.as_deref().and_then(Hooks::cache_status))
    };
    // RFC 9110 sections 6.4.1 and 9.3.2: these have no content.
    let no_content = d.head().method() == b"HEAD" || status == 204 || status == 304;
    let bodiless = no_content || head.end;
    let content_length = field(b"content-length").and_then(parse_decimal);
    let decision = encode::decide(
        request.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status,
            content_type: field(b"content-type"),
            content_encoding: field(b"content-encoding"),
            cache_control: field(b"cache-control"),
            length: if bodiless { Some(0) } else { content_length },
        },
    );
    let coding = decision.coding().filter(|_| !bodiless);
    let length = match content_length {
        _ if bodiless => BodyLength::None,
        _ if coding.is_some() => BodyLength::Unknown,
        Some(n) => BodyLength::Known(n),
        None => BodyLength::Unknown,
    };
    // RFC 9112 section 9.6: if an HTTP/1 client's request body was not fully
    // consumed, the connection must close so unread body bytes cannot
    // desynchronize the next request.
    let keep_alive =
        request.keep_alive && request_complete && (length != BodyLength::Unknown || d.can_stream());
    // RFC 9110 section 8.6: 1xx and 204 responses MUST NOT carry Content-Length.
    // HEAD and 304 describe the representation using one canonical decimal;
    // a non-204 body that ended with the head is empty (`Content-Length: 0` on
    // HTTP/1, END_STREAM on HEADERS for HTTP/2 and HTTP/3).
    let mut cl_buf = [0u8; 20];
    let bodiless_length = if status == 204 || (100..200).contains(&status) {
        None
    } else if no_content {
        field(b"content-length").and_then(|raw| canonical_content_length(raw, &mut cl_buf))
    } else if head.end {
        Some(&b"0"[..])
    } else {
        None
    };
    let start = ResponseStart {
        status,
        reason: b"",
        length,
        bodiless_length,
        keep_alive,
        upgrade: None,
        flush: true,
    };
    let rules = Rules::new(&spec.header_down, request.site_rules);
    // Framing is ours to write (`Downstream::start`), and `trailer` announces
    // fields of the upstream's framing, not the client's.
    let hop = |name: &[u8]| {
        name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"trailer")
            || name.eq_ignore_ascii_case(b"http2-settings")
    };
    if request.encode.is_some() {
        let (adjusted, kept) = Adjusted::apply(decision, headers());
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
            response_fields(sink, true, headers(), hop, &rules, request.vars);
        };
        caph_http::io::timeout(spec.timeouts.idle, d.start(&start, &write_fields)).await??;
    }

    let (pumped, no_trailers) = if bodiless {
        let ended = match tokio::time::timeout(spec.timeouts.idle, d.end(b"")).await {
            Ok(Ok(())) => Ok(0),
            Ok(Err(e)) => Err(PumpError::sink(e)),
            Err(_) => Err(PumpError::sink("write timed out")),
        };
        (ended, true)
    } else {
        let mut compressor = coding.map(|c| encode::Stream::new(c, content_length));
        let writer = hooks.as_deref_mut().and_then(Hooks::writer);
        let mut download = Tee::new(stream.download(), writer);
        let res = pump(&mut download, d, spec.timeouts.idle, compressor.as_mut()).await;
        (res, download.trailers().is_empty())
    };
    if pumped.is_ok()
        && no_trailers
        && let Some(hooks) = hooks.as_mut()
    {
        hooks.complete();
    }
    let (bytes_out, body_ok) = match pumped {
        Ok(bytes) => (bytes, true),
        Err(e) => {
            if e.side == Side::Source && client_error.get().is_none() {
                caph_obs::warn!(
                    "upstream {} broke off a response: {}",
                    label.as_deref().unwrap_or("?"),
                    e.detail
                );
            }
            (0, false)
        }
    };
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: keep_alive && body_ok,
        upstream: label,
    })
}

/// The response for a stream that ended before its head arrived.
fn head_failure(ending: Option<Ending>) -> Failure {
    match ending {
        None => (504, "http_response_timeout"),
        // RFC 9113 section 8.7: refused unprocessed; the upstream is busy
        // or going away rather than broken.
        Some(Ending::Reset(ErrorCode::RefusedStream)) => (503, "destination_unavailable"),
        Some(Ending::Reset(_) | Ending::Lost) => (502, "connection_terminated"),
    }
}

/// The client went away while an interim response was relayed.
fn gone(upstream: Option<Arc<str>>) -> Outcome {
    Outcome {
        status: 499,
        bytes_out: 0,
        keep_alive: false,
        upstream,
    }
}

/// A new stream for the request: on a pooled connection of the balancer's
/// choice, or a new one; a connect failure moves on to another upstream
/// (nothing was sent), up to the route's attempts.
async fn open(
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    key: Key,
    fields: &RequestFields,
    end_stream: bool,
) -> Result<(Arc<Upstream>, H2Stream, InFlight), Failure> {
    let attempts = attempts(spec, runtime);
    let mut tried = Vec::new();
    let mut last: Failure = (502, "destination_unavailable");
    while tried.len() < attempts {
        let Some(index) = balance::pick(runtime, &spec.balance, key, &tried) else {
            break;
        };
        let upstream = &runtime.upstreams[index];
        let in_flight = upstream.begin();
        let scheme: &[u8] = if upstream.addr.tls.is_some() {
            b"https"
        } else {
            b"http"
        };
        let list = fields.build(scheme);
        match stream_on(upstream, spec, &list, end_stream).await {
            Ok(stream) => return Ok((Arc::clone(upstream), stream, in_flight)),
            // Invalid request fields fail identically on every upstream: never retry.
            Err(failure @ (400, _)) => return Err(failure),
            Err(failure) => {
                last = failure;
                tried.push(index);
            }
        }
    }
    Err(last)
}

/// Clears `slot.dialing` and wakes waiting requests if the dialing task is
/// cancelled (e.g. client RST_STREAM raced against `H2Conn::connect`), so one
/// cancelled request can never brick the worker's HTTP/2 upstream pool.
struct DialGuard<'a> {
    upstream: &'a Upstream,
    dial: Arc<Dial>,
    finished: bool,
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut slot = self.upstream.h2_here();
        if slot
            .dialing
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.dial))
        {
            slot.dialing = None;
        }
        let mut outcome = self.dial.failure.lock().unwrap_or_else(|p| p.into_inner());
        if outcome.is_none() {
            *outcome = Some(None);
        }
        drop(outcome);
        self.dial.done.notify_waiters();
    }
}

/// A stream on this thread's connections to `upstream`, dialing a new
/// connection when none has room. Requests arriving while one is being
/// dialed wait for it rather than dialing their own.
async fn stream_on(
    upstream: &Upstream,
    spec: &ProxySpec,
    fields: &caph_http::hpack::FieldList,
    end_stream: bool,
) -> Result<H2Stream, Failure> {
    loop {
        let dial = {
            let mut slot = upstream.h2_here();
            match Upstream::h2_open(&mut slot, fields, end_stream) {
                super::Open::Stream(stream) => return Ok(stream),
                super::Open::Invalid => return Err((400, "http_request_error")),
                super::Open::Full => {}
            }
            match &slot.dialing {
                Some(dial) => Either::Left(Arc::clone(dial)),
                None => {
                    let dial = Arc::new(Dial::default());
                    slot.dialing = Some(Arc::clone(&dial));
                    Either::Right(dial)
                }
            }
        };
        match dial {
            // Someone else is dialing: wait for their outcome, then look again.
            Either::Left(dial) => {
                // Registered before looking, so a dial finishing in between
                // still wakes us (`notify_waiters` stores no permit).
                let mut done = std::pin::pin!(dial.done.notified());
                done.as_mut().enable();
                let outcome = *dial.failure.lock().unwrap_or_else(|p| p.into_inner());
                match outcome {
                    Some(Some(failure)) => return Err(failure),
                    Some(None) => continue,
                    None => {
                        if tokio::time::timeout(spec.timeouts.connect * 2, done)
                            .await
                            .is_err()
                        {
                            return Err((504, "connection_timeout"));
                        }
                        if let Some(Some(failure)) =
                            *dial.failure.lock().unwrap_or_else(|p| p.into_inner())
                        {
                            return Err(failure);
                        }
                    }
                }
            }
            Either::Right(dial) => {
                let mut guard = DialGuard {
                    upstream,
                    dial: Arc::clone(&dial),
                    finished: false,
                };
                let result = H2Conn::connect(
                    upstream,
                    spec.timeouts.connect,
                    spec.timeouts.idle,
                    spec.timeouts.keepalive,
                )
                .await;
                // Open the dialer's own stream before exposing the connection
                // to waiters, so concurrent threads sharing slot 0 cannot fill
                // a small MAX_CONCURRENT_STREAMS connection first.
                let opened = result.map(|conn| {
                    let open = conn.open(fields, end_stream);
                    (conn, open)
                });
                let mut slot = upstream.h2_here();
                slot.dialing = None;
                let failure = match &opened {
                    Ok((conn, super::Open::Full)) if !conn.is_usable() => {
                        connected(upstream);
                        Some((503, "destination_unavailable"))
                    }
                    Ok((conn, _)) => {
                        connected(upstream);
                        if conn.is_usable() {
                            slot.conns.push(Arc::clone(conn));
                        }
                        None
                    }
                    Err(e) => Some(connect_failed(upstream, e)),
                };
                *dial.failure.lock().unwrap_or_else(|p| p.into_inner()) = Some(failure);
                dial.done.notify_waiters();
                guard.finished = true;
                drop(slot);
                match (opened, failure) {
                    (Ok((_, super::Open::Stream(stream))), _) => return Ok(stream),
                    (Ok((_, super::Open::Invalid)), _) => return Err((400, "http_request_error")),
                    (Ok((_, super::Open::Full)), Some(failure)) => return Err(failure),
                    (Ok((_, super::Open::Full)), None) => continue,
                    (Err(_), failure) => return Err(failure.expect("set on error")),
                }
            }
        }
    }
}
