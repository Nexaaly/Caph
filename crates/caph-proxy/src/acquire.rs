//! Choosing and connecting to an upstream for one request, and what each
//! attempt teaches the upstream's circuit breaker ([`crate::health`]).
//!
//! A connect failure is retried on another upstream (by default every other
//! one): nothing was sent, so any method is safe to redo. Failures once
//! connected (gateway failures) are counted but never retried here: the
//! request may have reached the upstream.

use std::{io, sync::Arc, time::Duration};

use caph_config::{Balance, ProxySpec};

use crate::{
    balance::{self, Key},
    downstream::Downstream,
    forward::{Failure, Request},
    runtime::ProxyRuntime,
    upconn::UpstreamStream,
    upstream::{ConnectError, InFlight, Upstream},
};

/// What a hash policy hashes for this request: the client address (IPv6 by
/// /64, one subscriber), the path and query, or a header's value.
pub(crate) fn balance_key<D: Downstream>(balance: &Balance, d: &D, request: &Request<'_>) -> Key {
    match balance {
        Balance::IpHash => match d.info().peer {
            std::net::IpAddr::V4(ip) => Key::of(&ip.octets()),
            std::net::IpAddr::V6(ip) => Key::of(&ip.octets()[..8]),
        },
        Balance::UriHash => Key::of(request.target.as_bytes()),
        Balance::Header(name) => d
            .head()
            .header(name.as_bytes())
            .map_or(Key::none(), Key::of),
        _ => Key::none(),
    }
}

/// An upstream connection for one request, pooled or new. A failed connect
/// sent nothing, so it is retried on other upstreams (by default all of
/// them) whatever the method. The in-flight count starts before connecting,
/// so `least_conn` also sees attempts in progress.
pub(crate) async fn acquire(
    spec: &ProxySpec,
    runtime: &ProxyRuntime,
    key: Key,
) -> Result<(Arc<Upstream>, UpstreamStream, bool, InFlight), Failure> {
    let attempts = attempts(spec, runtime);
    let mut tried = Vec::new();
    let mut last: Failure = (502, "destination_unavailable");
    while tried.len() < attempts {
        let Some(index) = balance::pick(runtime, &spec.balance, key, &tried) else {
            break;
        };
        let upstream = &runtime.upstreams[index];
        let in_flight = upstream.begin();
        if let Some(stream) = upstream.checkout() {
            return Ok((Arc::clone(upstream), stream, true, in_flight));
        }
        match dial(upstream, spec.timeouts.connect).await {
            Ok(stream) => {
                connected(upstream);
                return Ok((Arc::clone(upstream), stream, false, in_flight));
            }
            Err(e) => {
                last = connect_failed(upstream, &e);
                tried.push(index);
            }
        }
    }
    Err(last)
}

/// How many upstreams one request may try: the route's `retry` plus one,
/// by default all of them.
pub(crate) fn attempts(spec: &ProxySpec, runtime: &ProxyRuntime) -> usize {
    1 + spec
        .retries
        .map_or(runtime.upstreams.len().saturating_sub(1), |n| n as usize)
}

/// A connect succeeded: closes a breaker that connect failures opened.
pub(crate) fn connected(upstream: &Upstream) {
    if upstream.health.connected() {
        caph_obs::info!("upstream {} is reachable again", upstream.label);
    }
}

/// A connect failed: counts it (logging the failure that opens the
/// breaker) and returns the response it would produce.
pub(crate) fn connect_failed(upstream: &Upstream, error: &ConnectError) -> Failure {
    match upstream.health.connect_failed() {
        Some(window) => caph_obs::warn!(
            "upstream {} unreachable ({error:?}); skipped for {}s",
            upstream.label,
            window.as_secs()
        ),
        None => caph_obs::debug!(
            "connecting to upstream {} failed: {error:?}",
            upstream.label
        ),
    }
    connect_failure(error)
}

/// Counts a gateway failure against the upstream's circuit breaker; the
/// failure that opens it is logged.
pub(crate) fn gateway_failed(upstream: &Upstream, reason: &str) {
    if let Some(window) = upstream.health.gateway_failed() {
        caph_obs::warn!(
            "upstream {} failing ({} gateway failures in a row, the last: {reason}); skipped for {}s",
            upstream.label,
            upstream.health.gateway_failures(),
            window.as_secs()
        );
    }
}

pub(crate) fn status_reason(status: u16) -> &'static str {
    match status {
        502 => "it answered 502",
        503 => "it answered 503",
        _ => "it answered 504",
    }
}

pub(crate) async fn redial(
    upstream: &Upstream,
    spec: &ProxySpec,
) -> Result<UpstreamStream, Failure> {
    dial(upstream, spec.timeouts.connect)
        .await
        .map_err(|e| connect_failure(&e))
}

/// A new connection, TCP and TLS. Boxed: the handshake's state is large
/// and a pooled request never needs it, so it must not size every
/// request's future (async fn states are a union of their awaits).
async fn dial(upstream: &Upstream, timeout: Duration) -> Result<UpstreamStream, ConnectError> {
    Box::pin(upstream.connect(timeout)).await
}

fn connect_failure(error: &ConnectError) -> Failure {
    match error {
        ConnectError::NoAddress => (502, "dns_error"),
        ConnectError::Timeout => (504, "connection_timeout"),
        ConnectError::Io(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            (502, "connection_refused")
        }
        ConnectError::Io(_) => (502, "destination_unavailable"),
        ConnectError::Tls(failure) => (502, failure.proxy_status()),
        ConnectError::Protocol(_) => (502, "http_protocol_error"),
    }
}
