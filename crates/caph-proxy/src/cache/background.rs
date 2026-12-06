//! The refresh behind stale-while-revalidate (RFC 5861 section 3). The client
//! already has the stale response, so the refresh runs as a task of its own,
//! through the same `forward::exchange` and cache hooks as any revalidation,
//! answering [`Discard`], a client that keeps nothing. The task claims the
//! fill slot from the cache again, so of many requests inside the window
//! only one refreshes, and it stops if the entry was refreshed meanwhile.
//! Its own timeouts bound it, like any exchange.

use std::{io, sync::Arc, time::Duration};

use caph_cache::{Fill, Stale};
use caph_config::{Handler, RequestVars};
use caph_http::h1::RequestHead;

use super::Hooks;
use crate::{
    downstream::{
        BodyFailure, BodySink, BodySource, ConnInfo, Downstream, Fields, Next, NoBody, Protocol,
        ResponseStart,
    },
    forward::{self, Request},
    runtime::ProxyRuntime,
};

/// Starts the refresh of what `request` found stale, on `route`, holding `fill`
/// continuously across `tokio::spawn` so concurrent requests never start a
/// duplicate refresh.
pub(super) fn revalidate<D: Downstream>(
    d: &D,
    request: &Request<'_>,
    route: &ProxyRuntime,
    stale: Stale,
    fill: Fill<'_>,
) {
    let Some(runtime) = route.owner.upgrade() else {
        return; // a reload replaced the route; its successor refreshes on demand
    };
    let (site, index) = (route.site, route.route);
    let Some(cache) = runtime.shared_cache(site) else {
        return;
    };
    let fill = fill.into_owned(Arc::clone(&cache));
    let head = d.head().clone();
    let info = d.info().clone();
    let target = request.target.to_owned();
    let host_header = request.host_header.to_vec();
    let path = request.vars.path.to_owned();
    let query = request.vars.query.map(str::to_owned);
    let host = request.vars.host.to_owned();
    let remote = request.vars.remote_host.to_owned();
    let (trusted, body_idle) = (request.trusted, request.body_idle);
    tokio::spawn(async move {
        let config = &runtime.config;
        let Some(proxy) = runtime.proxy(site, index) else {
            return;
        };
        let Handler::Proxy(spec) = &config.sites[site].routes[index].handler else {
            return;
        };
        let fields: Vec<(&[u8], &[u8])> = head.headers().collect();
        let req = caph_cache::Request {
            method: b"GET",
            scheme: info.scheme().as_bytes(),
            authority: &host_header,
            target: target.as_bytes(),
            headers: &fields,
            now: std::time::SystemTime::now(),
        };
        let mut hooks = Hooks::new(&cache, req);
        hooks.revalidating(stale, Some(fill));
        let vars = RequestVars {
            path: &path,
            query: query.as_deref(),
            host: &host,
            scheme: info.scheme(),
            remote_host: &remote,
        };
        let request = Request {
            target: &target,
            host_header: &host_header,
            vars: &vars,
            site_rules: &config.sites[site].response_headers,
            trusted,
            body_idle,
            keep_alive: false,
            encode: None,
            cache: None,
        };
        let mut client = Discard { head: &head, info };
        let _ = forward::exchange(&mut client, spec, proxy, &request, Some(&mut hooks)).await;
    });
}

/// The background refresh's client: the original request, nothing kept of
/// the answer (the hooks store it).
struct Discard<'h> {
    head: &'h RequestHead,
    info: ConnInfo,
}

impl BodySource for Discard<'_> {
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

impl BodySink for Discard<'_> {
    async fn data(&mut self, _bytes: &[u8]) -> io::Result<()> {
        Ok(())
    }

    async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

impl Downstream for Discard<'_> {
    type Body = NoBody;

    fn detach_body(&mut self) -> Option<NoBody> {
        None
    }

    fn head(&self) -> &RequestHead {
        self.head
    }

    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn protocol(&self) -> Protocol {
        Protocol::Http11
    }

    async fn continue_100(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn discard_body(&mut self) -> bool {
        true
    }

    async fn interim(&mut self, _status: u16, _fields: Fields<'_>) -> io::Result<()> {
        Ok(())
    }

    async fn start(
        &mut self,
        _response: &ResponseStart<'_>,
        _fields: Fields<'_>,
    ) -> io::Result<()> {
        Ok(())
    }
}
