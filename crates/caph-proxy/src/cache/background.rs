//! The refresh behind stale-while-revalidate (RFC 5861 section 3). The client
//! already has the stale response, so the refresh runs as a task of its own,
//! through the same `forward::exchange` and cache hooks as any revalidation,
//! answering [`Discard`], a client that keeps nothing. The task claims the
//! fill slot from the cache again, so of many requests inside the window
//! only one refreshes, and it stops if the entry was refreshed meanwhile.
//! Its own timeouts bound it, like any exchange.

use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};

use caph_cache::{Fill, Stale};
use caph_config::{Handler, RequestVars};
use caph_http::{h1::RequestHead, io::race};
use tokio::sync::{Semaphore, watch};

use super::{Hooks, RuleSink};
use crate::{
    downstream::{
        BodyFailure, BodySink, BodySource, ConnInfo, Downstream, Fields, Next, NoBody, Protocol,
        ResponseStart,
    },
    forward::{self, Request},
    headers::Rules,
    runtime::ProxyRuntime,
};

/// Upper bound on concurrent stale-while-revalidate background refreshes.
const MAX_REFRESHES: usize = 64;

fn permits() -> &'static Arc<Semaphore> {
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    PERMITS.get_or_init(|| Arc::new(Semaphore::new(MAX_REFRESHES)))
}

async fn until_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn until_reloaded(rx: &mut watch::Receiver<u64>, generation: u64) {
    loop {
        if *rx.borrow_and_update() > generation {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Starts the refresh of what `request` found stale, on `route`, holding `fill`
/// continuously across `tokio::spawn` so concurrent requests never start a
/// duplicate refresh. Bounded by [`MAX_REFRESHES`] and cancelled on reload or
/// shutdown so an old route can never poison a reused cache.
pub(super) fn revalidate<D: Downstream>(
    d: &D,
    request: &Request<'_>,
    route: &ProxyRuntime,
    stale: Stale,
    fill: Fill<'_>,
) {
    let Ok(permit) = Arc::clone(permits()).try_acquire_owned() else {
        return;
    };
    let (site, index) = (route.site, route.route);
    let (generation, cache, mut shutdown, mut reloads) = {
        let Some(runtime) = route.owner.upgrade() else {
            return; // a reload replaced the route; its successor refreshes on demand
        };
        let Some(cache) = runtime.shared_cache(site) else {
            return;
        };
        let shutdown = runtime.shutdown_signal();
        let reloads = runtime.reloads();
        if *shutdown.borrow() || *reloads.borrow() > runtime.generation {
            return;
        }
        (runtime.generation, cache, shutdown, reloads)
    };
    let owner = route.owner.clone();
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
        let _permit = permit;
        if *shutdown.borrow() || *reloads.borrow() > generation {
            return;
        }
        let Some(runtime) = owner.upgrade() else {
            return;
        };
        let config = &runtime.config;
        let Some(proxy) = runtime.proxy(site, index) else {
            return;
        };
        let Handler::Proxy(spec) = &config.sites[site].routes[index].handler else {
            return;
        };
        let vars = RequestVars {
            path: &path,
            query: query.as_deref(),
            host: &host,
            scheme: info.scheme(),
            remote_host: &remote,
        };
        let rules = Rules::new(&spec.header_up, &[]);
        let has_rules = !spec.header_up.is_empty();
        let mut present = 0u64;
        let mut bytes = Vec::new();
        let mut spans: Vec<(usize, usize, usize)> = Vec::new();
        for (name, v) in head.headers() {
            let hop = head.is_hop_by_hop(name);
            if crate::headers::is_stripped_client_header(name, trusted, hop)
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
            head.headers(),
            |name| head.is_hop_by_hop(name),
            trusted,
            info.remote.as_bytes(),
            info.scheme().as_bytes(),
            &host_header,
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
            rules.write(&mut sink, &vars, &mut String::new(), present);
        }
        let fields: Vec<(&[u8], &[u8])> = spans
            .iter()
            .map(|&(start, mid, end)| (&bytes[start..mid], &bytes[mid..end]))
            .collect();
        let req = caph_cache::Request {
            method: b"GET",
            scheme: info.scheme().as_bytes(),
            authority: &host_header,
            target: target.as_bytes(),
            headers: &fields,
            now: std::time::SystemTime::now(),
        };
        let mut hooks = Hooks::new(&cache, req);
        hooks.guard(reloads.clone(), generation, shutdown.clone());
        hooks.revalidating(stale, Some(fill));
        let request = Request {
            target: &target,
            host_header: &host_header,
            vars: &vars,
            site_rules: &config.sites[site].response_headers,
            trusted,
            body_idle,
            min_body_rate: None,
            keep_alive: false,
            encode: None,
            cache: None,
        };
        let mut client = Discard {
            head: &head,
            info,
            reloads: reloads.clone(),
            generation,
            shutdown: shutdown.clone(),
        };
        let cancel = race(
            until_shutdown(&mut shutdown),
            until_reloaded(&mut reloads, generation),
        );
        // Cancel safety: dropping `exchange` closes its upstream connection
        // and drops `hooks`/`fill` without storing into the reused cache.
        let _ = race(
            cancel,
            forward::exchange(&mut client, spec, proxy, &request, Some(&mut hooks)),
        )
        .await;
    });
}

/// The background refresh's client: the original request, nothing kept of
/// the answer (the hooks store it).
struct Discard<'h> {
    head: &'h RequestHead,
    info: ConnInfo,
    reloads: watch::Receiver<u64>,
    generation: u64,
    shutdown: watch::Receiver<bool>,
}

impl Discard<'_> {
    fn check_live(&self) -> io::Result<()> {
        if *self.shutdown.borrow() || *self.reloads.borrow() > self.generation {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "background refresh cancelled",
            ));
        }
        Ok(())
    }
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
        self.check_live()
    }

    async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
        self.check_live()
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
        self.check_live()
    }

    async fn start(
        &mut self,
        _response: &ResponseStart<'_>,
        _fields: Fields<'_>,
    ) -> io::Result<()> {
        self.check_live()
    }
}
