//! Active health checks: `health /path { ... }` on a proxy route sends a GET
//! to each of its upstreams every `interval` and takes an upstream out of
//! the route's rotation after `fails` failures in a row, back after `passes`
//! passes.
//!
//! State is keyed by (upstream, settings), not by upstream alone: two routes
//! that check one upstream on different paths each keep their own verdict,
//! and a reload that leaves a route's settings alone keeps its state. A new
//! check starts healthy but one failure takes it out, so a dead upstream is
//! found by the first probe after a start or reload instead of after
//! `fails` intervals (HAProxy's default initial state).
//!
//! One supervised task on the main runtime ([`Checks::run`]) starts the
//! probes that are due; each probe is its own short task bounded by
//! `timeout`, over a fresh connection (TLS for an `https://` upstream, HTTP/2
//! for an HTTP/2 one), so it tests what a new request would meet. Balancers
//! read one atomic per pick.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

use caph_config::{HealthCheck, Transport, UpstreamAddr};
use caph_http::{
    h1::{Limits, ResponseHead},
    hpack::FieldList,
    io::{flush, read_buf, write_all},
};
use tokio::time::Instant;

use crate::{
    h2up::{H2Conn, stream::Answer},
    upstream::{ConnectError, Upstream},
};

/// Longest the runner sleeps, so checks added by a reload start promptly.
const TICK: Duration = Duration::from_secs(1);
/// A probe's response head must fit in this.
const MAX_HEAD: usize = 16 * 1024;

type Key = (UpstreamAddr, HealthCheck);

#[derive(Default)]
pub struct Checks {
    map: Mutex<HashMap<Key, Arc<Check>>>,
}

impl Checks {
    /// The check of `upstream` with `settings`, created on first use.
    pub fn get(&self, upstream: &Arc<Upstream>, settings: &HealthCheck) -> Arc<Check> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let key = (upstream.addr.clone(), settings.clone());
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(Check::new(Arc::clone(upstream), settings.clone()))),
        )
    }

    /// Forgets checks no longer configured.
    pub fn retain(&self, used: &HashSet<Key>) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|key, _| used.contains(key));
    }

    pub fn all(&self) -> Vec<Arc<Check>> {
        let mut all: Vec<_> = self
            .map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        all.sort_by(|a, b| {
            (&*a.upstream.label, &a.settings.path).cmp(&(&*b.upstream.label, &b.settings.path))
        });
        all
    }

    /// Starts every probe that is due, forever. Supervised.
    pub async fn run(self: Arc<Self>, beat: caph_obs::tasks::Heartbeat) {
        loop {
            beat.beat();
            let now = Instant::now();
            let mut wake = now + TICK;
            for check in self.all() {
                let next = check.start_if_due(now);
                wake = wake.min(next);
            }
            tokio::time::sleep_until(wake).await;
        }
    }
}

pub struct Check {
    pub upstream: Arc<Upstream>,
    pub settings: HealthCheck,
    /// The probe's Host (`:authority` over HTTP/2).
    host: String,
    /// The probe's HTTP/1.1 request bytes, built once.
    request: Box<[u8]>,
    up: AtomicBool,
    passes: AtomicU32,
    fails: AtomicU32,
    /// A probe is in flight; the next one waits for it.
    running: AtomicBool,
    next_at: Mutex<Option<Instant>>,
    last: Mutex<Option<Probed>>,
}

/// The latest probe, for `caph status`.
#[derive(Clone, Debug)]
pub struct Probed {
    pub at: SystemTime,
    /// The status it answered, or why it did not pass.
    pub result: Result<u16, String>,
}

impl Check {
    fn new(upstream: Arc<Upstream>, settings: HealthCheck) -> Check {
        // RFC 9110 section 7.2 / RFC 9113 section 8.3.1: Host / :authority
        // cannot carry Unix path slashes, so Unix probes default to localhost.
        let host = settings
            .host
            .clone()
            .unwrap_or_else(|| upstream.addr.default_probe_host());
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Caph-health-check\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            settings.path
        );
        Check {
            host,
            // One failure takes a new check out; see the module doc.
            fails: AtomicU32::new(settings.fails - 1),
            upstream,
            settings,
            request: request.into_bytes().into(),
            up: AtomicBool::new(true),
            passes: AtomicU32::new(0),
            running: AtomicBool::new(false),
            next_at: Mutex::new(None),
            last: Mutex::new(None),
        }
    }

    /// Whether the route may send it traffic.
    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Relaxed)
    }

    pub fn last(&self) -> Option<Probed> {
        self.last.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Starts a probe when one is due and none is running; returns when the
    /// next one is due.
    fn start_if_due(self: &Arc<Self>, now: Instant) -> Instant {
        let mut next_at = self.next_at.lock().unwrap_or_else(|p| p.into_inner());
        if next_at.is_some_and(|at| at > now) {
            return next_at.expect("checked");
        }
        let next = now + self.settings.interval;
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            *next_at = Some(next);
            let check = Arc::clone(self);
            tokio::spawn(async move {
                let _running = Running(&check.running);
                let result = probe(&check).await;
                check.record(result);
            });
        }
        next
    }

    pub(crate) fn record(&self, result: Result<u16, String>) {
        let label = &self.upstream.label;
        let path = &self.settings.path;
        match &result {
            Ok(_) => {
                self.fails.store(0, Ordering::Relaxed);
                let passes = self.passes.fetch_add(1, Ordering::Relaxed) + 1;
                if !self.is_up() && passes >= self.settings.passes {
                    self.up.store(true, Ordering::Relaxed);
                    caph_obs::info!(
                        "upstream {label} passes health check {path}; back in rotation"
                    );
                    caph_obs::alert::clear(
                        &format!("upstream down: {label}"),
                        &format!("upstream {label} passes its health check {path} again"),
                    );
                }
            }
            Err(reason) => {
                self.passes.store(0, Ordering::Relaxed);
                let fails = self.fails.fetch_add(1, Ordering::Relaxed) + 1;
                if self.is_up() && fails >= self.settings.fails {
                    self.up.store(false, Ordering::Relaxed);
                    caph_obs::warn!(
                        "upstream {label} failed health check {path} ({reason}); out of rotation"
                    );
                    caph_obs::alert::raise(
                        &format!("upstream down: {label}"),
                        &format!("upstream {label} fails its health check {path}: {reason}"),
                    );
                }
            }
        }
        *self.last.lock().unwrap_or_else(|p| p.into_inner()) = Some(Probed {
            at: SystemTime::now(),
            result,
        });
    }
}

/// Clears `running` however the probe ends, a panic included.
struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn describe(error: ConnectError) -> String {
    match error {
        ConnectError::NoAddress => "no address".to_owned(),
        ConnectError::Timeout => "connect timed out".to_owned(),
        ConnectError::Io(e) => format!("connect failed: {e}"),
        ConnectError::Tls(failure) => format!("TLS failed: {failure:?}"),
        ConnectError::Protocol(why) => why,
    }
}

/// One probe: `Ok(status)` when it passed, else why not.
async fn probe(check: &Check) -> Result<u16, String> {
    let settings = &check.settings;
    let work = async {
        let status = match check.upstream.addr.transport {
            Transport::Http1 => probe_http1(check).await?,
            Transport::Http2 => probe_http2(check).await?,
        };
        if settings.accepts(status) {
            Ok(status)
        } else {
            Err(format!("status {status}"))
        }
    };
    tokio::time::timeout(settings.timeout, work)
        .await
        .unwrap_or_else(|_| Err(format!("no response within {:?}", settings.timeout)))
}

/// The upstream speaks HTTP/2 only (h2c, or ALPN h2): the same GET as one
/// stream of a connection that closes once the probe is done.
async fn probe_http2(check: &Check) -> Result<u16, String> {
    let upstream = &check.upstream;
    let conn = H2Conn::connect(
        upstream,
        check.settings.timeout,
        check.settings.timeout,
        check.settings.timeout,
    )
    .await
    .map_err(describe)?;
    let mut fields = FieldList::default();
    fields.push(b":method", b"GET");
    fields.push(
        b":scheme",
        if upstream.addr.tls.is_some() {
            b"https"
        } else {
            b"http"
        },
    );
    fields.push(b":authority", check.host.as_bytes());
    fields.push(b":path", check.settings.path.as_bytes());
    fields.push(b"user-agent", b"Caph-health-check");
    let open = conn.open(&fields, true);
    // The connection closes once this stream (or none, on refusal) is done.
    conn.shutdown();
    let stream = match open {
        crate::h2up::Open::Stream(stream) => stream,
        crate::h2up::Open::Full => return Err("the upstream took no new stream".to_owned()),
        crate::h2up::Open::Invalid => return Err("invalid HTTP/2 health check request".to_owned()),
    };
    let deadline = Instant::now() + check.settings.timeout;
    loop {
        match stream.head(deadline).await {
            Ok(Answer::Final(head)) => return Ok(head.status),
            Ok(Answer::Interim(..)) => {}
            Err(None) => return Err("no response".to_owned()),
            Err(Some(ending)) => return Err(format!("the stream ended: {ending:?}")),
        }
    }
}

async fn probe_http1(check: &Check) -> Result<u16, String> {
    {
        let mut stream = check
            .upstream
            .connect(check.settings.timeout)
            .await
            .map_err(describe)?;
        write_all(&mut stream, &check.request)
            .await
            .map_err(|e| format!("sending failed: {e}"))?;
        flush(&mut stream)
            .await
            .map_err(|e| format!("flushing failed: {e}"))?;
        let mut buf = Vec::with_capacity(1024);
        let mut head = ResponseHead::new();
        let limits = Limits::default();
        loop {
            match head.parse(&buf, &limits) {
                // An interim response (RFC 9110 section 15.2): the final one follows.
                Ok(Some(consumed)) if (100..200).contains(&head.status()) => {
                    buf.drain(..consumed);
                    head = ResponseHead::new();
                    continue;
                }
                Ok(Some(_)) => break,
                Ok(None) if buf.len() < MAX_HEAD => {}
                Ok(None) => return Err("response head too large".to_owned()),
                Err(e) => return Err(format!("malformed response: {e:?}")),
            }
            match read_buf(&mut stream, &mut buf).await {
                Ok(0) => return Err("closed before a response".to_owned()),
                Ok(_) => {}
                Err(e) => return Err(format!("reading failed: {e}")),
            }
        }
        Ok(head.status())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::Registry;

    fn check(fails: u32, passes: u32) -> Arc<Check> {
        let registry = Registry::default();
        let upstream = registry.get(&UpstreamAddr::tcp("127.0.0.1", 9), None);
        let mut settings = HealthCheck::new("/healthz".into());
        (settings.fails, settings.passes) = (fails, passes);
        Checks::default().get(&upstream, &settings)
    }

    #[test]
    fn a_new_check_is_up_until_its_first_failure() {
        let check = check(3, 2);
        assert!(check.is_up());
        check.record(Err("status 503".into()));
        assert!(!check.is_up(), "one failure takes a new check out");
        check.record(Ok(200));
        assert!(!check.is_up(), "one pass of two");
        check.record(Err("timed out".into()));
        check.record(Ok(200));
        assert!(!check.is_up(), "passes must be in a row");
        check.record(Ok(204));
        assert!(check.is_up(), "two in a row");
        check.record(Err("x".into()));
        check.record(Err("x".into()));
        assert!(check.is_up(), "two failures of three");
        check.record(Ok(200));
        check.record(Err("x".into()));
        check.record(Err("x".into()));
        assert!(check.is_up(), "failures must be in a row");
        check.record(Err("x".into()));
        assert!(!check.is_up());
        assert_eq!(check.last().unwrap().result, Err("x".into()));
    }

    #[test]
    fn state_is_per_upstream_and_settings() {
        let registry = Registry::default();
        let checks = Checks::default();
        let addr = |port| UpstreamAddr::tcp("127.0.0.1", port);
        let a = registry.get(&addr(9001), None);
        let b = registry.get(&addr(9002), None);
        let healthz = HealthCheck::new("/healthz".into());
        let ready = HealthCheck::new("/ready".into());
        let first = checks.get(&a, &healthz);
        assert!(Arc::ptr_eq(&first, &checks.get(&a, &healthz)), "same key");
        assert!(!Arc::ptr_eq(&first, &checks.get(&a, &ready)));
        assert!(!Arc::ptr_eq(&first, &checks.get(&b, &healthz)));
        checks.retain(&HashSet::from([(addr(9001), ready.clone())]));
        assert_eq!(checks.all().len(), 1);
        assert_eq!(checks.all()[0].settings.path, "/ready");
    }

    #[test]
    fn unix_check_defaults_probe_host_to_localhost_and_honors_override() {
        let registry = Registry::default();
        let checks = Checks::default();
        let upstream = registry.get(&UpstreamAddr::unix("/run/app.sock"), None);

        let default_settings = HealthCheck::new("/healthz".into());
        let default_check = checks.get(&upstream, &default_settings);
        assert_eq!(default_check.host, "localhost");
        let head = std::str::from_utf8(&default_check.request).unwrap();
        assert!(head.contains("\r\nHost: localhost\r\n"), "{head}");

        let mut custom = HealthCheck::new("/healthz".into());
        custom.host = Some("api.internal".into());
        let custom_check = checks.get(&upstream, &custom);
        assert_eq!(custom_check.host, "api.internal");
        let head = std::str::from_utf8(&custom_check.request).unwrap();
        assert!(head.contains("\r\nHost: api.internal\r\n"), "{head}");
    }
}
