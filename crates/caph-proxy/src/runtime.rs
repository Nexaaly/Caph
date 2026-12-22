//! Live state shared by every connection.
//!
//! [`Shared`] holds the current [`Runtime`] behind a lock that is only written
//! on reload. A connection takes one `Arc<Runtime>` snapshot and re-reads it
//! only when [`Shared::generation`] changes, so the request path never takes
//! the lock. A `Runtime` pairs the immutable config with the resolved upstream
//! handles each proxy route uses, so no per-request map lookups happen either.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Instant, SystemTime},
};

use caph_acme::{Manager, Settings, Storage};
use caph_cache::Cache;
use caph_config::{CacheSpec, Config, Handler, SiteTls, UpstreamAddr};
use caph_tls::{CertStore, Certs};
use rustls::ServerConfig;
use tokio::sync::watch;

use crate::{
    admission::Admission,
    checks::{Check, Checks},
    ratelimit::{RateLimiter, RateLimiters},
    upconn::TlsTarget,
    upstream::{Registry, Upstream},
};

/// Monotonic identifier assigned to each [`Shared`] instance so per-worker
/// static file caches never collide across distinct servers running on the same
/// thread (for example in tests or embedded callers).
static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

pub struct Runtime {
    pub config: Config,
    pub instance: u64,
    pub generation: u64,
    /// This config's warnings (the Caphfile's and its certificate files'),
    /// logged when it went live and shown in status.
    pub warnings: Vec<String>,
    /// When this config went live.
    pub loaded_at: SystemTime,
    /// `proxies[site][route]` is `Some` for proxy routes.
    proxies: Vec<Vec<Option<ProxyRuntime>>>,
    /// `caches[site]` is `Some` for sites with `cache`.
    caches: Vec<Option<Arc<Cache>>>,
    /// `rate_limits[site][rule]` mirrors `config.sites[site].rate_limits[rule]`.
    rate_limits: Vec<Box<[Arc<RateLimiter>]>>,
    shutdown: watch::Receiver<bool>,
    reloads: watch::Receiver<u64>,
}

/// Per-route balancing state; resets on reload, which is harmless.
pub struct ProxyRuntime {
    pub upstreams: Vec<Arc<Upstream>>,
    pub cursor: AtomicUsize,
    /// `balance weighted`: one full cycle of upstream indices.
    pub schedule: Vec<usize>,
    /// With `health`: each upstream's active check, in `upstreams` order;
    /// empty otherwise. Survives reloads through [`Checks`].
    pub checks: Box<[Arc<Check>]>,
    /// The runtime this route belongs to and its place in it, for work that
    /// outlives the request (a cache's background revalidation).
    pub(crate) owner: Weak<Runtime>,
    pub(crate) site: usize,
    pub(crate) route: usize,
}

impl ProxyRuntime {
    /// Whether balancers should prefer upstream `i`: its circuit breaker is
    /// closed and, with `health`, its last checks passed.
    pub fn healthy(&self, i: usize) -> bool {
        !self.upstreams[i].health.is_down() && self.checks.get(i).is_none_or(|c| c.is_up())
    }
}

impl Runtime {
    pub fn proxy(&self, site: usize, route: usize) -> Option<&ProxyRuntime> {
        self.proxies.get(site)?.get(route)?.as_ref()
    }

    pub fn cache(&self, site: usize) -> Option<&Cache> {
        self.caches.get(site)?.as_deref()
    }

    pub fn rate_limits(&self, site: usize) -> &[Arc<RateLimiter>] {
        self.rate_limits.get(site).map_or(&[], Box::as_ref)
    }

    pub(crate) fn shared_cache(&self, site: usize) -> Option<Arc<Cache>> {
        self.caches.get(site)?.clone()
    }

    pub(crate) fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown.clone()
    }

    pub(crate) fn reloads(&self) -> watch::Receiver<u64> {
        self.reloads.clone()
    }
}

fn shard_count(size: u64, max_entry: u64) -> usize {
    // Each shard gets a fixed slice of the budget; four of the largest entries
    // fit in one, and 16 shards keep lock contention low on a many-core host.
    let divisor = max_entry.max(1).saturating_mul(4);
    (size / divisor).clamp(1, 16) as usize
}

/// Every site's response cache, kept across reloads while the site's name
/// and `cache` settings stay the same: a reload (a deploy) should not empty
/// the cache, as Varnish's and nginx's do not.
#[derive(Default)]
pub struct Caches {
    map: Mutex<HashMap<(String, CacheSpec), Arc<Cache>>>,
}

impl Caches {
    fn get(&self, site: &str, spec: &CacheSpec) -> Arc<Cache> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let key = (site.to_owned(), spec.clone());
        Arc::clone(map.entry(key).or_insert_with(|| {
            let shards = shard_count(spec.size, spec.max_entry);
            Arc::new(Cache::new(
                usize::try_from(spec.size).unwrap_or(usize::MAX),
                usize::try_from(spec.max_entry).unwrap_or(usize::MAX),
                shards,
            ))
        }))
    }

    fn retain(&self, used: &HashSet<(String, CacheSpec)>) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|key, _| used.contains(key));
    }

    /// Each cache with its site and settings, for status.
    pub fn all(&self) -> Vec<(String, CacheSpec, Arc<Cache>)> {
        let map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let mut all: Vec<_> = map
            .iter()
            .map(|((site, spec), cache)| (site.clone(), spec.clone(), Arc::clone(cache)))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }
}

pub struct Shared {
    current: RwLock<Arc<Runtime>>,
    instance: u64,
    generation: AtomicU64,
    /// Serializes concurrent [`Shared::reload`] transactions so published
    /// generations are strictly unique and monotonically increasing.
    reload_lock: Mutex<()>,
    pub upstreams: Arc<Registry>,
    /// Active health checks; the binary runs [`Checks::run`].
    pub checks: Arc<Checks>,
    /// Response caches by site.
    pub caches: Arc<Caches>,
    /// Per-visitor HTTP request rate limiters, preserved across reloads while
    /// a rule's site, path matcher, and rate spec stay unchanged.
    pub rate_limits: Arc<RateLimiters>,
    /// Certificates by SNI name; reloads swap its contents.
    pub certs: Arc<CertStore>,
    /// One TLS config for the process lifetime, so session tickets survive reloads.
    pub tls: Arc<ServerConfig>,
    /// The QUIC flavour: TLS 1.3 only, ALPN h3, the same certificates.
    pub quic_tls: Arc<ServerConfig>,
    /// Automatic certificates; its HTTP-01 answers are served by `server.rs`.
    /// The binary spawns [`Manager::run`]; without it nothing is issued.
    pub acme: Arc<Manager>,
    shutdown: watch::Sender<bool>,
    /// The generation of each reload, for tasks that act on the config
    /// between requests (the `acme_dns` listener).
    reloads: watch::Sender<u64>,
    pub connections: AtomicUsize,
    /// Caps on open client connections, in total and per client.
    pub admission: Arc<Admission>,
    /// `Alt-Svc` values for TLS ports whose QUIC listener is running.
    alt_svc: RwLock<HashMap<u16, Arc<str>>>,
    /// The Caphfile this process reloads from, when it has one.
    config_path: OnceLock<PathBuf>,
    /// When this process took over from a previous one (`caph upgrade`).
    upgraded_at: OnceLock<Instant>,
    last_reload: Mutex<Option<ReloadOutcome>>,
    /// The `acme_dns` listener's state, set by [`crate::dns::run`].
    pub dns: Mutex<crate::dns::Listening>,
}

/// The last reload attempt, for status: a failed one leaves the previous
/// config running, which is easy to miss.
#[derive(Clone, Debug)]
pub struct ReloadOutcome {
    pub at: SystemTime,
    /// The new generation, or why the reload was refused.
    pub result: Result<u64, String>,
}

impl Shared {
    /// Builds the live state, loading every site's certificate.
    pub fn new(config: Config) -> Result<Arc<Shared>, String> {
        caph_obs::log::set_access_log(config.global.access_log);
        let upstreams = Arc::new(Registry::default());
        let certs = Arc::new(CertStore::new());
        let (files, certificate_warnings) = load_certificates(&config)?;
        let upstream_tls = load_upstream_tls(&config)?;
        certs.replace_files(files);
        let tls = caph_tls::config::server_config(Arc::clone(&certs), &[b"h2", b"http/1.1"])
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        let quic_tls = caph_tls::config::quic_server_config(Arc::clone(&certs))
            .map_err(|e| format!("QUIC TLS setup failed: {e}"))?;
        let acme = Manager::new(Arc::clone(&certs));
        configure_acme(&acme, &config);
        let checks = Arc::new(Checks::default());
        let caches = Arc::new(Caches::default());
        let rate_limits = Arc::new(RateLimiters::default());
        let (shutdown, _) = watch::channel(false);
        let (reloads, _) = watch::channel(1);
        let instance = NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        let runtime = build(
            config,
            instance,
            1,
            (&upstreams, &checks, &caches, &rate_limits),
            certificate_warnings,
            &upstream_tls,
            shutdown.subscribe(),
            reloads.subscribe(),
        );
        Ok(Arc::new(Shared {
            current: RwLock::new(runtime),
            instance,
            generation: AtomicU64::new(1),
            reload_lock: Mutex::new(()),
            upstreams,
            checks,
            caches,
            rate_limits,
            certs,
            tls,
            quic_tls,
            acme,
            shutdown,
            reloads,
            connections: AtomicUsize::new(0),
            admission: Arc::new(Admission::new()),
            alt_svc: RwLock::new(HashMap::new()),
            config_path: OnceLock::new(),
            upgraded_at: OnceLock::new(),
            last_reload: Mutex::new(None),
            dns: Mutex::default(),
        }))
    }

    pub fn current(&self) -> Arc<Runtime> {
        Arc::clone(&self.current.read().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn instance(&self) -> u64 {
        self.instance
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Swaps in a new, already validated config. In flight requests finish on
    /// their snapshot; keep alive connections switch on their next request.
    /// Upstream pools survive for addresses still in use. Certificates are
    /// loaded first, so a missing or mismatched key rejects the whole reload
    /// and the running config keeps serving.
    pub fn reload(&self, config: Config) -> Result<u64, String> {
        let _reload = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (certs, certificate_warnings) = load_certificates(&config)?;
        let upstream_tls = load_upstream_tls(&config)?;
        caph_obs::log::set_access_log(config.global.access_log);
        configure_acme(&self.acme, &config);
        let generation = self.generation() + 1;
        let runtime = build(
            config,
            self.instance,
            generation,
            (
                &self.upstreams,
                &self.checks,
                &self.caches,
                &self.rate_limits,
            ),
            certificate_warnings,
            &upstream_tls,
            self.shutdown.subscribe(),
            self.reloads.subscribe(),
        );
        self.certs.replace_files(certs);
        // Publish the new generation and wake reload watchers while holding
        // `current.write()` (and `reload_lock`) so (1) published generations
        // are strictly unique and monotonic, (2) woken watchers like `dns::run`
        // always read the new runtime once the lock drops, and (3) old
        // generation cache hooks already observe `reloads > old_gen` before any
        // new generation request can start on a reused cache.
        {
            let mut live = self.current.write().unwrap_or_else(|p| p.into_inner());
            self.generation.store(generation, Ordering::Release);
            self.reloads.send_replace(generation);
            *live = runtime;
        }
        Ok(generation)
    }

    /// Remembers the Caphfile path (once, at start) for status.
    pub fn set_config_path(&self, path: PathBuf) {
        let _ = self.config_path.set(path);
    }

    /// Records that this process took over from a previous one, which may
    /// hold sockets the handover does not carry (the `acme_dns` port) while
    /// it drains.
    pub fn mark_upgraded(&self) {
        let _ = self.upgraded_at.set(Instant::now());
    }

    pub fn upgraded_at(&self) -> Option<Instant> {
        self.upgraded_at.get().copied()
    }

    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.get().map(PathBuf::as_path)
    }

    pub fn record_reload(&self, result: &Result<u64, String>) {
        *self.last_reload.lock().unwrap_or_else(|p| p.into_inner()) = Some(ReloadOutcome {
            at: SystemTime::now(),
            result: result.clone(),
        });
    }

    pub fn last_reload(&self) -> Option<ReloadOutcome> {
        self.last_reload
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Changes whenever a reload swaps in a new config.
    pub fn reloads(&self) -> watch::Receiver<u64> {
        self.reloads.subscribe()
    }

    /// What TCP responses on `port` advertise for HTTP/3, if anything.
    pub fn alt_svc(&self, port: u16) -> Option<Arc<str>> {
        self.alt_svc
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&port)
            .cloned()
    }

    pub fn set_alt_svc(&self, port: u16, value: Option<Arc<str>>) {
        let mut map = self.alt_svc.write().unwrap_or_else(|p| p.into_inner());
        match value {
            Some(value) => map.insert(port, value),
            None => map.remove(&port),
        };
    }
}

/// Every HTTPS site's certificate, under each name the site serves.
/// Loads and checks every `tls` file (`caph_tls::files`): a certificate
/// that does not cover its site's names, or has expired, fails the load.
/// Returns the certificates and the warnings worth a look.
pub fn load_certificates(config: &Config) -> Result<(Certs, Vec<String>), String> {
    let mut certs = Certs::default();
    let mut warnings = Vec::new();
    let mut verifier = caph_tls::files::Verifier::default();
    let now = SystemTime::now();
    for site in &config.sites {
        let Some(SiteTls::Files { cert, key }) = &site.tls else {
            continue;
        };
        let loaded = caph_tls::files::load(cert, key, &site.tls_names, now, &mut verifier)
            .map_err(|e| format!("site {}: {e}", site.name))?;
        warnings.extend(
            loaded
                .warnings
                .into_iter()
                .map(|w| format!("site {}: {w}", site.name)),
        );
        for name in &site.tls_names {
            certs.insert(name, Arc::clone(&loaded.certified));
        }
    }
    Ok((certs, warnings))
}

/// The TLS settings of every `https://` upstream, loaded before the config
/// goes live, so an unreadable CA file fails the load (and `check`), not
/// every later request.
pub fn load_upstream_tls(config: &Config) -> Result<HashMap<UpstreamAddr, Arc<TlsTarget>>, String> {
    let mut targets = HashMap::new();
    for site in &config.sites {
        for route in &site.routes {
            let Handler::Proxy(spec) = &route.handler else {
                continue;
            };
            for addr in &spec.upstreams {
                if targets.contains_key(addr) {
                    continue;
                }
                if let Some(target) =
                    TlsTarget::for_upstream(addr).map_err(|e| format!("site {}: {e}", site.name))?
                {
                    targets.insert(addr.clone(), target);
                }
            }
        }
    }
    Ok(targets)
}

/// Hands the manager every name of every site without a `tls` line. Stored
/// certificates for them are served from this call on.
fn configure_acme(acme: &Manager, config: &Config) {
    let names = config
        .sites
        .iter()
        .filter(|site| site.tls == Some(SiteTls::Managed))
        .flat_map(|site| site.tls_names.iter().cloned())
        .collect();
    let settings = &config.global.acme;
    acme.configure(
        Settings {
            directory: settings.directory.clone(),
            email: config.global.email.clone(),
            profile: settings.profile.clone(),
            ca_root: settings.ca_root.clone(),
            storage: Storage::new(
                settings
                    .storage
                    .clone()
                    .unwrap_or_else(Storage::default_root),
            ),
        },
        names,
        settings.dns.as_ref().map(|dns| caph_acme::DnsSettings {
            zone: dns.zone.clone(),
            ns: dns.ns.clone(),
            wildcard: dns.wildcard.clone(),
            resolver: dns.resolver,
        }),
    );
}

/// Builds the runtime for `config` and logs its warnings.
#[allow(clippy::too_many_arguments)]
fn build(
    config: Config,
    instance: u64,
    generation: u64,
    (registry, checks, caches, rate_limits): (&Registry, &Checks, &Caches, &RateLimiters),
    certificate_warnings: Vec<String>,
    upstream_tls: &HashMap<UpstreamAddr, Arc<TlsTarget>>,
    shutdown: watch::Receiver<bool>,
    reloads: watch::Receiver<u64>,
) -> Arc<Runtime> {
    let warnings: Vec<String> = config
        .warnings
        .iter()
        .map(caph_config::ConfigError::one_line)
        .chain(certificate_warnings)
        .collect();
    for warning in &warnings {
        caph_obs::warn!("config: {warning}");
    }
    let mut used = HashSet::new();
    let mut checked = HashSet::new();
    // Cyclic: each route keeps a weak handle to the runtime it lives in.
    Arc::new_cyclic(|owner| {
        let proxies = config
            .sites
            .iter()
            .enumerate()
            .map(|(site_index, site)| {
                site.routes
                    .iter()
                    .enumerate()
                    .map(|(route_index, route)| match &route.handler {
                        Handler::Proxy(spec) => {
                            let upstreams: Vec<_> = spec
                                .upstreams
                                .iter()
                                .map(|addr| {
                                    used.insert(addr.clone());
                                    registry.get(addr, upstream_tls.get(addr).cloned())
                                })
                                .collect();
                            let route_checks = match &spec.health {
                                Some(settings) => upstreams
                                    .iter()
                                    .map(|upstream| {
                                        checked
                                            .insert((upstream.addr.clone(), (**settings).clone()));
                                        checks.get(upstream, settings)
                                    })
                                    .collect(),
                                None => Box::default(),
                            };
                            Some(ProxyRuntime {
                                upstreams,
                                cursor: AtomicUsize::new(0),
                                schedule: match &spec.balance {
                                    caph_config::Balance::Weighted(weights) => {
                                        crate::balance::weighted_schedule(weights)
                                    }
                                    _ => Vec::new(),
                                },
                                checks: route_checks,
                                owner: owner.clone(),
                                site: site_index,
                                route: route_index,
                            })
                        }
                        _ => None,
                    })
                    .collect()
            })
            .collect();
        registry.retain(&used);
        checks.retain(&checked);
        let mut cached = HashSet::new();
        let site_caches = config
            .sites
            .iter()
            .map(|site| {
                let spec = site.cache.as_ref()?;
                cached.insert((site.name.clone(), spec.clone()));
                Some(caches.get(&site.name, spec))
            })
            .collect();
        caches.retain(&cached);
        let mut limited = HashSet::new();
        let site_rate_limits = config
            .sites
            .iter()
            .map(|site| {
                site.rate_limits
                    .iter()
                    .map(|rule| {
                        limited.insert((site.name.clone(), rule.paths.clone(), rule.spec.clone()));
                        rate_limits.get(&site.name, &rule.paths, &rule.spec)
                    })
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            })
            .collect();
        rate_limits.retain(&limited);
        Runtime {
            config,
            instance,
            generation,
            warnings,
            loaded_at: SystemTime::now(),
            proxies,
            caches: site_caches,
            rate_limits: site_rate_limits,
            shutdown,
            reloads,
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    };

    use super::{Shared, shard_count};

    fn minimal_config(body: &str) -> caph_config::Config {
        let src = format!(
            "{{\n  access_log off\n}}\nhttp://localhost:8080 {{\n  respond \"{body}\"\n}}\n"
        );
        caph_config::load_str("Caphfile", &src, &|_| None).unwrap()
    }

    #[test]
    fn cache_shard_count_handles_extreme_entry_limits_without_overflow() {
        assert_eq!(shard_count(64 << 20, 1 << 20), 16);
        assert_eq!(shard_count(8 << 20, 1 << 20), 2);
        assert_eq!(shard_count(1 << 20, 1 << 62), 1);
        assert_eq!(shard_count(u64::MAX, 1 << 62), 1);
        assert_eq!(shard_count(u64::MAX, u64::MAX), 1);
        assert_eq!(shard_count(0, 0), 1);
    }

    #[test]
    fn concurrent_reloads_assign_unique_monotonic_generations() {
        const THREADS: usize = 8;
        const PER_THREAD: usize = 16;
        const TOTAL: u64 = (THREADS * PER_THREAD) as u64;

        let shared = Shared::new(minimal_config("init")).unwrap();
        let initial = shared.generation();
        assert_eq!(initial, 1);

        let barrier = Arc::new(Barrier::new(THREADS + 1));
        let done = Arc::new(AtomicBool::new(false));

        // Concurrent reader verifies observed atomic generation and current
        // runtime generation never roll back while reloads race.
        let reader_shared = Arc::clone(&shared);
        let reader_barrier = Arc::clone(&barrier);
        let reader_done = Arc::clone(&done);
        let reader = std::thread::spawn(move || {
            reader_barrier.wait();
            let mut max_atomic = 0u64;
            let mut max_runtime = 0u64;
            while !reader_done.load(Ordering::Acquire) {
                let g = reader_shared.generation();
                assert!(g >= max_atomic, "generation regressed: {g} < {max_atomic}");
                max_atomic = g;

                let live_gen = reader_shared.current().generation;
                assert!(
                    live_gen >= max_runtime,
                    "current runtime generation regressed: {live_gen} < {max_runtime}"
                );
                assert!(
                    live_gen >= g,
                    "current runtime generation {live_gen} lagged behind atomic generation {g}"
                );
                max_runtime = live_gen;
            }
        });

        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let s = Arc::clone(&shared);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut seen = Vec::with_capacity(PER_THREAD);
                for iter in 0..PER_THREAD {
                    let g = s.reload(minimal_config(&format!("t{tid}-{iter}"))).unwrap();
                    if let Some(&prev) = seen.last() {
                        assert!(
                            g > prev,
                            "thread {tid} observed non monotonic generation {g} after {prev}"
                        );
                    }
                    seen.push(g);
                }
                seen
            }));
        }

        let mut all_generations = Vec::with_capacity(TOTAL as usize);
        for handle in handles {
            all_generations.extend(handle.join().unwrap());
        }
        done.store(true, Ordering::Release);
        reader.join().unwrap();

        all_generations.sort_unstable();
        let expected: Vec<u64> = ((initial + 1)..=(initial + TOTAL)).collect();
        assert_eq!(
            all_generations, expected,
            "concurrent reloads must produce strictly unique contiguous generations"
        );
        assert_eq!(shared.generation(), initial + TOTAL);
        assert_eq!(shared.current().generation, initial + TOTAL);
        assert_eq!(*shared.reloads().borrow(), initial + TOTAL);

        // A failed reload (missing TLS cert) leaves generation unchanged and
        // releases reload_lock so subsequent reloads still succeed.
        let bad = caph_config::load_str(
            "Caphfile",
            "https://example.test:8443 {\n  tls /nonexistent/cert.pem /nonexistent/key.pem\n  respond \"no\"\n}\n",
            &|_| None,
        )
        .unwrap();
        assert!(shared.reload(bad).is_err());
        assert_eq!(shared.generation(), initial + TOTAL);
        assert_eq!(
            shared.reload(minimal_config("after-err")).unwrap(),
            initial + TOTAL + 1
        );
    }
}
