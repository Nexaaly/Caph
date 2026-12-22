//! Live state shared by every connection.
//!
//! [`Shared`] holds the current [`Runtime`] behind a lock that is only written
//! on reload. A connection takes one `Arc<Runtime>` snapshot and re-reads it
//! only when [`Shared::generation`] changes, so the request path never takes
//! the lock. A `Runtime` pairs the immutable config with the resolved upstream
//! handles each proxy route uses, so no per-request map lookups happen either.

use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use caph_acme::{Manager, Settings, Storage};
use caph_cache::Cache;
use caph_config::{CacheSpec, Config, Handler, SiteTls, UpstreamAddr};
use caph_obs::tasks::Heartbeat;
use caph_tls::{CertStore, Certs};
use rustls::{ServerConfig, server::ProducesTickets, sign::CertifiedKey};
use tokio::sync::watch;

use crate::{
    admission::Admission,
    checks::{Check, Checks},
    module::{Module, ModuleRegistry},
    ratelimit::{RateLimiter, RateLimiters},
    upconn::TlsTarget,
    upstream::{Registry, Upstream},
};

/// Monotonic identifier assigned to each [`Shared`] instance so per-worker
/// static file caches never collide across distinct servers running on the same
/// thread (for example in tests or embedded callers).
static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// Filesystem stamp used by [`watch_tls_files`] to detect on-disk replacement
/// of `tls cert.pem key.pem` files (atomic rename, symlink swap, or in-place
/// rewrite).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    })
}

/// Per-site, per-route pre-resolved module table built at config load/reload.
type ResolvedModules = Vec<Vec<Option<Arc<dyn Module>>>>;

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
    /// `modules[site][route]` is `Some` for module routes, pre-resolved at build time.
    modules: ResolvedModules,
    /// `caches[site]` is `Some` for sites with `cache`.
    caches: Vec<Option<Arc<Cache>>>,
    /// `rate_limits[site][rule]` mirrors `config.sites[site].rate_limits[rule]`.
    rate_limits: Vec<Box<[Arc<RateLimiter>]>>,
    /// Per-site `(cert_stamp, key_stamp)` snapshot captured when this
    /// generation loaded `SiteTls::Files` from disk.
    tls_file_stamps: Vec<Option<(FileStamp, FileStamp)>>,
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

    pub fn module(&self, site: usize, route: usize) -> Option<&Arc<dyn Module>> {
        self.modules.get(site)?.get(route)?.as_ref()
    }

    pub fn cache(&self, site: usize) -> Option<&Cache> {
        self.caches.get(site)?.as_deref()
    }

    pub fn rate_limits(&self, site: usize) -> &[Arc<RateLimiter>] {
        self.rate_limits.get(site).map_or(&[], Box::as_ref)
    }

    pub(crate) fn has_tls_files(&self) -> bool {
        self.config
            .sites
            .iter()
            .any(|s| matches!(s.tls, Some(SiteTls::Files { .. })))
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

/// Dedicated per-port TLS state for HTTPS ports whose sites all use
/// `SiteTls::Files`. Persisted across reloads (updating [`Self::certs`] in
/// place) and constructed with the process-wide shared session ticketer so TLS
/// 1.3 session tickets stay valid across reloads and workers.
pub struct PortTls {
    pub certs: Arc<CertStore>,
    pub tls: Arc<ServerConfig>,
    pub quic_tls: Arc<ServerConfig>,
}

impl PortTls {
    fn new(certs: Certs, ticketer: &Arc<dyn ProducesTickets>) -> Result<Arc<PortTls>, String> {
        let store = Arc::new(CertStore::new());
        store.replace_files(certs);
        let tls = caph_tls::config::server_config_with_ticketer(
            Arc::clone(&store),
            &[b"h2", b"http/1.1"],
            Arc::clone(ticketer),
        )
        .map_err(|e| format!("TLS setup failed: {e}"))?;
        let quic_tls = caph_tls::config::quic_server_config_with_ticketer(
            Arc::clone(&store),
            Arc::clone(ticketer),
        )
        .map_err(|e| format!("QUIC TLS setup failed: {e}"))?;
        Ok(Arc::new(PortTls {
            certs: store,
            tls,
            quic_tls,
        }))
    }
}

/// Reload-serialized state keeping [`Shared::reload`] and [`watch_tls_files`]
/// strictly ordered against one another.
struct ReloadState {
    /// Currently live `SiteTls::Files` certified keys, indexed by site index in
    /// the current [`Runtime`].
    file_certs: Vec<Option<Arc<CertifiedKey>>>,
}

pub struct Shared {
    current: RwLock<Arc<Runtime>>,
    instance: u64,
    generation: AtomicU64,
    /// Serializes concurrent [`Shared::reload`] transactions and
    /// [`watch_tls_files`] swaps so published generations and live certs stay
    /// strictly consistent.
    reload_state: Mutex<ReloadState>,
    /// In-process module handlers registered at startup.
    modules: ModuleRegistry,
    pub upstreams: Arc<Registry>,
    /// Active health checks; the binary runs [`Checks::run`].
    pub checks: Arc<Checks>,
    /// Response caches by site.
    pub caches: Arc<Caches>,
    /// Per-visitor HTTP request rate limiters, preserved across reloads while
    /// a rule's site, path matcher, and rate spec stay unchanged.
    pub rate_limits: Arc<RateLimiters>,
    /// Process-wide TLS session ticketer shared across global and per-port
    /// [`ServerConfig`] instances.
    ticketer: Arc<dyn ProducesTickets>,
    /// Dedicated TLS stores/configs for HTTPS ports whose sites all use
    /// `SiteTls::Files`, isolated per port and persisted across reloads.
    port_tls: RwLock<HashMap<u16, Arc<PortTls>>>,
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
    /// Builds the live state, loading every site's certificate, with no
    /// registered module handlers.
    pub fn new(config: Config) -> Result<Arc<Shared>, String> {
        Self::new_with_modules(config, ModuleRegistry::new())
    }

    /// Builds the live state, resolving every `Handler::Module` route against
    /// `modules` and loading every site's certificate.
    pub fn new_with_modules(
        config: Config,
        modules: ModuleRegistry,
    ) -> Result<Arc<Shared>, String> {
        let resolved_modules = resolve_modules(&config, &modules)?;
        let loaded_certs = load_all_certificates(&config)?;
        let upstream_tls = load_upstream_tls(&config)?;
        let ticketer = caph_tls::config::shared_ticketer()
            .map_err(|e| format!("TLS ticketer setup failed: {e}"))?;

        let certs = Arc::new(CertStore::new());
        certs.replace_files(loaded_certs.global_files);
        let tls = caph_tls::config::server_config_with_ticketer(
            Arc::clone(&certs),
            &[b"h2", b"http/1.1"],
            Arc::clone(&ticketer),
        )
        .map_err(|e| format!("TLS setup failed: {e}"))?;
        let quic_tls = caph_tls::config::quic_server_config_with_ticketer(
            Arc::clone(&certs),
            Arc::clone(&ticketer),
        )
        .map_err(|e| format!("QUIC TLS setup failed: {e}"))?;

        let mut port_tls_map = HashMap::with_capacity(loaded_certs.port_files.len());
        for (port, port_certs) in loaded_certs.port_files {
            port_tls_map.insert(port, PortTls::new(port_certs, &ticketer)?);
        }

        caph_obs::log::set_access_log(config.global.access_log);
        let upstreams = Arc::new(Registry::default());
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
            resolved_modules,
            loaded_certs.stamps,
            loaded_certs.warnings,
            &upstream_tls,
            shutdown.subscribe(),
            reloads.subscribe(),
        );
        Ok(Arc::new(Shared {
            current: RwLock::new(runtime),
            instance,
            generation: AtomicU64::new(1),
            reload_state: Mutex::new(ReloadState {
                file_certs: loaded_certs.site_certs,
            }),
            modules,
            upstreams,
            checks,
            caches,
            rate_limits,
            ticketer,
            port_tls: RwLock::new(port_tls_map),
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

    /// The TCP TLS `ServerConfig` for `port`: its dedicated per-port config
    /// when every site on `port` uses `SiteTls::Files`, or the shared global
    /// config otherwise (ACME-managed or mixed ports).
    pub fn tls_for_port(&self, port: u16) -> Arc<ServerConfig> {
        if let Some(entry) = self
            .port_tls
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&port)
        {
            return Arc::clone(&entry.tls);
        }
        Arc::clone(&self.tls)
    }

    /// The QUIC / HTTP/3 TLS `ServerConfig` for `port`.
    pub fn quic_tls_for_port(&self, port: u16) -> Arc<ServerConfig> {
        if let Some(entry) = self
            .port_tls
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&port)
        {
            return Arc::clone(&entry.quic_tls);
        }
        Arc::clone(&self.quic_tls)
    }

    /// The `CertStore` serving `port` (used for SNI-vs-Host checks and status).
    pub fn certs_for_port(&self, port: u16) -> Arc<CertStore> {
        if let Some(entry) = self
            .port_tls
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&port)
        {
            return Arc::clone(&entry.certs);
        }
        Arc::clone(&self.certs)
    }

    /// Swaps in a new, already validated config. In flight requests finish on
    /// their snapshot; keep alive connections switch on their next request.
    /// Upstream pools survive for addresses still in use. Modules and
    /// certificates are validated and loaded first, so an unknown module or a
    /// missing/mismatched key rejects the whole reload and the running config
    /// keeps serving.
    pub fn reload(&self, config: Config) -> Result<u64, String> {
        let mut reload_state = self.reload_state.lock().unwrap_or_else(|e| e.into_inner());
        let resolved_modules = resolve_modules(&config, &self.modules)?;
        let loaded_certs = load_all_certificates(&config)?;
        let upstream_tls = load_upstream_tls(&config)?;

        // Prepare any newly added files-only ports before mutating live state.
        let mut new_port_tls = HashMap::new();
        {
            let existing = self.port_tls.read().unwrap_or_else(|p| p.into_inner());
            for &port in loaded_certs.port_files.keys() {
                if !existing.contains_key(&port) {
                    new_port_tls.insert(port, PortTls::new(Certs::default(), &self.ticketer)?);
                }
            }
        }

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
            resolved_modules,
            loaded_certs.stamps,
            loaded_certs.warnings,
            &upstream_tls,
            self.shutdown.subscribe(),
            self.reloads.subscribe(),
        );

        // Update existing per-port stores in place (preserving TLS 1.3 session
        // tickets across reloads), attach new ports, and drop removed ones.
        {
            let mut port_map = self.port_tls.write().unwrap_or_else(|p| p.into_inner());
            port_map.retain(|port, _| loaded_certs.port_files.contains_key(port));
            port_map.extend(new_port_tls);
            for (port, port_certs) in loaded_certs.port_files {
                if let Some(entry) = port_map.get(&port) {
                    entry.certs.replace_files(port_certs);
                }
            }
        }
        self.certs.replace_files(loaded_certs.global_files);
        reload_state.file_certs = loaded_certs.site_certs;

        // Publish the new generation and wake reload watchers while holding
        // `current.write()` (and `reload_state`) so (1) published generations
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

/// Resolves every `Handler::Module` route in `config` against `registry`.
fn resolve_modules(config: &Config, registry: &ModuleRegistry) -> Result<ResolvedModules, String> {
    config
        .sites
        .iter()
        .map(|site| {
            site.routes
                .iter()
                .map(|route| match &route.handler {
                    Handler::Module(name) => registry.get(name).map(Some).ok_or_else(|| {
                        format!(
                            "site {}: unknown module `{name}` (not registered)",
                            site.name
                        )
                    }),
                    _ => Ok(None),
                })
                .collect()
        })
        .collect()
}

/// Result of loading every `SiteTls::Files` site in a [`Config`].
struct LoadedCertificates {
    global_files: Certs,
    port_files: HashMap<u16, Certs>,
    site_certs: Vec<Option<Arc<CertifiedKey>>>,
    stamps: Vec<Option<(FileStamp, FileStamp)>>,
    warnings: Vec<String>,
}

/// Unique site indices served by `listener`, sorted ascending.
fn listener_site_indices(listener: &caph_config::Listener) -> Vec<usize> {
    let mut indices: Vec<usize> = listener
        .hosts
        .exact
        .values()
        .copied()
        .chain(listener.hosts.wildcard.iter().map(|(_, s)| *s))
        .chain(listener.hosts.any)
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

/// Builds the global `Certs` table (for `shared.certs` / ACME / mixed ports)
/// and per-port `Certs` tables for every HTTPS listener whose sites all use
/// `SiteTls::Files`.
fn build_cert_tables(
    config: &Config,
    site_certs: &[Option<Arc<CertifiedKey>>],
) -> (Certs, HashMap<u16, Certs>) {
    let mut port_files: HashMap<u16, Certs> = HashMap::new();
    let mut non_per_port_sites: HashSet<usize> = HashSet::new();

    for listener in &config.listeners {
        if !listener.tls {
            continue;
        }
        let site_indices = listener_site_indices(listener);
        let all_files = !site_indices.is_empty()
            && site_indices
                .iter()
                .all(|&i| matches!(config.sites[i].tls, Some(SiteTls::Files { .. })));
        if !all_files {
            non_per_port_sites.extend(site_indices);
            continue;
        }
        let mut certs = Certs::default();
        for site_idx in site_indices {
            let Some(SiteTls::Files { fallback, .. }) = &config.sites[site_idx].tls else {
                continue;
            };
            let Some(certified) = site_certs.get(site_idx).and_then(Option::as_ref) else {
                continue;
            };
            for (host, &s) in &listener.hosts.exact {
                if s == site_idx {
                    certs.insert(host, Arc::clone(certified));
                }
            }
            for (suffix, s) in &listener.hosts.wildcard {
                if *s == site_idx {
                    certs.insert(&format!("*{suffix}"), Arc::clone(certified));
                }
            }
            if listener.hosts.any == Some(site_idx) {
                for name in &config.sites[site_idx].tls_names {
                    certs.insert(name, Arc::clone(certified));
                }
            }
            if *fallback {
                certs.set_default(Arc::clone(certified));
            }
        }
        port_files.insert(listener.port, certs);
    }

    let mut global_files = Certs::default();
    for (site_idx, site) in config.sites.iter().enumerate() {
        let Some(SiteTls::Files { fallback, .. }) = &site.tls else {
            continue;
        };
        let Some(certified) = site_certs.get(site_idx).and_then(Option::as_ref) else {
            continue;
        };
        for name in &site.tls_names {
            global_files.insert(name, Arc::clone(certified));
        }
        // Only propagate `fallback` into the shared global store when the site
        // lives on a non-files-only port so a files-only port's fallback never
        // leaks onto an ACME-managed port.
        if *fallback && non_per_port_sites.contains(&site_idx) {
            global_files.set_default(Arc::clone(certified));
        }
    }

    (global_files, port_files)
}

fn load_all_certificates(config: &Config) -> Result<LoadedCertificates, String> {
    let mut warnings = Vec::new();
    let mut verifier = caph_tls::files::Verifier::default();
    let now = SystemTime::now();
    let mut site_certs = vec![None; config.sites.len()];
    let mut stamps = vec![None; config.sites.len()];

    for (site_idx, site) in config.sites.iter().enumerate() {
        let Some(SiteTls::Files { cert, key, .. }) = &site.tls else {
            continue;
        };
        // Capture filesystem stamps BEFORE reading so any concurrent edit that
        // finishes after `load` is guaranteed to mismatch on the next watcher
        // tick.
        let stamp = read_file_stamp(cert).zip(read_file_stamp(key));
        let loaded = caph_tls::files::load(cert, key, &site.tls_names, now, &mut verifier)
            .map_err(|e| format!("site {}: {e}", site.name))?;
        warnings.extend(
            loaded
                .warnings
                .into_iter()
                .map(|w| format!("site {}: {w}", site.name)),
        );
        site_certs[site_idx] = Some(loaded.certified);
        stamps[site_idx] = stamp;
    }

    let (global_files, port_files) = build_cert_tables(config, &site_certs);
    Ok(LoadedCertificates {
        global_files,
        port_files,
        site_certs,
        stamps,
        warnings,
    })
}

/// Every HTTPS site's certificate, under each name the site serves.
/// Loads and checks every `tls` file (`caph_tls::files`): a certificate
/// that does not cover its site's names, or has expired, fails the load.
/// Returns the certificates and the warnings worth a look.
pub fn load_certificates(config: &Config) -> Result<(Certs, Vec<String>), String> {
    let mut loaded = load_all_certificates(config)?;
    if loaded.global_files.default_cert().is_none() {
        for (site_idx, site) in config.sites.iter().enumerate() {
            if matches!(site.tls, Some(SiteTls::Files { fallback: true, .. }))
                && let Some(certified) = loaded.site_certs[site_idx].as_ref()
            {
                loaded.global_files.set_default(Arc::clone(certified));
            }
        }
    }
    Ok((loaded.global_files, loaded.warnings))
}

/// Watches configured `SiteTls::Files` certificate and key files on disk and
/// hot-reloads them without dropping connections or requiring SIGHUP.
///
/// Wakes every 1 second (cancel-safe on `shared.shutdown_signal()`), checking
/// `(dev, ino, len, mtime, ctime)` for every file-based TLS site in the active
/// config. When any file changes, re-validates via [`caph_tls::files::load`]
/// off the async runtime and atomically publishes via [`CertStore::replace_files`]
/// on every affected port store (and `shared.certs`). If a replacement file is
/// mid-write, corrupt, mismatched, or expired, logs a warning and keeps serving
/// the previous live certificate without advancing the cached stamp so the next
/// tick retries automatically.
pub async fn watch_tls_files(shared: Arc<Shared>, beat: Heartbeat) {
    let mut shutdown = shared.shutdown_signal();
    let mut runtime = shared.current();
    let mut active_stamps = runtime.tls_file_stamps.clone();
    loop {
        beat.beat();
        if *shutdown.borrow_and_update() {
            return;
        }
        let sleep = tokio::time::sleep(Duration::from_secs(1));
        let shut = async {
            loop {
                if *shutdown.borrow_and_update() {
                    return;
                }
                if shutdown.changed().await.is_err() {
                    return;
                }
            }
        };
        if matches!(
            caph_http::io::race(shut, sleep).await,
            caph_http::io::Either::Left(())
        ) {
            return;
        }
        beat.beat();
        if *shutdown.borrow_and_update() {
            return;
        }
        if runtime.generation != shared.generation() {
            runtime = shared.current();
            active_stamps = runtime.tls_file_stamps.clone();
        }
        if !runtime.has_tls_files() {
            continue;
        }
        let shared_bg = Arc::clone(&shared);
        let runtime_bg = Arc::clone(&runtime);
        let stamps_bg = active_stamps.clone();
        if let Ok(updated) = tokio::task::spawn_blocking(move || {
            poll_and_reload_tls_files(&shared_bg, &runtime_bg, stamps_bg)
        })
        .await
        {
            active_stamps = updated;
        }
    }
}

fn poll_and_reload_tls_files(
    shared: &Shared,
    runtime: &Runtime,
    mut active_stamps: Vec<Option<(FileStamp, FileStamp)>>,
) -> Vec<Option<(FileStamp, FileStamp)>> {
    let config = &runtime.config;
    if active_stamps.len() != config.sites.len() {
        active_stamps = runtime.tls_file_stamps.clone();
    }

    let mut changed: Vec<(usize, Option<(FileStamp, FileStamp)>)> = Vec::new();
    for (site_idx, site) in config.sites.iter().enumerate() {
        let Some(SiteTls::Files { cert, key, .. }) = &site.tls else {
            continue;
        };
        let cur = read_file_stamp(cert).zip(read_file_stamp(key));
        if cur != active_stamps[site_idx] || cur.is_none() {
            changed.push((site_idx, cur));
        }
    }
    if changed.is_empty() {
        return active_stamps;
    }

    let mut verifier = caph_tls::files::Verifier::default();
    let now = SystemTime::now();
    let mut reloaded: Vec<(usize, Arc<CertifiedKey>, (FileStamp, FileStamp))> = Vec::new();
    for (site_idx, cur_stamp) in changed {
        let site = &config.sites[site_idx];
        let Some(SiteTls::Files { cert, key, .. }) = &site.tls else {
            continue;
        };
        let Some(stamp) = cur_stamp else {
            caph_obs::warn!(
                "tls file reload skipped for site {}: certificate or key file unavailable; keeping live certificate",
                site.name
            );
            continue;
        };
        match caph_tls::files::load(cert, key, &site.tls_names, now, &mut verifier) {
            Ok(loaded) => {
                for warning in loaded.warnings {
                    caph_obs::warn!("tls file reload warning for site {}: {warning}", site.name);
                }
                reloaded.push((site_idx, loaded.certified, stamp));
            }
            Err(e) => {
                caph_obs::warn!(
                    "tls file reload failed for site {}, keeping live certificate: {e}",
                    site.name
                );
            }
        }
    }

    if reloaded.is_empty() {
        return active_stamps;
    }

    let mut reload_state = shared
        .reload_state
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if shared.generation() != runtime.generation {
        // A full config reload raced ahead of us; do not overwrite its certs.
        return active_stamps;
    }
    for (site_idx, certified, _) in &reloaded {
        if let Some(slot) = reload_state.file_certs.get_mut(*site_idx) {
            *slot = Some(Arc::clone(certified));
        }
    }
    let (global_files, port_files) = build_cert_tables(config, &reload_state.file_certs);
    {
        let port_map = shared.port_tls.read().unwrap_or_else(|p| p.into_inner());
        for (port, port_certs) in port_files {
            if let Some(entry) = port_map.get(&port) {
                entry.certs.replace_files(port_certs);
            }
        }
    }
    shared.certs.replace_files(global_files);
    drop(reload_state);

    for (site_idx, _, stamp) in reloaded {
        active_stamps[site_idx] = Some(stamp);
        caph_obs::info!(
            "reloaded TLS certificate files for site {}",
            config.sites[site_idx].name
        );
    }
    active_stamps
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
    modules: ResolvedModules,
    tls_file_stamps: Vec<Option<(FileStamp, FileStamp)>>,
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
            modules,
            caches: site_caches,
            rate_limits: site_rate_limits,
            tls_file_stamps,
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
