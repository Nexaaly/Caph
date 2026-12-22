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

/// Dedicated per-port TLS state for every HTTPS listener port. Persisted
/// across reloads (updating [`Self::certs`] and [`Self::managed_names`] in
/// place) with its own port-scoped session ticketer so TLS 1.3 session tickets
/// survive reloads on the same port while never decrypting across different
/// ports.
pub struct PortTls {
    pub certs: Arc<CertStore>,
    pub tls: Arc<ServerConfig>,
    pub quic_tls: Arc<ServerConfig>,
    _ticketer: Arc<dyn ProducesTickets>,
    managed_names: RwLock<HashSet<String>>,
}

impl PortTls {
    fn new(
        files: Certs,
        managed_names: HashSet<String>,
        initial_managed: &Certs,
    ) -> Result<Arc<PortTls>, String> {
        let ticketer = caph_tls::config::shared_ticketer()
            .map_err(|e| format!("TLS ticketer setup failed: {e}"))?;
        let store = Arc::new(CertStore::new());
        store.replace_files(files);
        if !managed_names.is_empty() {
            store.replace_managed(initial_managed.retain_names(&managed_names));
        }
        let tls = caph_tls::config::server_config_with_ticketer(
            Arc::clone(&store),
            &[b"h2", b"http/1.1"],
            Arc::clone(&ticketer),
        )
        .map_err(|e| format!("TLS setup failed: {e}"))?;
        let quic_tls = caph_tls::config::quic_server_config_with_ticketer(
            Arc::clone(&store),
            Arc::clone(&ticketer),
        )
        .map_err(|e| format!("QUIC TLS setup failed: {e}"))?;
        Ok(Arc::new(PortTls {
            certs: store,
            tls,
            quic_tls,
            _ticketer: ticketer,
            managed_names: RwLock::new(managed_names),
        }))
    }
}

/// Synchronizes the latest ACME managed certificates from `master` into every
/// configured TLS port's scoped [`CertStore`], filtering strictly to the
/// managed names configured on each port.
fn sync_managed_to_ports(
    master: &CertStore,
    port_tls: &RwLock<HashMap<u16, Arc<PortTls>>>,
    managed_sync: &Mutex<()>,
) {
    let _guard = managed_sync.lock().unwrap_or_else(|p| p.into_inner());
    let managed = master.managed_snapshot();
    let port_map = port_tls.read().unwrap_or_else(|p| p.into_inner());
    for entry in port_map.values() {
        let allowed = entry
            .managed_names
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        entry.certs.replace_managed(managed.retain_names(&allowed));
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
    /// Serializes ACME managed certificate propagation from `certs` into
    /// every port's scoped [`PortTls::certs`] store.
    managed_sync: Arc<Mutex<()>>,
    /// Dedicated per-port TLS stores, configs, and ticketers for EVERY HTTPS
    /// listener port, isolated per port and persisted across reloads.
    port_tls: Arc<RwLock<HashMap<u16, Arc<PortTls>>>>,
    /// Master certificate store (ACME managed layer + non-conflicting file
    /// certificates); per-port listeners read from [`Self::port_tls`].
    pub certs: Arc<CertStore>,
    /// Fallback TCP TLS config when querying an unconfigured port.
    pub tls: Arc<ServerConfig>,
    /// Fallback QUIC TLS config when querying an unconfigured port.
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
        let fallback_ticketer = caph_tls::config::shared_ticketer()
            .map_err(|e| format!("TLS ticketer setup failed: {e}"))?;

        let certs = Arc::new(CertStore::new());
        certs.replace_files(loaded_certs.global_files);
        let tls = caph_tls::config::server_config_with_ticketer(
            Arc::clone(&certs),
            &[b"h2", b"http/1.1"],
            Arc::clone(&fallback_ticketer),
        )
        .map_err(|e| format!("TLS setup failed: {e}"))?;
        let quic_tls = caph_tls::config::quic_server_config_with_ticketer(
            Arc::clone(&certs),
            fallback_ticketer,
        )
        .map_err(|e| format!("QUIC TLS setup failed: {e}"))?;

        let empty_managed = Certs::default();
        let mut port_tls_map = HashMap::with_capacity(loaded_certs.ports.len());
        for (port, spec) in loaded_certs.ports {
            port_tls_map.insert(
                port,
                PortTls::new(spec.files, spec.managed_names, &empty_managed)?,
            );
        }
        let port_tls = Arc::new(RwLock::new(port_tls_map));
        let managed_sync = Arc::new(Mutex::new(()));
        {
            let weak_certs = Arc::downgrade(&certs);
            let port_tls_obs = Arc::clone(&port_tls);
            let managed_sync_obs = Arc::clone(&managed_sync);
            certs.set_managed_observer(Arc::new(move || {
                let Some(master) = weak_certs.upgrade() else {
                    return;
                };
                sync_managed_to_ports(&master, &port_tls_obs, &managed_sync_obs);
            }));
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
            managed_sync,
            port_tls,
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

    /// The dedicated per-port TCP TLS `ServerConfig` for `port` (or the
    /// fallback global config if `port` is not a configured TLS listener).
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

    /// The dedicated per-port QUIC / HTTP/3 TLS `ServerConfig` for `port`.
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

    /// The per-port `CertStore` serving `port` (used for SNI/leaf-cert checks
    /// and status).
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

    /// Every active per-port `CertStore` (sorted by port) plus the master
    /// `shared.certs` store, for watchdog expiry checks and `caph status`.
    pub fn all_cert_stores(&self) -> Vec<(Option<u16>, Arc<CertStore>)> {
        let mut stores: Vec<(Option<u16>, Arc<CertStore>)> = self
            .port_tls
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(&port, entry)| (Some(port), Arc::clone(&entry.certs)))
            .collect();
        stores.sort_by_key(|(port, _)| *port);
        stores.push((None, Arc::clone(&self.certs)));
        stores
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

        // Snapshot current managed certs before acquiring `port_tls` (keeps
        // strict lock order: `reload_state` -> `managed_sync` -> `port_tls` ->
        // `managed_names` -> `CertStore::layers`).
        let current_managed = self.certs.managed_snapshot();

        // Prepare any newly added TLS ports (each with its own Ticketer) before
        // mutating live state so any setup failure leaves the running config intact.
        let mut new_port_tls = HashMap::new();
        {
            let existing = self.port_tls.read().unwrap_or_else(|p| p.into_inner());
            for (&port, spec) in &loaded_certs.ports {
                if !existing.contains_key(&port) {
                    new_port_tls.insert(
                        port,
                        PortTls::new(
                            Certs::default(),
                            spec.managed_names.clone(),
                            &current_managed,
                        )?,
                    );
                }
            }
        }

        caph_obs::log::set_access_log(config.global.access_log);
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

        // Update existing per-port stores in place (preserving each port's
        // session ticketer and TLS 1.3 resumption across reloads), attach new
        // ports, and drop removed ones.
        {
            let mut port_map = self.port_tls.write().unwrap_or_else(|p| p.into_inner());
            port_map.retain(|port, _| loaded_certs.ports.contains_key(port));
            port_map.extend(new_port_tls);
            for (port, spec) in loaded_certs.ports {
                if let Some(entry) = port_map.get(&port) {
                    *entry
                        .managed_names
                        .write()
                        .unwrap_or_else(|p| p.into_inner()) = spec.managed_names;
                    entry.certs.replace_files(spec.files);
                }
            }
        }
        self.certs.replace_files(loaded_certs.global_files);
        reload_state.file_certs = loaded_certs.site_certs;
        // Reconfigure ACME after `port_tls` has updated `managed_names` so the
        // managed observer propagates the exact new managed certs to each port.
        configure_acme(&self.acme, &runtime.config);
        sync_managed_to_ports(&self.certs, &self.port_tls, &self.managed_sync);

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

/// Validates that every `Handler::Module` route in `config` names a module
/// registered in `registry` (used by `caph check`).
pub fn validate_modules(config: &Config, registry: &ModuleRegistry) -> Result<(), String> {
    resolve_modules(config, registry).map(|_| ())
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

/// Per-port certificate specification built for every TLS listener port.
struct PortCertSpec {
    files: Certs,
    managed_names: HashSet<String>,
}

/// Result of loading every `SiteTls::Files` site in a [`Config`].
struct LoadedCertificates {
    global_files: Certs,
    ports: HashMap<u16, PortCertSpec>,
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

/// Builds per-port certificate tables (`files` + `managed_names`) for EVERY
/// HTTPS listener port, plus non-conflicting `global_files` for `shared.certs`
/// without leaking any port's `fallback` default or overwriting ACME names.
fn build_cert_tables(
    config: &Config,
    site_certs: &[Option<Arc<CertifiedKey>>],
) -> (Certs, HashMap<u16, PortCertSpec>) {
    let mut ports: HashMap<u16, PortCertSpec> = HashMap::new();
    let mut all_managed_names: HashSet<String> = HashSet::new();

    for listener in &config.listeners {
        if !listener.tls {
            continue;
        }
        let site_indices = listener_site_indices(listener);
        let mut files = Certs::default();
        let mut managed_names = HashSet::new();

        for site_idx in site_indices {
            match &config.sites[site_idx].tls {
                Some(SiteTls::Files { fallback, .. }) => {
                    let Some(certified) = site_certs.get(site_idx).and_then(Option::as_ref) else {
                        continue;
                    };
                    for (host, &s) in &listener.hosts.exact {
                        if s == site_idx {
                            files.insert(host, Arc::clone(certified));
                        }
                    }
                    for (suffix, s) in &listener.hosts.wildcard {
                        if *s == site_idx {
                            files.insert(&format!("*{suffix}"), Arc::clone(certified));
                        }
                    }
                    if listener.hosts.any == Some(site_idx) {
                        for name in &config.sites[site_idx].tls_names {
                            files.insert(name, Arc::clone(certified));
                        }
                    }
                    if *fallback {
                        files.set_default(Arc::clone(certified));
                    }
                }
                Some(SiteTls::Managed) => {
                    for (host, &s) in &listener.hosts.exact {
                        if s == site_idx {
                            let lower = host.to_ascii_lowercase();
                            all_managed_names.insert(lower.clone());
                            managed_names.insert(lower);
                        }
                    }
                    for (suffix, s) in &listener.hosts.wildcard {
                        if *s == site_idx {
                            let lower = format!("*{suffix}").to_ascii_lowercase();
                            all_managed_names.insert(lower.clone());
                            managed_names.insert(lower);
                        }
                    }
                    if listener.hosts.any == Some(site_idx) {
                        for name in &config.sites[site_idx].tls_names {
                            let lower = name.to_ascii_lowercase();
                            all_managed_names.insert(lower.clone());
                            managed_names.insert(lower);
                        }
                    }
                }
                None => {}
            }
        }
        ports.insert(
            listener.port,
            PortCertSpec {
                files,
                managed_names,
            },
        );
    }

    let mut global_files = Certs::default();
    for (site_idx, site) in config.sites.iter().enumerate() {
        let Some(SiteTls::Files { .. }) = &site.tls else {
            continue;
        };
        let Some(certified) = site_certs.get(site_idx).and_then(Option::as_ref) else {
            continue;
        };
        for name in &site.tls_names {
            if !all_managed_names.contains(&name.to_ascii_lowercase()) {
                global_files.insert(name, Arc::clone(certified));
            }
        }
    }

    (global_files, ports)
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

    let (global_files, ports) = build_cert_tables(config, &site_certs);
    Ok(LoadedCertificates {
        global_files,
        ports,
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

/// Initial retry backoff after a failed on-disk TLS file reload.
const TLS_WATCH_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Maximum retry backoff for an unchanged failing TLS file on disk.
const TLS_WATCH_BACKOFF_MAX: Duration = Duration::from_secs(60);

fn tls_file_alert_key(site: &str) -> String {
    format!("tls file reload failed: {site}")
}

#[derive(Clone, Debug)]
struct FailedReload {
    /// Failed `(cert_stamp, key_stamp)` snapshot (`None` when unreadable).
    stamp: Option<(FileStamp, FileStamp)>,
    next_retry: Instant,
    backoff: Duration,
    alert_raised: bool,
}

#[derive(Clone, Debug)]
struct TlsWatchState {
    active_stamps: Vec<Option<(FileStamp, FileStamp)>>,
    failed: Vec<Option<FailedReload>>,
    site_names: Vec<String>,
}

impl TlsWatchState {
    fn from_runtime(runtime: &Runtime) -> Self {
        let len = runtime.config.sites.len();
        Self {
            active_stamps: runtime.tls_file_stamps.clone(),
            failed: vec![None; len],
            site_names: runtime
                .config
                .sites
                .iter()
                .map(|s| s.name.clone())
                .collect(),
        }
    }

    fn clear_all_alerts(&mut self) {
        for (idx, slot) in self.failed.iter_mut().enumerate() {
            if let Some(fail) = slot.take()
                && fail.alert_raised
                && let Some(name) = self.site_names.get(idx)
            {
                caph_obs::alert::clear(
                    &tls_file_alert_key(name),
                    &format!("config reloaded for site {name}"),
                );
            }
        }
    }
}

/// Watches configured `SiteTls::Files` certificate and key files on disk and
/// hot-reloads them without dropping connections or requiring SIGHUP.
///
/// Wakes every 1 second (cancel-safe on `shared.shutdown_signal()`), checking
/// `(dev, ino, len, mtime, ctime)` for every file-based TLS site in the active
/// config. When any file changes, verifies post-read stamp stability before
/// atomically publishing via [`CertStore::replace_files`] on every affected
/// port store (and `shared.certs`). Unstable mid-write files retry on the next
/// tick without alerting; persistent errors cache the failed stamp with
/// exponential backoff (1s to 60s), log once per unchanged failed stamp, and
/// raise/clear a keyed operator alert via `caph_obs::alert`. Blocking panics
/// propagate to the supervisor.
pub async fn watch_tls_files(shared: Arc<Shared>, beat: Heartbeat) {
    let mut shutdown = shared.shutdown_signal();
    let mut runtime = shared.current();
    let mut state = TlsWatchState::from_runtime(&runtime);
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
            state.clear_all_alerts();
            runtime = shared.current();
            state = TlsWatchState::from_runtime(&runtime);
        }
        if !runtime.has_tls_files() {
            continue;
        }
        let shared_bg = Arc::clone(&shared);
        let runtime_bg = Arc::clone(&runtime);
        let state_bg = state.clone();
        match tokio::task::spawn_blocking(move || {
            poll_and_reload_tls_files(&shared_bg, &runtime_bg, state_bg, Instant::now())
        })
        .await
        {
            Ok(updated) => state = updated,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => return,
        }
    }
}

fn record_tls_watch_failure(
    slot: &mut Option<FailedReload>,
    site_name: &str,
    cur_stamp: Option<(FileStamp, FileStamp)>,
    reason: &str,
    now_mono: Instant,
) {
    let (same_stamp, next_backoff, alert_already_raised) = match slot {
        Some(prev) if prev.stamp == cur_stamp => (
            true,
            prev.backoff.saturating_mul(2).min(TLS_WATCH_BACKOFF_MAX),
            prev.alert_raised,
        ),
        Some(prev) => (false, TLS_WATCH_BACKOFF_INITIAL, prev.alert_raised),
        None => (false, TLS_WATCH_BACKOFF_INITIAL, false),
    };
    if !same_stamp {
        caph_obs::warn!(
            "tls file reload failed for site {site_name}, keeping live certificate: {reason}"
        );
    }
    if !alert_already_raised {
        caph_obs::alert::raise(
            &tls_file_alert_key(site_name),
            &format!("tls file reload failed for site {site_name}: {reason}"),
        );
    }
    *slot = Some(FailedReload {
        stamp: cur_stamp,
        next_retry: now_mono + next_backoff,
        backoff: next_backoff,
        alert_raised: true,
    });
}

fn poll_and_reload_tls_files(
    shared: &Shared,
    runtime: &Runtime,
    mut state: TlsWatchState,
    now_mono: Instant,
) -> TlsWatchState {
    let config = &runtime.config;
    if state.active_stamps.len() != config.sites.len() || state.failed.len() != config.sites.len() {
        state.clear_all_alerts();
        state = TlsWatchState::from_runtime(runtime);
    }

    let mut changed: Vec<(usize, Option<(FileStamp, FileStamp)>)> = Vec::new();
    for (site_idx, site) in config.sites.iter().enumerate() {
        let Some(SiteTls::Files { cert, key, .. }) = &site.tls else {
            continue;
        };
        let cur = read_file_stamp(cert).zip(read_file_stamp(key));
        if cur.is_some() && cur == state.active_stamps[site_idx] {
            if let Some(prev) = state.failed[site_idx].take()
                && prev.alert_raised
            {
                caph_obs::alert::clear(
                    &tls_file_alert_key(&site.name),
                    &format!("TLS certificate files restored for site {}", site.name),
                );
            }
            continue;
        }
        if let Some(prev) = &state.failed[site_idx]
            && prev.stamp == cur
            && now_mono < prev.next_retry
        {
            continue;
        }
        changed.push((site_idx, cur));
    }
    if changed.is_empty() {
        return state;
    }

    let mut verifier = caph_tls::files::Verifier::default();
    let now = SystemTime::now();
    let mut reloaded: Vec<(usize, Arc<CertifiedKey>, (FileStamp, FileStamp))> = Vec::new();
    for (site_idx, cur_stamp) in changed {
        let site = &config.sites[site_idx];
        let Some(SiteTls::Files { cert, key, .. }) = &site.tls else {
            continue;
        };
        let Some(stamp_before) = cur_stamp else {
            record_tls_watch_failure(
                &mut state.failed[site_idx],
                &site.name,
                None,
                "certificate or key file unavailable",
                now_mono,
            );
            continue;
        };
        match caph_tls::files::load(cert, key, &site.tls_names, now, &mut verifier) {
            Ok(loaded) => {
                // Verify post-read stamp stability so a concurrent in-place
                // replacement never publishes a mismatched or half-written pair.
                let stamp_after = read_file_stamp(cert).zip(read_file_stamp(key));
                if stamp_after != Some(stamp_before) {
                    caph_obs::debug!(
                        "tls file reload deferred for site {}: files changed while reading; will retry",
                        site.name
                    );
                    continue;
                }
                for warning in loaded.warnings {
                    caph_obs::warn!("tls file reload warning for site {}: {warning}", site.name);
                }
                reloaded.push((site_idx, loaded.certified, stamp_before));
            }
            Err(e) => {
                // If the files changed mid-read (for example cert updated
                // right before key), retry on the next tick without alerting.
                let stamp_after = read_file_stamp(cert).zip(read_file_stamp(key));
                if stamp_after != Some(stamp_before) {
                    caph_obs::debug!(
                        "tls file reload deferred for site {}: files changed while reading; will retry",
                        site.name
                    );
                    continue;
                }
                record_tls_watch_failure(
                    &mut state.failed[site_idx],
                    &site.name,
                    Some(stamp_before),
                    &e,
                    now_mono,
                );
            }
        }
    }

    if reloaded.is_empty() {
        return state;
    }

    let mut reload_state = shared
        .reload_state
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if shared.generation() != runtime.generation {
        // A full config reload raced ahead of us; do not overwrite its certs.
        return state;
    }
    for (site_idx, certified, _) in &reloaded {
        if let Some(slot) = reload_state.file_certs.get_mut(*site_idx) {
            *slot = Some(Arc::clone(certified));
        }
    }
    let (global_files, port_specs) = build_cert_tables(config, &reload_state.file_certs);
    {
        let port_map = shared.port_tls.read().unwrap_or_else(|p| p.into_inner());
        for (port, spec) in port_specs {
            if let Some(entry) = port_map.get(&port) {
                entry.certs.replace_files(spec.files);
            }
        }
    }
    shared.certs.replace_files(global_files);
    drop(reload_state);

    for (site_idx, _, stamp) in reloaded {
        state.active_stamps[site_idx] = Some(stamp);
        if let Some(prev) = state.failed[site_idx].take()
            && prev.alert_raised
        {
            caph_obs::alert::clear(
                &tls_file_alert_key(&config.sites[site_idx].name),
                &format!(
                    "reloaded TLS certificate files for site {}",
                    config.sites[site_idx].name
                ),
            );
        }
        caph_obs::info!(
            "reloaded TLS certificate files for site {}",
            config.sites[site_idx].name
        );
    }
    state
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

    /// Drives an in-memory TLS 1.3 handshake to completion (including server
    /// post-handshake `NewSessionTicket` delivery) and returns the client's
    /// `HandshakeKind` (`Full` vs `Resumed`).
    fn run_in_memory_tls_handshake(
        client_cfg: Arc<rustls::ClientConfig>,
        server_cfg: Arc<rustls::ServerConfig>,
        sni: &str,
    ) -> rustls::HandshakeKind {
        use std::io::Write as _;
        let mut client = rustls::ClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(sni.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

        let transfer = |from: &mut dyn std::io::Read, to: &mut dyn std::io::Write| -> usize {
            let mut buf = [0u8; 16 * 1024];
            let mut moved = 0;
            loop {
                match from.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        to.write_all(&buf[..n]).unwrap();
                        moved += n;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("tls io error: {e}"),
                }
            }
            moved
        };

        let mut c_to_s = Vec::new();
        let mut s_to_c = Vec::new();
        for _ in 0..32 {
            c_to_s.clear();
            let _ = client.write_tls(&mut c_to_s);
            if !c_to_s.is_empty() {
                let mut cur = c_to_s.as_slice();
                while !cur.is_empty() {
                    server.read_tls(&mut cur).unwrap();
                    server.process_new_packets().unwrap();
                }
            }
            s_to_c.clear();
            let _ = server.write_tls(&mut s_to_c);
            if !s_to_c.is_empty() {
                let mut cur = s_to_c.as_slice();
                while !cur.is_empty() {
                    client.read_tls(&mut cur).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                // Exchange one app-data byte so TLS 1.3 NewSessionTicket is
                // flushed by the server and stored by the client session cache.
                let _ = server.writer().write_all(b"ok");
                s_to_c.clear();
                let _ = server.write_tls(&mut s_to_c);
                if !s_to_c.is_empty() {
                    let mut cur = s_to_c.as_slice();
                    while !cur.is_empty() {
                        client.read_tls(&mut cur).unwrap();
                        client.process_new_packets().unwrap();
                    }
                }
                let _ = transfer(&mut client.reader(), &mut std::io::sink());
                break;
            }
        }
        assert!(!client.is_handshaking());
        client.handshake_kind().expect("completed handshake kind")
    }

    #[test]
    fn per_port_tls_isolates_files_fallback_managed_certs_and_session_tickets() {
        let dir = std::env::temp_dir().join(format!(
            "caph-runtime-per-port-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let write_pair = |prefix: &str, name: &str| {
            let issued =
                caph_tls::selfsigned::generate(&[name], std::time::Duration::from_secs(3600), &[])
                    .unwrap();
            let cert = dir.join(format!("{prefix}.pem"));
            let key = dir.join(format!("{prefix}.key"));
            std::fs::write(
                &cert,
                caph_codec::base64::pem("CERTIFICATE", &issued.cert_der),
            )
            .unwrap();
            std::fs::write(
                &key,
                caph_codec::base64::pem("PRIVATE KEY", &issued.key_pkcs8),
            )
            .unwrap();
            (cert, key, issued.cert_der, issued.key_pkcs8)
        };

        let (cert_a, key_a, der_a, _) = write_pair("a", "app.test");
        let (cert_b, key_b, der_b, _) = write_pair("b", "other.test");
        let managed_app = caph_tls::selfsigned::generate(
            &["app.test"],
            std::time::Duration::from_secs(3600),
            &[],
        )
        .unwrap();
        let managed_unlisted = caph_tls::selfsigned::generate(
            &["unlisted.test"],
            std::time::Duration::from_secs(3600),
            &[],
        )
        .unwrap();

        let src = format!(
            "https://app.test:8443 {{\n  tls {} {} fallback\n  respond \"a\"\n}}\n\
             https://app.test:8444 {{\n  respond \"managed-b\"\n}}\n\
             https://other.test:8444 {{\n  tls {} {}\n  respond \"other-b\"\n}}\n",
            cert_a.display(),
            key_a.display(),
            cert_b.display(),
            key_b.display(),
        );
        let cfg = caph_config::load_str("Caphfile", &src, &|_| None).unwrap();
        let shared = Shared::new(cfg).unwrap();

        // Port 8443 has cert_a for app.test + fallback default, and NO other.test.
        let store_8443 = shared.certs_for_port(8443);
        assert_eq!(
            store_8443.leaf_der(Some("app.test")).as_deref(),
            Some(der_a.as_slice())
        );
        assert_eq!(store_8443.leaf_der(None).as_deref(), Some(der_a.as_slice()));
        assert!(store_8443.lookup("other.test").is_none());

        // Port 8444 has cert_b for other.test, NO fallback default, and NO leaked cert_a!
        let store_8444 = shared.certs_for_port(8444);
        assert_eq!(
            store_8444.leaf_der(Some("other.test")).as_deref(),
            Some(der_b.as_slice())
        );
        assert!(store_8444.leaf_der(None).is_none());
        assert!(store_8444.lookup("app.test").is_none());

        // Global store does NOT leak fallback default or clobber managed `app.test`.
        assert!(shared.certs.leaf_der(None).is_none());
        assert!(shared.certs.lookup("app.test").is_none());

        // ACME managed update pushes `app.test` ONLY to Port 8444 (not Port 8443),
        // and never leaks `unlisted.test` onto either port!
        let mut managed = caph_tls::Certs::default();
        managed.insert(
            "app.test",
            caph_tls::store::certified_key(
                vec![managed_app.cert_der.clone().into()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(managed_app.key_pkcs8.into()),
            )
            .unwrap(),
        );
        managed.insert(
            "unlisted.test",
            caph_tls::store::certified_key(
                vec![managed_unlisted.cert_der.into()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(managed_unlisted.key_pkcs8.into()),
            )
            .unwrap(),
        );
        shared.certs.replace_managed(managed);

        assert_eq!(
            store_8443.leaf_der(Some("app.test")).as_deref(),
            Some(der_a.as_slice()),
            "ACME managed cert must not overwrite file-configured port 8443"
        );
        assert!(store_8443.lookup("unlisted.test").is_none());
        assert_eq!(
            store_8444.leaf_der(Some("app.test")).as_deref(),
            Some(managed_app.cert_der.as_slice()),
            "ACME managed cert must propagate to port 8444 which names app.test"
        );
        assert!(store_8444.lookup("unlisted.test").is_none());

        // Per-port Ticketer isolation: a TLS 1.3 ticket issued by Port 8443 resumes
        // on Port 8443 (including across reload!) and NEVER resumes on Port 8444.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der_a.clone().into()).unwrap();
        roots.add(managed_app.cert_der.clone().into()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );

        let tls_8443 = shared.tls_for_port(8443);
        let tls_8444 = shared.tls_for_port(8444);

        // 1st connection to 8443: Full handshake (populates client ticket store).
        assert_eq!(
            run_in_memory_tls_handshake(Arc::clone(&client_cfg), Arc::clone(&tls_8443), "app.test"),
            rustls::HandshakeKind::Full
        );
        // 2nd connection to 8443: Resumed!
        assert_eq!(
            run_in_memory_tls_handshake(Arc::clone(&client_cfg), Arc::clone(&tls_8443), "app.test"),
            rustls::HandshakeKind::Resumed
        );
        // Present Port 8443's cached session ticket to Port 8444 (same SNI `app.test`):
        // Port 8444 has its own distinct Ticketer, so it MUST NOT resume!
        assert_eq!(
            run_in_memory_tls_handshake(Arc::clone(&client_cfg), tls_8444, "app.test"),
            rustls::HandshakeKind::Full,
            "session ticket issued by port 8443 must NEVER decrypt or resume on port 8444"
        );
        // Re-seed a ticket from Port 8443 (the previous handshake cached Port 8444's ticket
        // for `app.test`, which Port 8443 must also reject as Full before issuing its own!).
        assert_eq!(
            run_in_memory_tls_handshake(Arc::clone(&client_cfg), Arc::clone(&tls_8443), "app.test"),
            rustls::HandshakeKind::Full,
            "session ticket issued by port 8444 must NEVER decrypt or resume on port 8443"
        );
        // Reload config: Port 8443 keeps its Ticketer, so resumption still succeeds!
        let cfg_reload = caph_config::load_str("Caphfile", &src, &|_| None).unwrap();
        shared.reload(cfg_reload).unwrap();
        let tls_8443_after = shared.tls_for_port(8443);
        assert_eq!(
            run_in_memory_tls_handshake(
                Arc::clone(&client_cfg),
                Arc::clone(&tls_8443_after),
                "app.test"
            ),
            rustls::HandshakeKind::Resumed
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_and_reload_tls_files_backoff_alerts_and_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "caph-tls-watch-backoff-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let issued_v1 = caph_tls::selfsigned::generate(
            &["watch.test"],
            std::time::Duration::from_secs(3600),
            &[],
        )
        .unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(
            &cert_path,
            caph_codec::base64::pem("CERTIFICATE", &issued_v1.cert_der),
        )
        .unwrap();
        std::fs::write(
            &key_path,
            caph_codec::base64::pem("PRIVATE KEY", &issued_v1.key_pkcs8),
        )
        .unwrap();

        let src = format!(
            "https://watch.test:9443 {{\n  tls {} {}\n  respond \"ok\"\n}}\n",
            cert_path.display(),
            key_path.display()
        );
        let cfg = caph_config::load_str("Caphfile", &src, &|_| None).unwrap();
        let shared = Shared::new(cfg).unwrap();
        let runtime = shared.current();
        let alert_key = super::tls_file_alert_key(&runtime.config.sites[0].name);

        caph_obs::alert::listen(Box::new(|| {}));
        let _ = caph_obs::alert::drain();

        let mut state = super::TlsWatchState::from_runtime(&runtime);
        let mut now = std::time::Instant::now();

        // Corrupt the cert file on disk (different length guarantees distinct stamp).
        std::fs::write(&cert_path, b"corrupt-pem-v1").unwrap();

        // 1st failure: backoff starts at 1s and raises exactly one keyed alert.
        state = super::poll_and_reload_tls_files(&shared, &runtime, state, now);
        let fail = state.failed[0].as_ref().expect("failure recorded");
        assert_eq!(fail.backoff, std::time::Duration::from_secs(1));
        assert!(fail.alert_raised);
        let notices: Vec<_> = caph_obs::alert::drain()
            .into_iter()
            .filter(|n| n.key == alert_key)
            .collect();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, caph_obs::alert::Kind::Raised);

        // Poll before backoff expires: skipped (backoff remains 1s, no extra alert).
        now += std::time::Duration::from_millis(500);
        state = super::poll_and_reload_tls_files(&shared, &runtime, state, now);
        assert_eq!(
            state.failed[0].as_ref().unwrap().backoff,
            std::time::Duration::from_secs(1)
        );
        assert!(
            caph_obs::alert::drain()
                .into_iter()
                .all(|n| n.key != alert_key)
        );

        // Advance past each backoff step: 1s -> 2s -> 4s -> 8s -> 16s -> 32s -> 60s -> 60s.
        for expected in [2u64, 4, 8, 16, 32, 60, 60] {
            now = state.failed[0].as_ref().unwrap().next_retry;
            state = super::poll_and_reload_tls_files(&shared, &runtime, state, now);
            assert_eq!(
                state.failed[0].as_ref().unwrap().backoff,
                std::time::Duration::from_secs(expected)
            );
            // Still no duplicate Raised alert while condition stays active.
            assert!(
                caph_obs::alert::drain()
                    .into_iter()
                    .all(|n| n.key != alert_key)
            );
        }

        // Changing the file to a DIFFERENT broken file bypasses the 60s wait immediately
        // and resets backoff to 1s.
        std::fs::write(&cert_path, b"different-corrupt-pem-longer-than-before").unwrap();
        now += std::time::Duration::from_secs(1);
        state = super::poll_and_reload_tls_files(&shared, &runtime, state, now);
        assert_eq!(
            state.failed[0].as_ref().unwrap().backoff,
            std::time::Duration::from_secs(1)
        );
        // Live cert remained untouched throughout all failures.
        assert_eq!(
            shared
                .certs_for_port(9443)
                .leaf_der(Some("watch.test"))
                .as_deref(),
            Some(issued_v1.cert_der.as_slice())
        );

        // Now write valid v2 cert+key: recovers immediately, swaps cert, clears alert!
        let issued_v2 = caph_tls::selfsigned::generate(
            &["watch.test"],
            std::time::Duration::from_secs(7200),
            &[],
        )
        .unwrap();
        assert_ne!(issued_v1.cert_der, issued_v2.cert_der);
        std::fs::write(
            &cert_path,
            caph_codec::base64::pem("CERTIFICATE", &issued_v2.cert_der),
        )
        .unwrap();
        std::fs::write(
            &key_path,
            caph_codec::base64::pem("PRIVATE KEY", &issued_v2.key_pkcs8),
        )
        .unwrap();

        state = super::poll_and_reload_tls_files(&shared, &runtime, state, now);
        assert!(
            state.failed[0].is_none(),
            "failure state must clear on recovery"
        );
        assert_eq!(
            shared
                .certs_for_port(9443)
                .leaf_der(Some("watch.test"))
                .as_deref(),
            Some(issued_v2.cert_der.as_slice())
        );
        let cleared: Vec<_> = caph_obs::alert::drain()
            .into_iter()
            .filter(|n| n.key == alert_key)
            .collect();
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].kind, caph_obs::alert::Kind::Cleared);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
