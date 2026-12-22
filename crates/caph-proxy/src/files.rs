//! The `files` handler: serves static files with ready packed sidecars
//! (`.zst`, `.br`, `.gz`), conditional and range requests, on-the-fly
//! compression fallback, and a bounded per-worker cache that revalidates
//! against disk.
//!
//! Responses go through the same header rules as every other response, so a
//! site's `responseHeader` lines apply to files too. Files are opened under
//! `caph-files` containment (blocking symlink escapes and hidden dotfiles),
//! cached lazily per worker thread with zero cross-core atomics on hits, and
//! revalidated on `(dev, ino, len, mtime, ctime)` after [`REVALIDATE_INTERVAL`]
//! so atomic deploys and sidecar updates become visible within a second. A
//! client that stops reading for longer than `idle` is dropped.

use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    os::unix::fs::FileExt,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use caph_config::{Coding, Encode, FilesSpec, HeaderOp, RequestVars};
use caph_files::{
    Conditions, FileIdentity, Outcome as FileOutcome, ResolvedWithSidecar, Validators, mime,
    resolve::is_precompressed_extension,
};
use caph_http::io::{Either, race, timeout};

use crate::{
    downstream::{BodyLength, Downstream, FieldSink, ResponseStart},
    encode,
    forward::Outcome,
    headers::{Rules, response_fields},
    local::{self, Local},
};

/// Read size for streaming; small files go out with the head in one write.
const CHUNK: usize = 256 * 1024;
/// Files up to this size are compressed in one piece, keeping Content-Length.
const BUFFER_COMPRESS_LIMIT: u64 = 1024 * 1024;
/// Largest file body (uncompressed or precompressed sidecar) kept in the
/// per-worker file cache; larger files stream directly from disk.
const MAX_CACHED_FILE: u64 = 512 * 1024;
/// How often a cached file or sidecar revalidates `(dev, ino, len, mtime, ctime)`
/// against disk.
const REVALIDATE_INTERVAL: Duration = Duration::from_secs(1);
/// Hard cap on how stale an entry may remain while another task revalidates it;
/// once older than this, requests wait on fresh disk resolution instead of
/// serving stale bytes indefinitely.
const MAX_STALE_AGE: Duration = Duration::from_secs(2);
/// Cancel-safe single-flight lease while one task revalidates a stale entry
/// on disk so concurrent hits on the same worker do not stampede `spawn_blocking`.
const REVALIDATE_INFLIGHT_WINDOW: Duration = Duration::from_millis(250);
/// Maximum distinct paths kept in one worker's file cache.
const MAX_CACHE_ENTRIES: usize = 1024;
/// Fixed per-entry metadata overhead (map slot, struct fields, Arcs, validator
/// strings) charged against the per-worker memory budget alongside path and
/// body bytes.
const ENTRY_OVERHEAD: usize = 256;
/// Total soft memory target divided across workers (clamped per worker).
const TOTAL_CACHE_BUDGET: usize = 128 * 1024 * 1024;
const MIN_WORKER_CACHE_BUDGET: usize = 2 * 1024 * 1024;
const MAX_WORKER_CACHE_BUDGET: usize = 16 * 1024 * 1024;
/// Smaller per-thread budget for non-worker threads (such as main runtime
/// threads driving HTTP/3 or test threads).
const MAIN_THREAD_CACHE_BUDGET: usize = 2 * 1024 * 1024;

/// Default preference order for ready packed sidecars when a site has no
/// `compress` directive (or for sidecar codings not explicitly listed).
const SIDECAR_DEFAULT: [Coding; 3] = [Coding::Zstd, Coding::Br, Coding::Gzip];

/// Identifies a `serveFiles` route within a loaded config generation of a
/// specific [`Shared`](crate::runtime::Shared) instance, scoping the per-worker
/// static file cache so reloads and distinct server instances never collide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileCacheKey {
    pub instance: u64,
    pub generation: u64,
    pub site: usize,
    pub route: usize,
}

pub struct FileRequest<'a> {
    pub spec: &'a FilesSpec,
    /// Decoded canonical path.
    pub path: &'a [u8],
    /// The same path percent-encoded, for redirects.
    pub encoded: &'a str,
    pub query: Option<&'a str>,
    pub rules: &'a [HeaderOp],
    pub vars: &'a RequestVars<'a>,
    pub keep_alive: bool,
    /// Longest stall while the client reads the body.
    pub idle: Duration,
    /// The site's `encode` settings.
    pub encode: Option<&'a Encode>,
    /// Route identity for the per-worker disk-following file cache (`None`
    /// bypasses caching).
    pub cache_key: Option<FileCacheKey>,
}

#[inline]
fn sidecar_slot(coding: Coding) -> Option<usize> {
    match coding {
        Coding::Zstd => Some(0),
        Coding::Br => Some(1),
        Coding::Gzip => Some(2),
        Coding::Deflate => None,
    }
}

/// Server-side tie-break order for precompressed sidecars: codings listed in
/// `compress` first (for sidecar-capable formats), then `[zstd, br, gzip]`.
fn sidecar_preference(encode: Option<&Encode>) -> ([Coding; 3], usize) {
    let mut out = [Coding::Zstd; 3];
    let mut count = 0usize;
    if let Some(enc) = encode {
        for &c in &enc.codings {
            if c.sidecar_ext().is_some() && !out[..count].contains(&c) {
                out[count] = c;
                count += 1;
            }
        }
    }
    for c in SIDECAR_DEFAULT {
        if !out[..count].contains(&c) {
            out[count] = c;
            count += 1;
        }
    }
    (out, count)
}

/// Ordered list of precompressed sidecar codings the client accepts (`q > 0`),
/// descending by client q-value with site preference breaking ties.
fn negotiate_sidecars(
    encode: Option<&Encode>,
    accept_encoding: Option<&[u8]>,
) -> ([Coding; Coding::ALL.len()], usize) {
    let (pref, pref_n) = sidecar_preference(encode);
    encode::negotiate_order(&pref[..pref_n], accept_encoding)
}

fn worker_cache_budget() -> usize {
    if crate::workers::current().is_none() {
        return MAIN_THREAD_CACHE_BUDGET;
    }
    static PARALLELISM: OnceLock<usize> = OnceLock::new();
    let workers =
        *PARALLELISM.get_or_init(|| std::thread::available_parallelism().map_or(1, usize::from));
    (TOTAL_CACHE_BUDGET / workers).clamp(MIN_WORKER_CACHE_BUDGET, MAX_WORKER_CACHE_BUDGET)
}

/// Owned body source guaranteed to survive cache eviction, replacement, or
/// config reloads across every `.await` point.
enum OwnedBody {
    Memory(Arc<[u8]>),
    File(Arc<std::fs::File>),
    Empty,
}

/// Shared immutable representation kept inside one worker's thread-local cache.
/// Using `Arc` keeps `files::serve` `Send` while remaining exclusive to the
/// owning worker thread (zero cross-core cache-line bouncing).
struct CachedPayload {
    bytes: Option<Arc<[u8]>>,
    etag: Arc<str>,
    last_modified: Arc<str>,
    content_type: &'static str,
}

#[derive(Clone)]
struct CachedSidecar {
    id: FileIdentity,
    checked_at: Instant,
    /// `Some` when cached in memory (`<= MAX_CACHED_FILE` and fetched by `GET`);
    /// `None` for metadata-only entries (cold `HEAD`/`304`, or `> MAX_CACHED_FILE`).
    bytes: Option<Arc<[u8]>>,
    validators: Validators,
    etag: Arc<str>,
    last_modified: Arc<str>,
}

enum SidecarState {
    Unknown,
    Missing(Instant),
    Present(CachedSidecar),
}

impl SidecarState {
    fn byte_len(&self) -> usize {
        match self {
            SidecarState::Present(sc) => sc.bytes.as_ref().map_or(0, |b| b.len()),
            SidecarState::Unknown | SidecarState::Missing(_) => 0,
        }
    }

    fn cached_bytes(&self) -> Option<(FileIdentity, Arc<[u8]>)> {
        match self {
            SidecarState::Present(sc) => sc.bytes.as_ref().map(|b| (sc.id, Arc::clone(b))),
            SidecarState::Unknown | SidecarState::Missing(_) => None,
        }
    }

    fn checked_at(&self) -> Option<Instant> {
        match self {
            SidecarState::Present(sc) => Some(sc.checked_at),
            SidecarState::Missing(at) => Some(*at),
            SidecarState::Unknown => None,
        }
    }
}

struct CachedEntry {
    base_checked_at: Instant,
    /// Active single-flight revalidation lease `(token, lease_expiry)`.
    inflight: Option<(u64, Instant)>,
    base_id: FileIdentity,
    already_compressed: bool,
    content_type: &'static str,
    validators: Validators,
    etag: Arc<str>,
    last_modified: Arc<str>,
    identity: Option<Arc<[u8]>>,
    sidecars: [SidecarState; 3],
    bytes_used: usize,
    last_used: u64,
}

impl CachedEntry {
    fn new(
        now: Instant,
        base_id: FileIdentity,
        base_path: &std::path::Path,
        path_len: usize,
        last_used: u64,
    ) -> CachedEntry {
        let validators = Validators::new(base_id.len, base_id.modified);
        let etag: Arc<str> = Arc::from(validators.etag());
        let last_modified: Arc<str> = Arc::from(validators.last_modified());
        let content_type = mime::content_type(base_path);
        let already_compressed = is_precompressed_extension(base_path);
        CachedEntry {
            base_checked_at: now,
            inflight: None,
            base_id,
            already_compressed,
            content_type,
            validators,
            etag,
            last_modified,
            identity: None,
            sidecars: [
                SidecarState::Unknown,
                SidecarState::Unknown,
                SidecarState::Unknown,
            ],
            bytes_used: path_len.saturating_add(ENTRY_OVERHEAD),
            last_used,
        }
    }

    fn to_hint(&self) -> Box<ExistingHint> {
        Box::new(ExistingHint {
            base_id: self.base_id,
            base_bytes: self.identity.as_ref().map(Arc::clone),
            sidecars: [
                self.sidecars[0].cached_bytes(),
                self.sidecars[1].cached_bytes(),
                self.sidecars[2].cached_bytes(),
            ],
        })
    }

    fn set_identity(&mut self, bytes: Arc<[u8]>) -> isize {
        let old = self.identity.as_ref().map_or(0, |b| b.len());
        let new = bytes.len();
        self.identity = Some(bytes);
        self.bytes_used = self.bytes_used - old + new;
        new as isize - old as isize
    }

    fn set_sidecar(&mut self, slot: usize, state: SidecarState) -> isize {
        let old = self.sidecars[slot].byte_len();
        let new = state.byte_len();
        self.sidecars[slot] = state;
        self.bytes_used = self.bytes_used - old + new;
        new as isize - old as isize
    }
}

type RouteCache = HashMap<Box<[u8]>, CachedEntry>;

struct CacheQuery<'a> {
    key: FileCacheKey,
    path: &'a [u8],
    head_only: bool,
    can_stream: bool,
    conditions: &'a Conditions<'a>,
    accept_encoding: Option<&'a [u8]>,
    encode: Option<&'a Encode>,
    sidecar_cands: &'a [Coding],
}

/// RAII lease for one in-flight disk revalidation. Dropping it on cancellation
/// or error clears `entry.inflight` immediately ONLY when its token still owns
/// the lease.
struct RevalidateGuard {
    key: FileCacheKey,
    path: Box<[u8]>,
    token: u64,
    active: bool,
}

impl RevalidateGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RevalidateGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        // `try_with`: during thread teardown TLS may already be destroyed.
        let _ = FILE_CACHE.try_with(|cell| {
            let mut cache = cell.borrow_mut();
            if let Some(map) = cache.route_map_existing(self.key)
                && let Some(entry) = map.get_mut(self.path.as_ref())
                && entry.inflight.is_some_and(|(t, _)| t == self.token)
            {
                entry.inflight = None;
            }
        });
    }
}

struct FileCache {
    instance: u64,
    generation: u64,
    budget: usize,
    revalidate: Duration,
    max_stale_age: Duration,
    total_bytes: usize,
    total_entries: usize,
    clock: u64,
    next_token: u64,
    routes: Vec<(FileCacheKey, RouteCache)>,
}

impl FileCache {
    fn new(budget: usize) -> FileCache {
        FileCache {
            instance: 0,
            generation: 0,
            budget,
            revalidate: REVALIDATE_INTERVAL,
            max_stale_age: MAX_STALE_AGE,
            total_bytes: 0,
            total_entries: 0,
            clock: 0,
            next_token: 0,
            routes: Vec::new(),
        }
    }

    /// Synchronizes cache state to `(instance, generation)`.
    ///
    /// Returns `false` when `instance` matches and `generation < self.generation`
    /// so an in-flight request from an older reload generation can never roll
    /// back or wipe a newer generation's cache. Switching to a different
    /// `instance` or a newer `generation` clears cached routes cleanly.
    fn sync_generation(&mut self, instance: u64, generation: u64) -> bool {
        if self.instance == instance && generation < self.generation {
            return false;
        }
        if self.instance != instance || generation > self.generation {
            self.routes.clear();
            self.total_bytes = 0;
            self.total_entries = 0;
            self.instance = instance;
            self.generation = generation;
        }
        true
    }

    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn alloc_token(&mut self) -> u64 {
        self.next_token = self.next_token.wrapping_add(1);
        if self.next_token == 0 {
            self.next_token = 1;
        }
        self.next_token
    }

    /// Looks up an existing route map ONLY if the cache is already on
    /// `(key.instance, key.generation)`, never clearing or switching state.
    fn route_map_existing(&mut self, key: FileCacheKey) -> Option<&mut RouteCache> {
        if self.instance != key.instance || self.generation != key.generation {
            return None;
        }
        self.routes
            .iter_mut()
            .find(|(k, _)| *k == key)
            .map(|(_, m)| m)
    }

    fn route_map(&mut self, key: FileCacheKey) -> Option<&mut RouteCache> {
        if !self.sync_generation(key.instance, key.generation) {
            return None;
        }
        self.routes
            .iter_mut()
            .find(|(k, _)| *k == key)
            .map(|(_, m)| m)
    }

    fn route_map_or_insert(&mut self, key: FileCacheKey) -> Option<&mut RouteCache> {
        if !self.sync_generation(key.instance, key.generation) {
            return None;
        }
        if let Some(pos) = self.routes.iter().position(|(k, _)| *k == key) {
            return Some(&mut self.routes[pos].1);
        }
        self.routes.push((key, HashMap::new()));
        Some(&mut self.routes.last_mut().expect("just pushed").1)
    }

    fn acquire_inflight(
        &mut self,
        key: FileCacheKey,
        path: &[u8],
        now: Instant,
    ) -> Option<RevalidateGuard> {
        let token = self.alloc_token();
        let map = self.route_map_existing(key)?;
        let entry = map.get_mut(path)?;
        if entry.inflight.is_some_and(|(_, until)| now < until) {
            return None;
        }
        entry.inflight = Some((token, now + REVALIDATE_INFLIGHT_WINDOW));
        Some(RevalidateGuard {
            key,
            path: Box::from(path),
            token,
            active: true,
        })
    }

    fn remove(&mut self, key: FileCacheKey, path: &[u8]) {
        if !self.sync_generation(key.instance, key.generation) {
            return;
        }
        if let Some(pos) = self.routes.iter().position(|(k, _)| *k == key) {
            if let Some(removed) = self.routes[pos].1.remove(path) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
                self.total_entries = self.total_entries.saturating_sub(1);
            }
            if self.routes[pos].1.is_empty() {
                self.routes.swap_remove(pos);
            }
        }
    }

    fn evict_if_needed(&mut self, keep_key: FileCacheKey, keep_path: &[u8]) {
        while self.total_bytes > self.budget || self.total_entries > MAX_CACHE_ENTRIES {
            // Borrow `&[u8]` during the scan so only the final chosen victim
            // path is cloned once.
            let victim: Option<(usize, Box<[u8]>)> = {
                let mut best: Option<(usize, &[u8], u64)> = None;
                for (r_idx, (rk, map)) in self.routes.iter().enumerate() {
                    for (p, entry) in map {
                        if *rk == keep_key && p.as_ref() == keep_path {
                            continue;
                        }
                        if best.is_none_or(|(_, _, used)| entry.last_used < used) {
                            best = Some((r_idx, p.as_ref(), entry.last_used));
                        }
                    }
                }
                best.map(|(r_idx, p, _)| (r_idx, Box::<[u8]>::from(p)))
            };
            let Some((r_idx, path)) = victim else {
                break;
            };
            if let Some(removed) = self.routes[r_idx].1.remove(path.as_ref()) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
                self.total_entries = self.total_entries.saturating_sub(1);
            }
            if self.routes[r_idx].1.is_empty() {
                self.routes.swap_remove(r_idx);
            }
        }
        self.routes.retain(|(_, m)| !m.is_empty());
    }
}

thread_local! {
    static FILE_CACHE: RefCell<FileCache> = RefCell::new(FileCache::new(worker_cache_budget()));
}

/// What a fresh per-worker cache hit can answer directly without touching disk.
enum CacheHit {
    Full {
        payload: CachedPayload,
        coding: Option<Coding>,
        /// Announced body length (including for `HEAD` without cached bytes).
        known_len: u64,
    },
    /// Fresh cached uncompressed body that needs on-the-fly compression.
    DynamicFull {
        payload: CachedPayload,
        coding: Coding,
    },
    Partial {
        payload: CachedPayload,
        start: u64,
        end_exclusive: u64,
        total_len: u64,
    },
    NotModified {
        etag: Arc<str>,
        last_modified: Arc<str>,
    },
    PreconditionFailed,
    RangeNotSatisfiable {
        total_len: u64,
    },
}

enum CacheLookup {
    Hit(CacheHit),
    Miss {
        hint: Option<Box<ExistingHint>>,
        guard: Option<RevalidateGuard>,
    },
}

/// Owning snapshot passed into `spawn_blocking` so revalidation skips
/// re-reading bytes when `(dev, ino, len, mtime, ctime)` is unchanged AND
/// retains owned `Arc<[u8]>` bytes even if the cache evicts or replaces the
/// entry mid-flight.
#[derive(Clone)]
struct ExistingHint {
    base_id: FileIdentity,
    base_bytes: Option<Arc<[u8]>>,
    sidecars: [Option<(FileIdentity, Arc<[u8]>)>; 3],
}

fn lookup_cache(q: &CacheQuery<'_>) -> CacheLookup {
    let now = Instant::now();
    FILE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let revalidate = cache.revalidate;
        let max_stale_age = cache.max_stale_age;
        let tick = cache.next_tick();
        let Some(map) = cache.route_map(q.key) else {
            return CacheLookup::Miss {
                hint: None,
                guard: None,
            };
        };
        let Some(entry) = map.get_mut(q.path) else {
            return CacheLookup::Miss {
                hint: None,
                guard: None,
            };
        };

        let inflight_active = entry.inflight.is_some_and(|(_, until)| now < until);
        let base_age = now.saturating_duration_since(entry.base_checked_at);
        if base_age >= max_stale_age || (base_age >= revalidate && !inflight_active) {
            let hint = Some(entry.to_hint());
            let guard = cache.acquire_inflight(q.key, q.path, now);
            return CacheLookup::Miss { hint, guard };
        }

        entry.last_used = tick;
        let wants_range = caph_files::conditional::selects_range(
            q.conditions,
            &entry.validators,
            entry.base_id.len,
        );
        // Compressed representations do not serve byte ranges (RFC 9110 §14.2);
        // strip Range/If-Range before evaluating their validators so failed
        // base If-Range or ignored ranges cannot accidentally turn into 206.
        let no_range_conds = Conditions {
            range: None,
            if_range: None,
            ..*q.conditions
        };

        // 1. Precompressed sidecar selection (RFC 9110 §8.8.3.3, §13.2.2).
        if !entry.already_compressed && !wants_range {
            for &coding in q.sidecar_cands {
                let Some(slot) = sidecar_slot(coding) else {
                    continue;
                };
                match &entry.sidecars[slot] {
                    SidecarState::Present(sc) => {
                        let sc_age = now.saturating_duration_since(sc.checked_at);
                        if sc_age >= max_stale_age || (sc_age >= revalidate && !inflight_active) {
                            let hint = Some(entry.to_hint());
                            let guard = cache.acquire_inflight(q.key, q.path, now);
                            return CacheLookup::Miss { hint, guard };
                        }
                        let outcome = caph_files::conditional::evaluate_representation(
                            &no_range_conds,
                            &sc.validators,
                            sc.id.len,
                        );
                        return match outcome {
                            FileOutcome::PreconditionFailed => {
                                CacheLookup::Hit(CacheHit::PreconditionFailed)
                            }
                            FileOutcome::NotModified => CacheLookup::Hit(CacheHit::NotModified {
                                etag: Arc::clone(&sc.etag),
                                last_modified: Arc::clone(&sc.last_modified),
                            }),
                            FileOutcome::Full => {
                                if q.head_only {
                                    CacheLookup::Hit(CacheHit::Full {
                                        payload: CachedPayload {
                                            bytes: None,
                                            etag: Arc::clone(&sc.etag),
                                            last_modified: Arc::clone(&sc.last_modified),
                                            content_type: entry.content_type,
                                        },
                                        coding: Some(coding),
                                        known_len: sc.id.len,
                                    })
                                } else if sc.id.len == 0 {
                                    CacheLookup::Hit(CacheHit::Full {
                                        payload: CachedPayload {
                                            bytes: Some(Arc::from([])),
                                            etag: Arc::clone(&sc.etag),
                                            last_modified: Arc::clone(&sc.last_modified),
                                            content_type: entry.content_type,
                                        },
                                        coding: Some(coding),
                                        known_len: 0,
                                    })
                                } else if let Some(bytes) = &sc.bytes
                                    && bytes.len() as u64 == sc.id.len
                                {
                                    CacheLookup::Hit(CacheHit::Full {
                                        payload: CachedPayload {
                                            bytes: Some(Arc::clone(bytes)),
                                            etag: Arc::clone(&sc.etag),
                                            last_modified: Arc::clone(&sc.last_modified),
                                            content_type: entry.content_type,
                                        },
                                        coding: Some(coding),
                                        known_len: sc.id.len,
                                    })
                                } else {
                                    let hint = Some(entry.to_hint());
                                    CacheLookup::Miss { hint, guard: None }
                                }
                            }
                            FileOutcome::Partial { .. } | FileOutcome::RangeNotSatisfiable => {
                                let hint = Some(entry.to_hint());
                                CacheLookup::Miss { hint, guard: None }
                            }
                        };
                    }
                    SidecarState::Missing(checked_at) => {
                        let sc_age = now.saturating_duration_since(*checked_at);
                        if sc_age >= max_stale_age || (sc_age >= revalidate && !inflight_active) {
                            let hint = Some(entry.to_hint());
                            let guard = cache.acquire_inflight(q.key, q.path, now);
                            return CacheLookup::Miss { hint, guard };
                        }
                        continue;
                    }
                    SidecarState::Unknown => {
                        let hint = Some(entry.to_hint());
                        return CacheLookup::Miss { hint, guard: None };
                    }
                }
            }
        }

        // 2. Dynamic on-the-fly compression (`encode` directive) when no sidecar matched.
        if !wants_range {
            let dyn_coding = encode::decide(
                q.encode,
                encode::RequestInfo {
                    method: q.conditions.method,
                    streams: q.can_stream,
                    accept_encoding: q.accept_encoding,
                },
                encode::ResponseInfo {
                    status: 200,
                    content_type: Some(entry.content_type.as_bytes()),
                    content_encoding: None,
                    cache_control: None,
                    length: Some(entry.base_id.len),
                },
            )
            .coding();
            if let Some(coding) = dyn_coding {
                let enc_validators = Validators::for_encoded(
                    entry.base_id.len,
                    entry.base_id.modified,
                    coding.token(),
                );
                let outcome = caph_files::conditional::evaluate_representation(
                    &no_range_conds,
                    &enc_validators,
                    entry.base_id.len,
                );
                return match outcome {
                    FileOutcome::PreconditionFailed => {
                        CacheLookup::Hit(CacheHit::PreconditionFailed)
                    }
                    FileOutcome::NotModified => CacheLookup::Hit(CacheHit::NotModified {
                        etag: Arc::from(enc_validators.etag()),
                        last_modified: Arc::clone(&entry.last_modified),
                    }),
                    FileOutcome::Full => {
                        if entry.base_id.len <= BUFFER_COMPRESS_LIMIT
                            && let Some(bytes) = &entry.identity
                            && bytes.len() as u64 == entry.base_id.len
                        {
                            CacheLookup::Hit(CacheHit::DynamicFull {
                                payload: CachedPayload {
                                    bytes: Some(Arc::clone(bytes)),
                                    etag: Arc::from(enc_validators.etag()),
                                    last_modified: Arc::clone(&entry.last_modified),
                                    content_type: entry.content_type,
                                },
                                coding,
                            })
                        } else {
                            let hint = Some(entry.to_hint());
                            CacheLookup::Miss { hint, guard: None }
                        }
                    }
                    FileOutcome::Partial { .. } | FileOutcome::RangeNotSatisfiable => {
                        let hint = Some(entry.to_hint());
                        CacheLookup::Miss { hint, guard: None }
                    }
                };
            }
        }

        // 3. Identity representation (including byte ranges).
        let outcome = caph_files::conditional::evaluate_representation(
            q.conditions,
            &entry.validators,
            entry.base_id.len,
        );
        match outcome {
            FileOutcome::PreconditionFailed => CacheLookup::Hit(CacheHit::PreconditionFailed),
            FileOutcome::RangeNotSatisfiable => CacheLookup::Hit(CacheHit::RangeNotSatisfiable {
                total_len: entry.base_id.len,
            }),
            FileOutcome::NotModified => CacheLookup::Hit(CacheHit::NotModified {
                etag: Arc::clone(&entry.etag),
                last_modified: Arc::clone(&entry.last_modified),
            }),
            FileOutcome::Partial { start, end } => {
                if let Some(bytes) = &entry.identity
                    && bytes.len() as u64 == entry.base_id.len
                {
                    CacheLookup::Hit(CacheHit::Partial {
                        payload: CachedPayload {
                            bytes: Some(Arc::clone(bytes)),
                            etag: Arc::clone(&entry.etag),
                            last_modified: Arc::clone(&entry.last_modified),
                            content_type: entry.content_type,
                        },
                        start,
                        end_exclusive: end + 1,
                        total_len: entry.base_id.len,
                    })
                } else {
                    let hint = Some(entry.to_hint());
                    CacheLookup::Miss { hint, guard: None }
                }
            }
            FileOutcome::Full => {
                if q.head_only {
                    CacheLookup::Hit(CacheHit::Full {
                        payload: CachedPayload {
                            bytes: None,
                            etag: Arc::clone(&entry.etag),
                            last_modified: Arc::clone(&entry.last_modified),
                            content_type: entry.content_type,
                        },
                        coding: None,
                        known_len: entry.base_id.len,
                    })
                } else if entry.base_id.len == 0 {
                    CacheLookup::Hit(CacheHit::Full {
                        payload: CachedPayload {
                            bytes: Some(Arc::from([])),
                            etag: Arc::clone(&entry.etag),
                            last_modified: Arc::clone(&entry.last_modified),
                            content_type: entry.content_type,
                        },
                        coding: None,
                        known_len: 0,
                    })
                } else if let Some(bytes) = &entry.identity
                    && bytes.len() as u64 == entry.base_id.len
                {
                    CacheLookup::Hit(CacheHit::Full {
                        payload: CachedPayload {
                            bytes: Some(Arc::clone(bytes)),
                            etag: Arc::clone(&entry.etag),
                            last_modified: Arc::clone(&entry.last_modified),
                            content_type: entry.content_type,
                        },
                        coding: None,
                        known_len: entry.base_id.len,
                    })
                } else {
                    let hint = Some(entry.to_hint());
                    CacheLookup::Miss { hint, guard: None }
                }
            }
        }
    })
}

fn cache_remove(key: FileCacheKey, path: &[u8]) {
    FILE_CACHE.with(|cell| {
        cell.borrow_mut().remove(key, path);
    });
}

fn verify_body_source(body: &OwnedBody, total_len: u64, start: u64, end: u64) -> io::Result<()> {
    let expected = end.saturating_sub(start);
    if expected == 0 {
        return Ok(());
    }
    match body {
        OwnedBody::Memory(bytes)
            if bytes.len() as u64 == total_len && start <= end && end <= total_len =>
        {
            Ok(())
        }
        OwnedBody::File(_) if start <= end && end <= total_len => Ok(()),
        OwnedBody::Memory(_) | OwnedBody::File(_) | OwnedBody::Empty => Err(io::Error::other(
            "file body unavailable for announced length",
        )),
    }
}

pub async fn serve<D: Downstream>(d: &mut D, request: &FileRequest<'_>) -> io::Result<Outcome> {
    // Poll cancellation on the left so already-reset HTTP/2 or HTTP/3 streams
    // skip `spawn_blocking` file resolution and compression.
    let cancellation = d.cancellation();
    match race(cancellation.wait(), serve_inner(d, request)).await {
        Either::Left(()) => Ok(Outcome {
            status: 499,
            bytes_out: 0,
            keep_alive: false,
            upstream: None,
        }),
        Either::Right(outcome) => outcome,
    }
}

async fn serve_inner<D: Downstream>(d: &mut D, request: &FileRequest<'_>) -> io::Result<Outcome> {
    let head_only = d.head().method() == b"HEAD";
    if d.head().method() != b"GET" && !head_only {
        let local = Local {
            status: 405,
            headers: &[(b"Allow", b"GET, HEAD")],
            ..Local::default()
        };
        return send_local(d, &local, request).await;
    }

    let accept_encoding = d.head().header(b"accept-encoding");
    let (sidecar_buf, sidecar_n) = negotiate_sidecars(request.encode, accept_encoding);
    let sidecar_cands = &sidecar_buf[..sidecar_n];

    // Fast path: check per-worker disk-following file cache before touching
    // any blocking thread or filesystem syscall.
    let (hint, guard) = if let Some(cache_key) = request.cache_key {
        let head = d.head();
        let header = |name: &[u8]| head.header(name).and_then(|v| std::str::from_utf8(v).ok());
        let conditions = Conditions {
            method: head.method(),
            if_match: header(b"if-match"),
            if_none_match: header(b"if-none-match"),
            if_modified_since: header(b"if-modified-since"),
            if_unmodified_since: header(b"if-unmodified-since"),
            range: header(b"range"),
            if_range: header(b"if-range"),
        };
        match lookup_cache(&CacheQuery {
            key: cache_key,
            path: request.path,
            head_only,
            can_stream: d.can_stream(),
            conditions: &conditions,
            accept_encoding,
            encode: request.encode,
            sidecar_cands,
        }) {
            CacheLookup::Hit(hit) => return send_cache_hit(d, request, head_only, hit).await,
            CacheLookup::Miss { hint, guard } => (hint, guard),
        }
    } else {
        (None, None)
    };

    Box::pin(serve_miss(
        d,
        request,
        head_only,
        sidecar_buf,
        sidecar_n,
        hint,
        guard,
    ))
    .await
}

/// Cold cache-miss and revalidation path, boxed by [`serve_inner`] so its
/// future state does not inflate the cache-hit hot path or `serve_request`.
#[allow(clippy::too_many_arguments)]
async fn serve_miss<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    head_only: bool,
    sidecar_buf: [Coding; Coding::ALL.len()],
    sidecar_n: usize,
    hint: Option<Box<ExistingHint>>,
    mut guard: Option<RevalidateGuard>,
) -> io::Result<Outcome> {
    let owned_conditions = OwnedConditions::from_head(d.head());
    let accept_encoding = request
        .encode
        .and_then(|_| d.head().header(b"accept-encoding").map(Box::<[u8]>::from));
    let encode_cfg = request.encode.cloned();
    let can_stream = d.can_stream();
    let spec = request.spec.clone();
    let path = request.path.to_vec();

    let resolved = tokio::task::spawn_blocking(move || {
        resolve_and_maybe_read(&ResolveInput {
            spec: &spec,
            path: &path,
            sidecar_cands: &sidecar_buf[..sidecar_n],
            conditions: &owned_conditions,
            accept_encoding: accept_encoding.as_deref(),
            encode: encode_cfg.as_ref(),
            can_stream,
            hint,
        })
    })
    .await
    .map_err(io::Error::other)?;

    let loaded = match resolved {
        Ok(BlockingResult::File(loaded)) => *loaded,
        Ok(BlockingResult::NotFound) => {
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            return send_local(d, &Local::error(404, None), request).await;
        }
        Ok(BlockingResult::AddSlash) => {
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            return redirect(d, request, &format!("{}/", request.encoded)).await;
        }
        Ok(BlockingResult::RemoveSlash) => {
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            let trimmed = request.encoded.strip_suffix('/').unwrap_or(request.encoded);
            return redirect(d, request, trimmed).await;
        }
        Err(e) => {
            // Fail closed on filesystem/I/O errors: remove any cached entry so
            // subsequent requests never keep serving stale 200 responses.
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            caph_obs::error!("files {}: {e}", request.spec.root.display());
            return send_local(d, &Local::error(500, None), request).await;
        }
    };

    if let Some(cache_key) = request.cache_key {
        let guard_token = guard.as_ref().map(|g| g.token);
        update_cache(
            cache_key,
            request.path,
            &loaded,
            &sidecar_buf[..sidecar_n],
            guard_token,
        );
        if let Some(mut g) = guard.take() {
            g.disarm();
        }
    }

    send_loaded(d, request, head_only, loaded).await
}

async fn send_loaded<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    head_only: bool,
    loaded: LoadedFile,
) -> io::Result<Outcome> {
    match loaded.outcome {
        FileOutcome::PreconditionFailed => {
            let local = Local {
                status: 412,
                headers: &[(b"Vary", b"Accept-Encoding")],
                ..Local::default()
            };
            return send_local(d, &local, request).await;
        }
        FileOutcome::RangeNotSatisfiable => {
            let unsatisfied = format!("bytes */{}", loaded.base_id.len);
            let local = Local {
                status: 416,
                headers: &[
                    (b"Content-Range", unsatisfied.as_bytes()),
                    (b"Vary", b"Accept-Encoding"),
                ],
                ..Local::default()
            };
            return send_local(d, &local, request).await;
        }
        FileOutcome::Full | FileOutcome::Partial { .. } | FileOutcome::NotModified => {}
    }

    match loaded.rep {
        SelectedRep::Sidecar {
            coding,
            id,
            etag,
            last_modified,
            body,
            ..
        } => {
            let status = match loaded.outcome {
                FileOutcome::NotModified => 304,
                FileOutcome::Full => 200,
                _ => {
                    return Err(io::Error::other(
                        "unexpected range outcome for precompressed sidecar",
                    ));
                }
            };
            if !head_only && status == 200 {
                verify_body_source(&body, id.len, 0, id.len)?;
            }
            let length = if status == 304 {
                BodyLength::None
            } else {
                BodyLength::Known(id.len)
            };
            let content_coding = (status == 200).then_some(coding);
            send_file_head(
                d,
                request,
                status,
                length,
                etag.as_bytes(),
                last_modified.as_bytes(),
                loaded.content_type,
                content_coding,
                None,
            )
            .await?;
            let bytes_out = if head_only || status == 304 || id.len == 0 {
                0
            } else {
                match body {
                    OwnedBody::Memory(bytes) => {
                        let len = bytes.len() as u64;
                        timeout(request.idle, d.data_shared(bytes)).await??;
                        len
                    }
                    OwnedBody::File(file) => stream(d, file, 0, id.len, request.idle).await?,
                    OwnedBody::Empty => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                }
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        SelectedRep::Dynamic {
            coding,
            etag,
            last_modified,
            ..
        } => {
            let status = match loaded.outcome {
                FileOutcome::NotModified => 304,
                FileOutcome::Full => 200,
                _ => {
                    return Err(io::Error::other(
                        "unexpected range outcome for compressed response",
                    ));
                }
            };
            if status == 304 {
                send_file_head(
                    d,
                    request,
                    304,
                    BodyLength::None,
                    etag.as_bytes(),
                    last_modified.as_bytes(),
                    loaded.content_type,
                    None,
                    None,
                )
                .await?;
                timeout(request.idle, d.end(b"")).await??;
                return Ok(Outcome {
                    status: 304,
                    bytes_out: 0,
                    keep_alive: request.keep_alive,
                    upstream: None,
                });
            }
            if !head_only && loaded.base_id.len <= BUFFER_COMPRESS_LIMIT {
                verify_body_source(&loaded.base_body, loaded.base_id.len, 0, loaded.base_id.len)?;
                let compressed = match loaded.base_body {
                    OwnedBody::Memory(raw) => {
                        tokio::task::spawn_blocking(move || encode::compress(coding, &raw))
                            .await
                            .map_err(io::Error::other)?
                    }
                    OwnedBody::File(file) => {
                        let len = loaded.base_id.len as usize;
                        tokio::task::spawn_blocking(move || {
                            let mut data = Vec::new();
                            read_range_into(&file, 0, len, &mut data)?;
                            Ok::<_, io::Error>(encode::compress(coding, &data))
                        })
                        .await
                        .map_err(io::Error::other)??
                    }
                    OwnedBody::Empty if loaded.base_id.len == 0 => encode::compress(coding, &[]),
                    OwnedBody::Empty => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                };
                send_file_head(
                    d,
                    request,
                    200,
                    BodyLength::Known(compressed.len() as u64),
                    etag.as_bytes(),
                    last_modified.as_bytes(),
                    loaded.content_type,
                    Some(coding),
                    None,
                )
                .await?;
                timeout(request.idle, d.data(&compressed)).await??;
                timeout(request.idle, d.end(b"")).await??;
                return Ok(Outcome {
                    status: 200,
                    bytes_out: compressed.len() as u64,
                    keep_alive: request.keep_alive,
                    upstream: None,
                });
            }
            let stream_file = if head_only {
                None
            } else {
                match loaded.base_body {
                    OwnedBody::File(file) => Some(file),
                    _ => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                }
            };
            send_file_head(
                d,
                request,
                200,
                BodyLength::Unknown,
                etag.as_bytes(),
                last_modified.as_bytes(),
                loaded.content_type,
                Some(coding),
                None,
            )
            .await?;
            let bytes_out = match stream_file {
                Some(file) => {
                    stream_compressed(d, file, loaded.base_id.len, coding, request.idle).await?
                }
                None => 0,
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 200,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        SelectedRep::Identity {
            etag,
            last_modified,
            ..
        } => {
            let mut content_range = None;
            let (status, range) = match loaded.outcome {
                FileOutcome::Full => (200, Some((0, loaded.base_id.len))),
                FileOutcome::Partial { start, end } => {
                    content_range = Some(format!("bytes {start}-{end}/{}", loaded.base_id.len));
                    (206, Some((start, end + 1)))
                }
                FileOutcome::NotModified => (304, None),
                _ => {
                    return Err(io::Error::other("unexpected file outcome"));
                }
            };
            if !head_only && let Some((start, end)) = range {
                verify_body_source(&loaded.base_body, loaded.base_id.len, start, end)?;
            }
            let length = if status == 304 {
                BodyLength::None
            } else {
                BodyLength::Known(range.map_or(0, |(start, end)| end - start))
            };
            send_file_head(
                d,
                request,
                status,
                length,
                etag.as_bytes(),
                last_modified.as_bytes(),
                loaded.content_type,
                None,
                content_range.as_deref(),
            )
            .await?;
            let bytes_out = if head_only {
                0
            } else if let Some((start, end)) = range
                && end > start
            {
                match loaded.base_body {
                    OwnedBody::Memory(bytes) => {
                        if start == 0 && end == bytes.len() as u64 {
                            let len = bytes.len() as u64;
                            timeout(request.idle, d.data_shared(bytes)).await??;
                            len
                        } else {
                            let slice = &bytes[start as usize..end as usize];
                            timeout(request.idle, d.data(slice)).await??;
                            slice.len() as u64
                        }
                    }
                    OwnedBody::File(file) => stream(d, file, start, end, request.idle).await?,
                    OwnedBody::Empty => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                }
            } else {
                0
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
    }
}

async fn send_cache_hit<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    head_only: bool,
    hit: CacheHit,
) -> io::Result<Outcome> {
    match hit {
        CacheHit::PreconditionFailed => {
            let local = Local {
                status: 412,
                headers: &[(b"Vary", b"Accept-Encoding")],
                ..Local::default()
            };
            send_local(d, &local, request).await
        }
        CacheHit::RangeNotSatisfiable { total_len } => {
            let unsatisfied = format!("bytes */{total_len}");
            let local = Local {
                status: 416,
                headers: &[
                    (b"Content-Range", unsatisfied.as_bytes()),
                    (b"Vary", b"Accept-Encoding"),
                ],
                ..Local::default()
            };
            send_local(d, &local, request).await
        }
        CacheHit::NotModified {
            etag,
            last_modified,
        } => {
            send_file_head(
                d,
                request,
                304,
                BodyLength::None,
                etag.as_bytes(),
                last_modified.as_bytes(),
                "",
                None,
                None,
            )
            .await?;
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 304,
                bytes_out: 0,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        CacheHit::DynamicFull { payload, coding } => {
            let raw = payload
                .bytes
                .ok_or_else(|| io::Error::other("file body unavailable for announced length"))?;
            let compressed = tokio::task::spawn_blocking(move || encode::compress(coding, &raw))
                .await
                .map_err(io::Error::other)?;
            send_file_head(
                d,
                request,
                200,
                BodyLength::Known(compressed.len() as u64),
                payload.etag.as_bytes(),
                payload.last_modified.as_bytes(),
                payload.content_type,
                Some(coding),
                None,
            )
            .await?;
            let bytes_out = if head_only {
                0
            } else {
                timeout(request.idle, d.data(&compressed)).await??;
                compressed.len() as u64
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 200,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        CacheHit::Partial {
            payload,
            start,
            end_exclusive,
            total_len,
        } => {
            let bytes = payload
                .bytes
                .as_ref()
                .ok_or_else(|| io::Error::other("file body unavailable for announced length"))?;
            if bytes.len() as u64 != total_len
                || start >= end_exclusive
                || end_exclusive > total_len
            {
                return Err(io::Error::other(
                    "file body unavailable for announced length",
                ));
            }
            let content_range = format!("bytes {start}-{}/{total_len}", end_exclusive - 1);
            let slice = &bytes[start as usize..end_exclusive as usize];
            send_file_head(
                d,
                request,
                206,
                BodyLength::Known(slice.len() as u64),
                payload.etag.as_bytes(),
                payload.last_modified.as_bytes(),
                payload.content_type,
                None,
                Some(&content_range),
            )
            .await?;
            let bytes_out = if head_only {
                0
            } else {
                timeout(request.idle, d.data(slice)).await??;
                slice.len() as u64
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 206,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        CacheHit::Full {
            payload,
            coding,
            known_len,
        } => {
            if !head_only && known_len > 0 {
                let ok = payload
                    .bytes
                    .as_ref()
                    .is_some_and(|b| b.len() as u64 == known_len);
                if !ok {
                    return Err(io::Error::other(
                        "file body unavailable for announced length",
                    ));
                }
            }
            send_file_head(
                d,
                request,
                200,
                BodyLength::Known(known_len),
                payload.etag.as_bytes(),
                payload.last_modified.as_bytes(),
                payload.content_type,
                coding,
                None,
            )
            .await?;
            let bytes_out = if head_only || known_len == 0 {
                0
            } else {
                let bytes = payload.bytes.ok_or_else(|| {
                    io::Error::other("file body unavailable for announced length")
                })?;
                let len = bytes.len() as u64;
                timeout(request.idle, d.data_shared(bytes)).await??;
                len
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 200,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_file_head<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    status: u16,
    length: BodyLength,
    etag: &[u8],
    last_modified: &[u8],
    content_type: &str,
    coding: Option<Coding>,
    content_range: Option<&str>,
) -> io::Result<()> {
    let date = caph_codec::time::http_date_now();
    let mut fields: [(&[u8], &[u8]); 8] = [(&b""[..], &b""[..]); 8];
    let mut count = 0usize;
    fields[count] = (b"Date", &date[..]);
    count += 1;
    fields[count] = (b"ETag", etag);
    count += 1;
    fields[count] = (b"Last-Modified", last_modified);
    count += 1;
    if status != 304 {
        fields[count] = (b"Content-Type", content_type.as_bytes());
        count += 1;
    }
    if let Some(coding) = coding {
        fields[count] = (b"Content-Encoding", coding.token().as_bytes());
        count += 1;
    } else if status != 304 {
        fields[count] = (b"Accept-Ranges", b"bytes");
        count += 1;
    }
    // Caddy's file_server always varies files on Accept-Encoding.
    fields[count] = (b"Vary", b"Accept-Encoding");
    count += 1;
    if let Some(content_range) = content_range {
        fields[count] = (b"Content-Range", content_range.as_bytes());
        count += 1;
    }
    let rules = Rules::new(&[], request.rules);
    let write_fields = |sink: &mut dyn FieldSink| {
        response_fields(
            sink,
            false,
            fields[..count].iter().copied(),
            |_| false,
            &rules,
            request.vars,
        );
    };
    timeout(
        request.idle,
        d.start(
            &ResponseStart {
                status,
                reason: b"",
                length,
                bodiless_length: None,
                keep_alive: request.keep_alive,
                upgrade: None,
                flush: false,
            },
            &write_fields,
        ),
    )
    .await??;
    Ok(())
}

/// Owned conditional request headers passed to `spawn_blocking` only on cache
/// misses so representation selection and precondition evaluation happen BEFORE
/// any file body bytes are read from disk.
struct OwnedConditions {
    method: Box<[u8]>,
    if_match: Option<Box<str>>,
    if_none_match: Option<Box<str>>,
    if_modified_since: Option<Box<str>>,
    if_unmodified_since: Option<Box<str>>,
    range: Option<Box<str>>,
    if_range: Option<Box<str>>,
}

impl OwnedConditions {
    fn from_head(head: &caph_http::h1::RequestHead) -> OwnedConditions {
        let header = |name: &[u8]| {
            head.header(name)
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(Box::<str>::from)
        };
        OwnedConditions {
            method: Box::from(head.method()),
            if_match: header(b"if-match"),
            if_none_match: header(b"if-none-match"),
            if_modified_since: header(b"if-modified-since"),
            if_unmodified_since: header(b"if-unmodified-since"),
            range: header(b"range"),
            if_range: header(b"if-range"),
        }
    }

    fn as_conditions(&self) -> Conditions<'_> {
        Conditions {
            method: &self.method,
            if_match: self.if_match.as_deref(),
            if_none_match: self.if_none_match.as_deref(),
            if_modified_since: self.if_modified_since.as_deref(),
            if_unmodified_since: self.if_unmodified_since.as_deref(),
            range: self.range.as_deref(),
            if_range: self.if_range.as_deref(),
        }
    }
}

struct ResolveInput<'a> {
    spec: &'a FilesSpec,
    path: &'a [u8],
    sidecar_cands: &'a [Coding],
    conditions: &'a OwnedConditions,
    accept_encoding: Option<&'a [u8]>,
    encode: Option<&'a Encode>,
    can_stream: bool,
    hint: Option<Box<ExistingHint>>,
}

enum SelectedRep {
    Sidecar {
        coding: Coding,
        id: FileIdentity,
        validators: Validators,
        etag: String,
        last_modified: String,
        body: OwnedBody,
        cacheable: bool,
    },
    Dynamic {
        coding: Coding,
        etag: String,
        last_modified: String,
    },
    Identity {
        etag: String,
        last_modified: String,
    },
}

struct LoadedFile {
    checked_at: Instant,
    rewritten: bool,
    base_id: FileIdentity,
    base_path: PathBuf,
    content_type: &'static str,
    base_body: OwnedBody,
    base_cacheable: bool,
    rep: SelectedRep,
    outcome: FileOutcome,
    /// Number of leading entries in `sidecar_cands` confirmed absent or stale
    /// on disk (`0` when sidecars were not probed).
    missing_sidecars: usize,
}

enum BlockingResult {
    File(Box<LoadedFile>),
    AddSlash,
    RemoveSlash,
    NotFound,
}

/// Loads `file` into an [`OwnedBody`] on the blocking thread, reusing a
/// verified `hint_bytes` snapshot when unchanged, skipping disk reads when
/// `!need_body`, verifying post-read `fstat` identity before caching (so
/// concurrent in-place edits never cache torn snapshots), and converting fresh
/// buffers directly to `Arc<[u8]>` off the async worker thread.
fn load_body(
    file: std::fs::File,
    pre_id: FileIdentity,
    hint_bytes: Option<Arc<[u8]>>,
    need_body: bool,
) -> io::Result<(OwnedBody, bool)> {
    if let Some(bytes) = hint_bytes
        && bytes.len() as u64 == pre_id.len
    {
        return Ok((OwnedBody::Memory(bytes), true));
    }
    if !need_body {
        return Ok((OwnedBody::Empty, false));
    }
    if pre_id.len == 0 {
        return Ok((OwnedBody::Memory(Arc::from([])), true));
    }
    if pre_id.len <= MAX_CACHED_FILE {
        let mut buf = Vec::with_capacity(pre_id.len as usize);
        read_range_into(&file, 0, pre_id.len as usize, &mut buf)?;
        let post_id = FileIdentity::from_metadata(&file.metadata()?)?;
        if post_id != pre_id {
            if post_id.len < pre_id.len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while reading",
                ));
            }
            return Ok((OwnedBody::File(Arc::new(file)), false));
        }
        return Ok((OwnedBody::Memory(Arc::<[u8]>::from(buf)), true));
    }
    Ok((OwnedBody::File(Arc::new(file)), false))
}

fn resolve_and_maybe_read(input: &ResolveInput<'_>) -> io::Result<BlockingResult> {
    let checked_at = Instant::now();
    let conditions = input.conditions.as_conditions();
    let head_only = conditions.method == b"HEAD";
    let opts = caph_files::Options {
        root: &input.spec.root,
        try_files: &input.spec.try_files,
        index: &input.spec.index,
    };

    // When GET carries a Range header, resolve the base file first so
    // `selects_range` decides whether a valid single range actually suppresses
    // sidecars (RFC 9110 §13.1.5, §14.2). Invalid ranges, multi-range requests,
    // and failed If-Range still probe and serve precompressed sidecars.
    let (base, sidecar, rewritten, base_id, base_validators, wants_range) =
        if conditions.method == b"GET" && conditions.range.is_some() {
            let (base, rewritten) =
                match caph_files::resolve::resolve_with_sidecar(&opts, input.path, &[])? {
                    ResolvedWithSidecar::File {
                        base, rewritten, ..
                    } => (base, rewritten),
                    ResolvedWithSidecar::AddSlash => return Ok(BlockingResult::AddSlash),
                    ResolvedWithSidecar::RemoveSlash => return Ok(BlockingResult::RemoveSlash),
                    ResolvedWithSidecar::NotFound => return Ok(BlockingResult::NotFound),
                };
            let base_id = base.identity();
            let base_validators = Validators::new(base_id.len, base_id.modified);
            let wants_range =
                caph_files::conditional::selects_range(&conditions, &base_validators, base_id.len);
            let mut sidecar = None;
            if !wants_range
                && !input.sidecar_cands.is_empty()
                && !is_precompressed_extension(&base.path)
            {
                for (idx, &coding) in input.sidecar_cands.iter().enumerate() {
                    let Some(ext) = coding.sidecar_ext() else {
                        continue;
                    };
                    if let Some(open) =
                        caph_files::resolve::open_sidecar(&input.spec.root, &base.path, ext)?
                    {
                        if open.modified < base.modified {
                            continue;
                        }
                        sidecar = Some((idx, open));
                        break;
                    }
                }
            }
            (
                base,
                sidecar,
                rewritten,
                base_id,
                base_validators,
                wants_range,
            )
        } else {
            let mut exts = [""; Coding::ALL.len()];
            let mut ext_n = 0usize;
            for &c in input.sidecar_cands {
                if let Some(ext) = c.sidecar_ext() {
                    exts[ext_n] = ext;
                    ext_n += 1;
                }
            }
            let (base, sidecar, rewritten) =
                match caph_files::resolve::resolve_with_sidecar(&opts, input.path, &exts[..ext_n])?
                {
                    ResolvedWithSidecar::File {
                        base,
                        sidecar,
                        rewritten,
                    } => (base, sidecar, rewritten),
                    ResolvedWithSidecar::AddSlash => return Ok(BlockingResult::AddSlash),
                    ResolvedWithSidecar::RemoveSlash => return Ok(BlockingResult::RemoveSlash),
                    ResolvedWithSidecar::NotFound => return Ok(BlockingResult::NotFound),
                };
            let base_id = base.identity();
            let base_validators = Validators::new(base_id.len, base_id.modified);
            (base, sidecar, rewritten, base_id, base_validators, false)
        };

    let content_type = mime::content_type(&base.path);
    let no_range_conds = Conditions {
        range: None,
        if_range: None,
        ..conditions
    };
    let hint_base_bytes = input.hint.as_ref().and_then(|h| {
        (h.base_id == base_id)
            .then(|| h.base_bytes.as_ref().map(Arc::clone))
            .flatten()
    });

    // 1. Precompressed sidecar matched.
    if let Some((idx, sc_open)) = sidecar {
        let coding = input.sidecar_cands[idx];
        let sc_id = sc_open.identity();
        let slot = sidecar_slot(coding).expect("sidecar coding has slot");
        let sc_validators = Validators::for_sidecar(
            base_id.len,
            base_id.modified,
            sc_id.len,
            sc_id.modified,
            coding.token(),
        );
        let outcome = caph_files::conditional::evaluate_representation(
            &no_range_conds,
            &sc_validators,
            sc_id.len,
        );
        let need_body = !head_only && matches!(outcome, FileOutcome::Full);
        let hint_sc_bytes = input.hint.as_ref().and_then(|h| {
            if h.base_id != base_id {
                return None;
            }
            let (hint_sc_id, bytes) = h.sidecars[slot].as_ref()?;
            (*hint_sc_id == sc_id && bytes.len() as u64 == sc_id.len).then(|| Arc::clone(bytes))
        });
        let (sc_body, sc_cacheable) = load_body(sc_open.file, sc_id, hint_sc_bytes, need_body)?;
        let etag = sc_validators.etag();
        let last_modified = sc_validators.last_modified();
        return Ok(BlockingResult::File(Box::new(LoadedFile {
            checked_at,
            rewritten,
            base_id,
            base_path: base.path,
            content_type,
            base_body: OwnedBody::Empty,
            base_cacheable: false,
            rep: SelectedRep::Sidecar {
                coding,
                id: sc_id,
                validators: sc_validators,
                etag,
                last_modified,
                body: sc_body,
                cacheable: sc_cacheable,
            },
            outcome,
            missing_sidecars: idx,
        })));
    }

    let missing_sidecars = if wants_range || is_precompressed_extension(&base.path) {
        0
    } else {
        input.sidecar_cands.len()
    };

    // 2. Dynamic on-the-fly compression (`encode` directive) when no sidecar matched.
    if !wants_range {
        let dyn_coding = encode::decide(
            input.encode,
            encode::RequestInfo {
                method: conditions.method,
                streams: input.can_stream,
                accept_encoding: input.accept_encoding,
            },
            encode::ResponseInfo {
                status: 200,
                content_type: Some(content_type.as_bytes()),
                content_encoding: None,
                cache_control: None,
                length: Some(base_id.len),
            },
        )
        .coding();
        if let Some(coding) = dyn_coding {
            let enc_validators =
                Validators::for_encoded(base_id.len, base_id.modified, coding.token());
            let outcome = caph_files::conditional::evaluate_representation(
                &no_range_conds,
                &enc_validators,
                base_id.len,
            );
            let need_body = !head_only && matches!(outcome, FileOutcome::Full);
            let (base_body, base_cacheable) =
                load_body(base.file, base_id, hint_base_bytes, need_body)?;
            let etag = enc_validators.etag();
            let last_modified = enc_validators.last_modified();
            return Ok(BlockingResult::File(Box::new(LoadedFile {
                checked_at,
                rewritten,
                base_id,
                base_path: base.path,
                content_type,
                base_body,
                base_cacheable,
                rep: SelectedRep::Dynamic {
                    coding,
                    etag,
                    last_modified,
                },
                outcome,
                missing_sidecars,
            })));
        }
    }

    // 3. Identity representation (full or byte range).
    let outcome = caph_files::conditional::evaluate_representation(
        &conditions,
        &base_validators,
        base_id.len,
    );
    let (base_body, base_cacheable) = match outcome {
        FileOutcome::Partial { .. } if !head_only => {
            if let Some(bytes) = hint_base_bytes
                && bytes.len() as u64 == base_id.len
            {
                (OwnedBody::Memory(bytes), true)
            } else {
                // Keep the open file descriptor on cold 206 requests so only
                // the requested slice is read instead of up to MAX_CACHED_FILE.
                (OwnedBody::File(Arc::new(base.file)), false)
            }
        }
        FileOutcome::Full => load_body(base.file, base_id, hint_base_bytes, !head_only)?,
        FileOutcome::Partial { .. }
        | FileOutcome::NotModified
        | FileOutcome::PreconditionFailed
        | FileOutcome::RangeNotSatisfiable => {
            load_body(base.file, base_id, hint_base_bytes, false)?
        }
    };
    let etag = base_validators.etag();
    let last_modified = base_validators.last_modified();
    Ok(BlockingResult::File(Box::new(LoadedFile {
        checked_at,
        rewritten,
        base_id,
        base_path: base.path,
        content_type,
        base_body,
        base_cacheable,
        rep: SelectedRep::Identity {
            etag,
            last_modified,
        },
        outcome,
        missing_sidecars,
    })))
}

fn update_cache(
    key: FileCacheKey,
    path: &[u8],
    loaded: &LoadedFile,
    probe_sidecars: &[Coding],
    guard_token: Option<u64>,
) {
    FILE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        // Do not cache `try_files` rewritten fallbacks (for example SPA
        // catch-alls `/random -> /index.html`), preventing cache flooding, and
        // remove any previously cached direct entry for `path`.
        if loaded.rewritten {
            cache.remove(key, path);
            return;
        }
        let tick = cache.next_tick();
        let Some(map) = cache.route_map_or_insert(key) else {
            return;
        };
        let mut delta_bytes: isize = 0;
        let mut added_entry = false;

        let entry = match map.get_mut(path) {
            Some(existing) => {
                // Reject out-of-order slower completions so an older disk
                // snapshot can never overwrite a newer entry.
                if existing.base_checked_at > loaded.checked_at {
                    if guard_token
                        .is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t))
                    {
                        existing.inflight = None;
                    }
                    return;
                }
                if existing.base_id != loaded.base_id {
                    let old_bytes = existing.bytes_used;
                    let kept_inflight = existing.inflight.filter(|&(t, _)| guard_token != Some(t));
                    *existing = CachedEntry::new(
                        loaded.checked_at,
                        loaded.base_id,
                        &loaded.base_path,
                        path.len(),
                        tick,
                    );
                    existing.inflight = kept_inflight;
                    delta_bytes += existing.bytes_used as isize - old_bytes as isize;
                } else {
                    existing.base_checked_at = loaded.checked_at;
                    if guard_token
                        .is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t))
                    {
                        existing.inflight = None;
                    }
                    existing.last_used = tick;
                }
                existing
            }
            None => {
                added_entry = true;
                let fresh = CachedEntry::new(
                    loaded.checked_at,
                    loaded.base_id,
                    &loaded.base_path,
                    path.len(),
                    tick,
                );
                delta_bytes += fresh.bytes_used as isize;
                map.entry(Box::<[u8]>::from(path)).or_insert(fresh)
            }
        };

        if loaded.base_cacheable
            && let OwnedBody::Memory(ref bytes) = loaded.base_body
        {
            delta_bytes += entry.set_identity(Arc::clone(bytes));
        }

        for &missing_coding in &probe_sidecars[..loaded.missing_sidecars] {
            if let Some(slot) = sidecar_slot(missing_coding)
                && entry.sidecars[slot]
                    .checked_at()
                    .is_none_or(|t| t <= loaded.checked_at)
            {
                delta_bytes += entry.set_sidecar(slot, SidecarState::Missing(loaded.checked_at));
            }
        }

        if let SelectedRep::Sidecar {
            coding,
            id,
            validators,
            etag,
            last_modified,
            body,
            cacheable,
        } = &loaded.rep
        {
            let slot = sidecar_slot(*coding).expect("sidecar coding has slot");
            if entry.sidecars[slot]
                .checked_at()
                .is_none_or(|t| t <= loaded.checked_at)
            {
                let (bytes, reused_etag, reused_lm) = match &entry.sidecars[slot] {
                    SidecarState::Present(prev) if prev.id == *id => {
                        let b = if *cacheable && let OwnedBody::Memory(ref mem) = *body {
                            Some(Arc::clone(mem))
                        } else {
                            prev.bytes.as_ref().map(Arc::clone)
                        };
                        (
                            b,
                            Some(Arc::clone(&prev.etag)),
                            Some(Arc::clone(&prev.last_modified)),
                        )
                    }
                    _ => {
                        let b = if *cacheable && let OwnedBody::Memory(ref mem) = *body {
                            Some(Arc::clone(mem))
                        } else {
                            None
                        };
                        (b, None, None)
                    }
                };
                let cached = CachedSidecar {
                    id: *id,
                    checked_at: loaded.checked_at,
                    bytes,
                    validators: validators.clone(),
                    etag: reused_etag.unwrap_or_else(|| Arc::from(etag.as_str())),
                    last_modified: reused_lm.unwrap_or_else(|| Arc::from(last_modified.as_str())),
                };
                delta_bytes += entry.set_sidecar(slot, SidecarState::Present(cached));
            }
        }

        let entry_bytes = entry.bytes_used;
        if added_entry {
            cache.total_entries += 1;
        }
        cache.total_bytes = cache.total_bytes.saturating_add_signed(delta_bytes);
        if entry_bytes > cache.budget {
            cache.remove(key, path);
        } else {
            cache.evict_if_needed(key, path);
        }
    });
}

/// Reads exactly `len` bytes at `offset` into `buf`, reusing its capacity
/// across chunks, or fails if the file shrank.
fn read_range_into(
    file: &std::fs::File,
    offset: u64,
    len: usize,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    buf.resize(len, 0);
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buf[filled..len], offset + filled as u64) {
            Ok(0) => {
                buf.truncate(filled);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while serving",
                ));
            }
            Ok(n) => filled += n,
            Err(e) => {
                buf.truncate(filled);
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Compresses and sends a large file in pieces; reading and compressing both
/// happen on a blocking thread, reusing one read buffer and the encoder's own
/// output buffer across chunks.
async fn stream_compressed<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    len: u64,
    coding: Coding,
    idle: Duration,
) -> io::Result<u64> {
    let mut compressor = encode::Stream::new(coding, Some(len));
    let mut read_buf = vec![0u8; len.min(CHUNK as u64) as usize];
    let mut offset = 0u64;
    let mut total = 0u64;
    loop {
        let reader = Arc::clone(&file);
        let want = (len - offset).min(CHUNK as u64) as usize;
        let done = offset + want as u64 == len;
        let (back, buf) = tokio::task::spawn_blocking(move || {
            read_range_into(&reader, offset, want, &mut read_buf)?;
            compressor.write_chunk(&read_buf, done);
            Ok::<_, io::Error>((compressor, read_buf))
        })
        .await
        .map_err(io::Error::other)??;
        compressor = back;
        read_buf = buf;
        offset += want as u64;
        let out = compressor.output();
        if !out.is_empty() {
            total += out.len() as u64;
            tokio::time::timeout(idle, d.data(out))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
        }
        if done {
            return Ok(total);
        }
    }
}

/// Sends `file[start..end]`, reusing a single buffer capped to
/// `(end - start).min(CHUNK)` across chunks.
async fn stream<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    start: u64,
    end: u64,
    idle: Duration,
) -> io::Result<u64> {
    let mut offset = start;
    let mut buf = vec![0u8; (end - start).min(CHUNK as u64) as usize];
    while offset < end {
        let want = (end - offset).min(CHUNK as u64) as usize;
        let reader = Arc::clone(&file);
        // A file truncated underneath us cannot meet the promised length, so
        // the error ends the connection rather than desynchronizing it.
        buf = tokio::task::spawn_blocking(move || {
            read_range_into(&reader, offset, want, &mut buf)?;
            Ok::<_, io::Error>(buf)
        })
        .await
        .map_err(io::Error::other)??;
        offset += buf.len() as u64;
        tokio::time::timeout(idle, d.data(&buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
    }
    Ok(end - start)
}

async fn redirect<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    path: &str,
) -> io::Result<Outcome> {
    let location = match request.query {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    let local = Local {
        status: 308,
        location: Some(&location),
        ..Local::default()
    };
    send_local(d, &local, request).await
}

async fn send_local<D: Downstream>(
    d: &mut D,
    local: &Local<'_>,
    request: &FileRequest<'_>,
) -> io::Result<Outcome> {
    let bytes_out = local::send(d, local, request.rules, request.vars, request.keep_alive).await?;
    Ok(Outcome {
        status: local.status,
        bytes_out,
        keep_alive: request.keep_alive,
        upstream: None,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        net::SocketAddr,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use caph_http::h1::{Limits, RequestHead};

    use super::*;
    use crate::{
        downstream::{
            BodyFailure, BodySink, BodySource, Cancellation, ConnInfo, Fields, Next, NoBody,
            Protocol,
        },
        mux::Shared as MuxShared,
    };

    static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            loop {
                let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("caph-files-unit-{tag}-{}-{id}", std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return TempDir { path },
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create temp dir {}: {e}", path.display()),
                }
            }
        }

        fn write(&self, name: &str, data: &[u8]) -> PathBuf {
            let file_path = self.path.join(name);
            std::fs::write(&file_path, data).unwrap();
            file_path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct MockDownstream {
        head: RequestHead,
        info: ConnInfo,
        cancel: Option<Arc<MuxShared>>,
        starts: Vec<(u16, BodyLength)>,
        body: Vec<u8>,
        chunk_ptrs: Vec<usize>,
        chunk_lens: Vec<usize>,
        stall_after: Option<usize>,
        hook: Option<(usize, Box<dyn FnOnce() + Send>)>,
        ended: bool,
    }

    impl MockDownstream {
        fn new(raw_head: &[u8]) -> Self {
            let mut head = RequestHead::new();
            head.parse(raw_head, &Limits::default()).unwrap();
            let info = ConnInfo::new(
                "127.0.0.1:50100".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            MockDownstream {
                head,
                info,
                cancel: None,
                starts: Vec::new(),
                body: Vec::new(),
                chunk_ptrs: Vec::new(),
                chunk_lens: Vec::new(),
                stall_after: None,
                hook: None,
                ended: false,
            }
        }
    }

    impl BodySource for MockDownstream {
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

    impl BodySink for MockDownstream {
        async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
            let chunk_index = self.chunk_lens.len();
            if self.stall_after.is_some_and(|n| chunk_index >= n) {
                return std::future::pending().await;
            }
            self.chunk_ptrs.push(bytes.as_ptr() as usize);
            self.chunk_lens.push(bytes.len());
            self.body.extend_from_slice(bytes);
            if self.hook.as_ref().is_some_and(|(at, _)| *at == chunk_index) {
                let (_, action) = self.hook.take().unwrap();
                action();
            }
            Ok(())
        }

        async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
            self.ended = true;
            Ok(())
        }
    }

    impl Downstream for MockDownstream {
        type Body = NoBody;

        fn detach_body(&mut self) -> Option<Self::Body> {
            None
        }

        fn head(&self) -> &RequestHead {
            &self.head
        }

        fn info(&self) -> &ConnInfo {
            &self.info
        }

        fn protocol(&self) -> Protocol {
            Protocol::Http11
        }

        fn cancellation(&self) -> Cancellation {
            match &self.cancel {
                Some(shared) => Cancellation::of(Arc::clone(shared)),
                None => Cancellation::never(),
            }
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
            response: &ResponseStart<'_>,
            _fields: Fields<'_>,
        ) -> io::Result<()> {
            self.starts.push((response.status, response.length));
            Ok(())
        }
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(31).wrapping_add(i >> 8) & 0xff) as u8)
            .collect()
    }

    fn compressible_bytes(len: usize) -> Vec<u8> {
        let line = b"<section>caph static file compression streaming check 0123456789</section>\n";
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let take = (len - out.len()).min(line.len());
            out.extend_from_slice(&line[..take]);
        }
        out
    }

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state >> 24) as u8);
        }
        out
    }

    #[test]
    fn identity_stream_reuses_single_buffer_across_large_file_exact_eof_and_ranges() {
        block_on(async {
            let dir = TempDir::new("identity");
            let full_len = 3 * CHUNK + 137;
            let data = pattern_bytes(full_len);
            let path = dir.write("large.bin", &data);
            let file = Arc::new(std::fs::File::open(&path).unwrap());

            // 1. Multi-chunk full file (> 256 KiB) with non-multiple tail.
            let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(
                &mut d,
                Arc::clone(&file),
                0,
                full_len as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, full_len as u64);
            assert_eq!(d.body, data);
            assert_eq!(d.chunk_lens, vec![CHUNK, CHUNK, CHUNK, 137]);
            assert!(
                d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]),
                "identity stream must reuse one buffer across chunks: {:?}",
                d.chunk_ptrs
            );

            // 2. Exact multiple of CHUNK (exact EOF with no extra read).
            let exact_len = 2 * CHUNK;
            let exact_path = dir.write("exact.bin", &data[..exact_len]);
            let exact_file = Arc::new(std::fs::File::open(&exact_path).unwrap());
            let mut d = MockDownstream::new(b"GET /exact.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(
                &mut d,
                Arc::clone(&exact_file),
                0,
                exact_len as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, exact_len as u64);
            assert_eq!(d.body, &data[..exact_len]);
            assert_eq!(d.chunk_lens, vec![CHUNK, CHUNK]);
            assert_eq!(d.chunk_ptrs[0], d.chunk_ptrs[1]);

            // 3. Multi-chunk unaligned byte range.
            let range_start = 12_345usize;
            let range_end = range_start + 2 * CHUNK + 77;
            let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(
                &mut d,
                Arc::clone(&file),
                range_start as u64,
                range_end as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, (range_end - range_start) as u64);
            assert_eq!(d.body, &data[range_start..range_end]);
            assert_eq!(d.chunk_lens, vec![CHUNK, CHUNK, 77]);
            assert!(d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]));

            // 4. Small range (< CHUNK) caps initial buffer capacity to remaining.
            let mut small_buf = Vec::new();
            read_range_into(&file, 100, 150, &mut small_buf).unwrap();
            assert_eq!(small_buf, &data[100..250]);
            assert!(small_buf.capacity() < CHUNK);
            let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(&mut d, Arc::clone(&file), 100, 250, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(sent, 150);
            assert_eq!(d.body, &data[100..250]);
            assert_eq!(d.chunk_lens, vec![150]);
        });
    }

    #[test]
    fn compressed_stream_reuses_output_buffer_and_matches_reference_for_all_codings() {
        block_on(async {
            let dir = TempDir::new("compressed");
            let len = 3 * CHUNK + 4096;
            let data = compressible_bytes(len);
            let path = dir.write("big.html", &data);
            let file = Arc::new(std::fs::File::open(&path).unwrap());

            for coding in Coding::ALL {
                let mut reference = encode::Stream::new(coding, Some(len as u64));
                let mut expected = Vec::new();
                for part in data.chunks(CHUNK) {
                    expected.extend_from_slice(reference.write(part));
                }
                expected.extend_from_slice(reference.finish());

                let mut d =
                    MockDownstream::new(b"GET /big.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
                let total = stream_compressed(
                    &mut d,
                    Arc::clone(&file),
                    len as u64,
                    coding,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(total, d.body.len() as u64, "{coding:?}");
                assert_eq!(d.body, expected, "{coding:?} exact wire output");
                assert!(d.body.len() < len / 10, "{coding:?} compression ratio");
                assert!(
                    d.chunk_ptrs.len() >= 2,
                    "{coding:?} expected multiple emitted chunks"
                );
                assert!(
                    d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]),
                    "{coding:?} compressed output buffer pointer changed across chunks: {:?}",
                    d.chunk_ptrs
                );
            }

            // Incompressible data forces the encoder output buffer past its
            // initial 16 KiB capacity and must still stream identically.
            let random = pseudo_random_bytes(3 * CHUNK + 512);
            let random_path = dir.write("random.txt", &random);
            let random_file = Arc::new(std::fs::File::open(&random_path).unwrap());
            for coding in [Coding::Gzip, Coding::Zstd] {
                let mut reference = encode::Stream::new(coding, Some(random.len() as u64));
                let mut expected = Vec::new();
                for part in random.chunks(CHUNK) {
                    expected.extend_from_slice(reference.write(part));
                }
                expected.extend_from_slice(reference.finish());

                let mut d =
                    MockDownstream::new(b"GET /random.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
                let total = stream_compressed(
                    &mut d,
                    Arc::clone(&random_file),
                    random.len() as u64,
                    coding,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(total, expected.len() as u64, "{coding:?}");
                assert_eq!(d.body, expected, "{coding:?} random parity");
            }
        });
    }

    #[test]
    fn mid_read_truncation_returns_unexpected_eof_for_identity_and_compressed() {
        block_on(async {
            let dir = TempDir::new("truncate");
            let full_len = 3 * CHUNK;
            let data = compressible_bytes(full_len);

            // Identity stream truncated after chunk 0.
            let id_path = dir.write("id.bin", &data);
            let id_file = Arc::new(std::fs::File::open(&id_path).unwrap());
            let trunc_path = id_path.clone();
            let mut d = MockDownstream::new(b"GET /id.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.hook = Some((
                0,
                Box::new(move || {
                    let f = OpenOptions::new().write(true).open(&trunc_path).unwrap();
                    f.set_len(CHUNK as u64 + 100).unwrap();
                }),
            ));
            let err = stream(
                &mut d,
                Arc::clone(&id_file),
                0,
                full_len as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

            // Compressed stream truncated after chunk 0.
            let gz_path = dir.write("gz.html", &data);
            let gz_file = Arc::new(std::fs::File::open(&gz_path).unwrap());
            let trunc_path = gz_path.clone();
            let mut d = MockDownstream::new(b"GET /gz.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.hook = Some((
                0,
                Box::new(move || {
                    let f = OpenOptions::new().write(true).open(&trunc_path).unwrap();
                    f.set_len(CHUNK as u64 + 100).unwrap();
                }),
            ));
            let err = stream_compressed(
                &mut d,
                Arc::clone(&gz_file),
                full_len as u64,
                Coding::Gzip,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

            // Direct `read_range_into` truncates `buf` to bytes actually read on EOF.
            let mut buf = vec![0xaa; 64];
            let err = read_range_into(&id_file, CHUNK as u64, 256, &mut buf).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(buf.len(), 100);
        });
    }

    #[test]
    fn slow_reader_times_out_for_identity_and_compressed_streams() {
        block_on(async {
            let dir = TempDir::new("slow");
            let full_len = 3 * CHUNK;
            let data = compressible_bytes(full_len);
            let path = dir.write("slow.html", &data);
            let file = Arc::new(std::fs::File::open(&path).unwrap());

            let mut d = MockDownstream::new(b"GET /slow.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.stall_after = Some(1);
            let started = std::time::Instant::now();
            let err = stream(
                &mut d,
                Arc::clone(&file),
                0,
                full_len as u64,
                Duration::from_millis(60),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));

            let mut d = MockDownstream::new(b"GET /slow.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.stall_after = Some(1);
            let started = std::time::Instant::now();
            let err = stream_compressed(
                &mut d,
                Arc::clone(&file),
                full_len as u64,
                Coding::Gzip,
                Duration::from_millis(60),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn serve_cancels_pre_reset_and_mid_transfer_compressed_streams_cleanly() {
        block_on(async {
            let dir = TempDir::new("cancel");
            // Exceeds BUFFER_COMPRESS_LIMIT (1 MiB) so gzip takes `stream_compressed`.
            let big_len = 5 * CHUNK;
            let data = compressible_bytes(big_len);
            dir.write("huge.html", &data);

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let encode = Encode {
                codings: vec![Coding::Gzip],
                minimum_length: 512,
            };
            let vars = RequestVars {
                path: "/huge.html",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let req = FileRequest {
                spec: &spec,
                path: b"/huge.html",
                encoded: "/huge.html",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: Some(&encode),
                cache_key: None,
            };

            // 1. Pre-cancelled stream stops before starting response or touching disk.
            let pre_shared = Arc::new(MuxShared::default());
            pre_shared.reset(0x8);
            let mut d = MockDownstream::new(
                b"GET /huge.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            d.cancel = Some(pre_shared);
            let outcome = serve(&mut d, &req).await.unwrap();
            assert_eq!(outcome.status, 499);
            assert!(!outcome.keep_alive);
            assert!(d.starts.is_empty());

            // 2. Mid-transfer cancellation aborts streaming compressed body cleanly.
            let mid_shared = Arc::new(MuxShared::default());
            let trigger = Arc::clone(&mid_shared);
            let mut d = MockDownstream::new(
                b"GET /huge.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            d.cancel = Some(mid_shared);
            d.stall_after = Some(1);
            d.hook = Some((0, Box::new(move || trigger.reset(0x8))));
            let outcome = serve(&mut d, &req).await.unwrap();
            assert_eq!(outcome.status, 499);
            assert!(!outcome.keep_alive);
            assert_eq!(d.starts, vec![(200, BodyLength::Unknown)]);
            assert_eq!(d.chunk_lens.len(), 1);
        });
    }

    struct CaptureDownstream {
        inner: MockDownstream,
        headers: Vec<(String, String)>,
    }

    impl CaptureDownstream {
        fn new(raw_head: &[u8]) -> Self {
            CaptureDownstream {
                inner: MockDownstream::new(raw_head),
                headers: Vec::new(),
            }
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    impl BodySource for CaptureDownstream {
        fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
            self.inner.try_next()
        }
        async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
            self.inner.fill(idle).await
        }
        fn trailers(&self) -> &[u8] {
            self.inner.trailers()
        }
    }

    impl BodySink for CaptureDownstream {
        async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.inner.data(bytes).await
        }
        async fn end(&mut self, trailers: &[u8]) -> io::Result<()> {
            self.inner.end(trailers).await
        }
    }

    impl Downstream for CaptureDownstream {
        type Body = NoBody;
        fn detach_body(&mut self) -> Option<Self::Body> {
            self.inner.detach_body()
        }
        fn head(&self) -> &RequestHead {
            self.inner.head()
        }
        fn info(&self) -> &ConnInfo {
            self.inner.info()
        }
        fn protocol(&self) -> Protocol {
            self.inner.protocol()
        }
        fn cancellation(&self) -> Cancellation {
            self.inner.cancellation()
        }
        async fn continue_100(&mut self) -> io::Result<()> {
            self.inner.continue_100().await
        }
        async fn discard_body(&mut self) -> bool {
            self.inner.discard_body().await
        }
        async fn interim(&mut self, status: u16, fields: Fields<'_>) -> io::Result<()> {
            self.inner.interim(status, fields).await
        }
        async fn start(
            &mut self,
            response: &ResponseStart<'_>,
            fields: Fields<'_>,
        ) -> io::Result<()> {
            struct VecSink<'a>(&'a mut Vec<(String, String)>);
            impl FieldSink for VecSink<'_> {
                fn field(&mut self, name: &[u8], value: &[u8]) {
                    self.0.push((
                        String::from_utf8_lossy(name).into_owned(),
                        String::from_utf8_lossy(value).into_owned(),
                    ));
                }
            }
            self.headers.clear();
            fields(&mut VecSink(&mut self.headers));
            self.inner.start(response, fields).await
        }
    }

    struct CacheResetGuard;

    impl CacheResetGuard {
        fn new() -> CacheResetGuard {
            reset_thread_cache();
            CacheResetGuard
        }
    }

    impl Drop for CacheResetGuard {
        fn drop(&mut self) {
            reset_thread_cache();
        }
    }

    fn reset_thread_cache() {
        FILE_CACHE.with(|cell| {
            let mut c = cell.borrow_mut();
            c.routes.clear();
            c.total_bytes = 0;
            c.total_entries = 0;
            c.instance = 0;
            c.generation = 0;
            c.budget = worker_cache_budget();
            c.revalidate = REVALIDATE_INTERVAL;
            c.max_stale_age = MAX_STALE_AGE;
        });
    }

    #[test]
    fn serves_precompressed_sidecars_head_304_range_and_large_streaming() {
        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("sidecars-e2e");
            let orig = b"console.log('original javascript payload');";
            let br = b"PRECOMPRESSED_BROTLI_DATA";
            let gz = b"PRECOMPRESSED_GZIP_DATA_LONGER";
            dir.write("app.js", orig);
            dir.write("app.js.br", br);
            dir.write("app.js.gz", gz);

            // Large sidecar (> MAX_CACHED_FILE) verifies streaming on repeated requests.
            let large_orig = pattern_bytes(600 * 1024);
            let large_br = pattern_bytes(540 * 1024);
            dir.write("bundle.js", &large_orig);
            dir.write("bundle.js.br", &large_br);

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let vars = RequestVars {
                path: "/app.js",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key = FileCacheKey {
                instance: 1,
                generation: 99,
                site: 0,
                route: 0,
            };
            let req_for = |path: &'static [u8], encoded: &'static str| FileRequest {
                spec: &spec,
                path,
                encoded,
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };

            // 1. Accept-Encoding: br;q=1, gzip;q=0.8 picks .br with original Content-Type.
            let mut d = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br;q=1, gzip;q=0.8\r\n\r\n",
            );
            let out = serve(&mut d, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(out.bytes_out, br.len() as u64);
            assert_eq!(d.inner.body, br);
            assert_eq!(d.header("content-encoding"), Some("br"));
            assert_eq!(
                d.header("content-type"),
                Some("text/javascript; charset=utf-8")
            );
            assert_eq!(d.header("vary"), Some("Accept-Encoding"));
            assert!(d.header("accept-ranges").is_none());
            let br_etag = d.header("etag").unwrap().to_owned();
            assert!(br_etag.ends_with("-p-br\""), "{br_etag}");

            // 2. Second identical request hits per-worker cache cleanly.
            let mut d2 = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br;q=1, gzip;q=0.8\r\n\r\n",
            );
            let out2 = serve(&mut d2, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(out2.status, 200);
            assert_eq!(d2.inner.body, br);
            assert_eq!(d2.header("content-encoding"), Some("br"));

            // 3. Accept-Encoding: br;q=0, gzip selects .gz.
            let mut d_gz = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br;q=0, gzip\r\n\r\n",
            );
            serve(&mut d_gz, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(d_gz.inner.body, gz);
            assert_eq!(d_gz.header("content-encoding"), Some("gzip"));

            // 4. Without Accept-Encoding, returns uncompressed original bytes.
            let mut d_id =
                CaptureDownstream::new(b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d_id, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(d_id.inner.body, orig);
            assert!(d_id.header("content-encoding").is_none());
            assert_eq!(d_id.header("accept-ranges"), Some("bytes"));

            // 5. HEAD with Accept-Encoding: br returns sidecar length and empty body.
            let mut d_head = CaptureDownstream::new(
                b"HEAD /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out_head = serve(&mut d_head, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(out_head.status, 200);
            assert_eq!(out_head.bytes_out, 0);
            assert!(d_head.inner.body.is_empty());
            assert_eq!(d_head.header("content-encoding"), Some("br"));
            assert_eq!(
                d_head.inner.starts,
                vec![(200, BodyLength::Known(br.len() as u64))]
            );

            // 6. If-None-Match with sidecar ETag returns 304 Not Modified.
            let inm = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {br_etag}\r\n\r\n"
            );
            let mut d_304 = CaptureDownstream::new(inm.as_bytes());
            let out_304 = serve(&mut d_304, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(out_304.status, 304);
            assert_eq!(d_304.header("etag"), Some(br_etag.as_str()));
            assert!(d_304.inner.body.is_empty());

            // 7. Range request returns 206 of uncompressed bytes even with Accept-Encoding: br.
            let mut d_range = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-6\r\n\r\n",
            );
            let out_range = serve(&mut d_range, &req_for(b"/app.js", "/app.js"))
                .await
                .unwrap();
            assert_eq!(out_range.status, 206);
            assert_eq!(d_range.inner.body, b"console");
            assert!(d_range.header("content-encoding").is_none());

            // 8. Large (> MAX_CACHED_FILE) sidecar streams cleanly across repeated calls.
            for _ in 0..2 {
                let mut d_big = CaptureDownstream::new(
                    b"GET /bundle.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
                );
                let out_big = serve(&mut d_big, &req_for(b"/bundle.js", "/bundle.js"))
                    .await
                    .unwrap();
                assert_eq!(out_big.status, 200);
                assert_eq!(out_big.bytes_out, large_br.len() as u64);
                assert_eq!(d_big.inner.body, large_br);
                assert_eq!(d_big.header("content-encoding"), Some("br"));
            }
        });
    }

    #[test]
    fn cache_follows_same_length_disk_replacements_deletions_and_budget() {
        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("cache-reval");
            dir.write("a.js", b"ORIG_JS_1234");
            dir.write("a.js.br", b"BR_V1_1234");

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let vars = RequestVars {
                path: "/a.js",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key = FileCacheKey {
                instance: 2,
                generation: 777,
                site: 0,
                route: 0,
            };
            let req = FileRequest {
                spec: &spec,
                path: b"/a.js",
                encoded: "/a.js",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };

            // Shorten revalidate window on this test thread to verify revalidation fast.
            FILE_CACHE.with(|cell| {
                cell.borrow_mut().revalidate = Duration::from_millis(30);
            });

            let mut d1 = CaptureDownstream::new(
                b"GET /a.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d1, &req).await.unwrap();
            assert_eq!(d1.inner.body, b"BR_V1_1234");

            // Same-length atomic replacement of both base and .br sidecar.
            let tmp_js = dir.path.join("a.js.new");
            let tmp_br = dir.path.join("a.js.br.new");
            std::fs::write(&tmp_js, b"NEW__JS_1234").unwrap();
            std::fs::write(&tmp_br, b"BR_V2_1234").unwrap();
            std::fs::rename(&tmp_js, dir.path.join("a.js")).unwrap();
            std::fs::rename(&tmp_br, dir.path.join("a.js.br")).unwrap();

            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut d2 = CaptureDownstream::new(
                b"GET /a.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d2, &req).await.unwrap();
            assert_eq!(d2.inner.body, b"BR_V2_1234");

            // Independent sidecar replacement (base file untouched).
            let tmp_br2 = dir.path.join("a.js.br.new2");
            std::fs::write(&tmp_br2, b"BR_V3_1234").unwrap();
            std::fs::rename(&tmp_br2, dir.path.join("a.js.br")).unwrap();

            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut d3 = CaptureDownstream::new(
                b"GET /a.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d3, &req).await.unwrap();
            assert_eq!(d3.inner.body, b"BR_V3_1234");

            // File deletion evicts entry and returns 404 after revalidation.
            std::fs::remove_file(dir.path.join("a.js")).unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut d4 = CaptureDownstream::new(
                b"GET /a.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out4 = serve(&mut d4, &req).await.unwrap();
            assert_eq!(out4.status, 404);
        });
    }

    #[test]
    fn single_flight_revalidation_cancellation_max_stale_and_fail_closed_disk_error() {
        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("single-flight");
            dir.write("app.js", b"ORIG_JS");
            dir.write("app.js.br", b"BR_PAYLOAD");

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let vars = RequestVars {
                path: "/app.js",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key = FileCacheKey {
                instance: 3,
                generation: 888,
                site: 0,
                route: 0,
            };
            let req = FileRequest {
                spec: &spec,
                path: b"/app.js",
                encoded: "/app.js",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };

            FILE_CACHE.with(|cell| {
                let mut c = cell.borrow_mut();
                c.revalidate = Duration::from_millis(20);
                c.max_stale_age = Duration::from_millis(90);
            });

            // Warm the entry on this worker thread.
            let mut d1 = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d1, &req).await.unwrap();
            assert_eq!(d1.inner.body, b"BR_PAYLOAD");

            // Let `revalidate` expire while staying below `max_stale_age`.
            tokio::time::sleep(Duration::from_millis(30)).await;

            let cond = Conditions {
                method: b"GET",
                ..Conditions::default()
            };
            let query = CacheQuery {
                key,
                path: b"/app.js",
                head_only: false,
                can_stream: true,
                conditions: &cond,
                accept_encoding: Some(b"br"),
                encode: None,
                sidecar_cands: &[Coding::Br],
            };

            // First caller after TTL expiry returns Miss with an owning RevalidateGuard.
            let guard1 = match lookup_cache(&query) {
                CacheLookup::Miss {
                    hint: Some(_),
                    guard: Some(g),
                } => g,
                _ => panic!("expected Miss with hint and RevalidateGuard"),
            };
            let token1 = guard1.token;

            // Second concurrent caller while guard1 holds lease gets an instant stale hit.
            assert!(matches!(
                lookup_cache(&query),
                CacheLookup::Hit(CacheHit::Full {
                    coding: Some(Coding::Br),
                    ..
                })
            ));

            // Dropping guard1 (simulated cancellation) immediately clears its token
            // so the next caller acquires a fresh lease without waiting 250ms.
            drop(guard1);
            let guard2 = match lookup_cache(&query) {
                CacheLookup::Miss { guard: Some(g), .. } => g,
                _ => panic!("expected immediate Miss after guard1 drop"),
            };
            assert_ne!(guard2.token, token1);

            // Dropping a stale guard with an older token must NOT clear guard2's active lease.
            drop(RevalidateGuard {
                key,
                path: Box::from(&b"/app.js"[..]),
                token: token1,
                active: true,
            });
            assert!(matches!(
                lookup_cache(&query),
                CacheLookup::Hit(CacheHit::Full {
                    coding: Some(Coding::Br),
                    ..
                })
            ));
            drop(guard2);

            // Once age exceeds MAX_STALE_AGE, stale serving stops completely even
            // while another revalidator holds an active in-flight guard.
            tokio::time::sleep(Duration::from_millis(80)).await;
            let guard3 = match lookup_cache(&query) {
                CacheLookup::Miss { guard: Some(g), .. } => g,
                _ => panic!("expected Miss past MAX_STALE_AGE"),
            };
            assert!(matches!(
                lookup_cache(&query),
                CacheLookup::Miss { guard: None, .. }
            ));
            drop(guard3);

            // Completing a revalidation refreshes timestamps.
            let mut d2 = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d2, &req).await.unwrap();
            assert_eq!(d2.inner.body, b"BR_PAYLOAD");

            // Persistent disk error (un-canonicalizable deleted root) fails closed:
            // returns 500 AND evicts the cached entry so stale 200s stop immediately.
            std::fs::remove_dir_all(&dir.path).unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut d_err = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out_err = serve(&mut d_err, &req).await.unwrap();
            assert_eq!(out_err.status, 500);
            FILE_CACHE.with(|cell| {
                let c = cell.borrow();
                assert_eq!(c.total_entries, 0, "disk error must evict cached entry");
                assert_eq!(c.total_bytes, 0);
            });
        });
    }

    #[test]
    fn eviction_replacement_and_out_of_order_completion_preserve_owned_body_and_order() {
        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("mid-reval");
            let base_v1 = b"BASE_V1_BODY";
            let br_v1 = b"BROTLI_V1_PAYLOAD";
            dir.write("app.js", base_v1);
            dir.write("app.js.br", br_v1);

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let vars = RequestVars {
                path: "/app.js",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key = FileCacheKey {
                instance: 4,
                generation: 1,
                site: 0,
                route: 0,
            };
            let req = FileRequest {
                spec: &spec,
                path: b"/app.js",
                encoded: "/app.js",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };

            FILE_CACHE.with(|cell| {
                cell.borrow_mut().revalidate = Duration::from_millis(15);
            });

            // 1. Warm cache with V1 (both sidecar and base identity).
            let mut d = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d, &req).await.unwrap();
            assert_eq!(d.inner.body, br_v1);

            tokio::time::sleep(Duration::from_millis(25)).await;

            // Capture owning hint as revalidation starts.
            let cond = Conditions {
                method: b"GET",
                ..Conditions::default()
            };
            let (hint, guard) = match lookup_cache(&CacheQuery {
                key,
                path: b"/app.js",
                head_only: false,
                can_stream: true,
                conditions: &cond,
                accept_encoding: Some(b"br"),
                encode: None,
                sidecar_cands: &[Coding::Br],
            }) {
                CacheLookup::Miss {
                    hint: Some(h),
                    guard: Some(g),
                } => (h, g),
                _ => panic!("expected Miss with owning hint"),
            };

            // Mid-flight cache eviction BEFORE blocking work finishes!
            cache_remove(key, b"/app.js");

            let owned_cond = OwnedConditions {
                method: Box::from(&b"GET"[..]),
                if_match: None,
                if_none_match: None,
                if_modified_since: None,
                if_unmodified_since: None,
                range: None,
                if_range: None,
            };
            let BlockingResult::File(loaded_v1) = resolve_and_maybe_read(&ResolveInput {
                spec: &spec,
                path: b"/app.js",
                sidecar_cands: &[Coding::Br],
                conditions: &owned_cond,
                accept_encoding: Some(b"br"),
                encode: None,
                can_stream: true,
                hint: Some(hint),
            })
            .unwrap() else {
                panic!("expected File");
            };
            update_cache(
                key,
                b"/app.js",
                &loaded_v1,
                &[Coding::Br],
                Some(guard.token),
            );
            drop(guard);

            let mut d_evict = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out = send_loaded(&mut d_evict, &req, false, *loaded_v1)
                .await
                .unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(out.bytes_out, br_v1.len() as u64);
            assert_eq!(d_evict.inner.body, br_v1);
            assert_eq!(
                d_evict.inner.starts,
                vec![(200, BodyLength::Known(br_v1.len() as u64))]
            );

            // 2. Out-of-order completion: older snapshot (t1, V1) finishes AFTER
            // newer snapshot (t2, V2 with different length) already updated cache.
            let BlockingResult::File(older_v1) = resolve_and_maybe_read(&ResolveInput {
                spec: &spec,
                path: b"/app.js",
                sidecar_cands: &[Coding::Br],
                conditions: &owned_cond,
                accept_encoding: Some(b"br"),
                encode: None,
                can_stream: true,
                hint: None,
            })
            .unwrap() else {
                panic!("expected File V1");
            };

            let br_v2 = b"BROTLI_V2_MUCH_LONGER_PAYLOAD_DATA";
            let tmp_base = dir.path.join("app.js.tmp");
            let tmp_br = dir.path.join("app.js.br.tmp");
            std::fs::write(&tmp_base, b"BASE_V2_DIFFERENT_LENGTH_BODY").unwrap();
            std::fs::write(&tmp_br, br_v2).unwrap();
            std::fs::rename(&tmp_base, dir.path.join("app.js")).unwrap();
            std::fs::rename(&tmp_br, dir.path.join("app.js.br")).unwrap();

            tokio::time::sleep(Duration::from_millis(5)).await;
            let BlockingResult::File(newer_v2) = resolve_and_maybe_read(&ResolveInput {
                spec: &spec,
                path: b"/app.js",
                sidecar_cands: &[Coding::Br],
                conditions: &owned_cond,
                accept_encoding: Some(b"br"),
                encode: None,
                can_stream: true,
                hint: None,
            })
            .unwrap() else {
                panic!("expected File V2");
            };
            assert!(newer_v2.checked_at > older_v1.checked_at);

            // Newer V2 lands in cache first; then slower older V1 completes later.
            update_cache(key, b"/app.js", &newer_v2, &[Coding::Br], None);
            update_cache(key, b"/app.js", &older_v1, &[Coding::Br], None);

            // Older task still serves its own consistent V1 snapshot (exact length).
            let mut d_old = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out_old = send_loaded(&mut d_old, &req, false, *older_v1)
                .await
                .unwrap();
            assert_eq!(out_old.bytes_out, br_v1.len() as u64);
            assert_eq!(d_old.inner.body, br_v1);
            assert_eq!(
                d_old.inner.starts,
                vec![(200, BodyLength::Known(br_v1.len() as u64))]
            );

            // Cache must still hold newer V2 (never overwritten by older V1).
            let mut d_cur = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out_cur = serve(&mut d_cur, &req).await.unwrap();
            assert_eq!(out_cur.status, 200);
            assert_eq!(out_cur.bytes_out, br_v2.len() as u64);
            assert_eq!(d_cur.inner.body, br_v2);

            // 3. Pre-header body verification fails closed BEFORE writing any head
            // when a non-empty response lacks a matching body source.
            let broken = LoadedFile {
                checked_at: Instant::now(),
                rewritten: false,
                base_id: newer_v2.base_id,
                base_path: newer_v2.base_path.clone(),
                content_type: newer_v2.content_type,
                base_body: OwnedBody::Empty,
                base_cacheable: false,
                rep: SelectedRep::Identity {
                    etag: "\"test\"".to_owned(),
                    last_modified: "Mon, 21 Sep 2026 14:13:20 GMT".to_owned(),
                },
                outcome: FileOutcome::Full,
                missing_sidecars: 0,
            };
            let mut d_broken =
                CaptureDownstream::new(b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let err = send_loaded(&mut d_broken, &req, false, broken)
                .await
                .err()
                .expect("expected pre-header body unavailable error");
            assert!(err.to_string().contains("file body unavailable"));
            assert!(
                d_broken.inner.starts.is_empty(),
                "must fail BEFORE sending response headers"
            );

            // 4. Post-read fstat mismatch (concurrent in-place edit) falls back to
            // streaming without caching the potentially torn snapshot.
            let m3_path = dir.write("m3.bin", b"SAME_LEN_CONTENT");
            let m3_file = std::fs::File::open(&m3_path).unwrap();
            let real_id = FileIdentity::from_metadata(&m3_file.metadata().unwrap()).unwrap();
            let stale_pre_id = FileIdentity {
                ctime_nsec: real_id.ctime_nsec.wrapping_add(1),
                ..real_id
            };
            let (body, cacheable) = load_body(m3_file, stale_pre_id, None, true).unwrap();
            assert!(
                matches!(body, OwnedBody::File(_)),
                "post-read identity mismatch must fall back to OwnedBody::File"
            );
            assert!(
                !cacheable,
                "post-read identity mismatch must never be cached"
            );
        });
    }

    #[test]
    fn independent_sidecar_replacement_validators_and_stale_sidecar_skip() {
        use std::time::UNIX_EPOCH;

        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("sidecar-validators");
            let base_path = dir.write("app.js", b"console.log('base');");
            let br_path = dir.write("app.js.br", b"BROTLI_V1");
            let gz_path = dir.write("app.js.gz", b"GZIP_V1_DATA");

            let t_base = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
            let t_sc1 = UNIX_EPOCH + Duration::from_secs(1_790_000_010);
            let t_sc2 = UNIX_EPOCH + Duration::from_secs(1_790_000_030);
            let t_stale = UNIX_EPOCH + Duration::from_secs(1_789_999_990);
            for (p, t) in [(&base_path, t_base), (&br_path, t_sc1), (&gz_path, t_sc1)] {
                OpenOptions::new()
                    .write(true)
                    .open(p)
                    .unwrap()
                    .set_modified(t)
                    .unwrap();
            }

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let vars = RequestVars {
                path: "/app.js",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key = FileCacheKey {
                instance: 5,
                generation: 1,
                site: 0,
                route: 0,
            };
            let req = FileRequest {
                spec: &spec,
                path: b"/app.js",
                encoded: "/app.js",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };
            FILE_CACHE.with(|cell| {
                cell.borrow_mut().revalidate = Duration::from_millis(20);
            });

            // Fetch br and gzip variants and capture representation-specific validators.
            let mut d_br = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d_br, &req).await.unwrap();
            assert_eq!(d_br.inner.body, b"BROTLI_V1");
            let etag_br_v1 = d_br.header("etag").unwrap().to_owned();
            let lm_br_v1 = d_br.header("last-modified").unwrap().to_owned();
            assert!(etag_br_v1.ends_with("-p-br\""), "{etag_br_v1}");

            let mut d_gz = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            serve(&mut d_gz, &req).await.unwrap();
            assert_eq!(d_gz.inner.body, b"GZIP_V1_DATA");
            let etag_gz_v1 = d_gz.header("etag").unwrap().to_owned();
            assert!(etag_gz_v1.ends_with("-p-gzip\""), "{etag_gz_v1}");
            assert_ne!(etag_br_v1, etag_gz_v1);

            // Cross-coding If-None-Match (gzip ETag sent with Accept-Encoding: br) -> 200, NOT 304.
            let cross_inm = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_gz_v1}\r\n\r\n"
            );
            let mut d_cross = CaptureDownstream::new(cross_inm.as_bytes());
            let out_cross = serve(&mut d_cross, &req).await.unwrap();
            assert_eq!(out_cross.status, 200);
            assert_eq!(d_cross.inner.body, b"BROTLI_V1");

            // If-Match with exact sidecar ETag succeeds (200); mismatched coding fails (412).
            let im_ok = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Match: {etag_br_v1}\r\n\r\n"
            );
            let mut d_im_ok = CaptureDownstream::new(im_ok.as_bytes());
            assert_eq!(serve(&mut d_im_ok, &req).await.unwrap().status, 200);
            assert_eq!(d_im_ok.inner.body, b"BROTLI_V1");

            let im_bad = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Match: {etag_gz_v1}\r\n\r\n"
            );
            let mut d_im_bad = CaptureDownstream::new(im_bad.as_bytes());
            assert_eq!(serve(&mut d_im_bad, &req).await.unwrap().status, 412);

            // Independently replace ONLY app.js.br with a newer timestamp (base untouched).
            let tmp_br = dir.path.join("app.js.br.v2");
            std::fs::write(&tmp_br, b"BROTLI_V2_UPDATED").unwrap();
            OpenOptions::new()
                .write(true)
                .open(&tmp_br)
                .unwrap()
                .set_modified(t_sc2)
                .unwrap();
            std::fs::rename(&tmp_br, &br_path).unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Old br ETag must return 200 (not 304) with updated ETag AND updated Last-Modified.
            let old_inm = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_br_v1}\r\n\r\n"
            );
            let mut d_v2 = CaptureDownstream::new(old_inm.as_bytes());
            let out_v2 = serve(&mut d_v2, &req).await.unwrap();
            assert_eq!(out_v2.status, 200);
            assert_eq!(d_v2.inner.body, b"BROTLI_V2_UPDATED");
            let etag_br_v2 = d_v2.header("etag").unwrap().to_owned();
            let lm_br_v2 = d_v2.header("last-modified").unwrap().to_owned();
            assert_ne!(etag_br_v2, etag_br_v1);
            assert_ne!(lm_br_v2, lm_br_v1);

            // New br ETag returns 304; old Last-Modified returns 200; new Last-Modified returns 304.
            let new_inm = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_br_v2}\r\n\r\n"
            );
            let mut d_304 = CaptureDownstream::new(new_inm.as_bytes());
            assert_eq!(serve(&mut d_304, &req).await.unwrap().status, 304);

            let old_ims = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Modified-Since: {lm_br_v1}\r\n\r\n"
            );
            let mut d_ims_200 = CaptureDownstream::new(old_ims.as_bytes());
            assert_eq!(serve(&mut d_ims_200, &req).await.unwrap().status, 200);

            let new_ims = format!(
                "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Modified-Since: {lm_br_v2}\r\n\r\n"
            );
            let mut d_ims_304 = CaptureDownstream::new(new_ims.as_bytes());
            assert_eq!(serve(&mut d_ims_304, &req).await.unwrap().status, 304);

            // Stale sidecar strictly older than base is skipped; fresh gzip still wins.
            OpenOptions::new()
                .write(true)
                .open(&br_path)
                .unwrap()
                .set_modified(t_stale)
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut d_stale = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br, gzip\r\n\r\n",
            );
            let out_stale = serve(&mut d_stale, &req).await.unwrap();
            assert_eq!(out_stale.status, 200);
            assert_eq!(d_stale.header("content-encoding"), Some("gzip"));
            assert_eq!(d_stale.inner.body, b"GZIP_V1_DATA");
        });
    }

    #[test]
    fn tight_budget_eviction_lru_empty_routes_generation_instance_and_rewritten_skip() {
        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("budget-lru");
            let body_150 = vec![b'x'; 150];
            dir.write("p1.txt", &body_150);
            dir.write("p2.txt", &body_150);
            dir.write("p3.txt", &body_150);
            dir.write("r2.txt", &body_150);
            dir.write("huge.txt", &vec![b'h'; 900]);
            dir.write("index.html", b"SPA_INDEX");

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let vars = RequestVars {
                path: "/p1.txt",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key_r0 = FileCacheKey {
                instance: 10,
                generation: 2,
                site: 0,
                route: 0,
            };
            let key_r1 = FileCacheKey {
                instance: 10,
                generation: 2,
                site: 0,
                route: 1,
            };

            // Tight 1024-byte budget: each entry is `path.len() (7) + 256 + 150 = 413` B,
            // so at most 2 entries fit (826 <= 1024 < 1239).
            FILE_CACHE.with(|cell| {
                cell.borrow_mut().budget = 1024;
            });

            let make_req =
                |key: FileCacheKey, path: &'static [u8], encoded: &'static str| FileRequest {
                    spec: &spec,
                    path,
                    encoded,
                    query: None,
                    rules: &[],
                    vars: &vars,
                    keep_alive: true,
                    idle: Duration::from_secs(5),
                    encode: None,
                    cache_key: Some(key),
                };

            // Insert /p1.txt then /p2.txt on route 0.
            let mut d = CaptureDownstream::new(b"GET /p1.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &make_req(key_r0, b"/p1.txt", "/p1.txt"))
                .await
                .unwrap();
            let mut d = CaptureDownstream::new(b"GET /p2.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &make_req(key_r0, b"/p2.txt", "/p2.txt"))
                .await
                .unwrap();

            // Touch /p1.txt so /p2.txt becomes the LRU victim.
            let mut d = CaptureDownstream::new(b"GET /p1.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &make_req(key_r0, b"/p1.txt", "/p1.txt"))
                .await
                .unwrap();

            // Insert /p3.txt -> must evict /p2.txt, keeping /p1.txt and /p3.txt within 1024 B.
            let mut d = CaptureDownstream::new(b"GET /p3.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &make_req(key_r0, b"/p3.txt", "/p3.txt"))
                .await
                .unwrap();

            FILE_CACHE.with(|cell| {
                let c = cell.borrow();
                assert!(c.total_bytes <= 1024, "total_bytes={}", c.total_bytes);
                assert_eq!(c.total_entries, 2);
                let map = &c.routes[0].1;
                assert!(map.contains_key(&b"/p1.txt"[..]));
                assert!(!map.contains_key(&b"/p2.txt"[..]), "LRU victim evicted");
                assert!(map.contains_key(&b"/p3.txt"[..]));
                let expected_bytes: usize = map.values().map(|e| e.bytes_used).sum();
                assert_eq!(c.total_bytes, expected_bytes);
            });

            // Single entry > budget (900 + 256 + 9 > 1024) still serves 200 without
            // violating budget or wiping existing smaller entries.
            let mut d = CaptureDownstream::new(b"GET /huge.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let out = serve(&mut d, &make_req(key_r0, b"/huge.txt", "/huge.txt"))
                .await
                .unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(d.inner.body.len(), 900);
            FILE_CACHE.with(|cell| {
                let c = cell.borrow();
                assert!(c.total_bytes <= 1024);
                assert_eq!(c.total_entries, 2);
            });

            // Insert on route 1 then remove it -> empty route map must be pruned.
            let mut d = CaptureDownstream::new(b"GET /r2.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &make_req(key_r1, b"/r2.txt", "/r2.txt"))
                .await
                .unwrap();
            cache_remove(key_r1, b"/r2.txt");
            FILE_CACHE.with(|cell| {
                let c = cell.borrow();
                assert!(
                    c.routes.iter().all(|(_, m)| !m.is_empty()),
                    "empty RouteCache maps must be removed"
                );
                assert!(!c.routes.iter().any(|(k, _)| *k == key_r1));
            });

            // Generation monotonicity: older generation (1 < 2) cannot wipe or roll back generation 2.
            let old_gen = FileCacheKey {
                instance: 10,
                generation: 1,
                site: 0,
                route: 0,
            };
            let mut d = CaptureDownstream::new(b"GET /p1.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &make_req(old_gen, b"/p1.txt", "/p1.txt"))
                .await
                .unwrap();
            cache_remove(old_gen, b"/p3.txt");
            FILE_CACHE.with(|cell| {
                let c = cell.borrow();
                assert_eq!(c.instance, 10);
                assert_eq!(c.generation, 2);
                assert_eq!(c.total_entries, 1);
            });

            // Instance isolation: distinct instance with same generation=2 cannot hit instance 10's cache.
            let other_inst = FileCacheKey {
                instance: 11,
                generation: 2,
                site: 0,
                route: 0,
            };
            let cond = Conditions {
                method: b"GET",
                ..Conditions::default()
            };
            assert!(matches!(
                lookup_cache(&CacheQuery {
                    key: other_inst,
                    path: b"/p3.txt",
                    head_only: false,
                    can_stream: true,
                    conditions: &cond,
                    accept_encoding: None,
                    encode: None,
                    sidecar_cands: &[],
                }),
                CacheLookup::Miss { hint: None, .. }
            ));

            // `try_files` rewritten fallback paths are NOT cached (no cache flooding).
            FILE_CACHE.with(|cell| {
                let mut c = cell.borrow_mut();
                c.budget = 64 * 1024;
            });
            let spa_spec = FilesSpec {
                root: dir.path.clone(),
                try_files: vec!["{path}".to_owned(), "/index.html".to_owned()],
                index: vec!["index.html".to_owned()],
            };
            let spa_key = FileCacheKey {
                instance: 12,
                generation: 1,
                site: 0,
                route: 0,
            };
            for (path, encoded) in [
                (&b"/missing-1"[..], "/missing-1"),
                (&b"/missing-2"[..], "/missing-2"),
                (&b"/missing-3"[..], "/missing-3"),
            ] {
                let req = FileRequest {
                    spec: &spa_spec,
                    path,
                    encoded,
                    query: None,
                    rules: &[],
                    vars: &vars,
                    keep_alive: true,
                    idle: Duration::from_secs(5),
                    encode: None,
                    cache_key: Some(spa_key),
                };
                let raw = format!("GET {encoded} HTTP/1.1\r\nHost: app.test\r\n\r\n");
                let mut d = CaptureDownstream::new(raw.as_bytes());
                let out = serve(&mut d, &req).await.unwrap();
                assert_eq!(out.status, 200);
                assert_eq!(d.inner.body, b"SPA_INDEX");
            }
            FILE_CACHE.with(|cell| {
                let c = cell.borrow();
                assert_eq!(
                    c.total_entries, 0,
                    "rewritten SPA fallbacks must not populate cache"
                );
            });
            // Direct /index.html match IS still cached.
            let direct_req = FileRequest {
                spec: &spa_spec,
                path: b"/index.html",
                encoded: "/index.html",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(spa_key),
            };
            let mut d =
                CaptureDownstream::new(b"GET /index.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            serve(&mut d, &direct_req).await.unwrap();
            FILE_CACHE.with(|cell| {
                assert_eq!(cell.borrow().total_entries, 1);
            });
        });
    }

    #[test]
    fn cold_head_and_304_skip_body_reads_and_non_active_ranges_serve_sidecars() {
        block_on(async {
            let _reset = CacheResetGuard::new();
            let dir = TempDir::new("cold-meta-and-range");
            let base = b"console.log('cold metadata and range edge cases');";
            let br = b"BR_SIDECAR_BYTES_DATA";
            dir.write("head.js", base);
            dir.write("head.js.br", br);
            dir.write("cond.js", base);
            dir.write("cond.js.br", br);
            dir.write("edge.js", base);
            dir.write("edge.js.br", br);

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let vars = RequestVars {
                path: "/head.js",
                query: None,
                host: "app.test",
                scheme: "https",
                remote_host: "127.0.0.1",
            };
            let key = FileCacheKey {
                instance: 20,
                generation: 1,
                site: 0,
                route: 0,
            };
            let req_for = |path: &'static [u8], encoded: &'static str| FileRequest {
                spec: &spec,
                path,
                encoded,
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };

            // 1. Cold HEAD (both identity and sidecar) must NOT populate cached body bytes.
            let mut d_head_id =
                CaptureDownstream::new(b"HEAD /head.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let out = serve(&mut d_head_id, &req_for(b"/head.js", "/head.js"))
                .await
                .unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(out.bytes_out, 0);
            assert_eq!(
                d_head_id.inner.starts,
                vec![(200, BodyLength::Known(base.len() as u64))]
            );

            let mut d_head_br = CaptureDownstream::new(
                b"HEAD /head.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out = serve(&mut d_head_br, &req_for(b"/head.js", "/head.js"))
                .await
                .unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(out.bytes_out, 0);
            assert_eq!(d_head_br.header("content-encoding"), Some("br"));
            assert_eq!(
                d_head_br.inner.starts,
                vec![(200, BodyLength::Known(br.len() as u64))]
            );

            FILE_CACHE.with(|cell| {
                let mut c = cell.borrow_mut();
                let entry = c.route_map(key).unwrap().get(&b"/head.js"[..]).unwrap();
                assert!(
                    entry.identity.is_none(),
                    "cold HEAD must not read/cache base body"
                );
                match &entry.sidecars[sidecar_slot(Coding::Br).unwrap()] {
                    SidecarState::Present(sc) => {
                        assert!(sc.bytes.is_none(), "cold HEAD must not read/cache br body");
                    }
                    _ => panic!("expected metadata-only Present sidecar"),
                }
            });

            // 2. Cold 304 (If-Modified-Since in the far future) must NOT read/cache body bytes.
            let mut d_304_id = CaptureDownstream::new(
                b"GET /cond.js HTTP/1.1\r\nHost: app.test\r\nIf-Modified-Since: Fri, 31 Dec 2099 23:59:59 GMT\r\n\r\n",
            );
            assert_eq!(
                serve(&mut d_304_id, &req_for(b"/cond.js", "/cond.js"))
                    .await
                    .unwrap()
                    .status,
                304
            );
            let mut d_304_br = CaptureDownstream::new(
                b"GET /cond.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Modified-Since: Fri, 31 Dec 2099 23:59:59 GMT\r\n\r\n",
            );
            assert_eq!(
                serve(&mut d_304_br, &req_for(b"/cond.js", "/cond.js"))
                    .await
                    .unwrap()
                    .status,
                304
            );
            FILE_CACHE.with(|cell| {
                let mut c = cell.borrow_mut();
                let entry = c.route_map(key).unwrap().get(&b"/cond.js"[..]).unwrap();
                assert!(
                    entry.identity.is_none(),
                    "cold 304 must not read/cache base body"
                );
                match &entry.sidecars[sidecar_slot(Coding::Br).unwrap()] {
                    SidecarState::Present(sc) => {
                        assert!(sc.bytes.is_none(), "cold 304 must not read/cache br body");
                    }
                    _ => panic!("expected metadata-only Present sidecar"),
                }
            });

            // 3. HEAD + Range, malformed Range, multi-range, and failed If-Range all
            // serve the .br sidecar on BOTH cold miss AND warm cache hit!
            let cases: &[(&str, &[u8], bool)] = &[
                (
                    "HEAD+Range",
                    b"HEAD /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-4\r\n\r\n",
                    true,
                ),
                (
                    "malformed Range",
                    b"GET /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=bad\r\n\r\n",
                    false,
                ),
                (
                    "multi-range",
                    b"GET /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-1,4-5\r\n\r\n",
                    false,
                ),
                (
                    "failed If-Range",
                    b"GET /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-4\r\nIf-Range: \"stale\"\r\n\r\n",
                    false,
                ),
            ];
            for pass in ["cold", "warm"] {
                for &(label, raw, is_head) in cases {
                    if pass == "cold" {
                        cache_remove(key, b"/edge.js");
                    }
                    let mut d = CaptureDownstream::new(raw);
                    let out = serve(&mut d, &req_for(b"/edge.js", "/edge.js"))
                        .await
                        .unwrap();
                    assert_eq!(out.status, 200, "{pass} {label}");
                    assert_eq!(
                        d.header("content-encoding"),
                        Some("br"),
                        "{pass} {label} must serve .br sidecar"
                    );
                    if is_head {
                        assert!(d.inner.body.is_empty(), "{pass} {label}");
                        assert_eq!(
                            d.inner.starts,
                            vec![(200, BodyLength::Known(br.len() as u64))]
                        );
                    } else {
                        assert_eq!(d.inner.body, br, "{pass} {label}");
                    }
                }
            }
        });
    }
}
