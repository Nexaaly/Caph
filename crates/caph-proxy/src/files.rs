//! The `files` handler: serves static files with ready packed sidecars
//! (`.zst`, `.br`, `.gz`), conditional and range requests, on-the-fly
//! compression fallback, and a bounded per-worker cache that revalidates
//! against disk.
//!
//! Responses go through the same header rules as every other response, so a
//! site's `responseHeader` lines apply to files too. Files are opened under
//! `caph-files` containment (blocking symlink escapes and hidden dotfiles),
//! cached lazily per worker thread with zero cross-core atomics on hits, and
//! revalidated on `(dev, ino, len, mtime)` after [`REVALIDATE_INTERVAL`] so
//! atomic deploys and sidecar updates become visible within a second. A client
//! that stops reading for longer than `idle` is dropped.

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
/// How often a cached file or sidecar revalidates `(dev, ino, len, mtime)`
/// against disk.
const REVALIDATE_INTERVAL: Duration = Duration::from_secs(1);
/// Cancel-safe single-flight lease while one task revalidates a stale entry
/// on disk so concurrent hits on the same worker never stampede `spawn_blocking`.
const REVALIDATE_INFLIGHT_WINDOW: Duration = Duration::from_millis(250);
/// Maximum distinct paths kept in one worker's file cache.
const MAX_CACHE_ENTRIES: usize = 1024;
/// Total soft memory target divided across workers (clamped per worker).
const TOTAL_CACHE_BUDGET: usize = 128 * 1024 * 1024;
const MIN_WORKER_CACHE_BUDGET: usize = 4 * 1024 * 1024;
const MAX_WORKER_CACHE_BUDGET: usize = 16 * 1024 * 1024;

/// Default preference order for ready packed sidecars when a site has no
/// `compress` directive (or for sidecar codings not explicitly listed).
const SIDECAR_DEFAULT: [Coding; 3] = [Coding::Zstd, Coding::Br, Coding::Gzip];

/// Identifies a `serveFiles` route within a loaded config generation, scoping
/// the per-worker static file cache so reloads never serve stale roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileCacheKey {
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
    static BUDGET: OnceLock<usize> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        (TOTAL_CACHE_BUDGET / workers).clamp(MIN_WORKER_CACHE_BUDGET, MAX_WORKER_CACHE_BUDGET)
    })
}

/// Shared immutable representation kept inside one worker's thread-local cache.
/// Using `Arc` keeps `files::serve` `Send` while remaining exclusive to the
/// owning worker thread (zero cross-core cache-line bouncing).
struct CachedPayload {
    bytes: Arc<[u8]>,
    etag: Arc<str>,
    last_modified: Arc<str>,
    content_type: &'static str,
}

#[derive(Clone)]
struct CachedSidecar {
    id: FileIdentity,
    checked_at: Instant,
    bytes: Arc<[u8]>,
    etag: Arc<str>,
}

enum SidecarState {
    Unknown,
    Missing(Instant),
    Cached(CachedSidecar),
    TooLarge(Instant),
}

impl SidecarState {
    fn byte_len(&self) -> usize {
        match self {
            SidecarState::Cached(sc) => sc.bytes.len(),
            _ => 0,
        }
    }

    fn cached_identity(&self) -> Option<FileIdentity> {
        match self {
            SidecarState::Cached(sc) => Some(sc.id),
            SidecarState::Unknown | SidecarState::Missing(_) | SidecarState::TooLarge(_) => None,
        }
    }
}

struct CachedEntry {
    base_checked_at: Instant,
    revalidating_until: Option<Instant>,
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
        last_used: u64,
    ) -> CachedEntry {
        let validators = Validators::new(base_id.len, base_id.modified);
        let etag: Arc<str> = Arc::from(validators.etag());
        let last_modified: Arc<str> = Arc::from(validators.last_modified());
        let content_type = mime::content_type(base_path);
        let already_compressed = is_precompressed_extension(base_path);
        CachedEntry {
            base_checked_at: now,
            revalidating_until: None,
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
            bytes_used: 0,
            last_used,
        }
    }

    fn clear_variants(&mut self) -> usize {
        let freed = self.bytes_used;
        self.identity = None;
        self.sidecars = [
            SidecarState::Unknown,
            SidecarState::Unknown,
            SidecarState::Unknown,
        ];
        self.bytes_used = 0;
        freed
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

struct CachedPair {
    base: Option<Arc<[u8]>>,
    sidecar: Option<Arc<[u8]>>,
}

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

struct FileCache {
    generation: u64,
    budget: usize,
    revalidate: Duration,
    total_bytes: usize,
    total_entries: usize,
    clock: u64,
    routes: Vec<(FileCacheKey, RouteCache)>,
}

impl FileCache {
    fn new(budget: usize) -> FileCache {
        FileCache {
            generation: 0,
            budget,
            revalidate: REVALIDATE_INTERVAL,
            total_bytes: 0,
            total_entries: 0,
            clock: 0,
            routes: Vec::new(),
        }
    }

    fn sync_generation(&mut self, generation: u64) {
        if self.generation != generation {
            self.routes.clear();
            self.total_bytes = 0;
            self.total_entries = 0;
            self.generation = generation;
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn route_map(&mut self, key: FileCacheKey) -> Option<&mut RouteCache> {
        self.sync_generation(key.generation);
        self.routes
            .iter_mut()
            .find(|(k, _)| *k == key)
            .map(|(_, m)| m)
    }

    fn route_map_or_insert(&mut self, key: FileCacheKey) -> &mut RouteCache {
        self.sync_generation(key.generation);
        if let Some(pos) = self.routes.iter().position(|(k, _)| *k == key) {
            return &mut self.routes[pos].1;
        }
        self.routes.push((key, HashMap::new()));
        &mut self.routes.last_mut().expect("just pushed").1
    }

    fn remove(&mut self, key: FileCacheKey, path: &[u8]) {
        self.sync_generation(key.generation);
        if let Some((_, map)) = self.routes.iter_mut().find(|(k, _)| *k == key)
            && let Some(removed) = map.remove(path)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
            self.total_entries = self.total_entries.saturating_sub(1);
        }
    }

    fn evict_if_needed(&mut self, keep_key: FileCacheKey, keep_path: &[u8]) {
        while self.total_bytes > self.budget || self.total_entries > MAX_CACHE_ENTRIES {
            let mut victim: Option<(usize, Box<[u8]>, u64)> = None;
            for (r_idx, (rk, map)) in self.routes.iter().enumerate() {
                for (p, entry) in map {
                    if *rk == keep_key && p.as_ref() == keep_path {
                        continue;
                    }
                    if victim.as_ref().is_none_or(|v| entry.last_used < v.2) {
                        victim = Some((r_idx, p.clone(), entry.last_used));
                    }
                }
            }
            let Some((r_idx, path, _)) = victim else {
                break;
            };
            if let Some(removed) = self.routes[r_idx].1.remove(path.as_ref()) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
                self.total_entries = self.total_entries.saturating_sub(1);
            }
        }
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
        /// For `HEAD` on a large (> MAX_CACHED_FILE) file without cached bytes.
        known_len: u64,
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

/// Hint passed into `spawn_blocking` so revalidation skips re-reading bytes
/// when `(dev, ino, len, mtime)` is unchanged.
#[derive(Clone, Copy)]
struct ExistingHint {
    base_id: FileIdentity,
    has_identity: bool,
    sidecar_ids: [Option<FileIdentity>; 3],
}

fn try_cache_hit(q: &CacheQuery<'_>) -> Option<CacheHit> {
    let now = Instant::now();
    FILE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let revalidate = cache.revalidate;
        let tick = cache.next_tick();
        let entry = cache.route_map(q.key)?.get_mut(q.path)?;
        let inflight = entry.revalidating_until.is_some_and(|until| now < until);
        if now.saturating_duration_since(entry.base_checked_at) >= revalidate && !inflight {
            entry.revalidating_until = Some(now + REVALIDATE_INFLIGHT_WINDOW);
            return None;
        }
        entry.last_used = tick;
        let outcome =
            caph_files::conditional::evaluate(q.conditions, &entry.validators, entry.base_id.len);
        match outcome {
            FileOutcome::PreconditionFailed => Some(CacheHit::PreconditionFailed),
            FileOutcome::RangeNotSatisfiable => Some(CacheHit::RangeNotSatisfiable {
                total_len: entry.base_id.len,
            }),
            FileOutcome::Partial { start, end } => {
                let bytes = Arc::clone(entry.identity.as_ref()?);
                Some(CacheHit::Partial {
                    payload: CachedPayload {
                        bytes,
                        etag: Arc::clone(&entry.etag),
                        last_modified: Arc::clone(&entry.last_modified),
                        content_type: entry.content_type,
                    },
                    start,
                    end_exclusive: end + 1,
                    total_len: entry.base_id.len,
                })
            }
            FileOutcome::NotModified => {
                // Determine ETag consistently with what a 200 would return.
                if !entry.already_compressed && q.conditions.range.is_none() {
                    for &coding in q.sidecar_cands {
                        let slot = sidecar_slot(coding)?;
                        match &entry.sidecars[slot] {
                            SidecarState::Cached(sc)
                                if inflight
                                    || now.saturating_duration_since(sc.checked_at)
                                        < revalidate =>
                            {
                                return Some(CacheHit::NotModified {
                                    etag: Arc::clone(&sc.etag),
                                    last_modified: Arc::clone(&entry.last_modified),
                                });
                            }
                            SidecarState::TooLarge(checked_at)
                                if inflight
                                    || now.saturating_duration_since(*checked_at) < revalidate =>
                            {
                                let etag = encoded_etag_arc(&entry.etag, coding);
                                return Some(CacheHit::NotModified {
                                    etag,
                                    last_modified: Arc::clone(&entry.last_modified),
                                });
                            }
                            SidecarState::Missing(checked_at)
                                if inflight
                                    || now.saturating_duration_since(*checked_at) < revalidate =>
                            {
                                continue;
                            }
                            SidecarState::Cached(_)
                            | SidecarState::TooLarge(_)
                            | SidecarState::Missing(_) => {
                                entry.revalidating_until = Some(now + REVALIDATE_INFLIGHT_WINDOW);
                                return None;
                            }
                            SidecarState::Unknown => return None,
                        }
                    }
                }
                let full = encode::decide(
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
                );
                let etag = match full.coding() {
                    Some(c) => encoded_etag_arc(&entry.etag, c),
                    None => Arc::clone(&entry.etag),
                };
                Some(CacheHit::NotModified {
                    etag,
                    last_modified: Arc::clone(&entry.last_modified),
                })
            }
            FileOutcome::Full => {
                // Probe cached sidecar states when no Range header was present.
                if !entry.already_compressed && q.conditions.range.is_none() {
                    for &coding in q.sidecar_cands {
                        let slot = sidecar_slot(coding)?;
                        match &entry.sidecars[slot] {
                            SidecarState::Cached(sc)
                                if inflight
                                    || now.saturating_duration_since(sc.checked_at)
                                        < revalidate =>
                            {
                                return Some(CacheHit::Full {
                                    payload: CachedPayload {
                                        bytes: Arc::clone(&sc.bytes),
                                        etag: Arc::clone(&sc.etag),
                                        last_modified: Arc::clone(&entry.last_modified),
                                        content_type: entry.content_type,
                                    },
                                    coding: Some(coding),
                                    known_len: sc.id.len,
                                });
                            }
                            SidecarState::Missing(checked_at)
                                if inflight
                                    || now.saturating_duration_since(*checked_at) < revalidate =>
                            {
                                continue;
                            }
                            SidecarState::Cached(_) | SidecarState::Missing(_) => {
                                entry.revalidating_until = Some(now + REVALIDATE_INFLIGHT_WINDOW);
                                return None;
                            }
                            // Unknown or TooLarge -> let blocking path handle.
                            SidecarState::Unknown | SidecarState::TooLarge(_) => return None,
                        }
                    }
                }
                // No sidecar matched; check whether runtime compression applies.
                let full = encode::decide(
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
                );
                if full.coding().is_some() {
                    return None;
                }
                if q.head_only {
                    return Some(CacheHit::Full {
                        payload: CachedPayload {
                            bytes: Arc::from([]),
                            etag: Arc::clone(&entry.etag),
                            last_modified: Arc::clone(&entry.last_modified),
                            content_type: entry.content_type,
                        },
                        coding: None,
                        known_len: entry.base_id.len,
                    });
                }
                let bytes = Arc::clone(entry.identity.as_ref()?);
                Some(CacheHit::Full {
                    payload: CachedPayload {
                        bytes,
                        etag: Arc::clone(&entry.etag),
                        last_modified: Arc::clone(&entry.last_modified),
                        content_type: entry.content_type,
                    },
                    coding: None,
                    known_len: entry.base_id.len,
                })
            }
        }
    })
}

fn cache_hint(key: FileCacheKey, path: &[u8]) -> Option<ExistingHint> {
    FILE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let entry = cache.route_map(key)?.get(path)?;
        Some(ExistingHint {
            base_id: entry.base_id,
            has_identity: entry.identity.is_some(),
            sidecar_ids: [
                entry.sidecars[0].cached_identity(),
                entry.sidecars[1].cached_identity(),
                entry.sidecars[2].cached_identity(),
            ],
        })
    })
}

fn cache_remove(key: FileCacheKey, path: &[u8]) {
    FILE_CACHE.with(|cell| {
        cell.borrow_mut().remove(key, path);
    });
}

fn encoded_etag_arc(base_etag: &str, coding: Coding) -> Arc<str> {
    let bytes = encode::encoded_etag(base_etag.as_bytes(), coding);
    Arc::from(String::from_utf8(bytes).expect("ASCII ETag"))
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
    if let Some(cache_key) = request.cache_key {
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
        if let Some(hit) = try_cache_hit(&CacheQuery {
            key: cache_key,
            path: request.path,
            head_only,
            can_stream: d.can_stream(),
            conditions: &conditions,
            accept_encoding,
            encode: request.encode,
            sidecar_cands,
        }) {
            return send_cache_hit(d, request, head_only, hit).await;
        }
    }

    let has_range = d.head().header(b"range").is_some();
    let probe_count = if has_range { 0 } else { sidecar_n };
    let probe_sidecars = sidecar_buf;
    let hint = request.cache_key.and_then(|k| cache_hint(k, request.path));

    let spec = request.spec.clone();
    let path = request.path.to_vec();
    let want_cache_fill = request.cache_key.is_some();

    let resolved = tokio::task::spawn_blocking(move || {
        let mut exts = [""; Coding::ALL.len()];
        let mut ext_n = 0usize;
        for &c in &probe_sidecars[..probe_count] {
            if let Some(ext) = c.sidecar_ext() {
                exts[ext_n] = ext;
                ext_n += 1;
            }
        }
        resolve_and_maybe_read(
            &spec,
            &path,
            &exts[..ext_n],
            &probe_sidecars[..ext_n],
            hint,
            want_cache_fill,
        )
    })
    .await
    .map_err(io::Error::other)?;

    let loaded = match resolved {
        Ok(BlockingResult::File(loaded)) => *loaded,
        Ok(BlockingResult::NotFound) => {
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            return send_local(d, &Local::error(404, None), request).await;
        }
        Ok(BlockingResult::AddSlash) => {
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            return redirect(d, request, &format!("{}/", request.encoded)).await;
        }
        Ok(BlockingResult::RemoveSlash) => {
            if let Some(cache_key) = request.cache_key {
                cache_remove(cache_key, request.path);
            }
            let trimmed = request.encoded.strip_suffix('/').unwrap_or(request.encoded);
            return redirect(d, request, trimmed).await;
        }
        Err(e) => {
            caph_obs::error!("files {}: {e}", request.spec.root.display());
            return send_local(d, &Local::error(500, None), request).await;
        }
    };

    // Update the per-worker cache from the freshly revalidated filesystem state,
    // also reclaiming previously cached bytes if unchanged on disk.
    let CachedPair {
        base: cached_base_bytes,
        sidecar: cached_sidecar_bytes,
    } = if let Some(cache_key) = request.cache_key {
        update_cache(
            cache_key,
            request.path,
            &loaded,
            &probe_sidecars[..probe_count],
        )
    } else {
        CachedPair {
            base: loaded.base_bytes.map(Arc::<[u8]>::from),
            sidecar: loaded
                .sidecar
                .as_ref()
                .and_then(|s| s.bytes.as_deref().map(Arc::<[u8]>::from)),
        }
    };

    let validators = Validators::new(loaded.base_id.len, loaded.base_id.modified);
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
    let outcome = caph_files::conditional::evaluate(&conditions, &validators, loaded.base_id.len);

    let base_etag = validators.etag();
    let last_modified = validators.last_modified();
    let mut content_range = None;
    let (status, range) = match outcome {
        FileOutcome::Full => (200, Some((0, loaded.base_id.len))),
        FileOutcome::Partial { start, end } => {
            content_range = Some(format!("bytes {start}-{end}/{}", loaded.base_id.len));
            (206, Some((start, end + 1)))
        }
        FileOutcome::NotModified => (304, None),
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
    };

    let content_type = mime::content_type(&loaded.base_path);

    // 1. Ready packed sidecar match (for 200 or 304, never 206).
    if let Some(sc) = loaded.sidecar
        && matches!(status, 200 | 304)
    {
        let etag = encode::encoded_etag(base_etag.as_bytes(), sc.coding);
        let coding = (status == 200).then_some(sc.coding);
        let length = if status == 304 {
            BodyLength::None
        } else {
            BodyLength::Known(sc.id.len)
        };
        send_file_head(
            d,
            request,
            status,
            length,
            &etag,
            last_modified.as_bytes(),
            content_type,
            coding,
            None,
        )
        .await?;
        let bytes_out = if head_only || status == 304 {
            0
        } else if let Some(bytes) = cached_sidecar_bytes {
            let len = bytes.len() as u64;
            timeout(request.idle, d.data_shared(bytes)).await??;
            len
        } else if let Some(file) = sc.file {
            stream(d, file, 0, sc.id.len, request.idle).await?
        } else {
            0
        };
        timeout(request.idle, d.end(b"")).await??;
        return Ok(Outcome {
            status,
            bytes_out,
            keep_alive: request.keep_alive,
            upstream: None,
        });
    }

    // 2. Fallback: identity or on-the-fly compression (`compress` directive).
    let full = encode::decide(
        request.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status: 200,
            content_type: Some(content_type.as_bytes()),
            content_encoding: None,
            cache_control: None,
            length: Some(loaded.base_id.len),
        },
    );
    let coding = full.coding().filter(|_| status == 200);
    let etag = match full.coding() {
        Some(c) if matches!(status, 200 | 304) => encode::encoded_etag(base_etag.as_bytes(), c),
        _ => base_etag.into_bytes(),
    };

    let mut compressed = None;
    if let Some(coding) = coding
        && !head_only
        && loaded.base_id.len <= BUFFER_COMPRESS_LIMIT
    {
        if let Some(ref raw) = cached_base_bytes {
            let data = Arc::clone(raw);
            let body = tokio::task::spawn_blocking(move || encode::compress(coding, &data))
                .await
                .map_err(io::Error::other)?;
            compressed = Some(body);
        } else if let Some(ref file) = loaded.base_file {
            let reader = Arc::clone(file);
            let len = loaded.base_id.len as usize;
            let body = tokio::task::spawn_blocking(move || {
                let mut data = Vec::new();
                read_range_into(&reader, 0, len, &mut data)?;
                Ok::<_, io::Error>(encode::compress(coding, &data))
            })
            .await
            .map_err(io::Error::other)??;
            compressed = Some(body);
        }
    }
    let length = match (status, coding, &compressed) {
        (304, _, _) => BodyLength::None,
        (_, Some(_), Some(body)) => BodyLength::Known(body.len() as u64),
        (_, Some(_), None) => BodyLength::Unknown,
        _ => BodyLength::Known(range.map_or(0, |(start, end)| end - start)),
    };
    send_file_head(
        d,
        request,
        status,
        length,
        &etag,
        last_modified.as_bytes(),
        content_type,
        coding,
        content_range.as_deref(),
    )
    .await?;

    let bytes_out = match (range, compressed) {
        _ if head_only => 0,
        (_, Some(body)) => {
            timeout(request.idle, d.data(&body)).await??;
            body.len() as u64
        }
        (Some((start, end)), None) if end > start => match coding {
            Some(coding) => {
                let file = loaded
                    .base_file
                    .expect("large file handle retained for streaming compression");
                stream_compressed(d, file, loaded.base_id.len, coding, request.idle).await?
            }
            None => {
                if let Some(bytes) = cached_base_bytes {
                    if start == 0 && end == bytes.len() as u64 {
                        let len = bytes.len() as u64;
                        timeout(request.idle, d.data_shared(bytes)).await??;
                        len
                    } else {
                        let slice = &bytes[start as usize..end as usize];
                        timeout(request.idle, d.data(slice)).await??;
                        slice.len() as u64
                    }
                } else {
                    let file = loaded
                        .base_file
                        .expect("file handle retained for streaming");
                    stream(d, file, start, end, request.idle).await?
                }
            }
        },
        _ => 0,
    };
    timeout(request.idle, d.end(b"")).await??;
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: request.keep_alive,
        upstream: None,
    })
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
        CacheHit::Partial {
            payload,
            start,
            end_exclusive,
            total_len,
        } => {
            let content_range = format!("bytes {start}-{}/{total_len}", end_exclusive - 1);
            let slice = &payload.bytes[start as usize..end_exclusive as usize];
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
            let bytes_out = if head_only || payload.bytes.is_empty() {
                0
            } else {
                let len = payload.bytes.len() as u64;
                timeout(request.idle, d.data_shared(payload.bytes)).await??;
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

struct LoadedSidecar {
    coding: Coding,
    id: FileIdentity,
    /// `Some` when freshly read from disk (`<= MAX_CACHED_FILE`); `None` when
    /// either unchanged in cache or streaming from `file`.
    bytes: Option<Vec<u8>>,
    /// Kept open only when `bytes` is `None` and the file is larger than
    /// `MAX_CACHED_FILE` (or not cached).
    file: Option<Arc<std::fs::File>>,
    unchanged_in_cache: bool,
}

struct LoadedFile {
    checked_at: Instant,
    base_id: FileIdentity,
    base_path: PathBuf,
    base_bytes: Option<Vec<u8>>,
    base_file: Option<Arc<std::fs::File>>,
    base_unchanged_in_cache: bool,
    sidecar: Option<LoadedSidecar>,
    /// Number of leading entries in `probe_sidecars` confirmed absent on disk
    /// (all entries before the matched sidecar, or all of them if none matched).
    missing_sidecars: usize,
}

enum BlockingResult {
    File(Box<LoadedFile>),
    AddSlash,
    RemoveSlash,
    NotFound,
}

fn resolve_and_maybe_read(
    spec: &FilesSpec,
    path: &[u8],
    probe_exts: &[&str],
    probe_codings: &[Coding],
    hint: Option<ExistingHint>,
    want_cache_fill: bool,
) -> io::Result<BlockingResult> {
    let checked_at = Instant::now();
    let res = caph_files::resolve::resolve_with_sidecar(
        &caph_files::Options {
            root: &spec.root,
            try_files: &spec.try_files,
            index: &spec.index,
        },
        path,
        probe_exts,
    )?;
    let (base, sidecar) = match res {
        ResolvedWithSidecar::File { base, sidecar } => (base, sidecar),
        ResolvedWithSidecar::AddSlash => return Ok(BlockingResult::AddSlash),
        ResolvedWithSidecar::RemoveSlash => return Ok(BlockingResult::RemoveSlash),
        ResolvedWithSidecar::NotFound => return Ok(BlockingResult::NotFound),
    };
    let base_id = base.identity();
    let base_unchanged = hint.is_some_and(|h| h.base_id == base_id);

    if let Some((idx, sc_open)) = sidecar {
        let coding = probe_codings[idx];
        let sc_id = sc_open.identity();
        let slot = sidecar_slot(coding).expect("sidecar coding has slot");
        let sc_unchanged = base_unchanged
            && want_cache_fill
            && hint.is_some_and(|h| h.sidecar_ids[slot] == Some(sc_id));
        let (bytes, file) = if sc_unchanged {
            (None, None)
        } else if sc_id.len <= MAX_CACHED_FILE {
            let mut buf = Vec::new();
            read_range_into(&sc_open.file, 0, sc_id.len as usize, &mut buf)?;
            (Some(buf), None)
        } else {
            (None, Some(Arc::new(sc_open.file)))
        };
        return Ok(BlockingResult::File(Box::new(LoadedFile {
            checked_at,
            base_id,
            base_path: base.path,
            base_bytes: None,
            base_file: Some(Arc::new(base.file)),
            base_unchanged_in_cache: base_unchanged && hint.is_some_and(|h| h.has_identity),
            sidecar: Some(LoadedSidecar {
                coding,
                id: sc_id,
                bytes,
                file,
                unchanged_in_cache: sc_unchanged,
            }),
            missing_sidecars: idx,
        })));
    }

    // No sidecar matched: read base bytes in the same blocking call if small.
    let base_reuse = base_unchanged && want_cache_fill && hint.is_some_and(|h| h.has_identity);
    let (base_bytes, base_file) = if base_reuse {
        (None, None)
    } else if base_id.len <= MAX_CACHED_FILE {
        let mut buf = Vec::new();
        read_range_into(&base.file, 0, base_id.len as usize, &mut buf)?;
        (Some(buf), None)
    } else {
        (None, Some(Arc::new(base.file)))
    };
    let missing_sidecars = if is_precompressed_extension(&base.path) {
        0
    } else {
        probe_codings.len()
    };
    Ok(BlockingResult::File(Box::new(LoadedFile {
        checked_at,
        base_id,
        base_path: base.path,
        base_bytes,
        base_file,
        base_unchanged_in_cache: base_reuse,
        sidecar: None,
        missing_sidecars,
    })))
}

fn update_cache(
    key: FileCacheKey,
    path: &[u8],
    loaded: &LoadedFile,
    probe_sidecars: &[Coding],
) -> CachedPair {
    let new_base = loaded.base_bytes.as_deref().map(Arc::<[u8]>::from);
    let new_sidecar = loaded
        .sidecar
        .as_ref()
        .and_then(|s| s.bytes.as_deref().map(Arc::<[u8]>::from));

    FILE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let tick = cache.next_tick();
        let map = cache.route_map_or_insert(key);
        let mut delta_bytes: isize = 0;
        let mut added_entry = false;

        let entry = match map.get_mut(path) {
            Some(existing) => {
                if existing.base_id != loaded.base_id {
                    let freed = existing.clear_variants();
                    delta_bytes -= freed as isize;
                    *existing = CachedEntry::new(
                        loaded.checked_at,
                        loaded.base_id,
                        &loaded.base_path,
                        tick,
                    );
                } else {
                    existing.base_checked_at = loaded.checked_at;
                    existing.revalidating_until = None;
                    existing.last_used = tick;
                }
                existing
            }
            None => {
                added_entry = true;
                map.entry(Box::<[u8]>::from(path)).or_insert_with(|| {
                    CachedEntry::new(loaded.checked_at, loaded.base_id, &loaded.base_path, tick)
                })
            }
        };

        if let Some(ref bytes) = new_base {
            delta_bytes += entry.set_identity(Arc::clone(bytes));
        }

        for &missing_coding in &probe_sidecars[..loaded.missing_sidecars] {
            if let Some(slot) = sidecar_slot(missing_coding) {
                delta_bytes += entry.set_sidecar(slot, SidecarState::Missing(loaded.checked_at));
            }
        }

        let out_sidecar = if let Some(ref sc) = loaded.sidecar {
            let slot = sidecar_slot(sc.coding).expect("sidecar coding has slot");
            if let Some(ref bytes) = new_sidecar {
                let etag = encoded_etag_arc(&entry.etag, sc.coding);
                delta_bytes += entry.set_sidecar(
                    slot,
                    SidecarState::Cached(CachedSidecar {
                        id: sc.id,
                        checked_at: loaded.checked_at,
                        bytes: Arc::clone(bytes),
                        etag,
                    }),
                );
                Some(Arc::clone(bytes))
            } else if sc.unchanged_in_cache {
                if let SidecarState::Cached(ref mut existing_sc) = entry.sidecars[slot] {
                    existing_sc.checked_at = loaded.checked_at;
                    Some(Arc::clone(&existing_sc.bytes))
                } else {
                    None
                }
            } else {
                delta_bytes += entry.set_sidecar(slot, SidecarState::TooLarge(loaded.checked_at));
                None
            }
        } else {
            None
        };

        let out_base = new_base.or_else(|| {
            if loaded.base_unchanged_in_cache {
                entry.identity.as_ref().map(Arc::clone)
            } else {
                None
            }
        });

        if added_entry {
            cache.total_entries += 1;
        }
        cache.total_bytes = cache.total_bytes.saturating_add_signed(delta_bytes);
        cache.evict_if_needed(key, path);
        CachedPair {
            base: out_base,
            sidecar: out_sidecar,
        }
    })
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

    #[test]
    fn serves_precompressed_sidecars_head_304_range_and_large_streaming() {
        block_on(async {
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
            assert!(br_etag.ends_with("-br\""), "{br_etag}");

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
                let mut c = cell.borrow_mut();
                c.sync_generation(0);
                c.revalidate = Duration::from_millis(30);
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

            // Restore defaults on this thread.
            FILE_CACHE.with(|cell| {
                let mut c = cell.borrow_mut();
                c.sync_generation(0);
                c.revalidate = REVALIDATE_INTERVAL;
            });
        });
    }

    #[test]
    fn single_flight_revalidation_serves_concurrent_hits_while_one_revalidates() {
        block_on(async {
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
                c.sync_generation(0);
                c.revalidate = Duration::from_millis(20);
            });

            // Warm the entry on this worker thread.
            let mut d1 = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d1, &req).await.unwrap();
            assert_eq!(d1.inner.body, b"BR_PAYLOAD");

            // Let the revalidate window expire.
            tokio::time::sleep(Duration::from_millis(30)).await;

            let cond = Conditions {
                method: b"GET",
                if_match: None,
                if_none_match: None,
                if_modified_since: None,
                if_unmodified_since: None,
                range: None,
                if_range: None,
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

            // First caller after TTL expiry returns None to trigger a single revalidation.
            assert!(try_cache_hit(&query).is_none());
            // Second concurrent caller while revalidation is in flight gets an instant hit.
            assert!(matches!(
                try_cache_hit(&query),
                Some(CacheHit::Full {
                    coding: Some(Coding::Br),
                    ..
                })
            ));

            // Completing a revalidation clears the in-flight lease and refreshes timestamps.
            let mut d2 = CaptureDownstream::new(
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            serve(&mut d2, &req).await.unwrap();
            assert_eq!(d2.inner.body, b"BR_PAYLOAD");

            FILE_CACHE.with(|cell| {
                let mut c = cell.borrow_mut();
                c.sync_generation(0);
                c.revalidate = REVALIDATE_INTERVAL;
            });
        });
    }
}
