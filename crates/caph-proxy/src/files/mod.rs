//! The `files` handler: serves static files with ready packed sidecars
//! (`.zst`, `.br`, `.gz`), conditional and range requests, dynamic compression
//! fallback, and a bounded per thread cache that revalidates against disk.
//!
//! Responses go through the same header rules as every other response, so a
//! site's `responseHeader` lines apply to files too. Files are opened under
//! `caph-files` containment (blocking symlink escapes and hidden dotfiles),
//! cached lazily per thread in an `Arc<Mutex<FileCache>>` (zero cross core
//! contention on pinned workers, safe across Tokio thread migration on HTTP/3,
//! clearing lazily on each thread's next lookup after a config reload), and
//! revalidated on `(dev, ino, len, mtime, ctime)` after [`REVALIDATE_INTERVAL`]
//! (1 second) with non blocking stale while revalidate on worker threads, a
//! cross worker metadata `StatOracle` deduplicating disk stat checks across
//! workers while keeping body buffers worker local, a bounded 250 ms
//! revalidation lease, and a hard 2 second stale serving cap
//! ([`MAX_STALE_AGE`]).
//!
//! Strong entity tags derive from the full local 128 bit `FileIdentity`
//! (`dev`, `ino`, `len`, `mtime`, `ctime`; base plus sidecar for packed
//! variants), so redeploys, metadata changes, or separate hosts produce
//! distinct entity tags even for identical bytes. On older kernels with coarse
//! timestamp ticks, rapid equal length in place overwrites inside one tick can
//! share timestamps. Buffered reads up to [`MAX_CACHED_FILE`] (512 KiB) and
//! buffered dynamic compression reads up to [`BUFFER_COMPRESS_LIMIT`] (1 MiB)
//! verify post read `fstat` with up to [`MAX_STABLE_READ_ATTEMPTS`] retries
//! and otherwise fail closed without publishing stale metadata; larger
//! streamed files and cold `206` range slices stream straight from disk after
//! metadata selection. Completion ordering across updates, evictions,
//! deletions, redirects, rewritten fallbacks, and disk errors is enforced via
//! global monotonic observation sequences and fixed size hashed tombstones
//! (`MAX_TOMBSTONES = 256` plus a rising floor) so delayed completions never
//! resurrect removed or invalidated entries and delayed errors never wipe
//! newer snapshots.

mod cache;
mod resolve;
mod send;
#[cfg(test)]
mod tests;

use std::{
    collections::VecDeque,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use caph_config::{Coding, Encode, FilesSpec, HeaderOp, RequestVars};
use caph_files::Conditions;
use caph_http::io::{Either, race};
use tokio::sync::{Semaphore, oneshot};

pub use self::cache::StaticH2Fields;
use self::cache::record_pre_pin_parallelism;
#[cfg(test)]
pub(crate) use self::cache::worker_cache_budget;
use self::{
    cache::{
        CacheQuery, ExistingHint, FileCache, LoadGuard, PrebuiltHeads, RevalidateGuard,
        SingleFlightLookup, current_cache, front_invalidate_path, invalidate_cache,
        lookup_cache_singleflight, lookup_fast_at, lookup_fast_front, lookup_fast_front_or_plan,
        negotiate_sidecars_memo, register_route_config, update_cache,
    },
    resolve::{
        BlockingResult, OwnedConditions, ResolveInput, ResolveOutcome, resolve_and_maybe_read,
    },
    send::{redirect, send_cache_hit, send_loaded, send_local},
};
use crate::{downstream::Downstream, forward::Outcome, headers, local::Local};

/// Maximum HTTP/1.x cached or buffered static body length sent in a single
/// vectored/coalesced write with zero extra syscalls (covers `.br` sidecars and
/// typical web assets).
pub(crate) const H1_SINGLE_WRITE_LIMIT: usize = 64 * 1024;
/// Chunk size for HTTP/1.x cached/buffered static bodies larger than
/// [`H1_SINGLE_WRITE_LIMIT`], matching `DEFAULT_TCP_NOTSENT_LOWAT` (32 KiB) so
/// slow readers hit TCP write backpressure after the first 32 KiB instead of
/// inflating kernel `sk_wmem` or TLS ciphertext buffers.
pub(crate) const H1_LARGE_CHUNK: usize = 32 * 1024;
/// Initial streaming chunk size for uncached disk and compressed responses so
/// tens of thousands of stalled slow readers hold at most 16 KiB of userspace
/// buffer each.
const INITIAL_STREAM_CHUNK: usize = 16 * 1024;
/// Upper bound for adaptive streaming chunk growth once writes complete within
/// [`STREAM_GROW_THRESHOLD`].
const MAX_STREAM_CHUNK: usize = 64 * 1024;
/// Write completion latency below which adaptive disk/compressed streaming
/// grows its chunk size toward [`MAX_STREAM_CHUNK`].
const STREAM_GROW_THRESHOLD: Duration = Duration::from_millis(50);

/// Returns the HTTP/1.x chunk size for an in-memory static body of `body_len`
/// bytes: bodies `<= 64 KiB` write in one shot, while larger bodies stream in
/// `32 KiB` slices.
#[inline]
pub(crate) const fn h1_static_chunk_size(body_len: usize) -> usize {
    if body_len > H1_SINGLE_WRITE_LIMIT {
        H1_LARGE_CHUNK
    } else {
        H1_SINGLE_WRITE_LIMIT
    }
}

/// Maximum HTTP/1.1 TLS cached static body length sent in a single vectored
/// write (up to 5 full 16 KiB TLS records within the 96 KiB `ServerTls` send
/// buffer limit).
pub(crate) const H1_TLS_SINGLE_WRITE_LIMIT: usize = 80 * 1024;

/// Returns the HTTP/1.1 TLS chunk size for an in-memory static body of
/// `body_len` bytes: bodies `<= 80 KiB` write in one shot (`body_len`), while
/// larger bodies stream in `32 KiB` record aligned slices for slow read safety.
#[inline]
pub(crate) const fn h1_tls_static_chunk_size(body_len: usize) -> usize {
    if body_len <= H1_TLS_SINGLE_WRITE_LIMIT {
        body_len
    } else {
        H1_LARGE_CHUNK
    }
}
/// Files up to this size are compressed in one piece, keeping Content-Length.
const BUFFER_COMPRESS_LIMIT: u64 = 1024 * 1024;
/// Largest file body (uncompressed or precompressed sidecar) kept in the
/// per-worker file cache; larger files stream directly from disk.
const MAX_CACHED_FILE: u64 = 512 * 1024;
/// Bounded retries when post-read `fstat` observes a concurrent in-place edit.
const MAX_STABLE_READ_ATTEMPTS: usize = 3;
/// How often a cached file or sidecar revalidates `(dev, ino, len, mtime, ctime)`
/// against disk.
const REVALIDATE_INTERVAL: Duration = Duration::from_secs(1);
/// Hard cap on how stale an entry may remain while another task holds the
/// revalidation lease; once older than this, requests resolve directly from disk.
const MAX_STALE_AGE: Duration = Duration::from_secs(2);
/// Short bounded revalidation lease while one task revalidates a stale entry
/// on disk so concurrent hits on the same cache do not stampede `spawn_blocking`.
const REVALIDATE_INFLIGHT_WINDOW: Duration = Duration::from_millis(250);
/// Maximum distinct entries kept in one thread's file cache.
const MAX_CACHE_ENTRIES: usize = 1024;
/// Maximum per-slot invalidation tombstones retained in one thread's cache.
const MAX_TOMBSTONES: usize = 256;
/// Total soft memory target divided across workers (clamped per worker).
const TOTAL_CACHE_BUDGET: usize = 128 * 1024 * 1024;
const MIN_WORKER_CACHE_BUDGET: usize = 2 * 1024 * 1024;
const MAX_WORKER_CACHE_BUDGET: usize = 16 * 1024 * 1024;
/// Smaller per-thread budget for non-worker threads (such as main runtime
/// threads driving HTTP/3 or test threads).
const MAIN_THREAD_CACHE_BUDGET: usize = 2 * 1024 * 1024;

/// Maximum worker threads in the process-wide shared static filesystem pool
/// (`clamp(ceil(cpus / 8), 1, 8)` = 8 threads on 64 cores), preventing 64
/// pinned worker Tokio runtimes from spawning 64 separate blocking pools and
/// glibc arenas.
const MAX_FS_POOL_THREADS: usize = 8;
/// Bounded queue capacity for the shared filesystem blocking pool (4096 jobs
/// accommodates simultaneous cold static bursts across 64 pinned workers
/// without overflowing into Tokio connection escalation).
const FS_POOL_QUEUE_CAPACITY: usize = 4096;

type FsJob = Box<dyn FnOnce() + Send + 'static>;

#[inline]
const fn fs_pool_thread_count(cpus: usize) -> usize {
    let scaled = cpus.div_ceil(8);
    if scaled < 1 {
        1
    } else if scaled > MAX_FS_POOL_THREADS {
        MAX_FS_POOL_THREADS
    } else {
        scaled
    }
}

static PRE_PIN_AFFINITY: OnceLock<Arc<[usize]>> = OnceLock::new();
static FS_AFFINITY_WARNED: AtomicBool = AtomicBool::new(false);

/// Captures the inherited process CPU affinity mask and parallelism BEFORE
/// worker threads pin themselves to individual cores so both per worker file
/// cache budgets and the shared `caph-fs-*` pool observe the full original
/// cpuset (`clamp(ceil(original_cpus / 8), 1, 8)` unpinned workers) instead of
/// a single pinned worker's 1 CPU mask.
pub(crate) fn record_pre_pin_affinity(cpus: &[usize]) {
    if !cpus.is_empty() {
        record_pre_pin_parallelism(cpus.len());
        let _ = PRE_PIN_AFFINITY.set(Arc::from(cpus));
    }
}

fn fs_pool_affinity_and_cpus() -> (Option<Arc<[usize]>>, usize) {
    if let Some(mask) = PRE_PIN_AFFINITY.get() {
        return (Some(Arc::clone(mask)), mask.len().max(1));
    }
    let allowed = caph_sys::allowed_cpus();
    if !allowed.is_empty() {
        let len = allowed.len();
        return (Some(Arc::from(allowed.as_slice())), len);
    }
    let cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    (None, cpus.max(1))
}

struct FsPoolState {
    queue: VecDeque<FsJob>,
    closed: bool,
}

/// Process lifetime bounded shared filesystem blocking pool (`caph-fs-*`).
///
/// The process wide singleton intentionally lives for the lifetime of the
/// server process (the OS reclaims its threads on process exit); standalone
/// `FsPool` instances also support coordinated drain and join via [`Drop`].
struct FsPool {
    shared: Arc<(Mutex<FsPoolState>, Condvar)>,
    permits: Arc<Semaphore>,
    #[cfg(test)]
    worker_count: usize,
    handles: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl FsPool {
    fn try_new(
        threads: usize,
        capacity: usize,
        affinity_mask: Option<Arc<[usize]>>,
    ) -> io::Result<Self> {
        Self::try_new_with_spawner(threads, capacity, affinity_mask, |idx, entry| {
            std::thread::Builder::new()
                .name(format!("caph-fs-{idx}"))
                .spawn(entry)
        })
    }

    fn try_new_with_spawner<F>(
        threads: usize,
        capacity: usize,
        affinity_mask: Option<Arc<[usize]>>,
        mut spawn_fn: F,
    ) -> io::Result<Self>
    where
        F: FnMut(
            usize,
            Box<dyn FnOnce() + Send + 'static>,
        ) -> io::Result<std::thread::JoinHandle<()>>,
    {
        let threads = threads.max(1);
        let capacity = capacity.max(1);
        let shared: Arc<(Mutex<FsPoolState>, Condvar)> = Arc::new((
            Mutex::new(FsPoolState {
                queue: VecDeque::with_capacity(capacity.min(256)),
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut handles = Vec::with_capacity(threads);
        let mut last_err: Option<io::Error> = None;
        for idx in 0..threads {
            let worker_shared = Arc::clone(&shared);
            let worker_mask = affinity_mask.as_ref().map(Arc::clone);
            let entry: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
                if let Some(mask) = worker_mask
                    && let Err(e) = caph_sys::set_current_thread_affinity(&mask)
                    && !FS_AFFINITY_WARNED.swap(true, Ordering::Relaxed)
                {
                    caph_obs::warn!("restoring shared fs pool CPU affinity mask failed: {e}");
                }
                let (lock, cvar) = &*worker_shared;
                loop {
                    let job = {
                        let mut guard = match lock.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        while guard.queue.is_empty() && !guard.closed {
                            guard = match cvar.wait(guard) {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                        }
                        if let Some(job) = guard.queue.pop_front() {
                            job
                        } else {
                            break;
                        }
                    };
                    let _ = catch_unwind(AssertUnwindSafe(job));
                }
            });
            match spawn_fn(idx, entry) {
                Ok(handle) => handles.push(handle),
                Err(e) => last_err = Some(e),
            }
        }
        let started = handles.len();
        if started == 0 {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::other("shared fs pool failed to spawn any worker threads")
            }));
        }
        if started < threads
            && let Some(err) = last_err
        {
            caph_obs::warn!(
                "shared fs pool started {started}/{threads} worker threads (last spawn error: {err})"
            );
        }
        Ok(Self {
            shared,
            permits: Arc::new(Semaphore::new(capacity)),
            #[cfg(test)]
            worker_count: started,
            handles: Mutex::new(handles),
        })
    }

    fn try_submit(&self, job: impl FnOnce() + Send + 'static) -> bool {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            return false;
        };
        self.enqueue(Box::new(move || {
            let _permit = permit;
            job();
        }))
        .is_ok()
    }

    async fn run_blocking<R: Send + 'static>(
        &self,
        f: impl FnOnce() -> R + Send + 'static,
    ) -> io::Result<R> {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| io::Error::other("shared fs pool closed"))?;
        let (tx, rx) = oneshot::channel();
        self.enqueue(Box::new(move || {
            let _permit = permit;
            let res = f();
            let _ = tx.send(res);
        }))
        .map_err(|_| io::Error::other("shared fs pool closed"))?;
        rx.await
            .map_err(|_| io::Error::other("shared fs pool task panicked"))
    }

    fn enqueue(&self, job: FsJob) -> Result<(), FsJob> {
        let (lock, cvar) = &*self.shared;
        let mut guard = match lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.closed {
            return Err(job);
        }
        guard.queue.push_back(job);
        drop(guard);
        cvar.notify_one();
        Ok(())
    }
}

impl Drop for FsPool {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.shared;
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.closed = true;
            drop(guard);
            cvar.notify_all();
        }
        let handles = std::mem::take(
            &mut *self
                .handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        let current = std::thread::current().id();
        for handle in handles {
            if handle.thread().id() != current {
                let _ = handle.join();
            }
        }
    }
}

static SHARED_FS_POOL: OnceLock<FsPool> = OnceLock::new();
static SHARED_FS_POOL_INIT: Mutex<()> = Mutex::new(());

#[cfg(test)]
thread_local! {
    static TEST_REJECT_FS_BG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_FAIL_FS_POOL_INIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(super) fn with_test_reject_fs_bg<R>(f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_REJECT_FS_BG.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_REJECT_FS_BG.with(|c| c.replace(true));
    let _guard = Guard(prev);
    f()
}

#[cfg(test)]
fn with_test_fail_fs_pool_init<R>(f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_FAIL_FS_POOL_INIT.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_FAIL_FS_POOL_INIT.with(|c| c.replace(true));
    let _guard = Guard(prev);
    f()
}

fn shared_fs_pool() -> io::Result<&'static FsPool> {
    #[cfg(test)]
    if TEST_FAIL_FS_POOL_INIT.with(|c| c.get()) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "simulated fs pool thread exhaustion",
        ));
    }
    if let Some(pool) = SHARED_FS_POOL.get() {
        return Ok(pool);
    }
    let _init_guard = SHARED_FS_POOL_INIT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(pool) = SHARED_FS_POOL.get() {
        return Ok(pool);
    }
    let (affinity_mask, cpus) = fs_pool_affinity_and_cpus();
    match FsPool::try_new(
        fs_pool_thread_count(cpus),
        FS_POOL_QUEUE_CAPACITY,
        affinity_mask,
    ) {
        Ok(pool) => {
            let _ = SHARED_FS_POOL.set(pool);
            Ok(SHARED_FS_POOL
                .get()
                .expect("shared fs pool initialized immediately above"))
        }
        Err(e) => {
            caph_obs::warn!("shared fs pool failed to initialize any worker threads: {e}");
            Err(e)
        }
    }
}

/// Fire and forget submission onto the process wide bounded FS blocking pool.
///
/// Once the singleton pool is initialized, steady state queue admission is
/// nonblocking (`try_acquire_owned` on the bounded semaphore) and returns
/// `false` immediately when the queue is full so callers' RAII guards can
/// release leases and fall back or escalate cleanly. First use and retries
/// after a failed initialization enter `shared_fs_pool()`, which acquires
/// `SHARED_FS_POOL_INIT` and spawns worker threads synchronously before
/// publishing the singleton; if zero worker threads can be spawned, submission
/// returns `false` without publishing an empty pool.
pub(crate) fn try_submit_fs_bg(job: impl FnOnce() + Send + 'static) -> bool {
    #[cfg(test)]
    if TEST_REJECT_FS_BG.with(|c| c.get()) {
        return false;
    }
    let Ok(pool) = shared_fs_pool() else {
        return false;
    };
    pool.try_submit(job)
}

async fn run_fs_blocking_on<R: Send + 'static>(
    pool: io::Result<&FsPool>,
    f: impl FnOnce() -> R + Send + 'static,
) -> io::Result<R> {
    match pool {
        Ok(pool) => pool.run_blocking(f).await,
        Err(err) => Err(err),
    }
}

/// Executes blocking filesystem work `f` on the process wide bounded FS
/// blocking pool (`clamp(ceil(cpus / 8), 1, 8)` threads), remaining cleanly
/// cancellable while awaiting a queue permit.
///
/// First use and retries after a startup failure initialize the singleton pool
/// synchronously under `SHARED_FS_POOL_INIT`. If pool initialization cannot
/// spawn any worker threads, this returns the resulting `io::Error` directly
/// without panicking or falling back to `tokio::task::spawn_blocking`.
pub(crate) async fn run_fs_blocking<R: Send + 'static>(
    f: impl FnOnce() -> R + Send + 'static,
) -> io::Result<R> {
    run_fs_blocking_on(shared_fs_pool(), f).await
}

/// Global monotonic filesystem observation counter used to order cache
/// publishes and invalidations across overlapping blocking reads.
static NEXT_OBS_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(super) fn next_obs_seq() -> u64 {
    NEXT_OBS_SEQ.fetch_add(1, Ordering::SeqCst)
}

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

/// Query for [`try_fast_static_hit`], shared by HTTP/1.1, inline HTTP/2, and
/// inline HTTP/3.
pub struct FastStaticQuery<'a> {
    pub key: FileCacheKey,
    /// Canonical decoded request path.
    pub path: &'a [u8],
    pub head_only: bool,
    pub can_stream: bool,
    pub accept_encoding: Option<&'a [u8]>,
    pub encode: Option<&'a Encode>,
    pub rules: &'a [HeaderOp],
}

/// Ready-to-emit cached `200 OK` static file variant from [`try_fast_static_hit`].
#[derive(Clone)]
pub struct FastStaticHit {
    pub(super) heads: PrebuiltHeads,
    /// Cached body bytes for non-empty `GET` responses (`None` for `HEAD` or
    /// 0-byte files).
    pub body: Option<Arc<[u8]>>,
    pub body_len: u64,
}

impl FastStaticHit {
    /// Preformatted HTTP/1.1 status line and static header lines (excluding
    /// `date`, `Alt-Svc`, `Connection: close`, and trailing `\r\n`).
    #[inline]
    pub fn h1_head(&self) -> &[u8] {
        self.heads.h1()
    }

    /// Pre-encoded stateless HPACK header block (`:status: 200`, static fields,
    /// and `content-length`, excluding `date` and `alt-svc`).
    #[inline]
    pub fn h2_head(&self) -> &[u8] {
        self.heads.h2()
    }

    /// Monotonic unique identity for this cached header set (zero ABA risk).
    #[inline]
    pub fn head_id(&self) -> u64 {
        self.heads.head_id()
    }

    /// Borrowed zero-allocation iterator over HTTP/2 response `(name, value)`
    /// pairs for dynamic HPACK encoding (without `:status` or `date`),
    /// conditionally omitting `content-length` when `!include_content_length`
    /// and optionally appending `alt-svc`.
    #[inline]
    pub fn h2_fields<'a>(
        &'a self,
        include_content_length: bool,
        alt_svc: Option<&'a [u8]>,
    ) -> Option<StaticH2Fields<'a>> {
        self.heads.h2_fields(include_content_length, alt_svc)
    }

    /// Precomputed conservative HPACK header-block upper bound (in bytes)
    /// covering worst-case dynamic table size updates, `:status: 200`, all
    /// static fields (with or without `content-length`), literal `date`, and
    /// optional trailing `alt-svc`.
    #[inline]
    pub fn h2_dyn_header_upper_bound(
        &self,
        include_content_length: bool,
        alt_svc_header: Option<&[u8]>,
    ) -> usize {
        self.heads
            .h2_dyn_header_upper_bound(include_content_length, alt_svc_header)
    }

    /// Pre-encoded stateless QPACK field lines (`:status: 200`, static fields,
    /// and `content-length`, excluding `STATELESS_PREFIX` and `date`).
    #[inline]
    pub fn h3_head(&self) -> &[u8] {
        self.heads.h3()
    }

    /// RFC 9114 section 4.2.2 uncompressed field-section size of [`Self::h3_head`]
    /// (excluding `date`, which adds 65 bytes).
    #[inline]
    pub fn h3_field_section_size(&self) -> usize {
        self.heads.h3_field_section_size()
    }

    #[cfg(test)]
    pub(crate) fn heads_strong_count(&self) -> usize {
        self.heads.strong_count()
    }
}

/// Result of [`try_fast_static_hit_or_plan`], avoiding per hit atomic
/// `Arc<PrebuiltHeads>` reference count churn whenever the caller already holds
/// a valid header replay plan for `cached.head_id()`.
pub enum FastStaticPlanHit<P> {
    /// Caller's plan resolver matched `cached.head_id()` inside the read only
    /// front cache borrow without cloning `PrebuiltHeads`.
    Planned {
        plan: P,
        body: Option<Arc<[u8]>>,
        body_len: u64,
    },
    /// Plan cache missed or entry came from the backing `FILE_CACHE` fallback;
    /// caller receives the full [`FastStaticHit`].
    Full(FastStaticHit),
}

/// Attempts a zero-disk, zero-spawn static file hit from the current worker's
/// lock-free `StaticFrontCache` and `AcceptEncodingMemo`, falling back to the
/// authoritative `FILE_CACHE` on miss or lease expiry while enforcing the exact
/// same generation, staleness ([`REVALIDATE_INTERVAL`],
/// [`REVALIDATE_INFLIGHT_WINDOW`], [`MAX_STALE_AGE`]), sidecar negotiation,
/// dynamic compression, and body residency invariants as [`serve`].
///
/// Returns `None` on any miss, when `age >= MAX_STALE_AGE` (hard fail closed),
/// for the single leader crossing [`REVALIDATE_INTERVAL`] on non worker
/// threads without background SWR (while worker threads refresh inline from
/// `StatOracle` or serve warm hits inline during `[eff_revalidate,
/// MAX_STALE_AGE)` with at most one deduplicated background revalidation),
/// unchecked sidecar, dynamic compression candidate, uncached body
/// (`> MAX_CACHED_FILE`), or non static header rule so callers fall seamlessly
/// through to [`serve`].
pub fn try_fast_static_hit(
    q: &FastStaticQuery<'_>,
    now: std::time::Instant,
) -> Option<FastStaticHit> {
    if !headers::is_static_response_rules(q.rules) {
        return None;
    }
    lookup_fast_front(q, now)
}

/// Like [`try_fast_static_hit`], but invokes `resolve_plan(head_id, body_len)`
/// while holding only a shared read only borrow of `FRONT_CACHE`. When
/// `resolve_plan` returns `Some(plan)`, skips cloning `Arc<PrebuiltHeads>` and
/// returns [`FastStaticPlanHit::Planned`].
///
/// `resolve_plan` must be a pure connection local lookup that never re enters
/// `FRONT_CACHE`.
pub fn try_fast_static_hit_or_plan<P>(
    q: &FastStaticQuery<'_>,
    now: std::time::Instant,
    resolve_plan: impl FnMut(u64, u64) -> Option<P>,
) -> Option<FastStaticPlanHit<P>> {
    if !headers::is_static_response_rules(q.rules) {
        return None;
    }
    lookup_fast_front_or_plan(q, now, resolve_plan)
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

/// Owned body source guaranteed to survive cache eviction, replacement, or
/// config reloads across every `.await` point.
pub(super) enum OwnedBody {
    Memory(Arc<[u8]>),
    File(Arc<std::fs::File>),
    Empty,
}

#[inline]
pub(super) fn sidecar_slot(coding: Coding) -> Option<usize> {
    match coding {
        Coding::Zstd => Some(0),
        Coding::Br => Some(1),
        Coding::Gzip => Some(2),
        Coding::Deflate => None,
    }
}

/// Ordered list of precompressed sidecar codings the client accepts (`q > 0`),
/// descending by client q-value with site preference breaking ties, backed by
/// the worker-local [`AcceptEncodingMemo`](caph_files::front::AcceptEncodingMemo).
fn negotiate_sidecars(
    encode: Option<&Encode>,
    accept_encoding: Option<&[u8]>,
) -> ([Coding; Coding::ALL.len()], usize) {
    negotiate_sidecars_memo(encode, accept_encoding)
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

    // Fast path: check the current thread's disk-following file cache before
    // touching any blocking thread or filesystem syscall, coalescing
    // concurrent cold misses per worker via a bounded single-flight slot.
    let (origin_cache, hint, guard, load_guard) = if let Some(cache_key) = request.cache_key {
        let origin_cache = current_cache();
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
        let query = CacheQuery {
            key: cache_key,
            path: request.path,
            head_only,
            can_stream: d.can_stream(),
            conditions: &conditions,
            accept_encoding,
            encode: request.encode,
            sidecar_cands,
        };
        match lookup_cache_singleflight(&origin_cache, &query, true) {
            SingleFlightLookup::Hit(hit) => {
                return send_cache_hit(d, request, head_only, hit).await;
            }
            SingleFlightLookup::Miss {
                hint,
                guard,
                load_guard,
            } => (Some(origin_cache), hint, guard, load_guard),
            SingleFlightLookup::Wait(waiter) => {
                Box::pin(waiter.wait()).await;
                match lookup_cache_singleflight(&origin_cache, &query, false) {
                    SingleFlightLookup::Hit(hit) => {
                        return send_cache_hit(d, request, head_only, hit).await;
                    }
                    SingleFlightLookup::Miss {
                        hint,
                        guard,
                        load_guard,
                    } => (Some(origin_cache), hint, guard, load_guard),
                    SingleFlightLookup::Wait(_) => (Some(origin_cache), None, None, None),
                }
            }
        }
    } else {
        (None, None, None, None)
    };

    Box::pin(serve_miss(
        d,
        request,
        head_only,
        sidecar_buf,
        sidecar_n,
        origin_cache,
        hint,
        guard,
        load_guard,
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
    origin_cache: Option<Arc<Mutex<FileCache>>>,
    hint: Option<Box<ExistingHint>>,
    mut guard: Option<RevalidateGuard>,
    mut load_guard: Option<LoadGuard>,
) -> io::Result<Outcome> {
    let owned_conditions = OwnedConditions::from_head(d.head());
    let accept_encoding = request
        .encode
        .and_then(|_| d.head().header(b"accept-encoding").map(Box::<[u8]>::from));
    let encode_cfg = request.encode.cloned();
    let can_stream = d.can_stream();
    let spec = request.spec.clone();
    let path = request.path.to_vec();

    let ResolveOutcome { result, done_seq } = run_fs_blocking(move || {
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
    .await?;

    let guard_token = guard.as_ref().map(|g| g.token);
    let loaded = match result {
        Ok(BlockingResult::File(loaded)) => *loaded,
        Ok(BlockingResult::NotFound) => {
            if let (Some(cache), Some(cache_key)) = (&origin_cache, request.cache_key) {
                invalidate_cache(cache, cache_key, request.path, done_seq, guard_token);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            if let Some(lg) = load_guard.take() {
                lg.finish();
            }
            return send_local(d, &Local::error(404, None), request).await;
        }
        Ok(BlockingResult::AddSlash) => {
            if let (Some(cache), Some(cache_key)) = (&origin_cache, request.cache_key) {
                invalidate_cache(cache, cache_key, request.path, done_seq, guard_token);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            if let Some(lg) = load_guard.take() {
                lg.finish();
            }
            return redirect(d, request, &format!("{}/", request.encoded)).await;
        }
        Ok(BlockingResult::RemoveSlash) => {
            if let (Some(cache), Some(cache_key)) = (&origin_cache, request.cache_key) {
                invalidate_cache(cache, cache_key, request.path, done_seq, guard_token);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            if let Some(lg) = load_guard.take() {
                lg.finish();
            }
            let trimmed = request.encoded.strip_suffix('/').unwrap_or(request.encoded);
            return redirect(d, request, trimmed).await;
        }
        Err(e) => {
            // Fail closed on filesystem/I/O errors and persistent concurrent
            // mutation: invalidate on the originating cache (ordered by
            // `done_seq`) so subsequent requests never keep serving stale 200s.
            if let (Some(cache), Some(cache_key)) = (&origin_cache, request.cache_key) {
                invalidate_cache(cache, cache_key, request.path, done_seq, guard_token);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            if let Some(lg) = load_guard.take() {
                lg.finish();
            }
            caph_obs::error!("files {}: {e}", request.spec.root.display());
            return send_local(d, &Local::error(500, None), request).await;
        }
    };

    if let (Some(cache), Some(cache_key)) = (&origin_cache, request.cache_key) {
        if loaded.rewritten {
            // Do not cache `try_files` rewritten fallbacks (for example SPA
            // catch-alls `/random -> /index.html`); invalidate any stale direct
            // entry under `request.path` instead.
            invalidate_cache(cache, cache_key, request.path, loaded.done_seq, guard_token);
        } else {
            register_route_config(
                cache,
                cache_key,
                request.spec,
                request.rules,
                request.encode,
            );
            update_cache(
                cache,
                cache_key,
                request.path,
                &loaded,
                &sidecar_buf[..sidecar_n],
                request.rules,
                guard_token,
            );
        }
        if let Some(mut g) = guard.take() {
            g.disarm();
        }
    }
    if let Some(lg) = load_guard.take() {
        lg.finish();
    }

    send_loaded(d, request, head_only, loaded).await
}

/// Completion outcome for an asynchronous cold or stale static file load
/// submitted from [`crate::h2::reactor::H2Reactor`] onto the shared bounded FS
/// pool without escalating the HTTP/2 connection to Tokio.
pub(crate) enum H2StaticLoadOutcome {
    /// Fresh `200 OK` cacheable static variant (`body` holds full bytes for
    /// `GET`; `HEAD` waiters ignore `body`), with the worker's `FileCache`
    /// already updated.
    Hit(FastStaticHit),
    /// Request requires the full async [`serve`] path (for example `404`,
    /// directory redirect, `try_files` rewrite, on the fly dynamic
    /// compression, uncached `> MAX_CACHED_FILE` streaming file, or I/O error).
    FallbackToSlowPath,
}

/// Immediate start result of [`try_start_h2_static_load`].
pub(crate) enum H2StaticLoadStart {
    /// Entry was already warm in the worker's `FileCache` (e.g. just filled by
    /// a concurrent load) and can be answered immediately with zero FS work.
    Immediate(FastStaticHit),
    /// Submitted cleanly onto the process wide bounded FS blocking pool via
    /// [`try_submit_fs_bg`]; `on_complete` is guaranteed to run exactly once.
    Submitted,
    /// Shared FS pool queue is currently saturated or route is ineligible;
    /// caller should fall back to Tokio escalation cleanly.
    Fallback,
}

/// Parameters for [`try_start_h2_static_load`].
pub(crate) struct H2StaticLoadRequest<'a> {
    pub(crate) spec: &'a FilesSpec,
    pub(crate) key: FileCacheKey,
    pub(crate) path: &'a [u8],
    pub(crate) accept_encoding: Option<&'a [u8]>,
    pub(crate) encode: Option<&'a Encode>,
    pub(crate) rules: &'a [HeaderOp],
}

/// Invalidates `path` in the current worker thread's lock free `FRONT_CACHE`.
pub(crate) fn invalidate_front_cache_path(key: FileCacheKey, path: &[u8]) {
    front_invalidate_path(key, path);
}

struct CompletionDropGuard<F: FnOnce(H2StaticLoadOutcome)> {
    on_complete: Option<F>,
}

impl<F: FnOnce(H2StaticLoadOutcome)> CompletionDropGuard<F> {
    fn finish(mut self, outcome: H2StaticLoadOutcome) {
        if let Some(f) = self.on_complete.take() {
            f(outcome);
        }
    }
}

impl<F: FnOnce(H2StaticLoadOutcome)> Drop for CompletionDropGuard<F> {
    fn drop(&mut self) {
        if let Some(f) = self.on_complete.take() {
            f(H2StaticLoadOutcome::FallbackToSlowPath);
        }
    }
}

/// Starts a nonblocking cold or stale static file load for `H2Reactor` on the
/// shared bounded FS blocking pool ([`try_submit_fs_bg`]), updating the
/// originating worker's `FileCache` and `StatOracle` with the exact same
/// single flight, sequence ordering, and `MAX_STALE_AGE` invariants as
/// [`serve`].
pub(crate) fn try_start_h2_static_load<F>(
    req: &H2StaticLoadRequest<'_>,
    on_complete: F,
) -> H2StaticLoadStart
where
    F: FnOnce(H2StaticLoadOutcome) + Send + 'static,
{
    if !headers::is_static_response_rules(req.rules) {
        return H2StaticLoadStart::Fallback;
    }
    let (sidecar_buf, sidecar_n) = negotiate_sidecars(req.encode, req.accept_encoding);
    let sidecar_cands = &sidecar_buf[..sidecar_n];
    let origin_cache = current_cache();
    let conditions = Conditions {
        method: b"GET",
        if_match: None,
        if_none_match: None,
        if_modified_since: None,
        if_unmodified_since: None,
        range: None,
        if_range: None,
    };
    let query = CacheQuery {
        key: req.key,
        path: req.path,
        head_only: false,
        can_stream: true,
        conditions: &conditions,
        accept_encoding: req.accept_encoding,
        encode: req.encode,
        sidecar_cands,
    };

    // Pass `coalesce = false` because `H2Reactor` already deduplicates all
    // concurrent waiters per worker without blocking on an async `Notify`.
    let (hint, mut guard, mut load_guard) =
        match lookup_cache_singleflight(&origin_cache, &query, false) {
            SingleFlightLookup::Hit(_) => {
                let fast_q = FastStaticQuery {
                    key: req.key,
                    path: req.path,
                    head_only: false,
                    can_stream: true,
                    accept_encoding: req.accept_encoding,
                    encode: req.encode,
                    rules: req.rules,
                };
                return match lookup_fast_at(
                    &origin_cache,
                    &fast_q,
                    sidecar_cands,
                    std::time::Instant::now(),
                ) {
                    Some(hit) => H2StaticLoadStart::Immediate(hit),
                    None => H2StaticLoadStart::Fallback,
                };
            }
            SingleFlightLookup::Miss {
                hint,
                guard,
                load_guard,
            } => (hint, guard, load_guard),
            SingleFlightLookup::Wait(_) => (None, None, None),
        };

    let spec = req.spec.clone();
    let cache_key = req.key;
    let path = req.path.to_vec();
    let accept_encoding = req.accept_encoding.map(Box::<[u8]>::from);
    let encode_cfg = req.encode.cloned();
    let rules: Arc<[HeaderOp]> = Arc::from(req.rules);
    let mut on_complete_opt = Some(on_complete);

    let submitted = try_submit_fs_bg(move || {
        let done_guard = CompletionDropGuard {
            on_complete: on_complete_opt.take(),
        };
        let owned_conditions = OwnedConditions {
            method: Box::from(&b"GET"[..]),
            if_match: None,
            if_none_match: None,
            if_modified_since: None,
            if_unmodified_since: None,
            range: None,
            if_range: None,
        };
        let ResolveOutcome { result, done_seq } = resolve_and_maybe_read(&ResolveInput {
            spec: &spec,
            path: &path,
            sidecar_cands: &sidecar_buf[..sidecar_n],
            conditions: &owned_conditions,
            accept_encoding: accept_encoding.as_deref(),
            encode: encode_cfg.as_ref(),
            can_stream: true,
            hint,
        });
        let guard_token = guard.as_ref().map(|g| g.token);
        let outcome = match result {
            Ok(BlockingResult::File(loaded)) => {
                if loaded.rewritten {
                    invalidate_cache(
                        &origin_cache,
                        cache_key,
                        &path,
                        loaded.done_seq,
                        guard_token,
                    );
                    if let Some(mut g) = guard.take() {
                        g.disarm();
                    }
                    if let Some(lg) = load_guard.take() {
                        lg.finish();
                    }
                    H2StaticLoadOutcome::FallbackToSlowPath
                } else {
                    register_route_config(
                        &origin_cache,
                        cache_key,
                        &spec,
                        &rules,
                        encode_cfg.as_ref(),
                    );
                    update_cache(
                        &origin_cache,
                        cache_key,
                        &path,
                        &loaded,
                        &sidecar_buf[..sidecar_n],
                        &rules,
                        guard_token,
                    );
                    if let Some(mut g) = guard.take() {
                        g.disarm();
                    }
                    if let Some(lg) = load_guard.take() {
                        lg.finish();
                    }
                    let fast_q = FastStaticQuery {
                        key: cache_key,
                        path: &path,
                        head_only: false,
                        can_stream: true,
                        accept_encoding: accept_encoding.as_deref(),
                        encode: encode_cfg.as_ref(),
                        rules: &rules,
                    };
                    match lookup_fast_at(
                        &origin_cache,
                        &fast_q,
                        &sidecar_buf[..sidecar_n],
                        std::time::Instant::now(),
                    ) {
                        Some(hit) => H2StaticLoadOutcome::Hit(hit),
                        None => H2StaticLoadOutcome::FallbackToSlowPath,
                    }
                }
            }
            Ok(
                BlockingResult::NotFound | BlockingResult::AddSlash | BlockingResult::RemoveSlash,
            )
            | Err(_) => {
                invalidate_cache(&origin_cache, cache_key, &path, done_seq, guard_token);
                if let Some(mut g) = guard.take() {
                    g.disarm();
                }
                if let Some(lg) = load_guard.take() {
                    lg.finish();
                }
                H2StaticLoadOutcome::FallbackToSlowPath
            }
        };
        done_guard.finish(outcome);
    });

    if submitted {
        H2StaticLoadStart::Submitted
    } else {
        H2StaticLoadStart::Fallback
    }
}

#[cfg(test)]
mod fs_pool_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::{
        FsPool, fs_pool_affinity_and_cpus, fs_pool_thread_count, record_pre_pin_affinity,
        run_fs_blocking, run_fs_blocking_on, try_submit_fs_bg, with_test_fail_fs_pool_init,
    };

    #[test]
    fn fs_pool_thread_sizing_matches_clamp_ceil_cpus_div_8() {
        assert_eq!(fs_pool_thread_count(0), 1);
        assert_eq!(fs_pool_thread_count(1), 1);
        assert_eq!(fs_pool_thread_count(8), 1);
        assert_eq!(fs_pool_thread_count(9), 2);
        assert_eq!(fs_pool_thread_count(16), 2);
        assert_eq!(fs_pool_thread_count(32), 4);
        assert_eq!(fs_pool_thread_count(64), 8);
        assert_eq!(fs_pool_thread_count(128), 8);
    }

    #[test]
    fn fs_pool_enforces_bounded_queue_and_isolates_panics() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Dedicated small pool (1 thread, capacity 2) to test exact queue bound
            // and panic recovery deterministically.
            let pool = FsPool::try_new(1, 2, None).unwrap();
            let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
            let started = Arc::new(AtomicUsize::new(0));
            let s1 = Arc::clone(&started);
            assert!(pool.try_submit(move || {
                s1.fetch_add(1, Ordering::SeqCst);
                let _ = gate_rx.recv();
            }));
            // Wait until job 1 is running so it holds permit 1.
            while started.load(Ordering::SeqCst) == 0 {
                std::thread::yield_now();
            }
            // Job 2 occupies permit 2; job 3 must be rejected cleanly without blocking.
            let ran2 = Arc::new(AtomicUsize::new(0));
            let r2 = Arc::clone(&ran2);
            assert!(pool.try_submit(move || {
                r2.fetch_add(1, Ordering::SeqCst);
            }));
            assert!(
                !pool.try_submit(|| {}),
                "try_submit must reject nonblockingly when bounded queue is full"
            );

            // Release job 1 and verify job 2 completes and pool accepts new jobs.
            let _ = gate_tx.send(());
            let val = pool.run_blocking(|| 42usize).await.unwrap();
            assert_eq!(val, 42);
            assert_eq!(ran2.load(Ordering::SeqCst), 1);

            // A panicking task returns Err without killing the pool thread.
            let err = pool
                .run_blocking(|| -> usize { panic!("intentional fs pool panic") })
                .await
                .unwrap_err();
            assert!(err.to_string().contains("panicked"));
            assert_eq!(pool.run_blocking(|| 99usize).await.unwrap(), 99);

            // Shared process-wide pool handles both async blocking and bg tasks cleanly.
            let done = Arc::new(AtomicUsize::new(0));
            let d = Arc::clone(&done);
            assert!(try_submit_fs_bg(move || {
                d.fetch_add(1, Ordering::SeqCst);
            }));
            assert_eq!(run_fs_blocking(|| 7usize).await.unwrap(), 7);
            while done.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
    }

    #[test]
    fn fs_pool_zero_worker_init_fails_cleanly_and_partial_spawn_still_runs_work() {
        // 1. If every thread spawn fails, FsPool::try_new_with_spawner MUST
        //    return Err instead of publishing a 0 worker pool that strands work.
        let err = match FsPool::try_new_with_spawner(4, 16, None, |_, _| {
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "simulated EAGAIN",
            ))
        }) {
            Ok(_) => panic!("0 spawned workers must fail cleanly"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        // 2. Partial startup (1 of 4 spawns succeeds) returns a live 1 worker
        //    pool that executes work cleanly and joins cleanly on Drop.
        let pool = FsPool::try_new_with_spawner(4, 8, None, |idx, entry| {
            if idx == 0 {
                std::thread::Builder::new()
                    .name("caph-fs-partial-0".to_owned())
                    .spawn(entry)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated partial EAGAIN",
                ))
            }
        })
        .expect("partial startup with >= 1 worker must succeed");
        assert_eq!(pool.worker_count, 1);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = rt.block_on(pool.run_blocking(|| 123usize)).unwrap();
        assert_eq!(out, 123);
        drop(pool);
    }

    #[test]
    fn fs_pool_captures_pre_pin_affinity_and_restores_mask_on_pool_threads() {
        let initial_cpus = caph_sys::allowed_cpus();
        assert!(!initial_cpus.is_empty());
        record_pre_pin_affinity(&initial_cpus);
        let (captured_mask, captured_cpus) = fs_pool_affinity_and_cpus();
        assert!(captured_cpus >= 1);
        assert!(captured_mask.is_some());

        // Spawn a helper thread pinned to a single CPU and initialize a
        // dedicated FsPool from that pinned thread using the captured original
        // affinity mask: the pool thread must restore the full mask rather than
        // inheriting the single pinned CPU.
        let mask_for_pool = Arc::<[usize]>::from(initial_cpus.as_slice());
        let expected_cpus = initial_cpus.clone();
        let observed = std::thread::spawn(move || {
            let _ = caph_sys::pin_current_thread_to_cpu(expected_cpus[0]);
            let pool = FsPool::try_new(1, 4, Some(mask_for_pool)).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            assert!(pool.try_submit(move || {
                let _ = tx.send(caph_sys::allowed_cpus());
            }));
            let pool_cpus = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            drop(pool);
            pool_cpus
        })
        .join()
        .unwrap();
        assert_eq!(
            observed, initial_cpus,
            "caph-fs-* pool thread must restore the pre pinning CPU affinity mask"
        );
    }

    #[test]
    fn run_fs_blocking_returns_err_without_panicking_when_pool_init_fails() {
        use std::{
            pin::pin,
            sync::atomic::AtomicBool,
            task::{Context, Poll, Waker},
        };

        // 1. Even with NO Tokio runtime active on this thread, `run_fs_blocking`
        //    resolves on the first poll to `Err(WouldBlock)` without panicking
        //    or touching `tokio::task::spawn_blocking`.
        let ran = Arc::new(AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);
        let poll_res = with_test_fail_fs_pool_init(|| {
            let fut = pin!(run_fs_blocking(move || {
                ran_clone.store(true, Ordering::SeqCst);
                42usize
            }));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            fut.poll(&mut cx)
        });
        match poll_res {
            Poll::Ready(Err(err)) => {
                assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            }
            other => panic!("expected Poll::Ready(Err(WouldBlock)), got {other:?}"),
        }
        assert!(!ran.load(Ordering::SeqCst));

        // 2. Background submission also rejects cleanly without running the job.
        let bg_ran = Arc::new(AtomicBool::new(false));
        let bg_ran_clone = Arc::clone(&bg_ran);
        let submitted = with_test_fail_fs_pool_init(|| {
            try_submit_fs_bg(move || {
                bg_ran_clone.store(true, Ordering::SeqCst);
            })
        });
        assert!(!submitted);
        assert!(!bg_ran.load(Ordering::SeqCst));

        // 3. Direct helper preserves exact OS error kinds from pool initialization.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(run_fs_blocking_on(
                Err(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "simulated ENOMEM",
                )),
                || 7usize,
            ))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::OutOfMemory);
    }

    #[test]
    fn fs_pool_drop_from_own_worker_thread_skips_self_join_without_panicking() {
        for worker_count in [1usize, 2usize] {
            let pool = Arc::new(FsPool::try_new(worker_count, 4, None).unwrap());
            let (armed_tx, armed_rx) = std::sync::mpsc::channel::<()>();
            let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

            let pool_in_job = Arc::clone(&pool);
            assert!(pool.try_submit(move || {
                let _ = armed_tx.send(());
                let _ = go_rx.recv();
                assert_eq!(
                    Arc::strong_count(&pool_in_job),
                    1,
                    "worker job must drop the final Arc<FsPool>"
                );
                drop(pool_in_job);
                let _ = done_tx.send(());
            }));

            armed_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("worker job should start");
            drop(pool);
            let _ = go_tx.send(());
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("dropping FsPool from its own worker thread must not panic on self join");
        }
    }
}
