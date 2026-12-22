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
//! (1 second) with a bounded 250 ms revalidation lease and a hard 2 second
//! stale serving cap ([`MAX_STALE_AGE`]).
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
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use caph_config::{Coding, Encode, FilesSpec, HeaderOp, RequestVars};
use caph_files::Conditions;
use caph_http::io::{Either, race};

use self::{
    cache::{
        CacheLookup, CacheQuery, ExistingHint, FileCache, PrebuiltHeads, RevalidateGuard,
        current_cache, invalidate_cache, lookup_cache, lookup_fast_at, update_cache,
        with_current_cache,
    },
    resolve::{
        BlockingResult, OwnedConditions, ResolveInput, ResolveOutcome, resolve_and_maybe_read,
    },
    send::{redirect, send_cache_hit, send_loaded, send_local},
};
use crate::{downstream::Downstream, encode, forward::Outcome, headers, local::Local};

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

/// Default preference order for ready packed sidecars when a site has no
/// `compress` directive (or for sidecar codings not explicitly listed).
const SIDECAR_DEFAULT: [Coding; 3] = [Coding::Zstd, Coding::Br, Coding::Gzip];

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
}

/// Attempts a zero-disk, zero-spawn static file hit from the current worker's
/// `FILE_CACHE`, enforcing the exact same generation, staleness
/// ([`REVALIDATE_INTERVAL`], [`REVALIDATE_INFLIGHT_WINDOW`], [`MAX_STALE_AGE`]),
/// sidecar negotiation, dynamic compression, and body residency invariants as
/// [`serve`].
///
/// Returns `None` on any miss, stale entry needing revalidation, unchecked
/// sidecar, dynamic compression candidate, uncached body (`> MAX_CACHED_FILE`),
/// or non-static header rule so callers fall seamlessly through to [`serve`].
pub fn try_fast_static_hit(
    q: &FastStaticQuery<'_>,
    now: std::time::Instant,
) -> Option<FastStaticHit> {
    if !headers::is_static_response_rules(q.rules) {
        return None;
    }
    let (sidecar_buf, sidecar_n) = negotiate_sidecars(q.encode, q.accept_encoding);
    let sidecar_cands = &sidecar_buf[..sidecar_n];
    with_current_cache(|cache_arc| lookup_fast_at(cache_arc, q, sidecar_cands, now))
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
    // touching any blocking thread or filesystem syscall.
    let (origin_cache, hint, guard) = if let Some(cache_key) = request.cache_key {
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
        match lookup_cache(
            &origin_cache,
            &CacheQuery {
                key: cache_key,
                path: request.path,
                head_only,
                can_stream: d.can_stream(),
                conditions: &conditions,
                accept_encoding,
                encode: request.encode,
                sidecar_cands,
            },
        ) {
            CacheLookup::Hit(hit) => return send_cache_hit(d, request, head_only, hit).await,
            CacheLookup::Miss { hint, guard } => (Some(origin_cache), hint, guard),
        }
    } else {
        (None, None, None)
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
) -> io::Result<Outcome> {
    let owned_conditions = OwnedConditions::from_head(d.head());
    let accept_encoding = request
        .encode
        .and_then(|_| d.head().header(b"accept-encoding").map(Box::<[u8]>::from));
    let encode_cfg = request.encode.cloned();
    let can_stream = d.can_stream();
    let spec = request.spec.clone();
    let path = request.path.to_vec();

    let ResolveOutcome { result, done_seq } = tokio::task::spawn_blocking(move || {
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
            return send_local(d, &Local::error(404, None), request).await;
        }
        Ok(BlockingResult::AddSlash) => {
            if let (Some(cache), Some(cache_key)) = (&origin_cache, request.cache_key) {
                invalidate_cache(cache, cache_key, request.path, done_seq, guard_token);
            }
            if let Some(mut g) = guard.take() {
                g.disarm();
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

    send_loaded(d, request, head_only, loaded).await
}
