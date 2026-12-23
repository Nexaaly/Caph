//! Per-thread bounded static file cache with cross-thread safe originating
//! handles (`Arc<Mutex<FileCache>>`), flat hash storage, realistic inline plus
//! heap memory accounting, sparse capacity shrinking, bounded revalidation
//! leases, and monotonic sequence tombstones for fail-closed completion order.

use std::{
    borrow::Borrow,
    cell::RefCell,
    collections::HashMap,
    hash::{Hash, Hasher},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};

use caph_config::{Coding, Encode, HeaderOp};
use caph_files::{
    Conditions, FileIdentity, Outcome as FileOutcome, Validators,
    front::{
        AcceptEncodingMemo, CacheEpoch, Coding as FrontCoding, CodingKey, CodingWeights, FrontKey,
        Lease, MAX_FRONT_CACHE_PATH, StaticFrontCache, hash_path,
    },
    mime,
    resolve::is_precompressed_extension,
};

use super::{
    BUFFER_COMPRESS_LIMIT, FastStaticHit, FastStaticQuery, FileCacheKey, MAIN_THREAD_CACHE_BUDGET,
    MAX_CACHE_ENTRIES, MAX_STALE_AGE, MAX_TOMBSTONES, MAX_WORKER_CACHE_BUDGET,
    MIN_WORKER_CACHE_BUDGET, OwnedBody, REVALIDATE_INFLIGHT_WINDOW, REVALIDATE_INTERVAL,
    TOTAL_CACHE_BUDGET,
    resolve::{
        LoadedFile, SelectedRep, evaluate_sidecar, negotiate_dynamic, select_base_representation,
    },
    sidecar_slot,
};
use crate::{downstream::FieldSink, headers};

/// Realistic fixed overhead per cached slot: inline key + entry structs +
/// HashMap bucket/control metadata (~64 bytes).
pub(super) const ENTRY_FIXED_OVERHEAD: usize =
    std::mem::size_of::<CacheSlotKey>() + std::mem::size_of::<CachedEntry>() + 64;
/// Heap allocation header estimate for a dynamically sized `Arc<[u8]>`
/// (strong/weak atomic reference counters plus allocator alignment/metadata).
pub(super) const ARC_ALLOC_OVERHEAD: usize = 32;

pub(super) fn worker_cache_budget() -> usize {
    if crate::workers::current().is_none() {
        return MAIN_THREAD_CACHE_BUDGET;
    }
    static PARALLELISM: OnceLock<usize> = OnceLock::new();
    let workers =
        *PARALLELISM.get_or_init(|| std::thread::available_parallelism().map_or(1, usize::from));
    (TOTAL_CACHE_BUDGET / workers).clamp(MIN_WORKER_CACHE_BUDGET, MAX_WORKER_CACHE_BUDGET)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct TombstoneKey {
    key: FileCacheKey,
    path_hash: u128,
}

impl TombstoneKey {
    fn new(key: FileCacheKey, path: &[u8]) -> TombstoneKey {
        TombstoneKey {
            key,
            path_hash: hash_path_128(path),
        }
    }
}

/// Deterministic 128-bit SipHash-2-4 digest of a request path so invalidation
/// and eviction tombstones occupy fixed memory with zero heap path storage.
fn hash_path_128(path: &[u8]) -> u128 {
    let hi = siphash24(0x6361_7068_746f_6d62, 0x3132_3862_6974_6869, path);
    let lo = siphash24(0x6361_7068_746f_6d62, 0x3132_3862_6974_6c6f, path);
    ((hi as u128) << 64) | (lo as u128)
}

fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    #[inline]
    fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (chunks, rem) = data.as_chunks::<8>();
    for &chunk in chunks {
        let m = u64::from_le_bytes(chunk);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let mut b = ((data.len() as u64) & 0xff) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= (byte as u64) << (i * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CacheSlotKey {
    pub(super) key: FileCacheKey,
    pub(super) path: Box<[u8]>,
}

impl Hash for CacheSlotKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key.hash(state);
        self.path.as_ref().hash(state);
    }
}

/// Borrowed lookup trait enabling zero-allocation lookups into flat
/// `HashMap<CacheSlotKey, V>` keyed by `(FileCacheKey, &[u8])`.
trait SlotKeyRef {
    fn cache_key(&self) -> FileCacheKey;
    fn path_bytes(&self) -> &[u8];
}

impl SlotKeyRef for CacheSlotKey {
    fn cache_key(&self) -> FileCacheKey {
        self.key
    }

    fn path_bytes(&self) -> &[u8] {
        self.path.as_ref()
    }
}

struct LookupKey<'a>(FileCacheKey, &'a [u8]);

impl SlotKeyRef for LookupKey<'_> {
    fn cache_key(&self) -> FileCacheKey {
        self.0
    }

    fn path_bytes(&self) -> &[u8] {
        self.1
    }
}

impl<'a> Borrow<dyn SlotKeyRef + 'a> for CacheSlotKey {
    fn borrow(&self) -> &(dyn SlotKeyRef + 'a) {
        self
    }
}

impl PartialEq for dyn SlotKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.cache_key() == other.cache_key() && self.path_bytes() == other.path_bytes()
    }
}

impl Eq for dyn SlotKeyRef + '_ {}

impl Hash for dyn SlotKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.cache_key().hash(state);
        self.path_bytes().hash(state);
    }
}

/// Preformatted HTTP/1.1 head bytes, pre-encoded stateless HPACK bytes, and
/// pre-encoded stateless QPACK bytes for one cached `200 OK` static file
/// variant, packed into a single `Arc<[u8]>`.
///
/// Excludes `Date` (supplied per request from the 1-second thread-local cache),
/// per-connection `Alt-Svc`, QPACK's 2-byte `STATELESS_PREFIX`, and HTTP/1.1
/// `Connection: close` / trailing `\r\n`, so one cached entry stays safe across
/// listeners and ports sharing the site.
#[derive(Clone)]
pub struct PrebuiltHeads {
    buf: Arc<[u8]>,
    h1_len: u32,
    h2_end: u32,
    /// RFC 9114 section 4.2.2 uncompressed field-section size across `:status`,
    /// static fields, and `content-length` (excluding `date`, which adds 65 B).
    h3_field_section_size: u32,
}

impl PrebuiltHeads {
    /// Preformatted HTTP/1.1 status line and static header lines (ending with
    /// `\r\n`, without `date`, `Alt-Svc`, `Connection: close`, or final `\r\n`).
    #[inline]
    pub fn h1(&self) -> &[u8] {
        &self.buf[..self.h1_len as usize]
    }

    /// Pre-encoded stateless HPACK header block (`:status: 200` plus static
    /// fields and `content-length`, without `date` or `alt-svc`).
    #[inline]
    pub fn h2(&self) -> &[u8] {
        &self.buf[self.h1_len as usize..self.h2_end as usize]
    }

    /// Pre-encoded stateless QPACK field lines (`:status: 200` plus static
    /// fields and `content-length`, without `STATELESS_PREFIX` `[0x00, 0x00]`
    /// and without `date`).
    #[inline]
    pub fn h3(&self) -> &[u8] {
        &self.buf[self.h2_end as usize..]
    }

    /// RFC 9114 section 4.2.2 uncompressed field-section size of [`Self::h3`]
    /// (excluding `date`, which adds `4 + 29 + 32 = 65` bytes).
    #[inline]
    pub fn h3_field_section_size(&self) -> usize {
        self.h3_field_section_size as usize
    }

    #[inline]
    pub(super) fn heap_bytes(&self) -> usize {
        self.buf.len().saturating_add(ARC_ALLOC_OVERHEAD)
    }
}

/// Formats `n` in base 10 into a stack buffer with zero heap allocation.
fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

/// Builds preformatted HTTP/1.1, stateless HPACK, and stateless QPACK response
/// heads matching `files::send::send_file_head`, `headers::response_fields`,
/// `Client::start`, and `MuxStream::start` for a `200 OK` variant.
///
/// Returns `None` when `site_rules` contains dynamic `{var}` templates or
/// overrides/deletes `Date`.
pub(super) fn build_prebuilt_heads(
    etag: &str,
    last_modified: &str,
    content_type: &'static str,
    coding: Option<Coding>,
    body_len: u64,
    site_rules: &[HeaderOp],
) -> Option<PrebuiltHeads> {
    if !headers::is_static_response_rules(site_rules) {
        return None;
    }

    struct TriStaticSink<'a> {
        h1: &'a mut Vec<u8>,
        h2: &'a mut Vec<u8>,
        h3: &'a mut Vec<u8>,
        h3_uncompressed: usize,
        skip_synthetic_date: bool,
    }

    impl FieldSink for TriStaticSink<'_> {
        fn field(&mut self, name: &[u8], value: &[u8]) {
            if self.skip_synthetic_date && name == b"Date" && value.is_empty() {
                self.skip_synthetic_date = false;
                return;
            }
            caph_http::h1::write::header(self.h1, name, value);
            if !headers::is_h2_connection_specific(name) {
                let trimmed = headers::trim_ows(value);
                caph_http::hpack::encode_stateless_field(name, trimmed, false, self.h2);
                caph_http::qpack::encode_stateless_field(name, trimmed, false, self.h3);
                // RFC 9114 section 4.2.2: uncompressed name + value + 32 bytes.
                self.h3_uncompressed = self
                    .h3_uncompressed
                    .saturating_add(name.len())
                    .saturating_add(trimmed.len())
                    .saturating_add(32);
            }
        }
    }

    let mut h1 = Vec::with_capacity(384);
    let mut h2 = Vec::with_capacity(192);
    let mut h3 = Vec::with_capacity(192);
    h1.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    caph_http::hpack::encode_stateless_status(200, &mut h2);
    caph_http::qpack::encode_stateless_status(200, &mut h3);
    // `:status` (7) + `200` (3) + 32 = 42 bytes.
    let mut h3_uncompressed = 7usize + 3 + 32;

    // Leading synthetic `(b"Date", b"")` lets `Rules::mark_present` suppress
    // any `?Date` default rule identically to `send_file_head` without baking
    // a stale timestamp into the cached block.
    let base_fields: [(&[u8], &[u8]); 6] = [
        (b"Date", b""),
        (b"ETag", etag.as_bytes()),
        (b"Last-Modified", last_modified.as_bytes()),
        (b"Content-Type", content_type.as_bytes()),
        match coding {
            Some(c) => (b"Content-Encoding", c.token().as_bytes()),
            None => (b"Accept-Ranges", b"bytes"),
        },
        (b"Vary", b"Accept-Encoding"),
    ];

    {
        let mut sink = TriStaticSink {
            h1: &mut h1,
            h2: &mut h2,
            h3: &mut h3,
            h3_uncompressed,
            skip_synthetic_date: true,
        };
        headers::write_static_response_fields(&mut sink, &base_fields, site_rules);
        h3_uncompressed = sink.h3_uncompressed;
    }

    caph_http::h1::write::content_length(&mut h1, body_len);
    let mut len_buf = [0u8; 20];
    let len_bytes = format_u64(body_len, &mut len_buf);
    caph_http::hpack::encode_stateless_field(b"content-length", len_bytes, false, &mut h2);
    caph_http::qpack::encode_stateless_field(b"content-length", len_bytes, false, &mut h3);
    h3_uncompressed = h3_uncompressed
        .saturating_add(b"content-length".len())
        .saturating_add(len_bytes.len())
        .saturating_add(32);

    let h1_len = u32::try_from(h1.len()).ok()?;
    let h2_end = u32::try_from(h1.len().checked_add(h2.len())?).ok()?;
    let h3_field_section_size = u32::try_from(h3_uncompressed).ok()?;
    h1.reserve_exact(h2.len() + h3.len());
    h1.extend_from_slice(&h2);
    h1.extend_from_slice(&h3);
    Some(PrebuiltHeads {
        buf: Arc::<[u8]>::from(h1),
        h1_len,
        h2_end,
        h3_field_section_size,
    })
}

/// Shared immutable representation returned from a fresh cache hit.
pub(super) struct CachedPayload {
    pub(super) bytes: Option<Arc<[u8]>>,
    pub(super) etag: Arc<str>,
    pub(super) last_modified: Arc<str>,
    pub(super) content_type: &'static str,
}

#[derive(Clone)]
pub(super) struct CachedSidecar {
    pub(super) id: FileIdentity,
    pub(super) checked_at: Instant,
    pub(super) start_seq: u64,
    /// `Some` when cached in memory (`<= MAX_CACHED_FILE` and fetched by `GET`);
    /// `None` for metadata-only entries (cold `HEAD`/`304`, or `> MAX_CACHED_FILE`).
    pub(super) bytes: Option<Arc<[u8]>>,
    pub(super) validators: Validators,
    pub(super) etag: Arc<str>,
    pub(super) last_modified: Arc<str>,
    /// Preformatted H1 and stateless HPACK heads for this sidecar variant.
    pub(super) fast_heads: Option<PrebuiltHeads>,
}

pub(super) enum SidecarState {
    Unknown,
    Missing { checked_at: Instant, start_seq: u64 },
    Present(CachedSidecar),
}

impl SidecarState {
    fn heap_bytes(&self) -> usize {
        match self {
            SidecarState::Present(sc) => {
                sc.bytes
                    .as_ref()
                    .map_or(0, |b| b.len().saturating_add(ARC_ALLOC_OVERHEAD))
                    + sc.etag.len() * 2
                    + sc.last_modified.len()
                    + sc.fast_heads.as_ref().map_or(0, PrebuiltHeads::heap_bytes)
            }
            SidecarState::Unknown | SidecarState::Missing { .. } => 0,
        }
    }

    fn cached_bytes(&self) -> Option<(FileIdentity, Arc<[u8]>)> {
        match self {
            SidecarState::Present(sc) => sc.bytes.as_ref().map(|b| (sc.id, Arc::clone(b))),
            SidecarState::Unknown | SidecarState::Missing { .. } => None,
        }
    }

    fn start_seq(&self) -> Option<u64> {
        match self {
            SidecarState::Present(sc) => Some(sc.start_seq),
            SidecarState::Missing { start_seq, .. } => Some(*start_seq),
            SidecarState::Unknown => None,
        }
    }
}

pub(super) struct CachedEntry {
    pub(super) base_checked_at: Instant,
    pub(super) start_seq: u64,
    /// Active bounded revalidation lease `(token, lease_expiry)`.
    pub(super) inflight: Option<(u64, Instant)>,
    pub(super) base_id: FileIdentity,
    pub(super) already_compressed: bool,
    pub(super) content_type: &'static str,
    pub(super) validators: Validators,
    pub(super) etag: Arc<str>,
    pub(super) last_modified: Arc<str>,
    pub(super) identity: Option<Arc<[u8]>>,
    /// Preformatted H1 and stateless HPACK heads for the identity variant.
    pub(super) identity_heads: Option<PrebuiltHeads>,
    pub(super) sidecars: [SidecarState; 3],
    pub(super) bytes_used: usize,
    pub(super) last_used: u64,
}

impl CachedEntry {
    fn new(
        now: Instant,
        start_seq: u64,
        base_id: FileIdentity,
        base_path: &Path,
        path_len: usize,
        last_used: u64,
    ) -> CachedEntry {
        let validators = Validators::from_identity(&base_id);
        let etag: Arc<str> = Arc::from(validators.etag());
        let last_modified: Arc<str> = Arc::from(validators.last_modified());
        let content_type = mime::content_type(base_path);
        let already_compressed = is_precompressed_extension(base_path);
        let bytes_used = ENTRY_FIXED_OVERHEAD
            .saturating_add(path_len)
            .saturating_add(etag.len() * 2)
            .saturating_add(last_modified.len());
        CachedEntry {
            base_checked_at: now,
            start_seq,
            inflight: None,
            base_id,
            already_compressed,
            content_type,
            validators,
            etag,
            last_modified,
            identity: None,
            identity_heads: None,
            sidecars: [
                SidecarState::Unknown,
                SidecarState::Unknown,
                SidecarState::Unknown,
            ],
            bytes_used,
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
        let old = self
            .identity
            .as_ref()
            .map_or(0, |b| b.len().saturating_add(ARC_ALLOC_OVERHEAD));
        let new = bytes.len().saturating_add(ARC_ALLOC_OVERHEAD);
        self.identity = Some(bytes);
        self.bytes_used = self.bytes_used - old + new;
        new as isize - old as isize
    }

    fn set_identity_heads(&mut self, heads: Option<PrebuiltHeads>) -> isize {
        let old = self
            .identity_heads
            .as_ref()
            .map_or(0, PrebuiltHeads::heap_bytes);
        let new = heads.as_ref().map_or(0, PrebuiltHeads::heap_bytes);
        self.identity_heads = heads;
        self.bytes_used = self.bytes_used - old + new;
        new as isize - old as isize
    }

    fn set_sidecar(&mut self, slot: usize, state: SidecarState) -> isize {
        let old = self.sidecars[slot].heap_bytes();
        let new = state.heap_bytes();
        self.sidecars[slot] = state;
        self.bytes_used = self.bytes_used - old + new;
        new as isize - old as isize
    }
}

pub(super) struct CacheQuery<'a> {
    pub(super) key: FileCacheKey,
    pub(super) path: &'a [u8],
    pub(super) head_only: bool,
    pub(super) can_stream: bool,
    pub(super) conditions: &'a Conditions<'a>,
    pub(super) accept_encoding: Option<&'a [u8]>,
    pub(super) encode: Option<&'a Encode>,
    pub(super) sidecar_cands: &'a [Coding],
}

/// RAII lease bound directly to the originating `Arc<Mutex<FileCache>>`.
/// Dropping it on cancellation or error always clears `entry.inflight` on the
/// originating cache (even if Tokio migrated the task to another OS thread)
/// ONLY when its `token` still owns the lease.
pub(super) struct RevalidateGuard {
    pub(super) cache: Arc<Mutex<FileCache>>,
    pub(super) key: FileCacheKey,
    pub(super) path: Box<[u8]>,
    pub(super) token: u64,
    pub(super) active: bool,
}

impl RevalidateGuard {
    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RevalidateGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut cleared = false;
        {
            let mut cache = lock_cache(&self.cache);
            if cache.instance == self.key.instance && cache.generation == self.key.generation {
                let lookup = LookupKey(self.key, &self.path);
                if let Some(entry) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)
                    && entry.inflight.is_some_and(|(t, _)| t == self.token)
                {
                    entry.inflight = None;
                    cleared = true;
                }
            }
        }
        if cleared {
            front_invalidate_path(self.key, &self.path);
        }
    }
}

pub(super) struct FileCache {
    pub(super) instance: u64,
    pub(super) generation: u64,
    pub(super) budget: usize,
    pub(super) revalidate: Duration,
    pub(super) max_stale_age: Duration,
    pub(super) total_bytes: usize,
    pub(super) clock: u64,
    pub(super) next_token: u64,
    pub(super) entries: HashMap<CacheSlotKey, CachedEntry>,
    pub(super) tombstones: HashMap<TombstoneKey, u64>,
    pub(super) tombstone_floor: u64,
}

impl FileCache {
    pub(super) fn new(budget: usize) -> FileCache {
        FileCache {
            instance: 0,
            generation: 0,
            budget,
            revalidate: REVALIDATE_INTERVAL,
            max_stale_age: MAX_STALE_AGE,
            total_bytes: 0,
            clock: 0,
            next_token: 0,
            entries: HashMap::new(),
            tombstones: HashMap::new(),
            tombstone_floor: 0,
        }
    }

    /// Synchronizes cache state to `(instance, generation)`.
    ///
    /// Returns `false` when `instance` matches and `generation < self.generation`
    /// so an in-flight request from an older reload generation can never roll
    /// back or wipe a newer generation's cache. Switching to a different
    /// `instance` or a newer `generation` clears cached entries and tombstones
    /// cleanly and shrinks sparse map capacity.
    pub(super) fn sync_generation(&mut self, instance: u64, generation: u64) -> bool {
        if self.instance == instance && generation < self.generation {
            return false;
        }
        if self.instance != instance || generation > self.generation {
            self.entries.clear();
            self.tombstones.clear();
            self.tombstone_floor = 0;
            self.total_bytes = 0;
            self.maybe_shrink();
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

    fn maybe_shrink(&mut self) {
        if self.entries.capacity() > self.entries.len().saturating_mul(4).max(128) {
            self.entries.shrink_to(self.entries.len().max(64));
        }
        if self.tombstones.capacity() > self.tombstones.len().saturating_mul(4).max(128) {
            self.tombstones.shrink_to(self.tombstones.len().max(64));
        }
    }

    fn tombstone_for(&self, key: FileCacheKey, path: &[u8]) -> u64 {
        let tkey = TombstoneKey::new(key, path);
        self.tombstones
            .get(&tkey)
            .copied()
            .unwrap_or(0)
            .max(self.tombstone_floor)
    }

    fn record_tombstone(&mut self, key: FileCacheKey, path: &[u8], seq: u64) {
        if seq <= self.tombstone_floor {
            return;
        }
        let tkey = TombstoneKey::new(key, path);
        if let Some(existing) = self.tombstones.get_mut(&tkey) {
            *existing = (*existing).max(seq);
            return;
        }
        if self.tombstones.len() >= MAX_TOMBSTONES {
            let victim = self
                .tombstones
                .iter()
                .min_by_key(|(_, s)| **s)
                .map(|(&k, &s)| (k, s));
            if let Some((victim_key, min_seq)) = victim {
                if seq <= min_seq {
                    self.tombstone_floor = self.tombstone_floor.max(seq);
                    return;
                }
                self.tombstones.remove(&victim_key);
                self.tombstone_floor = self.tombstone_floor.max(min_seq);
            }
        }
        self.tombstones.insert(tkey, seq);
    }

    fn acquire_inflight(
        &mut self,
        owner: &Arc<Mutex<FileCache>>,
        key: FileCacheKey,
        path: &[u8],
        now: Instant,
    ) -> Option<RevalidateGuard> {
        if self.instance != key.instance || self.generation != key.generation {
            return None;
        }
        let token = self.alloc_token();
        let lookup = LookupKey(key, path);
        let entry = self.entries.get_mut(&lookup as &dyn SlotKeyRef)?;
        if entry.inflight.is_some_and(|(_, until)| now < until) {
            return None;
        }
        entry.inflight = Some((token, now + REVALIDATE_INFLIGHT_WINDOW));
        Some(RevalidateGuard {
            cache: Arc::clone(owner),
            key,
            path: Box::from(path),
            token,
            active: true,
        })
    }

    pub(super) fn remove_entry(&mut self, key: FileCacheKey, path: &[u8]) {
        if !self.sync_generation(key.instance, key.generation) {
            return;
        }
        let lookup = LookupKey(key, path);
        if let Some(removed) = self.entries.remove(&lookup as &dyn SlotKeyRef) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
            self.record_tombstone(key, path, removed.start_seq);
            self.maybe_shrink();
            front_invalidate_path(key, path);
        }
    }

    /// Invalidates `(key, path)` ordered by observation completion sequence
    /// `done_seq`: removes an existing entry ONLY if `entry.start_seq < done_seq`
    /// and records `tombstones[slot] = max(old, done_seq)` so older overlapping
    /// reads can never resurrect the invalidated entry.
    pub(super) fn invalidate(
        &mut self,
        key: FileCacheKey,
        path: &[u8],
        done_seq: u64,
        guard_token: Option<u64>,
    ) {
        if !self.sync_generation(key.instance, key.generation) {
            return;
        }
        let lookup = LookupKey(key, path);
        let should_remove = if let Some(entry) = self.entries.get_mut(&lookup as &dyn SlotKeyRef) {
            if guard_token.is_some_and(|t| entry.inflight.is_some_and(|(cur, _)| cur == t)) {
                entry.inflight = None;
            }
            entry.start_seq < done_seq
        } else {
            false
        };
        if should_remove && let Some(removed) = self.entries.remove(&lookup as &dyn SlotKeyRef) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
        }
        self.record_tombstone(key, path, done_seq);
        self.maybe_shrink();
    }

    fn evict_if_needed(&mut self, keep_key: FileCacheKey, keep_path: &[u8]) {
        let mut evicted_any = false;
        while self.total_bytes > self.budget || self.entries.len() > MAX_CACHE_ENTRIES {
            let victim: Option<CacheSlotKey> = {
                let mut best: Option<(&CacheSlotKey, u64)> = None;
                for (slot, entry) in &self.entries {
                    if slot.key == keep_key && slot.path.as_ref() == keep_path {
                        continue;
                    }
                    if best.is_none_or(|(_, used)| entry.last_used < used) {
                        best = Some((slot, entry.last_used));
                    }
                }
                best.map(|(slot, _)| slot.clone())
            };
            let Some(slot) = victim else {
                break;
            };
            if let Some(removed) = self.entries.remove(&slot) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
                self.record_tombstone(slot.key, &slot.path, removed.start_seq);
                front_invalidate_path(slot.key, &slot.path);
                evicted_any = true;
            }
        }
        if evicted_any {
            self.maybe_shrink();
        }
    }
}

thread_local! {
    static FILE_CACHE: Arc<Mutex<FileCache>> =
        Arc::new(Mutex::new(FileCache::new(worker_cache_budget())));
    static FRONT_CACHE: RefCell<(StaticFrontCache<FastStaticHit>, AcceptEncodingMemo)> =
        RefCell::new((StaticFrontCache::new(), AcceptEncodingMemo::new()));
}

#[inline]
const fn to_front_coding(c: Coding) -> FrontCoding {
    match c {
        Coding::Zstd => FrontCoding::Zstd,
        Coding::Br => FrontCoding::Br,
        Coding::Gzip => FrontCoding::Gzip,
        Coding::Deflate => FrontCoding::Deflate,
    }
}

#[inline]
const fn from_front_coding(c: FrontCoding) -> Coding {
    match c {
        FrontCoding::Zstd => Coding::Zstd,
        FrontCoding::Br => Coding::Br,
        FrontCoding::Gzip => Coding::Gzip,
        FrontCoding::Deflate => Coding::Deflate,
    }
}

/// Losslessly packs `(site, route, can_stream)` into the front cache's `u64`
/// `site_id`, returning `None` only on out-of-range indices (which bypass the
/// front cache and fall through directly to `FileCache`).
#[inline]
fn front_site_id(key: FileCacheKey, can_stream: bool) -> Option<u64> {
    let site = u64::try_from(key.site).ok()?;
    let route = u64::try_from(key.route).ok()?;
    if site > 0x7fff_ffff || route > 0xffff_ffff {
        return None;
    }
    Some((site << 33) | (route << 1) | u64::from(can_stream))
}

/// Server-side tie-break preference order for precompressed sidecars as
/// `caph_files::front::Coding`, plus whether it matches `DEFAULT_SIDECAR_ORDER`.
#[inline]
fn front_sidecar_preference(encode: Option<&Encode>) -> ([FrontCoding; 3], bool) {
    let Some(enc) = encode else {
        return (FrontCoding::DEFAULT_SIDECAR_ORDER, true);
    };
    let mut out = [FrontCoding::Zstd; 3];
    let mut count = 0usize;
    for &c in &enc.codings {
        if c.sidecar_ext().is_some() {
            let fc = to_front_coding(c);
            if !out[..count].contains(&fc) {
                out[count] = fc;
                count += 1;
            }
        }
    }
    for fc in FrontCoding::DEFAULT_SIDECAR_ORDER {
        if !out[..count].contains(&fc) {
            out[count] = fc;
            count += 1;
        }
    }
    let is_default = out == FrontCoding::DEFAULT_SIDECAR_ORDER;
    (out, is_default)
}

#[inline]
fn coding_key_from_weights(
    weights: &CodingWeights,
    pref: &[FrontCoding; 3],
    needs_deflate_tag: bool,
) -> CodingKey {
    let (mut order, mut n) = weights.negotiate_order(pref);
    if needs_deflate_tag && weights.weight(FrontCoding::Deflate) > 0 && n < order.len() {
        order[n] = FrontCoding::Deflate;
        n += 1;
    }
    CodingKey::from_order(&order[..n])
}

#[inline]
fn peek_front_coding_key(
    memo: &AcceptEncodingMemo,
    encode: Option<&Encode>,
    accept_encoding: Option<&[u8]>,
) -> Option<CodingKey> {
    let Some(enc) = encode else {
        return memo.peek_default_coding_key(accept_encoding);
    };
    let (pref, is_default) = front_sidecar_preference(Some(enc));
    let needs_deflate_tag = enc.codings.contains(&Coding::Deflate);
    if is_default && !needs_deflate_tag {
        return memo.peek_default_coding_key(accept_encoding);
    }
    let weights = memo.peek_weights(accept_encoding)?;
    Some(coding_key_from_weights(&weights, &pref, needs_deflate_tag))
}

fn resolve_coding_key_and_sidecars(
    memo: &mut AcceptEncodingMemo,
    encode: Option<&Encode>,
    accept_encoding: Option<&[u8]>,
) -> (CodingKey, [Coding; Coding::ALL.len()], usize) {
    let mut sidecars = [Coding::Gzip; Coding::ALL.len()];
    let Some(enc) = encode else {
        let (order, n) = memo.negotiate_default_sidecars(accept_encoding);
        let key = memo.default_coding_key(accept_encoding);
        for i in 0..n {
            sidecars[i] = from_front_coding(order[i]);
        }
        return (key, sidecars, n);
    };
    let (pref, is_default) = front_sidecar_preference(Some(enc));
    let needs_deflate_tag = enc.codings.contains(&Coding::Deflate);
    if is_default && !needs_deflate_tag {
        let (order, n) = memo.negotiate_default_sidecars(accept_encoding);
        let key = memo.default_coding_key(accept_encoding);
        for i in 0..n {
            sidecars[i] = from_front_coding(order[i]);
        }
        return (key, sidecars, n);
    }
    let weights = memo.lookup_weights(accept_encoding);
    let (mut order, sidecar_n) = weights.negotiate_order(&pref);
    for i in 0..sidecar_n {
        sidecars[i] = from_front_coding(order[i]);
    }
    let mut key_n = sidecar_n;
    if needs_deflate_tag && weights.weight(FrontCoding::Deflate) > 0 && key_n < order.len() {
        order[key_n] = FrontCoding::Deflate;
        key_n += 1;
    }
    (CodingKey::from_order(&order[..key_n]), sidecars, sidecar_n)
}

/// Ordered accepted sidecar codings using the worker-local `AcceptEncodingMemo`.
pub(super) fn negotiate_sidecars_memo(
    encode: Option<&Encode>,
    accept_encoding: Option<&[u8]>,
) -> ([Coding; Coding::ALL.len()], usize) {
    FRONT_CACHE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let (_, sidecars, n) =
            resolve_coding_key_and_sidecars(&mut guard.1, encode, accept_encoding);
        (sidecars, n)
    })
}

/// Clears any front-cache slots matching `(key, path)` on the current thread
/// without disturbing unrelated server instances or rolling back newer config
/// generations.
fn front_invalidate_path(key: FileCacheKey, path: &[u8]) {
    let epoch = CacheEpoch::new(key.instance, key.generation);
    let (Some(site_stream), Some(site_nostream)) =
        (front_site_id(key, true), front_site_id(key, false))
    else {
        return;
    };
    let path_hash = hash_path(path);
    let _ = FRONT_CACHE.try_with(|cell| {
        let Ok(mut guard) = cell.try_borrow_mut() else {
            return;
        };
        let front = &mut guard.0;
        if front.epoch() == epoch {
            front.invalidate_path_with_hash(epoch, site_stream, path, path_hash);
            front.invalidate_path_with_hash(epoch, site_nostream, path, path_hash);
        } else if front.epoch().instance == epoch.instance
            && epoch.generation > front.epoch().generation
        {
            front.sync_epoch(epoch);
        }
    });
}

#[cfg(test)]
pub(super) fn front_cache_len() -> usize {
    FRONT_CACHE.with(|cell| cell.borrow().0.len())
}

#[cfg(test)]
pub(super) fn front_cache_epoch() -> CacheEpoch {
    FRONT_CACHE.with(|cell| cell.borrow().0.epoch())
}

#[cfg(test)]
pub(super) fn front_cache_clear() {
    FRONT_CACHE.with(|cell| {
        let mut guard = cell.borrow_mut();
        guard.0.clear();
        guard.1.clear();
    });
}

pub(super) fn current_cache() -> Arc<Mutex<FileCache>> {
    FILE_CACHE.with(Arc::clone)
}

pub(super) fn with_current_cache<R>(f: impl FnOnce(&Arc<Mutex<FileCache>>) -> R) -> R {
    FILE_CACHE.with(f)
}

pub(super) fn lock_cache(cache: &Mutex<FileCache>) -> MutexGuard<'_, FileCache> {
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a fresh per-thread cache hit can answer directly without touching disk.
pub(super) enum CacheHit {
    Full {
        payload: CachedPayload,
        coding: Option<Coding>,
        /// Announced `Content-Length` (`None` omits `Content-Length`, used for
        /// dynamically compressed `HEAD`).
        known_len: Option<u64>,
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

pub(super) enum CacheLookup {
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
pub(super) struct ExistingHint {
    pub(super) base_id: FileIdentity,
    pub(super) base_bytes: Option<Arc<[u8]>>,
    pub(super) sidecars: [Option<(FileIdentity, Arc<[u8]>)>; 3],
}

pub(super) fn lookup_cache(cache_arc: &Arc<Mutex<FileCache>>, q: &CacheQuery<'_>) -> CacheLookup {
    lookup_cache_at(cache_arc, q, Instant::now())
}

pub(super) fn lookup_cache_at(
    cache_arc: &Arc<Mutex<FileCache>>,
    q: &CacheQuery<'_>,
    now: Instant,
) -> CacheLookup {
    let mut cache = lock_cache(cache_arc);
    let revalidate = cache.revalidate;
    let max_stale_age = cache.max_stale_age;
    let tick = cache.next_tick();
    if !cache.sync_generation(q.key.instance, q.key.generation) {
        return CacheLookup::Miss {
            hint: None,
            guard: None,
        };
    }
    let lookup = LookupKey(q.key, q.path);
    let Some(entry) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) else {
        return CacheLookup::Miss {
            hint: None,
            guard: None,
        };
    };

    let inflight_active = entry.inflight.is_some_and(|(_, until)| now < until);
    let base_age = now.saturating_duration_since(entry.base_checked_at);
    if base_age >= max_stale_age || (base_age >= revalidate && !inflight_active) {
        let hint = Some(entry.to_hint());
        let guard = cache.acquire_inflight(cache_arc, q.key, q.path, now);
        return CacheLookup::Miss { hint, guard };
    }

    entry.last_used = tick;
    let wants_range =
        caph_files::conditional::selects_range(q.conditions, &entry.validators, entry.base_id.len);

    // 1. Precompressed sidecar selection (RFC 9110 §8.8.3.3, §13.2.2).
    if !entry.already_compressed && !wants_range && entry.base_id.len > 0 {
        for &coding in q.sidecar_cands {
            let Some(slot) = sidecar_slot(coding) else {
                continue;
            };
            match &entry.sidecars[slot] {
                SidecarState::Present(sc) => {
                    let sc_age = now.saturating_duration_since(sc.checked_at);
                    if sc_age >= max_stale_age || (sc_age >= revalidate && !inflight_active) {
                        let hint = Some(entry.to_hint());
                        let guard = cache.acquire_inflight(cache_arc, q.key, q.path, now);
                        return CacheLookup::Miss { hint, guard };
                    }
                    let outcome = evaluate_sidecar(q.conditions, &sc.validators, sc.id.len);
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
                                    known_len: Some(sc.id.len),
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
                                    known_len: Some(sc.id.len),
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
                SidecarState::Missing { checked_at, .. } => {
                    let sc_age = now.saturating_duration_since(*checked_at);
                    if sc_age >= max_stale_age || (sc_age >= revalidate && !inflight_active) {
                        let hint = Some(entry.to_hint());
                        let guard = cache.acquire_inflight(cache_arc, q.key, q.path, now);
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

    // 2. Shared base representation selection (dynamic compression vs identity).
    let decision = select_base_representation(
        &entry.base_id,
        &entry.validators,
        entry.content_type,
        wants_range,
        q.conditions,
        q.encode,
        q.can_stream,
        q.accept_encoding,
    );

    if let Some(coding) = decision.coding {
        return match decision.outcome {
            FileOutcome::PreconditionFailed => CacheLookup::Hit(CacheHit::PreconditionFailed),
            FileOutcome::NotModified => CacheLookup::Hit(CacheHit::NotModified {
                etag: Arc::from(decision.validators.etag()),
                last_modified: Arc::clone(&entry.last_modified),
            }),
            FileOutcome::Full => {
                if q.head_only {
                    // RFC 9110 §9.3.2: HEAD on a `compress` site matches GET's
                    // dynamic ETag and Content-Encoding while omitting Content-Length.
                    CacheLookup::Hit(CacheHit::Full {
                        payload: CachedPayload {
                            bytes: None,
                            etag: Arc::from(decision.validators.etag()),
                            last_modified: Arc::clone(&entry.last_modified),
                            content_type: entry.content_type,
                        },
                        coding: Some(coding),
                        known_len: None,
                    })
                } else if entry.base_id.len <= BUFFER_COMPRESS_LIMIT
                    && let Some(bytes) = &entry.identity
                    && bytes.len() as u64 == entry.base_id.len
                {
                    CacheLookup::Hit(CacheHit::DynamicFull {
                        payload: CachedPayload {
                            bytes: Some(Arc::clone(bytes)),
                            etag: Arc::from(decision.validators.etag()),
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

    match decision.outcome {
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
                    known_len: Some(entry.base_id.len),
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
                    known_len: Some(0),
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
                    known_len: Some(entry.base_id.len),
                })
            } else {
                let hint = Some(entry.to_hint());
                CacheLookup::Miss { hint, guard: None }
            }
        }
    }
}

pub(super) struct FastLookupResult {
    /// Ready-to-emit hit for the caller (`body: None` for `HEAD` or 0-byte).
    pub(super) hit: FastStaticHit,
    /// Front-cache entry retaining cached `body` bytes even when warmed by
    /// `HEAD` so subsequent `GET` requests hit the front cache directly.
    pub(super) front_hit: FastStaticHit,
    pub(super) lease: Lease,
    /// True iff `FileCache` uses the standard `(1s, 2s)` intervals matching
    /// `StaticFrontCache::new()`.
    pub(super) standard_timeouts: bool,
}

#[inline]
fn project_front_hit(cached: &FastStaticHit, head_only: bool) -> Option<FastStaticHit> {
    if head_only {
        return Some(FastStaticHit {
            heads: cached.heads.clone(),
            body: None,
            body_len: cached.body_len,
        });
    }
    if cached.body_len == 0 {
        return Some(FastStaticHit {
            heads: cached.heads.clone(),
            body: None,
            body_len: 0,
        });
    }
    let body = cached.body.as_ref()?;
    if body.len() as u64 != cached.body_len {
        return None;
    }
    Some(FastStaticHit {
        heads: cached.heads.clone(),
        body: Some(Arc::clone(body)),
        body_len: cached.body_len,
    })
}

/// Lock-free worker-local static front-cache + `Accept-Encoding` memo lookup
/// backed by the authoritative `FILE_CACHE` on miss or lease expiry.
pub(super) fn lookup_fast_front(q: &FastStaticQuery<'_>, now: Instant) -> Option<FastStaticHit> {
    let epoch = CacheEpoch::new(q.key.instance, q.key.generation);
    let front_eligible =
        q.path.len() <= MAX_FRONT_CACHE_PATH && front_site_id(q.key, q.can_stream).is_some();

    if front_eligible {
        let site_id = front_site_id(q.key, q.can_stream).expect("checked");
        let path_hash = hash_path(q.path);

        // Hot path: shared RefCell borrow, zero Mutex lock, zero SipHash,
        // zero SystemTime::now(), and zero Accept-Encoding reparsing.
        let hot = FRONT_CACHE.with(|cell| {
            let guard = cell.borrow();
            if guard.0.epoch() != epoch {
                return None;
            }
            let coding = peek_front_coding_key(&guard.1, q.encode, q.accept_encoding)?;
            let front_key = FrontKey::with_hash(epoch, site_id, q.path, path_hash, coding);
            let (cached, _lease) = guard.0.get_with_lease(front_key, now)?;
            project_front_hit(cached, q.head_only)
        });
        if hot.is_some() {
            return hot;
        }

        // Front miss, memo miss, reload generation change, or lease expiry:
        // sync epoch (clearing old generation immediately) and warm memo.
        let (epoch_ok, coding, sidecars, sidecar_n) = FRONT_CACHE.with(|cell| {
            let mut guard = cell.borrow_mut();
            let epoch_ok = guard.0.sync_epoch(epoch);
            let (coding, sidecars, n) =
                resolve_coding_key_and_sidecars(&mut guard.1, q.encode, q.accept_encoding);
            (epoch_ok, coding, sidecars, n)
        });
        if !epoch_ok {
            return None;
        }

        let result = with_current_cache(|cache_arc| {
            lookup_fast_with_lease_at(cache_arc, q, &sidecars[..sidecar_n], now)
        })?;
        if result.standard_timeouts {
            let front_key = FrontKey::with_hash(epoch, site_id, q.path, path_hash, coding);
            FRONT_CACHE.with(|cell| {
                let mut guard = cell.borrow_mut();
                guard
                    .0
                    .insert(front_key, result.lease, result.front_hit, now);
            });
        }
        return Some(result.hit);
    }

    let (sidecars, sidecar_n) = negotiate_sidecars_memo(q.encode, q.accept_encoding);
    with_current_cache(|cache_arc| lookup_fast_at(cache_arc, q, &sidecars[..sidecar_n], now))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn lookup_fast_at(
    cache_arc: &Mutex<FileCache>,
    q: &FastStaticQuery<'_>,
    sidecar_cands: &[Coding],
    now: Instant,
) -> Option<FastStaticHit> {
    lookup_fast_with_lease_at(cache_arc, q, sidecar_cands, now).map(|res| res.hit)
}

pub(super) fn lookup_fast_with_lease_at(
    cache_arc: &Mutex<FileCache>,
    q: &FastStaticQuery<'_>,
    sidecar_cands: &[Coding],
    now: Instant,
) -> Option<FastLookupResult> {
    let mut cache = lock_cache(cache_arc);
    let revalidate = cache.revalidate;
    let max_stale_age = cache.max_stale_age;
    let standard_timeouts = revalidate == REVALIDATE_INTERVAL && max_stale_age == MAX_STALE_AGE;
    let tick = cache.next_tick();
    if !cache.sync_generation(q.key.instance, q.key.generation) {
        return None;
    }
    let lookup = LookupKey(q.key, q.path);
    let entry = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)?;

    let inflight_until = entry
        .inflight
        .map(|(_, until)| until)
        .filter(|&until| now < until);
    let inflight_active = inflight_until.is_some();
    let base_age = now.saturating_duration_since(entry.base_checked_at);
    if base_age >= max_stale_age || (base_age >= revalidate && !inflight_active) {
        return None;
    }

    entry.last_used = tick;
    let mut effective_checked_at = entry.base_checked_at;

    // 1. Precompressed sidecar selection (exact parity with `lookup_cache_at`).
    if !entry.already_compressed && entry.base_id.len > 0 {
        for &coding in sidecar_cands {
            let Some(slot) = sidecar_slot(coding) else {
                continue;
            };
            match &entry.sidecars[slot] {
                SidecarState::Present(sc) => {
                    let sc_age = now.saturating_duration_since(sc.checked_at);
                    if sc_age >= max_stale_age || (sc_age >= revalidate && !inflight_active) {
                        return None;
                    }
                    effective_checked_at = effective_checked_at.min(sc.checked_at);
                    let heads = sc.fast_heads.as_ref()?;
                    let cached_body = sc
                        .bytes
                        .as_ref()
                        .filter(|bytes| bytes.len() as u64 == sc.id.len)
                        .map(Arc::clone);
                    if !q.head_only && sc.id.len > 0 && cached_body.is_none() {
                        return None;
                    }
                    let body = if q.head_only || sc.id.len == 0 {
                        None
                    } else {
                        cached_body.as_ref().map(Arc::clone)
                    };
                    let hit = FastStaticHit {
                        heads: heads.clone(),
                        body,
                        body_len: sc.id.len,
                    };
                    let front_hit = FastStaticHit {
                        heads: heads.clone(),
                        body: if sc.id.len == 0 { None } else { cached_body },
                        body_len: sc.id.len,
                    };
                    return Some(FastLookupResult {
                        hit,
                        front_hit,
                        lease: Lease::with_inflight(effective_checked_at, inflight_until),
                        standard_timeouts,
                    });
                }
                SidecarState::Missing { checked_at, .. } => {
                    let sc_age = now.saturating_duration_since(*checked_at);
                    if sc_age >= max_stale_age || (sc_age >= revalidate && !inflight_active) {
                        return None;
                    }
                    effective_checked_at = effective_checked_at.min(*checked_at);
                    continue;
                }
                SidecarState::Unknown => return None,
            }
        }
    }

    // 2. Bail to slow path if `compress` would dynamically compress this file
    // (covers both GET dynamic compression and HEAD dynamic ETag/omitted CL).
    if negotiate_dynamic(
        q.encode,
        q.can_stream,
        q.accept_encoding,
        entry.content_type,
        entry.base_id.len,
    )
    .is_some()
    {
        return None;
    }

    // 3. Identity fast hit.
    let heads = entry.identity_heads.as_ref()?;
    let cached_body = entry
        .identity
        .as_ref()
        .filter(|bytes| bytes.len() as u64 == entry.base_id.len)
        .map(Arc::clone);
    if !q.head_only && entry.base_id.len > 0 && cached_body.is_none() {
        return None;
    }
    let body = if q.head_only || entry.base_id.len == 0 {
        None
    } else {
        cached_body.as_ref().map(Arc::clone)
    };
    let hit = FastStaticHit {
        heads: heads.clone(),
        body,
        body_len: entry.base_id.len,
    };
    let front_hit = FastStaticHit {
        heads: heads.clone(),
        body: if entry.base_id.len == 0 {
            None
        } else {
            cached_body
        },
        body_len: entry.base_id.len,
    };
    Some(FastLookupResult {
        hit,
        front_hit,
        lease: Lease::with_inflight(effective_checked_at, inflight_until),
        standard_timeouts,
    })
}

pub(super) fn invalidate_cache(
    cache_arc: &Mutex<FileCache>,
    key: FileCacheKey,
    path: &[u8],
    done_seq: u64,
    guard_token: Option<u64>,
) {
    lock_cache(cache_arc).invalidate(key, path, done_seq, guard_token);
    front_invalidate_path(key, path);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_cache(
    cache_arc: &Mutex<FileCache>,
    key: FileCacheKey,
    path: &[u8],
    loaded: &LoadedFile,
    probe_sidecars: &[Coding],
    rules: &[HeaderOp],
    guard_token: Option<u64>,
) {
    let mut cache = lock_cache(cache_arc);
    if !cache.sync_generation(key.instance, key.generation) {
        return;
    }
    if loaded.rewritten {
        cache.invalidate(key, path, loaded.done_seq, guard_token);
        drop(cache);
        front_invalidate_path(key, path);
        return;
    }

    let lookup = LookupKey(key, path);
    // Reject late publishes whose observation started at or before an
    // invalidation tombstone (or global floor), preventing zombie resurrection.
    let floor = cache.tombstone_for(key, path);
    if loaded.start_seq <= floor {
        if let Some(existing) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)
            && guard_token.is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t))
        {
            existing.inflight = None;
        }
        return;
    }

    let tick = cache.next_tick();
    let mut delta_bytes: isize = 0;

    let entry = if let Some(existing) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) {
        if existing.start_seq > loaded.start_seq {
            if guard_token.is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.inflight = None;
            }
            return;
        }
        if existing.base_id != loaded.base_id {
            let old_bytes = existing.bytes_used;
            let kept_inflight = existing.inflight.filter(|&(t, _)| guard_token != Some(t));
            *existing = CachedEntry::new(
                loaded.checked_at,
                loaded.start_seq,
                loaded.base_id,
                &loaded.base_path,
                path.len(),
                tick,
            );
            existing.inflight = kept_inflight;
            delta_bytes += existing.bytes_used as isize - old_bytes as isize;
        } else {
            existing.base_checked_at = loaded.checked_at;
            existing.start_seq = loaded.start_seq;
            if guard_token.is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.inflight = None;
            }
            existing.last_used = tick;
        }
        existing
    } else {
        let fresh = CachedEntry::new(
            loaded.checked_at,
            loaded.start_seq,
            loaded.base_id,
            &loaded.base_path,
            path.len(),
            tick,
        );
        delta_bytes += fresh.bytes_used as isize;
        let slot = CacheSlotKey {
            key,
            path: Box::from(path),
        };
        cache.entries.entry(slot).or_insert(fresh)
    };

    if loaded.base_cacheable
        && let OwnedBody::Memory(ref bytes) = loaded.base_body
    {
        delta_bytes += entry.set_identity(Arc::clone(bytes));
    }

    let wants_identity_heads =
        entry.identity.is_some() || matches!(loaded.rep, SelectedRep::Identity { .. });
    if wants_identity_heads && entry.identity_heads.is_none() {
        let heads = build_prebuilt_heads(
            &entry.etag,
            &entry.last_modified,
            entry.content_type,
            None,
            entry.base_id.len,
            rules,
        );
        delta_bytes += entry.set_identity_heads(heads);
    }

    for &missing_coding in &probe_sidecars[..loaded.missing_sidecars] {
        if let Some(slot) = sidecar_slot(missing_coding)
            && entry.sidecars[slot]
                .start_seq()
                .is_none_or(|s| s <= loaded.start_seq)
        {
            delta_bytes += entry.set_sidecar(
                slot,
                SidecarState::Missing {
                    checked_at: loaded.checked_at,
                    start_seq: loaded.start_seq,
                },
            );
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
            .start_seq()
            .is_none_or(|s| s <= loaded.start_seq)
        {
            let (bytes, reused_etag, reused_lm, reused_heads) = match &entry.sidecars[slot] {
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
                        prev.fast_heads.clone(),
                    )
                }
                _ => {
                    let b = if *cacheable && let OwnedBody::Memory(ref mem) = *body {
                        Some(Arc::clone(mem))
                    } else {
                        None
                    };
                    (b, None, None, None)
                }
            };
            let sc_etag = reused_etag.unwrap_or_else(|| Arc::from(etag.as_str()));
            let sc_lm = reused_lm.unwrap_or_else(|| Arc::from(last_modified.as_str()));
            let fast_heads = reused_heads.or_else(|| {
                build_prebuilt_heads(
                    &sc_etag,
                    &sc_lm,
                    entry.content_type,
                    Some(*coding),
                    id.len,
                    rules,
                )
            });
            let cached = CachedSidecar {
                id: *id,
                checked_at: loaded.checked_at,
                start_seq: loaded.start_seq,
                bytes,
                validators: validators.clone(),
                etag: sc_etag,
                last_modified: sc_lm,
                fast_heads,
            };
            delta_bytes += entry.set_sidecar(slot, SidecarState::Present(cached));
        }
    }

    let entry_bytes = entry.bytes_used;
    cache.total_bytes = cache.total_bytes.saturating_add_signed(delta_bytes);
    if entry_bytes > cache.budget {
        cache.remove_entry(key, path);
    } else {
        cache.evict_if_needed(key, path);
    }
    drop(cache);
    front_invalidate_path(key, path);
}
