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
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

use caph_config::{Coding, Encode, FilesSpec, HeaderOp};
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
    BUFFER_COMPRESS_LIMIT, FastStaticHit, FastStaticPlanHit, FastStaticQuery, FileCacheKey,
    MAIN_THREAD_CACHE_BUDGET, MAX_CACHE_ENTRIES, MAX_STALE_AGE, MAX_TOMBSTONES,
    MAX_WORKER_CACHE_BUDGET, MIN_WORKER_CACHE_BUDGET, OwnedBody, REVALIDATE_INFLIGHT_WINDOW,
    REVALIDATE_INTERVAL, TOTAL_CACHE_BUDGET,
    resolve::{
        BlockingResult, LoadedFile, OwnedConditions, ResolveInput, ResolveOutcome, SelectedRep,
        evaluate_sidecar, negotiate_dynamic, resolve_and_maybe_read, select_base_representation,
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
/// Maximum concurrent cold-fill single-flight slots tracked per worker cache.
const MAX_LOADING_SLOTS: usize = 256;
/// Maximum coalesced waiters per cold-fill single-flight slot before falling
/// back cleanly to independent disk resolution.
const MAX_LOADING_WAITERS: u16 = 128;
/// Maximum early revalidation jitter on worker threads (`850..=1000ms`) so
/// 64 workers never trigger synchronized 1-second filesystem stat storms
/// while keeping hard `MAX_STALE_AGE = 2s` completely unchanged.
const REVALIDATE_JITTER_MS: u64 = 150;
/// Number of independent lock shards in [`StatOracle`] (power of two).
const ORACLE_SHARDS: usize = 16;
/// Maximum metadata entries retained per [`StatOracle`] shard.
const MAX_ORACLE_ENTRIES_PER_SHARD: usize = 256;
/// Fixed size hashed invalidation watermark slots per [`StatOracle`] shard
/// (power of two), blocking stale concurrent `record_loaded` publishes for
/// absent paths without allocating or evicting live `OracleFileMeta` entries.
const ORACLE_TOMBSTONE_SLOTS: usize = 64;
/// Bounded wait lease armed on sibling workers when another worker already has
/// a cross worker [`StatOracle`] disk probe in flight for `(key, path)`.
const ORACLE_WAIT_WINDOW: Duration = Duration::from_millis(50);
/// Inline HTTP/2 static header descriptor slots stored inside [`PrebuiltHeads`]
/// with zero extra heap allocation for typical static file responses.
const INLINE_H2_FIELDS: usize = 12;

/// Global monotonic ID for each constructed [`PrebuiltHeads`] so HTTP/2
/// `IndexedFieldPlan` caches verify exact static header identity with zero ABA risk.
static NEXT_HEAD_ID: AtomicU64 = AtomicU64::new(1);

/// Conservative fixed HPACK overhead for a dynamic `200 OK` static file header
/// block with `date`: up to 6-byte dynamic table size update prefix + up to
/// 3-byte `:status` field + up to 32-byte literal `date` field.
const H2_DYN_BASE_UPPER_BOUND: usize = 6 + 3 + 32;

/// Exact RFC 7541 section 5.1 encoded byte length of a 7 bit HPACK prefix
/// integer, matching `caph_http::hpack::encoder::encoded_int_len(7, n)` across
/// every possible `usize` up to `usize::MAX`.
#[inline]
const fn encoded_7bit_int_len(n: usize) -> usize {
    if n < 127 {
        return 1;
    }
    let mut rem = n - 127;
    let mut len = 2usize;
    while rem >= 128 {
        rem >>= 7;
        len += 1;
    }
    len
}

/// Conservative per field HPACK literal upper bound in bytes, matching
/// `caph_http::hpack::estimate_response_block_upper_bound`:
/// `max(3, 1 + encoded_7bit_int_len(name_len) + name_len) + encoded_7bit_int_len(value_len) + value_len`.
#[inline]
const fn h2_dyn_field_upper_bound(name_len: usize, value_len: usize) -> usize {
    let literal_name = 1usize
        .saturating_add(encoded_7bit_int_len(name_len))
        .saturating_add(name_len);
    let name_part = if literal_name > 3 { literal_name } else { 3 };
    let value_part = encoded_7bit_int_len(value_len).saturating_add(value_len);
    name_part.saturating_add(value_part)
}

const KNOWN_H2_NAMES: [&[u8]; 14] = [
    b"etag",
    b"last-modified",
    b"content-type",
    b"content-encoding",
    b"accept-ranges",
    b"vary",
    b"content-length",
    b"strict-transport-security",
    b"cache-control",
    b"access-control-allow-origin",
    b"content-security-policy",
    b"referrer-policy",
    b"x-content-type-options",
    b"x-frame-options",
];
const KNOWN_CONTENT_LENGTH_ID: u8 = 7;

#[inline]
fn known_h2_name_id(name: &[u8]) -> u8 {
    match name.len() {
        4 if name.eq_ignore_ascii_case(b"etag") => 1,
        4 if name.eq_ignore_ascii_case(b"vary") => 6,
        12 if name.eq_ignore_ascii_case(b"content-type") => 3,
        13 if name.eq_ignore_ascii_case(b"last-modified") => 2,
        13 if name.eq_ignore_ascii_case(b"accept-ranges") => 5,
        13 if name.eq_ignore_ascii_case(b"cache-control") => 9,
        14 if name.eq_ignore_ascii_case(b"content-length") => KNOWN_CONTENT_LENGTH_ID,
        15 if name.eq_ignore_ascii_case(b"referrer-policy") => 12,
        15 if name.eq_ignore_ascii_case(b"x-frame-options") => 14,
        16 if name.eq_ignore_ascii_case(b"content-encoding") => 4,
        22 if name.eq_ignore_ascii_case(b"x-content-type-options") => 13,
        23 if name.eq_ignore_ascii_case(b"content-security-policy") => 11,
        25 if name.eq_ignore_ascii_case(b"strict-transport-security") => 8,
        27 if name.eq_ignore_ascii_case(b"access-control-allow-origin") => 10,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct StaticH2FieldSpan {
    /// 1-based index into `KNOWN_H2_NAMES`, or `0` to slice `&buf[name_start..name_end]`.
    known_id: u8,
    is_content_length: bool,
    name_start: u16,
    name_end: u16,
    val_start: u16,
    val_end: u16,
}

impl StaticH2FieldSpan {
    #[inline]
    fn name<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        if self.known_id != 0 {
            KNOWN_H2_NAMES[(self.known_id - 1) as usize]
        } else {
            &buf[self.name_start as usize..self.name_end as usize]
        }
    }
}

/// Borrowed, cloneable, zero-allocation iterator over a cached static file's
/// HTTP/2 response headers (without `:status`, `date`, or `alt-svc`), with
/// optional `content-length` suppression (for `Http2ContentLength::Minimal` on
/// non-HEAD `DATA(END_STREAM)` responses) and optional trailing `alt-svc`.
#[derive(Clone)]
pub struct StaticH2Fields<'a> {
    buf: &'a [u8],
    spans: &'a [StaticH2FieldSpan],
    idx: usize,
    include_content_length: bool,
    alt_svc: Option<&'a [u8]>,
}

impl<'a> Iterator for StaticH2Fields<'a> {
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while let Some(span) = self.spans.get(self.idx) {
            self.idx += 1;
            if !self.include_content_length && span.is_content_length {
                continue;
            }
            let name = span.name(self.buf);
            let value = &self.buf[span.val_start as usize..span.val_end as usize];
            return Some((name, value));
        }
        if let Some(alt_svc) = self.alt_svc.take() {
            return Some((b"alt-svc", alt_svc));
        }
        None
    }
}

static PRE_PIN_PARALLELISM: OnceLock<usize> = OnceLock::new();

/// Records the process CPU parallelism before worker threads pin themselves to
/// individual cores so [`worker_cache_budget`] never observes a 1 CPU affinity
/// mask and inflates per worker cache memory.
pub(crate) fn record_pre_pin_parallelism(cpus: usize) {
    if cpus > 0 {
        let _ = PRE_PIN_PARALLELISM.set(cpus);
    }
}

pub(crate) fn worker_cache_budget() -> usize {
    if crate::workers::current().is_none() {
        return MAIN_THREAD_CACHE_BUDGET;
    }
    let workers = crate::workers::current_count()
        .filter(|&n| n > 0)
        .unwrap_or_else(|| {
            *PRE_PIN_PARALLELISM.get_or_init(|| caph_sys::allowed_cpus().len().max(1))
        });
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

struct PrebuiltHeadsInner {
    buf: Box<[u8]>,
    head_id: u64,
    h1_len: u32,
    h2_end: u32,
    /// RFC 9114 section 4.2.2 uncompressed field-section size across `:status`,
    /// static fields, and `content-length` (excluding `date`, which adds 65 B).
    h3_field_section_size: u32,
    /// Precomputed conservative HPACK header-block upper bound (in bytes) for
    /// dynamic encoding with `content-length` included (including `:status`,
    /// worst-case table size update prefix, all static fields, and `date`).
    h2_dyn_bound_with_cl: usize,
    /// Precomputed conservative HPACK header-block upper bound (in bytes) for
    /// dynamic encoding with `content-length` omitted (`Http2ContentLength::Minimal`).
    h2_dyn_bound_no_cl: usize,
    /// Number of fields in `h2_inline` (`0..=INLINE_H2_FIELDS`), or `u8::MAX`
    /// when `h2_overflow` stores the spans (or `h2_overflow == None` if offsets
    /// exceeded `u16::MAX`).
    h2_field_count: u8,
    h2_inline: [StaticH2FieldSpan; INLINE_H2_FIELDS],
    h2_overflow: Option<Box<[StaticH2FieldSpan]>>,
}

/// Preformatted HTTP/1.1 head bytes, pre-encoded stateless HPACK bytes,
/// borrowed HTTP/2 dynamic header spans, and pre-encoded stateless QPACK bytes
/// for one cached `200 OK` static file variant, shared via an 8-byte `Arc`
/// handle so `StaticFrontCache` slots and `CachedSidecar` stay compact.
///
/// Excludes `Date` (supplied per request from the 1-second thread-local cache),
/// per-connection `Alt-Svc`, QPACK's 2-byte `STATELESS_PREFIX`, and HTTP/1.1
/// `Connection: close` / trailing `\r\n`, so one cached entry stays safe across
/// listeners and ports sharing the site.
#[derive(Clone)]
pub struct PrebuiltHeads(Arc<PrebuiltHeadsInner>);

impl PrebuiltHeads {
    /// Inline size of the heap-allocated `PrebuiltHeadsInner` backing struct.
    #[cfg(test)]
    pub(super) const INNER_SIZE: usize = std::mem::size_of::<PrebuiltHeadsInner>();

    /// Monotonic unique identity for this immutable header set.
    #[inline]
    pub fn head_id(&self) -> u64 {
        self.0.head_id
    }

    #[cfg(test)]
    pub(super) fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Preformatted HTTP/1.1 status line and static header lines (ending with
    /// `\r\n`, without `date`, `Alt-Svc`, `Connection: close`, or final `\r\n`).
    #[inline]
    pub fn h1(&self) -> &[u8] {
        &self.0.buf[..self.0.h1_len as usize]
    }

    /// Pre-encoded stateless HPACK header block (`:status: 200` plus static
    /// fields and `content-length`, without `date` or `alt-svc`).
    #[inline]
    pub fn h2(&self) -> &[u8] {
        &self.0.buf[self.0.h1_len as usize..self.0.h2_end as usize]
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
        let inner = &self.0;
        let spans: &'a [StaticH2FieldSpan] = if inner.h2_field_count == u8::MAX {
            inner.h2_overflow.as_deref()?
        } else {
            &inner.h2_inline[..inner.h2_field_count as usize]
        };
        Some(StaticH2Fields {
            buf: &inner.buf,
            spans,
            idx: 0,
            include_content_length,
            alt_svc,
        })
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
        let base = if include_content_length {
            self.0.h2_dyn_bound_with_cl
        } else {
            self.0.h2_dyn_bound_no_cl
        };
        match alt_svc_header {
            Some(val) => base.saturating_add(h2_dyn_field_upper_bound(b"alt-svc".len(), val.len())),
            None => base,
        }
    }

    /// Pre-encoded stateless QPACK field lines (`:status: 200` plus static
    /// fields and `content-length`, without `STATELESS_PREFIX` `[0x00, 0x00]`
    /// and without `date`).
    #[inline]
    pub fn h3(&self) -> &[u8] {
        &self.0.buf[self.0.h2_end as usize..]
    }

    /// RFC 9114 section 4.2.2 uncompressed field-section size of [`Self::h3`]
    /// (excluding `date`, which adds `4 + 29 + 32 = 65` bytes).
    #[inline]
    pub fn h3_field_section_size(&self) -> usize {
        self.0.h3_field_section_size as usize
    }

    #[inline]
    pub(super) fn heap_bytes(&self) -> usize {
        let overflow = self.0.h2_overflow.as_ref().map_or(0, |spans| {
            spans
                .len()
                .saturating_mul(std::mem::size_of::<StaticH2FieldSpan>())
                .saturating_add(ARC_ALLOC_OVERHEAD)
        });
        std::mem::size_of::<PrebuiltHeadsInner>()
            .saturating_add(self.0.buf.len())
            .saturating_add(ARC_ALLOC_OVERHEAD)
            .saturating_add(overflow)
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
        h2_spans: &'a mut Vec<StaticH2FieldSpan>,
        spans_ok: bool,
        h3_uncompressed: usize,
        h2_dyn_bound_with_cl: usize,
        h2_dyn_bound_no_cl: usize,
        skip_synthetic_date: bool,
    }

    impl FieldSink for TriStaticSink<'_> {
        fn field(&mut self, name: &[u8], value: &[u8]) {
            if self.skip_synthetic_date && name == b"Date" && value.is_empty() {
                self.skip_synthetic_date = false;
                return;
            }
            let line_start = self.h1.len();
            caph_http::h1::write::header(self.h1, name, value);
            if !headers::is_h2_connection_specific(name) {
                let trimmed = headers::trim_ows(value);
                let is_cl = name.eq_ignore_ascii_case(b"content-length");
                let field_bound = h2_dyn_field_upper_bound(name.len(), trimmed.len());
                self.h2_dyn_bound_with_cl = self.h2_dyn_bound_with_cl.saturating_add(field_bound);
                if !is_cl {
                    self.h2_dyn_bound_no_cl = self.h2_dyn_bound_no_cl.saturating_add(field_bound);
                }
                caph_http::hpack::encode_stateless_field(name, trimmed, false, self.h2);
                caph_http::qpack::encode_stateless_field(name, trimmed, false, self.h3);
                // RFC 9114 section 4.2.2: uncompressed name + value + 32 bytes.
                self.h3_uncompressed = self
                    .h3_uncompressed
                    .saturating_add(name.len())
                    .saturating_add(trimmed.len())
                    .saturating_add(32);
                if self.spans_ok {
                    let lead_ows = value
                        .iter()
                        .take_while(|&&b| b == b' ' || b == b'\t')
                        .count();
                    let name_start = line_start;
                    let name_end = name_start + name.len();
                    // `h1::write::header` formats `<name>: <value>\r\n`.
                    let val_start = name_end + 2 + lead_ows;
                    let val_end = val_start + trimmed.len();
                    debug_assert_eq!(&self.h1[name_start..name_end], name);
                    debug_assert_eq!(&self.h1[val_start..val_end], trimmed);
                    if let (Ok(ns), Ok(ne), Ok(vs), Ok(ve)) = (
                        u16::try_from(name_start),
                        u16::try_from(name_end),
                        u16::try_from(val_start),
                        u16::try_from(val_end),
                    ) {
                        self.h2_spans.push(StaticH2FieldSpan {
                            known_id: known_h2_name_id(name),
                            is_content_length: is_cl,
                            name_start: ns,
                            name_end: ne,
                            val_start: vs,
                            val_end: ve,
                        });
                    } else {
                        self.spans_ok = false;
                    }
                }
            }
        }
    }

    let mut h1 = Vec::with_capacity(384);
    let mut h2 = Vec::with_capacity(192);
    let mut h3 = Vec::with_capacity(192);
    let mut h2_spans = Vec::with_capacity(INLINE_H2_FIELDS);
    let mut spans_ok = true;
    h1.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    caph_http::hpack::encode_stateless_status(200, &mut h2);
    caph_http::qpack::encode_stateless_status(200, &mut h3);
    // `:status` (7) + `200` (3) + 32 = 42 bytes.
    let mut h3_uncompressed = 7usize + 3 + 32;
    let mut h2_dyn_bound_with_cl = H2_DYN_BASE_UPPER_BOUND;
    let mut h2_dyn_bound_no_cl = H2_DYN_BASE_UPPER_BOUND;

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
            h2_spans: &mut h2_spans,
            spans_ok,
            h3_uncompressed,
            h2_dyn_bound_with_cl,
            h2_dyn_bound_no_cl,
            skip_synthetic_date: true,
        };
        headers::write_static_response_fields(&mut sink, &base_fields, site_rules);
        h3_uncompressed = sink.h3_uncompressed;
        h2_dyn_bound_with_cl = sink.h2_dyn_bound_with_cl;
        h2_dyn_bound_no_cl = sink.h2_dyn_bound_no_cl;
        spans_ok = sink.spans_ok;
    }

    caph_http::h1::write::content_length(&mut h1, body_len);
    let mut len_buf = [0u8; 20];
    let len_bytes = format_u64(body_len, &mut len_buf);
    caph_http::hpack::encode_stateless_field(b"content-length", len_bytes, false, &mut h2);
    caph_http::qpack::encode_stateless_field(b"content-length", len_bytes, false, &mut h3);
    h2_dyn_bound_with_cl = h2_dyn_bound_with_cl.saturating_add(h2_dyn_field_upper_bound(
        b"content-length".len(),
        len_bytes.len(),
    ));
    if spans_ok {
        let val_end = h1.len() - 2;
        let val_start = val_end - len_bytes.len();
        debug_assert_eq!(&h1[val_start..val_end], len_bytes);
        if let (Ok(vs), Ok(ve)) = (u16::try_from(val_start), u16::try_from(val_end)) {
            h2_spans.push(StaticH2FieldSpan {
                known_id: KNOWN_CONTENT_LENGTH_ID,
                is_content_length: true,
                name_start: 0,
                name_end: 0,
                val_start: vs,
                val_end: ve,
            });
        } else {
            spans_ok = false;
        }
    }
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

    let mut h2_inline = [StaticH2FieldSpan::default(); INLINE_H2_FIELDS];
    let (h2_field_count, h2_overflow) = if !spans_ok {
        (u8::MAX, None)
    } else if h2_spans.len() <= INLINE_H2_FIELDS {
        h2_inline[..h2_spans.len()].copy_from_slice(&h2_spans);
        (h2_spans.len() as u8, None)
    } else {
        (u8::MAX, Some(h2_spans.into_boxed_slice()))
    };

    let head_id = NEXT_HEAD_ID.fetch_add(1, Ordering::Relaxed);
    Some(PrebuiltHeads(Arc::new(PrebuiltHeadsInner {
        buf: h1.into_boxed_slice(),
        head_id,
        h1_len,
        h2_end,
        h3_field_section_size,
        h2_dyn_bound_with_cl,
        h2_dyn_bound_no_cl,
        h2_field_count,
        h2_inline,
        h2_overflow,
    })))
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
    /// Active bounded background stale while revalidate refresh lease
    /// `(token, lease_expiry)` for this entry on the owning worker (`None`
    /// when idle). Expired tokens are treated as inactive so a hung blocking
    /// task cannot extend stale leases past `REVALIDATE_INFLIGHT_WINDOW`.
    pub(super) bg_inflight: Option<(u64, Instant)>,
    /// Short bounded handoff lease granting a single stale fast path caller
    /// exclusive entry into `files::serve` to acquire `inflight`, or holding
    /// sibling workers warm while a background or cross worker probe finishes
    /// within `MAX_STALE_AGE`. Cleared once `inflight` is acquired, dropped,
    /// or refreshed.
    pub(super) fast_handoff_until: Option<Instant>,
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
            bg_inflight: None,
            fast_handoff_until: None,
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
                    entry.fast_handoff_until = None;
                    cache.bump_front_epoch();
                    cleared = true;
                }
            }
        }
        if cleared {
            front_invalidate_path(self.key, &self.path);
        }
    }
}

/// Cancel safe RAII guard for a worker's single in flight background stale
/// while revalidate task. Dropping on panic, cancellation, or error clears
/// `entry.bg_inflight` ONLY when its `token` still owns the slot.
pub(super) struct BgRefreshGuard {
    cache: Arc<Mutex<FileCache>>,
    key: FileCacheKey,
    path: Box<[u8]>,
    token: u64,
    active: bool,
}

impl BgRefreshGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for BgRefreshGuard {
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
                    && entry.bg_inflight.is_some_and(|(t, _)| t == self.token)
                {
                    entry.bg_inflight = None;
                    entry.fast_handoff_until = None;
                    cache.bump_front_epoch();
                    cleared = true;
                }
            }
        }
        if cleared {
            front_invalidate_path(self.key, &self.path);
        }
    }
}

/// Immutable per route disk resolution configuration cached once per route per
/// config generation so background SWR tasks can revalidate without changing
/// caller fast path signatures.
#[derive(Clone)]
pub(super) struct RouteRefreshConfig {
    pub(super) spec: Arc<FilesSpec>,
    pub(super) rules: Arc<[HeaderOp]>,
    pub(super) encode: Option<Arc<Encode>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OracleSidecar {
    Unknown,
    Missing {
        checked_at: Instant,
        start_seq: u64,
    },
    Present {
        id: FileIdentity,
        checked_at: Instant,
        start_seq: u64,
    },
}

impl OracleSidecar {
    #[inline]
    fn start_seq(self) -> Option<u64> {
        match self {
            OracleSidecar::Present { start_seq, .. } | OracleSidecar::Missing { start_seq, .. } => {
                Some(start_seq)
            }
            OracleSidecar::Unknown => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct OracleFileMeta {
    base_id: FileIdentity,
    checked_at: Instant,
    start_seq: u64,
    sidecars: [OracleSidecar; 3],
}

#[derive(Clone, Copy)]
pub(super) enum LocalSidecarCheck {
    Missing { start_seq: u64 },
    Present { id: FileIdentity, start_seq: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OracleSlotKey {
    key: FileCacheKey,
    path: Arc<[u8]>,
}

impl Hash for OracleSlotKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key.hash(state);
        self.path.as_ref().hash(state);
    }
}

impl SlotKeyRef for OracleSlotKey {
    fn cache_key(&self) -> FileCacheKey {
        self.key
    }

    fn path_bytes(&self) -> &[u8] {
        self.path.as_ref()
    }
}

impl<'a> Borrow<dyn SlotKeyRef + 'a> for OracleSlotKey {
    fn borrow(&self) -> &(dyn SlotKeyRef + 'a) {
        self
    }
}

struct OracleEntry {
    slot_key: OracleSlotKey,
    file: Option<Box<OracleFileMeta>>,
    /// Exact invalidation sequence recorded for this `(key, path)`.
    tombstone_seq: u64,
    /// Minimum `start_seq` required for `record_loaded` to populate this slot,
    /// seeded from the hashed bucket floor at insert time and raised on exact
    /// invalidations (immune to later unrelated 404 bucket collisions).
    min_load_seq: u64,
    probe_inflight: Option<(u64, Instant)>,
    referenced: bool,
}

struct StatOracleShard {
    index: HashMap<OracleSlotKey, usize>,
    slots: Vec<OracleEntry>,
    clock_hand: usize,
    /// Fixed size hashed invalidation watermarks per shard, updated in O(1)
    /// without inserting absent paths into `slots` or evicting live entries.
    tombstones: [u64; ORACLE_TOMBSTONE_SLOTS],
    next_token: u64,
}

impl StatOracleShard {
    fn new() -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            clock_hand: 0,
            tombstones: [0; ORACLE_TOMBSTONE_SLOTS],
            next_token: 0,
        }
    }

    #[inline]
    fn alloc_token(&mut self) -> u64 {
        self.next_token = self.next_token.wrapping_add(1);
        if self.next_token == 0 {
            self.next_token = 1;
        }
        self.next_token
    }

    /// Bounded CLOCK eviction preserving slots with active probes when
    /// possible (at most 1 pass when every slot holds an active probe,
    /// otherwise amortized O(1) up to 2 passes) and folding any evicted
    /// tombstone sequence into the shard's fixed size hashed `tombstones`
    /// table.
    fn evict_one_for_insert(&mut self, now: Instant) {
        while self.slots.len() >= MAX_ORACLE_ENTRIES_PER_SHARD {
            let len = self.slots.len();
            if self.clock_hand >= len {
                self.clock_hand = 0;
            }
            let mut victim: Option<usize> = None;
            let mut fallback_active: Option<usize> = None;
            let mut saw_inactive = false;
            for step in 0..(len.saturating_mul(2)) {
                let idx = self.clock_hand;
                self.clock_hand = if idx + 1 == len { 0 } else { idx + 1 };
                let entry = &mut self.slots[idx];
                let active_probe = entry.probe_inflight.is_some_and(|(_, until)| now < until);
                if active_probe {
                    entry.referenced = false;
                    if fallback_active.is_none() {
                        fallback_active = Some(idx);
                    }
                    if step + 1 == len && !saw_inactive {
                        // Every slot in this shard currently holds an active
                        // probe; a second pass cannot change that.
                        break;
                    }
                    continue;
                }
                saw_inactive = true;
                if entry.referenced {
                    entry.referenced = false;
                    continue;
                }
                victim = Some(idx);
                break;
            }
            let victim_idx = victim.or(fallback_active).unwrap_or(0);
            let removed = self.slots.swap_remove(victim_idx);
            self.index.remove(&removed.slot_key);
            if victim_idx < self.slots.len()
                && let Some(pos) = self.index.get_mut(&self.slots[victim_idx].slot_key)
            {
                *pos = victim_idx;
            }
            if removed.tombstone_seq > 0 {
                let ti = StatOracle::tombstone_index(removed.slot_key.key, &removed.slot_key.path);
                self.tombstones[ti] = self.tombstones[ti].max(removed.tombstone_seq);
            }
            if self.slots.is_empty() {
                self.clock_hand = 0;
            } else if self.clock_hand >= self.slots.len() {
                self.clock_hand %= self.slots.len();
            }
        }
    }
}

/// Cancel safe RAII guard owning the single cross worker disk probe lease in
/// [`StatOracle`] for `(key, path)`.
pub(super) struct OracleProbeGuard {
    oracle: Arc<StatOracle>,
    key: FileCacheKey,
    path: Box<[u8]>,
    token: u64,
    active: bool,
}

impl OracleProbeGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for OracleProbeGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.oracle.release_probe(self.key, &self.path, self.token);
    }
}

pub(super) enum OracleDecision {
    FreshMatch {
        base_checked_at: Instant,
        start_seq: u64,
        sidecar_checked_at: [Option<(Instant, u64)>; 3],
    },
    Invalidated {
        done_seq: u64,
    },
    ForceRevalidate,
    Changed {
        start_seq: u64,
    },
    ProbeInFlight {
        until: Instant,
    },
    ClaimedProbe(OracleProbeGuard),
    Stale,
}

/// Lightweight cross worker metadata oracle deduplicating ONLY
/// `(dev, ino, len, mtime, ctime, checked_at)` stat checks across all worker
/// threads while keeping every `Arc<[u8]>` file body buffer strictly worker
/// local (zero cross CCD atomic refcount contention on hot reads).
pub(super) struct StatOracle {
    shards: [Mutex<StatOracleShard>; ORACLE_SHARDS],
    #[cfg(test)]
    probe_claims: std::sync::atomic::AtomicUsize,
}

impl StatOracle {
    pub(super) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(StatOracleShard::new())),
            #[cfg(test)]
            probe_claims: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn probe_claims(&self) -> usize {
        self.probe_claims.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn total_entries(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).slots.len())
            .sum()
    }

    #[inline]
    fn key_hash(key: FileCacheKey, path: &[u8]) -> u64 {
        let h = hash_path(path)
            ^ key.instance.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ key.generation.wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ (key.site as u64).wrapping_mul(0x94d0_49bb_1331_11eb)
            ^ (key.route as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        h ^ (h >> 32)
    }

    #[inline]
    fn shard_index_from_hash(h: u64) -> usize {
        (h as usize) & (ORACLE_SHARDS - 1)
    }

    #[inline]
    fn tombstone_index_from_hash(h: u64) -> usize {
        // Mix into high bits independent of the low shard bits so all 64
        // tombstone buckets inside each shard are uniformly utilized.
        let mixed = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        ((mixed >> 32) as usize) & (ORACLE_TOMBSTONE_SLOTS - 1)
    }

    #[inline]
    fn tombstone_index(key: FileCacheKey, path: &[u8]) -> usize {
        Self::tombstone_index_from_hash(Self::key_hash(key, path))
    }

    #[inline]
    fn lock_shard_by_idx(&self, shard_idx: usize) -> MutexGuard<'_, StatOracleShard> {
        self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn release_probe(&self, key: FileCacheKey, path: &[u8], token: u64) {
        let h = Self::key_hash(key, path);
        let mut shard = self.lock_shard_by_idx(Self::shard_index_from_hash(h));
        let lookup = LookupKey(key, path);
        if let Some(&idx) = shard.index.get(&lookup as &dyn SlotKeyRef) {
            let entry = &mut shard.slots[idx];
            if entry.probe_inflight.is_some_and(|(t, _)| t == token) {
                entry.probe_inflight = None;
            }
        }
    }

    pub(super) fn record_loaded(
        &self,
        key: FileCacheKey,
        path: &[u8],
        loaded: &LoadedFile,
        probe_sidecars: &[Coding],
        probe_token: Option<u64>,
    ) {
        let h = Self::key_hash(key, path);
        let tomb_idx = Self::tombstone_index_from_hash(h);
        let mut shard = self.lock_shard_by_idx(Self::shard_index_from_hash(h));
        let tomb_floor = shard.tombstones[tomb_idx];
        let lookup = LookupKey(key, path);
        let existing_idx = shard.index.get(&lookup as &dyn SlotKeyRef).copied();
        let Some(idx) = existing_idx else {
            if loaded.start_seq <= tomb_floor {
                return;
            }
            shard.evict_one_for_insert(loaded.checked_at);
            let mut sidecars = [OracleSidecar::Unknown; 3];
            apply_loaded_sidecars(&mut sidecars, loaded, probe_sidecars);
            let path_arc: Arc<[u8]> = Arc::from(path);
            let slot_key = OracleSlotKey {
                key,
                path: Arc::clone(&path_arc),
            };
            let new_idx = shard.slots.len();
            shard.slots.push(OracleEntry {
                slot_key: OracleSlotKey {
                    key,
                    path: path_arc,
                },
                file: Some(Box::new(OracleFileMeta {
                    base_id: loaded.base_id,
                    checked_at: loaded.checked_at,
                    start_seq: loaded.start_seq,
                    sidecars,
                })),
                tombstone_seq: 0,
                min_load_seq: tomb_floor,
                probe_inflight: None,
                referenced: true,
            });
            shard.index.insert(slot_key, new_idx);
            return;
        };

        let entry = &mut shard.slots[idx];
        if probe_token.is_some_and(|t| entry.probe_inflight.is_some_and(|(cur, _)| cur == t)) {
            entry.probe_inflight = None;
        }
        entry.referenced = true;

        if loaded.start_seq <= entry.min_load_seq {
            return;
        }
        if let Some(meta) = entry.file.as_deref_mut() {
            if meta.start_seq > loaded.start_seq {
                return;
            }
            if meta.base_id == loaded.base_id {
                meta.checked_at = meta.checked_at.max(loaded.checked_at);
                meta.start_seq = meta.start_seq.max(loaded.start_seq);
                apply_loaded_sidecars(&mut meta.sidecars, loaded, probe_sidecars);
            } else {
                let mut fresh_sidecars = [OracleSidecar::Unknown; 3];
                apply_loaded_sidecars(&mut fresh_sidecars, loaded, probe_sidecars);
                meta.base_id = loaded.base_id;
                meta.checked_at = loaded.checked_at;
                meta.start_seq = loaded.start_seq;
                meta.sidecars = fresh_sidecars;
            }
        } else {
            let mut sidecars = [OracleSidecar::Unknown; 3];
            apply_loaded_sidecars(&mut sidecars, loaded, probe_sidecars);
            entry.file = Some(Box::new(OracleFileMeta {
                base_id: loaded.base_id,
                checked_at: loaded.checked_at,
                start_seq: loaded.start_seq,
                sidecars,
            }));
        }
    }

    pub(super) fn record_invalidation(
        &self,
        key: FileCacheKey,
        path: &[u8],
        _now: Instant,
        done_seq: u64,
        probe_token: Option<u64>,
    ) {
        let h = Self::key_hash(key, path);
        let tomb_idx = Self::tombstone_index_from_hash(h);
        let mut shard = self.lock_shard_by_idx(Self::shard_index_from_hash(h));
        shard.tombstones[tomb_idx] = shard.tombstones[tomb_idx].max(done_seq);
        let lookup = LookupKey(key, path);
        if let Some(&idx) = shard.index.get(&lookup as &dyn SlotKeyRef) {
            let entry = &mut shard.slots[idx];
            if probe_token.is_some_and(|t| entry.probe_inflight.is_some_and(|(cur, _)| cur == t)) {
                entry.probe_inflight = None;
            }
            entry.referenced = true;
            entry.tombstone_seq = entry.tombstone_seq.max(done_seq);
            entry.min_load_seq = entry.min_load_seq.max(done_seq);
            if entry
                .file
                .as_deref()
                .is_some_and(|meta| meta.start_seq < done_seq)
            {
                entry.file = None;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_or_claim_probe(
        self: &Arc<Self>,
        key: FileCacheKey,
        path: &[u8],
        local_base_id: FileIdentity,
        local_start_seq: u64,
        local_sidecars: &[Option<LocalSidecarCheck>; 3],
        now: Instant,
        eff_revalidate: Duration,
        max_stale_age: Duration,
        local_floor: u64,
        can_claim_probe: bool,
    ) -> OracleDecision {
        let h = Self::key_hash(key, path);
        let tomb_idx = Self::tombstone_index_from_hash(h);
        let mut shard = self.lock_shard_by_idx(Self::shard_index_from_hash(h));
        let tomb_floor = shard.tombstones[tomb_idx];
        let lookup = LookupKey(key, path);

        if let Some(&idx) = shard.index.get(&lookup as &dyn SlotKeyRef) {
            let entry = &mut shard.slots[idx];
            entry.referenced = true;
            if let Some(meta) = entry.file.as_deref() {
                let OracleFileMeta {
                    base_id,
                    checked_at,
                    start_seq,
                    sidecars,
                } = *meta;
                let oracle_base_age = now.saturating_duration_since(checked_at);
                if base_id != local_base_id && start_seq > local_start_seq {
                    return OracleDecision::Changed { start_seq };
                }
                if base_id == local_base_id
                    && oracle_base_age < eff_revalidate
                    && oracle_base_age < max_stale_age
                    && start_seq > local_floor
                    && start_seq >= local_start_seq
                {
                    let mut sidecar_checked_at = [None; 3];
                    let mut all_sidecars_fresh = true;
                    for (slot, local_sc_opt) in local_sidecars.iter().enumerate() {
                        let Some(local_sc) = *local_sc_opt else {
                            continue;
                        };
                        match (local_sc, sidecars[slot]) {
                            (
                                LocalSidecarCheck::Missing { start_seq: l_seq },
                                OracleSidecar::Missing {
                                    checked_at: o_at,
                                    start_seq: o_seq,
                                },
                            ) => {
                                let sc_age = now.saturating_duration_since(o_at);
                                if sc_age < eff_revalidate
                                    && sc_age < max_stale_age
                                    && o_seq > local_floor
                                    && o_seq >= l_seq
                                {
                                    sidecar_checked_at[slot] = Some((o_at, o_seq));
                                } else {
                                    all_sidecars_fresh = false;
                                }
                            }
                            (
                                LocalSidecarCheck::Present {
                                    id: l_id,
                                    start_seq: l_seq,
                                },
                                OracleSidecar::Present {
                                    id: o_id,
                                    checked_at: o_at,
                                    start_seq: o_seq,
                                },
                            ) => {
                                if o_id != l_id && o_seq > l_seq {
                                    return OracleDecision::Changed {
                                        start_seq: o_seq.max(start_seq),
                                    };
                                }
                                let sc_age = now.saturating_duration_since(o_at);
                                if o_id == l_id
                                    && sc_age < eff_revalidate
                                    && sc_age < max_stale_age
                                    && o_seq > local_floor
                                    && o_seq >= l_seq
                                {
                                    sidecar_checked_at[slot] = Some((o_at, o_seq));
                                } else {
                                    all_sidecars_fresh = false;
                                }
                            }
                            (
                                LocalSidecarCheck::Missing { start_seq: l_seq },
                                OracleSidecar::Present {
                                    start_seq: o_seq, ..
                                },
                            )
                            | (
                                LocalSidecarCheck::Present {
                                    start_seq: l_seq, ..
                                },
                                OracleSidecar::Missing {
                                    start_seq: o_seq, ..
                                },
                            ) => {
                                if o_seq > l_seq {
                                    return OracleDecision::Changed {
                                        start_seq: o_seq.max(start_seq),
                                    };
                                }
                                all_sidecars_fresh = false;
                            }
                            (_, OracleSidecar::Unknown) => {
                                all_sidecars_fresh = false;
                            }
                        }
                    }
                    if all_sidecars_fresh {
                        return OracleDecision::FreshMatch {
                            base_checked_at: checked_at,
                            start_seq,
                            sidecar_checked_at,
                        };
                    }
                }
            } else if entry.tombstone_seq > 0 && local_start_seq < entry.tombstone_seq {
                return OracleDecision::Invalidated {
                    done_seq: entry.tombstone_seq,
                };
            } else if entry.min_load_seq > 0 && local_start_seq < entry.min_load_seq {
                return OracleDecision::ForceRevalidate;
            }

            if let Some((_, until)) = entry.probe_inflight
                && now < until
            {
                return OracleDecision::ProbeInFlight { until };
            }
            if !can_claim_probe {
                return OracleDecision::Stale;
            }
            let token = shard.alloc_token();
            shard.slots[idx].probe_inflight = Some((token, now + REVALIDATE_INFLIGHT_WINDOW));
            #[cfg(test)]
            self.probe_claims.fetch_add(1, Ordering::Relaxed);
            return OracleDecision::ClaimedProbe(OracleProbeGuard {
                oracle: Arc::clone(self),
                key,
                path: Box::from(path),
                token,
                active: true,
            });
        }

        if local_start_seq < tomb_floor {
            return OracleDecision::ForceRevalidate;
        }
        if !can_claim_probe {
            return OracleDecision::Stale;
        }
        shard.evict_one_for_insert(now);
        let token = shard.alloc_token();
        let path_arc: Arc<[u8]> = Arc::from(path);
        let slot_key = OracleSlotKey {
            key,
            path: Arc::clone(&path_arc),
        };
        let new_idx = shard.slots.len();
        shard.slots.push(OracleEntry {
            slot_key: OracleSlotKey {
                key,
                path: path_arc,
            },
            file: None,
            tombstone_seq: 0,
            min_load_seq: tomb_floor,
            probe_inflight: Some((token, now + REVALIDATE_INFLIGHT_WINDOW)),
            referenced: true,
        });
        shard.index.insert(slot_key, new_idx);
        #[cfg(test)]
        self.probe_claims.fetch_add(1, Ordering::Relaxed);
        OracleDecision::ClaimedProbe(OracleProbeGuard {
            oracle: Arc::clone(self),
            key,
            path: Box::from(path),
            token,
            active: true,
        })
    }
}

fn apply_loaded_sidecars(
    sidecars: &mut [OracleSidecar; 3],
    loaded: &LoadedFile,
    probe_sidecars: &[Coding],
) {
    for &missing_coding in &probe_sidecars[..loaded.missing_sidecars] {
        if let Some(slot) = sidecar_slot(missing_coding)
            && sidecars[slot]
                .start_seq()
                .is_none_or(|s| s <= loaded.start_seq)
        {
            sidecars[slot] = OracleSidecar::Missing {
                checked_at: loaded.checked_at,
                start_seq: loaded.start_seq,
            };
        }
    }
    if let SelectedRep::Sidecar { coding, id, .. } = &loaded.rep {
        let slot = sidecar_slot(*coding).expect("sidecar coding has slot");
        if sidecars[slot]
            .start_seq()
            .is_none_or(|s| s <= loaded.start_seq)
        {
            sidecars[slot] = OracleSidecar::Present {
                id: *id,
                checked_at: loaded.checked_at,
                start_seq: loaded.start_seq,
            };
        }
    }
}

static GLOBAL_STAT_ORACLE: OnceLock<Arc<StatOracle>> = OnceLock::new();

pub(super) fn global_stat_oracle() -> Arc<StatOracle> {
    Arc::clone(GLOBAL_STAT_ORACLE.get_or_init(|| Arc::new(StatOracle::new())))
}

struct LoadingSlot {
    token: u64,
    notify: Arc<Notify>,
    waiters: u16,
}

/// Cancel-safe RAII leader lease for a cold-fill single-flight slot.
/// Dropping on completion, error, or cancellation removes the matching
/// `LoadingSlot` and wakes every coalesced waiter immediately.
pub(super) struct LoadGuard {
    cache: Arc<Mutex<FileCache>>,
    key: FileCacheKey,
    path: Box<[u8]>,
    token: u64,
    notify: Arc<Notify>,
    active: bool,
}

impl LoadGuard {
    pub(super) fn finish(mut self) {
        self.release();
    }

    fn release(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        {
            let mut cache = lock_cache(&self.cache);
            if cache.instance == self.key.instance && cache.generation == self.key.generation {
                let lookup = LookupKey(self.key, &self.path);
                if cache
                    .loading
                    .get(&lookup as &dyn SlotKeyRef)
                    .is_some_and(|slot| slot.token == self.token)
                {
                    cache.loading.remove(&lookup as &dyn SlotKeyRef);
                    cache.maybe_shrink();
                }
            }
        }
        self.notify.notify_waiters();
    }
}

impl Drop for LoadGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Cancel-safe waiter handle bound to an active cold-fill single-flight leader.
/// Dropping releases the waiter count cleanly without affecting the leader.
pub(super) struct LoadWaiter {
    cache: Arc<Mutex<FileCache>>,
    key: FileCacheKey,
    path: Box<[u8]>,
    token: u64,
    notify: Arc<Notify>,
    armed: bool,
}

impl LoadWaiter {
    pub(super) async fn wait(mut self) {
        {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let still_loading = {
                let cache = lock_cache(&self.cache);
                cache.instance == self.key.instance
                    && cache.generation == self.key.generation
                    && cache
                        .loading
                        .get(&LookupKey(self.key, &self.path) as &dyn SlotKeyRef)
                        .is_some_and(|slot| slot.token == self.token)
            };
            if still_loading {
                notified.await;
            }
        }
        self.release_waiter();
    }

    fn release_waiter(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut cache = lock_cache(&self.cache);
        if cache.instance == self.key.instance && cache.generation == self.key.generation {
            let lookup = LookupKey(self.key, &self.path);
            if let Some(slot) = cache.loading.get_mut(&lookup as &dyn SlotKeyRef)
                && slot.token == self.token
            {
                slot.waiters = slot.waiters.saturating_sub(1);
            }
        }
    }
}

impl Drop for LoadWaiter {
    fn drop(&mut self) {
        self.release_waiter();
    }
}

/// Deterministic per-worker + key early revalidation jitter in `0..=150ms`
/// (`effective_revalidate` in `850..=1000ms`), spreading revalidations across
/// 64 independent workers while keeping hard `MAX_STALE_AGE = 2s` unchanged.
///
/// Returns `Duration::ZERO` on non-worker threads (`worker_id == None`) or
/// custom test intervals so deterministic unit tests keep exact `1s` timing.
#[inline]
pub(super) fn revalidate_jitter(
    base: Duration,
    worker_id: Option<usize>,
    key: FileCacheKey,
    path: &[u8],
) -> Duration {
    let Some(wid) = worker_id else {
        return Duration::ZERO;
    };
    if base != REVALIDATE_INTERVAL {
        return Duration::ZERO;
    }
    let mut h = hash_path(path)
        ^ (wid as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (key.site as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9)
        ^ (key.route as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    Duration::from_millis(h % (REVALIDATE_JITTER_MS + 1))
}

pub(super) struct FileCache {
    pub(super) instance: u64,
    pub(super) generation: u64,
    pub(super) worker_id: Option<usize>,
    pub(super) bg_swr: bool,
    pub(super) oracle: Option<Arc<StatOracle>>,
    pub(super) routes: HashMap<FileCacheKey, RouteRefreshConfig>,
    pub(super) budget: usize,
    pub(super) revalidate: Duration,
    pub(super) max_stale_age: Duration,
    pub(super) total_bytes: usize,
    pub(super) clock: u64,
    pub(super) next_token: u64,
    pub(super) entries: HashMap<CacheSlotKey, CachedEntry>,
    pub(super) tombstones: HashMap<TombstoneKey, u64>,
    pub(super) tombstone_floor: u64,
    /// Per `FileCache` monotonic invalidation epoch bumped on response
    /// affecting cache mutations (updates, replacements, removals,
    /// invalidations, evictions, generation switches, and cache drop) as well
    /// as relevant in flight lease cancellation (`RevalidateGuard` /
    /// `BgRefreshGuard` drop or superseded refresh cleanup) on any thread
    /// (including `caph-fs-*` pool threads), so the owning worker's
    /// `thread_local! FRONT_CACHE` clears stale entries immediately via one
    /// uncontended `Acquire` load with zero cross worker cache line bouncing.
    /// Bookkeeping only metadata updates that leave cached response bytes and
    /// headers valid (such as acquiring a revalidation lease, extending
    /// `fast_handoff_until`, or advancing unchanged identity `StatOracle`
    /// freshness timestamps) intentionally do not bump `front_epoch`.
    pub(super) front_epoch: Arc<AtomicU64>,
    loading: HashMap<CacheSlotKey, LoadingSlot>,
    #[cfg(test)]
    pub(super) bg_spawns: usize,
}

impl Drop for FileCache {
    fn drop(&mut self) {
        self.front_epoch.fetch_add(1, Ordering::Release);
    }
}

/// Collects cold fill waiter notifications while holding `Mutex<FileCache>` and
/// wakes every waiter only after the guard drops so `notify_waiters()` never
/// executes inside the lock.
struct DeferredNotify(Vec<Arc<Notify>>);

impl DeferredNotify {
    #[inline]
    const fn new() -> Self {
        Self(Vec::new())
    }

    #[inline]
    fn wake(&mut self) {
        for notify in self.0.drain(..) {
            notify.notify_waiters();
        }
    }
}

impl Drop for DeferredNotify {
    #[inline]
    fn drop(&mut self) {
        self.wake();
    }
}

impl FileCache {
    pub(super) fn new(budget: usize) -> FileCache {
        let worker_id = crate::workers::current();
        FileCache {
            instance: 0,
            generation: 0,
            worker_id,
            bg_swr: worker_id.is_some(),
            oracle: worker_id.map(|_| global_stat_oracle()),
            routes: HashMap::new(),
            budget,
            revalidate: REVALIDATE_INTERVAL,
            max_stale_age: MAX_STALE_AGE,
            total_bytes: 0,
            clock: 0,
            next_token: 0,
            entries: HashMap::new(),
            tombstones: HashMap::new(),
            tombstone_floor: 0,
            front_epoch: Arc::new(AtomicU64::new(0)),
            loading: HashMap::new(),
            #[cfg(test)]
            bg_spawns: 0,
        }
    }

    #[inline]
    pub(super) fn bump_front_epoch(&self) {
        self.front_epoch.fetch_add(1, Ordering::Release);
    }

    /// Synchronizes cache state to `(instance, generation)`.
    ///
    /// Returns `false` when `instance` matches and `generation < self.generation`
    /// so an in-flight request from an older reload generation can never roll
    /// back or wipe a newer generation's cache. Switching to a different
    /// `instance` or a newer `generation` clears cached entries, tombstones,
    /// and collects in-flight cold-fill waiters into `waiters` so callers wake
    /// them after dropping `Mutex<FileCache>`.
    pub(super) fn sync_generation(
        &mut self,
        instance: u64,
        generation: u64,
        waiters: &mut Vec<Arc<Notify>>,
    ) -> bool {
        if self.instance == instance && generation < self.generation {
            return false;
        }
        if self.instance != instance || generation > self.generation {
            self.entries.clear();
            self.routes.clear();
            self.tombstones.clear();
            self.tombstone_floor = 0;
            self.total_bytes = 0;
            waiters.extend(self.loading.drain().map(|(_, slot)| slot.notify));
            self.maybe_shrink();
            self.instance = instance;
            self.generation = generation;
            self.bump_front_epoch();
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
        if self.loading.capacity() > self.loading.len().saturating_mul(4).max(64) {
            self.loading.shrink_to(self.loading.len().max(32));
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
        entry.fast_handoff_until = None;
        Some(RevalidateGuard {
            cache: Arc::clone(owner),
            key,
            path: Box::from(path),
            token,
            active: true,
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn remove_entry(&mut self, key: FileCacheKey, path: &[u8]) {
        let mut waiters = DeferredNotify::new();
        self.remove_entry_with_waiters(key, path, &mut waiters.0);
    }

    fn remove_entry_with_waiters(
        &mut self,
        key: FileCacheKey,
        path: &[u8],
        waiters: &mut Vec<Arc<Notify>>,
    ) {
        if !self.sync_generation(key.instance, key.generation, waiters) {
            return;
        }
        let lookup = LookupKey(key, path);
        if let Some(removed) = self.entries.remove(&lookup as &dyn SlotKeyRef) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
            self.record_tombstone(key, path, removed.start_seq);
            self.maybe_shrink();
            self.bump_front_epoch();
            front_invalidate_path(key, path);
        }
    }

    /// Invalidates `(key, path)` ordered by observation completion sequence
    /// `done_seq`: removes an existing entry ONLY if `entry.start_seq < done_seq`
    /// and records `tombstones[slot] = max(old, done_seq)` so older overlapping
    /// reads can never resurrect the invalidated entry.
    pub(super) fn invalidate_with_waiters(
        &mut self,
        key: FileCacheKey,
        path: &[u8],
        done_seq: u64,
        guard_token: Option<u64>,
        waiters: &mut Vec<Arc<Notify>>,
    ) {
        self.invalidate_with_waiters_and_bg(key, path, done_seq, guard_token, None, waiters);
    }

    fn invalidate_with_waiters_and_bg(
        &mut self,
        key: FileCacheKey,
        path: &[u8],
        done_seq: u64,
        guard_token: Option<u64>,
        bg_token: Option<u64>,
        waiters: &mut Vec<Arc<Notify>>,
    ) {
        if !self.sync_generation(key.instance, key.generation, waiters) {
            return;
        }
        let lookup = LookupKey(key, path);
        let should_remove = if let Some(entry) = self.entries.get_mut(&lookup as &dyn SlotKeyRef) {
            if guard_token.is_some_and(|t| entry.inflight.is_some_and(|(cur, _)| cur == t)) {
                entry.inflight = None;
                entry.fast_handoff_until = None;
            }
            if bg_token.is_some_and(|t| entry.bg_inflight.is_some_and(|(cur, _)| cur == t)) {
                entry.bg_inflight = None;
                entry.fast_handoff_until = None;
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
        self.bump_front_epoch();
    }

    /// Invalidates a locally cached entry when [`StatOracle`] reports
    /// [`OracleDecision::Changed`] at `changed_seq`: removes the entry when
    /// `entry.start_seq <= changed_seq` so an earlier base `FreshMatch` that
    /// already advanced `entry.start_seq` to `changed_seq` cannot pin a stale
    /// sidecar variant in `self.entries`.
    fn invalidate_changed_with_waiters(
        &mut self,
        key: FileCacheKey,
        path: &[u8],
        changed_seq: u64,
        waiters: &mut Vec<Arc<Notify>>,
    ) {
        if !self.sync_generation(key.instance, key.generation, waiters) {
            return;
        }
        let lookup = LookupKey(key, path);
        let should_remove = self
            .entries
            .get(&lookup as &dyn SlotKeyRef)
            .is_some_and(|entry| entry.start_seq <= changed_seq);
        if should_remove && let Some(removed) = self.entries.remove(&lookup as &dyn SlotKeyRef) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_used);
        }
        self.record_tombstone(key, path, changed_seq);
        self.maybe_shrink();
        self.bump_front_epoch();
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
            self.bump_front_epoch();
        }
    }
}

struct FrontCacheState {
    front: StaticFrontCache<FastStaticHit>,
    memo: AcceptEncodingMemo,
    epoch_source: Arc<AtomicU64>,
    seen_epoch: u64,
}

thread_local! {
    static FILE_CACHE: Arc<Mutex<FileCache>> =
        Arc::new(Mutex::new(FileCache::new(worker_cache_budget())));
    static FRONT_CACHE: RefCell<FrontCacheState> = RefCell::new({
        let epoch_source = FILE_CACHE.with(|c| Arc::clone(&lock_cache(c).front_epoch));
        let seen_epoch = epoch_source.load(Ordering::Acquire);
        FrontCacheState {
            front: StaticFrontCache::new(),
            memo: AcceptEncodingMemo::new(),
            epoch_source,
            seen_epoch,
        }
    });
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
            resolve_coding_key_and_sidecars(&mut guard.memo, encode, accept_encoding);
        (sidecars, n)
    })
}

/// Clears any front-cache slots matching `(key, path)` on the current thread
/// without disturbing unrelated server instances or rolling back newer config
/// generations.
pub(super) fn front_invalidate_path(key: FileCacheKey, path: &[u8]) {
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
        let front = &mut guard.front;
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
    FRONT_CACHE.with(|cell| {
        let guard = cell.borrow();
        if guard.epoch_source.load(Ordering::Acquire) != guard.seen_epoch {
            0
        } else {
            guard.front.len()
        }
    })
}

#[cfg(test)]
pub(super) fn front_cache_epoch() -> CacheEpoch {
    FRONT_CACHE.with(|cell| cell.borrow().front.epoch())
}

#[cfg(test)]
pub(super) fn front_cache_clear() {
    FRONT_CACHE.with(|cell| {
        let mut guard = cell.borrow_mut();
        guard.front.clear();
        guard.memo.clear();
        let epoch_source = FILE_CACHE.with(|c| Arc::clone(&lock_cache(c).front_epoch));
        guard.seen_epoch = epoch_source.load(Ordering::Acquire);
        guard.epoch_source = epoch_source;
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

#[cfg(test)]
pub(super) enum CacheLookup {
    Hit(CacheHit),
    Miss {
        hint: Option<Box<ExistingHint>>,
        guard: Option<RevalidateGuard>,
    },
}

pub(super) enum SingleFlightLookup {
    Hit(CacheHit),
    Miss {
        hint: Option<Box<ExistingHint>>,
        guard: Option<RevalidateGuard>,
        load_guard: Option<LoadGuard>,
    },
    Wait(LoadWaiter),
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

#[cfg(test)]
pub(super) fn lookup_cache_at(
    cache_arc: &Arc<Mutex<FileCache>>,
    q: &CacheQuery<'_>,
    now: Instant,
) -> CacheLookup {
    match lookup_cache_singleflight_at(cache_arc, q, now, false, false) {
        SingleFlightLookup::Hit(hit) => CacheLookup::Hit(hit),
        SingleFlightLookup::Miss { hint, guard, .. } => CacheLookup::Miss { hint, guard },
        SingleFlightLookup::Wait(_) => unreachable!("singleflight disabled"),
    }
}

pub(super) fn lookup_cache_singleflight(
    cache_arc: &Arc<Mutex<FileCache>>,
    q: &CacheQuery<'_>,
    allow_wait: bool,
) -> SingleFlightLookup {
    lookup_cache_singleflight_at(cache_arc, q, Instant::now(), true, allow_wait)
}

pub(super) fn lookup_cache_singleflight_at(
    cache_arc: &Arc<Mutex<FileCache>>,
    q: &CacheQuery<'_>,
    now: Instant,
    enable_singleflight: bool,
    allow_wait: bool,
) -> SingleFlightLookup {
    // Declared before `cache` so `MutexGuard<FileCache>` always drops first
    // and waiters are notified strictly outside the lock on every return path.
    let mut waiters = DeferredNotify::new();
    let mut cache = lock_cache(cache_arc);
    let revalidate = cache.revalidate;
    let max_stale_age = cache.max_stale_age;
    let eff_revalidate = revalidate.saturating_sub(revalidate_jitter(
        revalidate,
        cache.worker_id,
        q.key,
        q.path,
    ));
    let tick = cache.next_tick();
    if !cache.sync_generation(q.key.instance, q.key.generation, &mut waiters.0) {
        return SingleFlightLookup::Miss {
            hint: None,
            guard: None,
            load_guard: None,
        };
    }
    let lookup = LookupKey(q.key, q.path);
    let Some(entry) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) else {
        if enable_singleflight {
            if let Some(slot) = cache.loading.get_mut(&lookup as &dyn SlotKeyRef) {
                if allow_wait && slot.waiters < MAX_LOADING_WAITERS {
                    slot.waiters = slot.waiters.saturating_add(1);
                    return SingleFlightLookup::Wait(LoadWaiter {
                        cache: Arc::clone(cache_arc),
                        key: q.key,
                        path: Box::from(q.path),
                        token: slot.token,
                        notify: Arc::clone(&slot.notify),
                        armed: true,
                    });
                }
                return SingleFlightLookup::Miss {
                    hint: None,
                    guard: None,
                    load_guard: None,
                };
            }
            if cache.loading.len() < MAX_LOADING_SLOTS {
                let token = cache.alloc_token();
                let notify = Arc::new(Notify::new());
                let path_box: Box<[u8]> = Box::from(q.path);
                cache.loading.insert(
                    CacheSlotKey {
                        key: q.key,
                        path: path_box.clone(),
                    },
                    LoadingSlot {
                        token,
                        notify: Arc::clone(&notify),
                        waiters: 0,
                    },
                );
                return SingleFlightLookup::Miss {
                    hint: None,
                    guard: None,
                    load_guard: Some(LoadGuard {
                        cache: Arc::clone(cache_arc),
                        key: q.key,
                        path: path_box,
                        token,
                        notify,
                        active: true,
                    }),
                };
            }
        }
        return SingleFlightLookup::Miss {
            hint: None,
            guard: None,
            load_guard: None,
        };
    };

    let inflight_active = entry.inflight.is_some_and(|(_, until)| now < until)
        || entry.bg_inflight.is_some_and(|(_, until)| now < until);
    let base_age = now.saturating_duration_since(entry.base_checked_at);
    if base_age >= max_stale_age || (base_age >= eff_revalidate && !inflight_active) {
        let hint = Some(entry.to_hint());
        let guard = cache.acquire_inflight(cache_arc, q.key, q.path, now);
        return SingleFlightLookup::Miss {
            hint,
            guard,
            load_guard: None,
        };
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
                    if sc_age >= max_stale_age || (sc_age >= eff_revalidate && !inflight_active) {
                        let hint = Some(entry.to_hint());
                        let guard = cache.acquire_inflight(cache_arc, q.key, q.path, now);
                        return SingleFlightLookup::Miss {
                            hint,
                            guard,
                            load_guard: None,
                        };
                    }
                    let outcome = evaluate_sidecar(q.conditions, &sc.validators, sc.id.len);
                    return match outcome {
                        FileOutcome::PreconditionFailed => {
                            SingleFlightLookup::Hit(CacheHit::PreconditionFailed)
                        }
                        FileOutcome::NotModified => {
                            SingleFlightLookup::Hit(CacheHit::NotModified {
                                etag: Arc::clone(&sc.etag),
                                last_modified: Arc::clone(&sc.last_modified),
                            })
                        }
                        FileOutcome::Full => {
                            if q.head_only {
                                SingleFlightLookup::Hit(CacheHit::Full {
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
                                SingleFlightLookup::Hit(CacheHit::Full {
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
                                SingleFlightLookup::Miss {
                                    hint,
                                    guard: None,
                                    load_guard: None,
                                }
                            }
                        }
                        FileOutcome::Partial { .. } | FileOutcome::RangeNotSatisfiable => {
                            let hint = Some(entry.to_hint());
                            SingleFlightLookup::Miss {
                                hint,
                                guard: None,
                                load_guard: None,
                            }
                        }
                    };
                }
                SidecarState::Missing { checked_at, .. } => {
                    let sc_age = now.saturating_duration_since(*checked_at);
                    if sc_age >= max_stale_age || (sc_age >= eff_revalidate && !inflight_active) {
                        let hint = Some(entry.to_hint());
                        let guard = cache.acquire_inflight(cache_arc, q.key, q.path, now);
                        return SingleFlightLookup::Miss {
                            hint,
                            guard,
                            load_guard: None,
                        };
                    }
                    continue;
                }
                SidecarState::Unknown => {
                    let hint = Some(entry.to_hint());
                    return SingleFlightLookup::Miss {
                        hint,
                        guard: None,
                        load_guard: None,
                    };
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
            FileOutcome::PreconditionFailed => {
                SingleFlightLookup::Hit(CacheHit::PreconditionFailed)
            }
            FileOutcome::NotModified => SingleFlightLookup::Hit(CacheHit::NotModified {
                etag: Arc::from(decision.validators.etag()),
                last_modified: Arc::clone(&entry.last_modified),
            }),
            FileOutcome::Full => {
                if q.head_only {
                    // RFC 9110 §9.3.2: HEAD on a `compress` site matches GET's
                    // dynamic ETag and Content-Encoding while omitting Content-Length.
                    SingleFlightLookup::Hit(CacheHit::Full {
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
                    SingleFlightLookup::Hit(CacheHit::DynamicFull {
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
                    SingleFlightLookup::Miss {
                        hint,
                        guard: None,
                        load_guard: None,
                    }
                }
            }
            FileOutcome::Partial { .. } | FileOutcome::RangeNotSatisfiable => {
                let hint = Some(entry.to_hint());
                SingleFlightLookup::Miss {
                    hint,
                    guard: None,
                    load_guard: None,
                }
            }
        };
    }

    match decision.outcome {
        FileOutcome::PreconditionFailed => SingleFlightLookup::Hit(CacheHit::PreconditionFailed),
        FileOutcome::RangeNotSatisfiable => {
            SingleFlightLookup::Hit(CacheHit::RangeNotSatisfiable {
                total_len: entry.base_id.len,
            })
        }
        FileOutcome::NotModified => SingleFlightLookup::Hit(CacheHit::NotModified {
            etag: Arc::clone(&entry.etag),
            last_modified: Arc::clone(&entry.last_modified),
        }),
        FileOutcome::Partial { start, end } => {
            if let Some(bytes) = &entry.identity
                && bytes.len() as u64 == entry.base_id.len
            {
                SingleFlightLookup::Hit(CacheHit::Partial {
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
                SingleFlightLookup::Miss {
                    hint,
                    guard: None,
                    load_guard: None,
                }
            }
        }
        FileOutcome::Full => {
            if q.head_only {
                SingleFlightLookup::Hit(CacheHit::Full {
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
                SingleFlightLookup::Hit(CacheHit::Full {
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
                SingleFlightLookup::Hit(CacheHit::Full {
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
                SingleFlightLookup::Miss {
                    hint,
                    guard: None,
                    load_guard: None,
                }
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
    /// True iff `lease` may be inserted into `FRONT_CACHE` (false when a stale
    /// background refresh was rejected by the FS pool so no 250ms
    /// `inflight_until` lease is cached locally).
    pub(super) cache_in_front: bool,
    pub(super) front_epoch: Arc<AtomicU64>,
    pub(super) epoch_snapshot: u64,
}

/// Maximum cached static body length copied directly into HTTP/2's contiguous
/// inline output buffer inside `FRONT_CACHE.with` with zero `Arc::clone`
/// (`256 B`, matching `caph_http::h2::server::TERMINAL_BODY_MAX` so small
/// responses keep terminal DATA grouping while larger cached static files stay
/// zero copy `SharedDataRun` segments and keep `OutputQueue::inline` compact).
pub(crate) const H2_INLINE_BODY_MAX: usize = 256;
const _: () = assert!(H2_INLINE_BODY_MAX == caph_http::h2::server::TERMINAL_BODY_MAX);

#[inline]
fn project_front_hit_inline<P>(
    cached: &FastStaticHit,
    head_only: bool,
    on_front_hit: &mut impl FnMut(u64, u64, Option<&[u8]>) -> Option<Option<P>>,
) -> Option<Option<FastStaticPlanHit<P>>> {
    let body_arc: Option<&Arc<[u8]>> = if head_only || cached.body_len == 0 {
        None
    } else {
        let body = cached.body.as_ref()?;
        if body.len() as u64 != cached.body_len {
            return None;
        }
        Some(body)
    };
    let inline_body: Option<&[u8]> = match body_arc {
        None => Some(&[]),
        Some(arc) if arc.len() <= H2_INLINE_BODY_MAX => Some(&arc[..]),
        Some(_) => None,
    };
    match on_front_hit(cached.head_id(), cached.body_len, inline_body) {
        // Caller wrote the complete response inline straight from `&[u8]`
        // inside `FRONT_CACHE.with` with zero `Arc::clone` on heads or body.
        Some(None) => Some(None),
        // Plan hit, but caller needs the shared zero copy `Arc<[u8]>` path
        // (body > H2_INLINE_BODY_MAX or insufficient flow control / output cap).
        Some(Some(plan)) => Some(Some(FastStaticPlanHit::Planned {
            plan,
            body: body_arc.map(Arc::clone),
            body_len: cached.body_len,
        })),
        // Plan miss: caller receives the full `FastStaticHit`.
        None => Some(Some(FastStaticPlanHit::Full(FastStaticHit {
            heads: cached.heads.clone(),
            body: body_arc.map(Arc::clone),
            body_len: cached.body_len,
        }))),
    }
}

/// Lock-free worker-local static front-cache + `Accept-Encoding` memo lookup
/// backed by the authoritative `FILE_CACHE` on miss or lease expiry.
pub(super) fn lookup_fast_front(q: &FastStaticQuery<'_>, now: Instant) -> Option<FastStaticHit> {
    match lookup_fast_front_or_plan(q, now, |_, _| Option::<std::convert::Infallible>::None)? {
        FastStaticPlanHit::Full(hit) => Some(hit),
        FastStaticPlanHit::Planned { plan, .. } => match plan {},
    }
}

/// Lock-free worker-local static front-cache lookup that evaluates
/// `resolve_plan(head_id, body_len)` inside the shared read only `FRONT_CACHE`
/// borrow, avoiding an atomic `Arc<PrebuiltHeads>` clone + drop on plan hits.
///
/// `resolve_plan` must not re-enter `FRONT_CACHE`.
pub(super) fn lookup_fast_front_or_plan<P>(
    q: &FastStaticQuery<'_>,
    now: Instant,
    mut resolve_plan: impl FnMut(u64, u64) -> Option<P>,
) -> Option<FastStaticPlanHit<P>> {
    lookup_fast_front_plan_inline(q, now, |head_id, body_len, _inline_body| {
        resolve_plan(head_id, body_len).map(Some)
    })
    .flatten()
}

/// Lock free worker local static front cache lookup that invokes
/// `on_front_hit(head_id, body_len, inline_body)` inside the shared read only
/// `FRONT_CACHE` borrow. When the entry is `HEAD`, 0 byte, or has
/// `body.len() <= H2_INLINE_BODY_MAX`, `inline_body` is `Some(&[u8])` so the
/// caller can write directly into HTTP/2's inline output buffer and return
/// `Some(None)` with zero `Arc::clone` on either `PrebuiltHeads` or `body`.
/// Returning `Some(Some(plan))` falls back to cloning `Arc<[u8]>` into
/// [`FastStaticPlanHit::Planned`], and returning `None` falls back to
/// [`FastStaticPlanHit::Full`].
///
/// `on_front_hit` must not re enter `FRONT_CACHE`.
fn lookup_fast_front_plan_inline<P>(
    q: &FastStaticQuery<'_>,
    now: Instant,
    on_front_hit: impl FnMut(u64, u64, Option<&[u8]>) -> Option<Option<P>>,
) -> Option<Option<FastStaticPlanHit<P>>> {
    let mut ignored = None;
    lookup_fast_front_plan_inline_memo(q, now, None, None, &mut ignored, on_front_hit)
}

fn lookup_fast_front_plan_inline_memo<P>(
    q: &FastStaticQuery<'_>,
    now: Instant,
    precomputed_path_hash: Option<u64>,
    cached_coding: Option<CodingKey>,
    resolved_coding: &mut Option<CodingKey>,
    mut on_front_hit: impl FnMut(u64, u64, Option<&[u8]>) -> Option<Option<P>>,
) -> Option<Option<FastStaticPlanHit<P>>> {
    let epoch = CacheEpoch::new(q.key.instance, q.key.generation);
    let front_eligible =
        q.path.len() <= MAX_FRONT_CACHE_PATH && front_site_id(q.key, q.can_stream).is_some();

    if front_eligible {
        let site_id = front_site_id(q.key, q.can_stream).expect("checked");
        let path_hash = precomputed_path_hash.unwrap_or_else(|| hash_path(q.path));
        debug_assert_eq!(path_hash, hash_path(q.path));

        // Hot path: shared RefCell borrow, zero Mutex lock, zero SipHash,
        // zero SystemTime::now(), zero Accept-Encoding reparsing, and zero
        // `PrebuiltHeads` or small body `Arc` clone when `on_front_hit` inlines.
        let mut hot_coding = None;
        let hot = FRONT_CACHE.with(|cell| {
            let guard = cell.borrow();
            let live_epoch = guard.epoch_source.load(Ordering::Acquire);
            if live_epoch != guard.seen_epoch || guard.front.epoch() != epoch {
                return None;
            }
            let coding = match cached_coding {
                Some(c) => c,
                None => {
                    let c = peek_front_coding_key(&guard.memo, q.encode, q.accept_encoding)?;
                    hot_coding = Some(c);
                    c
                }
            };
            let front_key = FrontKey::with_hash(epoch, site_id, q.path, path_hash, coding);
            let (cached, _lease) = guard.front.get_with_lease(front_key, now)?;
            project_front_hit_inline(cached, q.head_only, &mut on_front_hit)
        });
        if let Some(c) = hot_coding {
            *resolved_coding = Some(c);
        }
        if hot.is_some() {
            return hot;
        }

        // Front miss, cross thread invalidation epoch advance, memo miss,
        // reload generation change, or lease expiry: clear stale front entries
        // immediately, sync epoch, and warm memo.
        let (epoch_ok, coding, sidecars, sidecar_n) = FRONT_CACHE.with(|cell| {
            let mut guard = cell.borrow_mut();
            let live_epoch = guard.epoch_source.load(Ordering::Acquire);
            if live_epoch != guard.seen_epoch {
                guard.front.clear();
                guard.seen_epoch = live_epoch;
            }
            let epoch_ok = guard.front.sync_epoch(epoch);
            let (coding, sidecars, n) =
                resolve_coding_key_and_sidecars(&mut guard.memo, q.encode, q.accept_encoding);
            (epoch_ok, coding, sidecars, n)
        });
        *resolved_coding = Some(coding);
        if !epoch_ok {
            return None;
        }

        let result = with_current_cache(|cache_arc| {
            lookup_fast_with_lease_at(cache_arc, q, &sidecars[..sidecar_n], now)
        })?;
        if result.standard_timeouts && result.cache_in_front {
            let front_key = FrontKey::with_hash(epoch, site_id, q.path, path_hash, coding);
            FRONT_CACHE.with(|cell| {
                let mut guard = cell.borrow_mut();
                let live_epoch = result.front_epoch.load(Ordering::Acquire);
                if live_epoch == result.epoch_snapshot {
                    if !Arc::ptr_eq(&guard.epoch_source, &result.front_epoch) {
                        guard.front.clear();
                        guard.epoch_source = result.front_epoch;
                    } else if guard.seen_epoch != live_epoch {
                        guard.front.clear();
                    }
                    guard.seen_epoch = live_epoch;
                    guard
                        .front
                        .insert(front_key, result.lease, result.front_hit, now);
                } else {
                    guard.front.clear();
                    guard.epoch_source = result.front_epoch;
                    guard.seen_epoch = live_epoch;
                }
            });
        }
        return Some(Some(FastStaticPlanHit::Full(result.hit)));
    }

    let (sidecars, sidecar_n) = negotiate_sidecars_memo(q.encode, q.accept_encoding);
    with_current_cache(|cache_arc| lookup_fast_at(cache_arc, q, &sidecars[..sidecar_n], now))
        .map(|hit| Some(FastStaticPlanHit::Full(hit)))
}

impl FastStaticQuery<'_> {
    /// Maximum cached static body length written inline directly into HTTP/2's
    /// contiguous output buffer inside `FRONT_CACHE.with` with zero `Arc::clone`.
    pub(crate) const H2_INLINE_BODY_MAX: usize = H2_INLINE_BODY_MAX;

    /// Warm front cache lookup with zero `Arc::clone` small body inlining for
    /// HTTP/2 plan hits (`<= H2_INLINE_BODY_MAX`, `HEAD`, and 0 byte files).
    ///
    /// Returns:
    /// * `None` on cache miss or non static response header rules.
    /// * `Some(None)` when `on_front_hit` wrote the response inline directly
    ///   from `&[u8]` inside `FRONT_CACHE.with` (zero `Arc` clones).
    /// * `Some(Some(hit))` when the caller must emit `hit` (`Planned` or `Full`).
    #[cfg(test)]
    pub(crate) fn try_fast_plan_inline<P>(
        &self,
        now: Instant,
        on_front_hit: impl FnMut(u64, u64, Option<&[u8]>) -> Option<Option<P>>,
    ) -> Option<Option<FastStaticPlanHit<P>>> {
        if !headers::is_static_response_rules(self.rules) {
            return None;
        }
        lookup_fast_front_plan_inline(self, now, on_front_hit)
    }

    /// Connection memoized variant of [`Self::try_fast_plan_inline`] that
    /// reuses a caller precomputed `path_hash` (`caph_files::front::hash_path`)
    /// and optional connection cached [`CodingKey`] while keeping full `epoch`,
    /// `site_id`, `path_hash`, `coding`, exact `path` byte, and `Lease`
    /// verification inside `StaticFrontCache::get_with_lease`.
    pub(crate) fn try_fast_plan_inline_memo<P>(
        &self,
        now: Instant,
        path_hash: u64,
        cached_coding: Option<CodingKey>,
        resolved_coding: &mut Option<CodingKey>,
        on_front_hit: impl FnMut(u64, u64, Option<&[u8]>) -> Option<Option<P>>,
    ) -> Option<Option<FastStaticPlanHit<P>>> {
        if !headers::is_static_response_rules(self.rules) {
            return None;
        }
        lookup_fast_front_plan_inline_memo(
            self,
            now,
            Some(path_hash),
            cached_coding,
            resolved_coding,
            on_front_hit,
        )
    }
}

struct BgRefreshJob {
    origin_cache: Arc<Mutex<FileCache>>,
    oracle: Option<Arc<StatOracle>>,
    key: FileCacheKey,
    path: Box<[u8]>,
    route_cfg: RouteRefreshConfig,
    sidecar_buf: [Coding; Coding::ALL.len()],
    sidecar_n: usize,
    can_stream: bool,
    want_body: bool,
    hint: Box<ExistingHint>,
    bg_guard: BgRefreshGuard,
    oracle_guard: Option<OracleProbeGuard>,
}

impl BgRefreshJob {
    /// Submits onto the shared process wide bounded FS blocking pool. Returns
    /// `true` iff the pool accepted the job; when `false`, `self` drops
    /// synchronously so `bg_guard` and `oracle_guard` release their leases.
    fn spawn(self) -> bool {
        super::try_submit_fs_bg(move || run_bg_revalidate(self))
    }
}

fn run_bg_revalidate(mut job: BgRefreshJob) {
    let spec = Arc::clone(&job.route_cfg.spec);
    let encode_cfg = job.route_cfg.encode.clone();
    let path_for_blocking = job.path.to_vec();
    let sidecar_buf = job.sidecar_buf;
    let sidecar_n = job.sidecar_n;
    let can_stream = job.can_stream;
    let hint = job.hint;
    let method: Box<[u8]> = if job.want_body {
        Box::from(&b"GET"[..])
    } else {
        Box::from(&b"HEAD"[..])
    };
    let owned_conditions = OwnedConditions {
        method,
        if_match: None,
        if_none_match: None,
        if_modified_since: None,
        if_unmodified_since: None,
        range: None,
        if_range: None,
    };

    let ResolveOutcome { result, done_seq } = resolve_and_maybe_read(&ResolveInput {
        spec: &spec,
        path: &path_for_blocking,
        sidecar_cands: &sidecar_buf[..sidecar_n],
        conditions: &owned_conditions,
        accept_encoding: None,
        encode: encode_cfg.as_deref(),
        can_stream,
        hint: Some(hint),
    });

    let bg_token = Some(job.bg_guard.token);
    let oracle_token = job.oracle_guard.as_ref().map(|g| g.token);
    let now = Instant::now();

    match result {
        Ok(BlockingResult::File(loaded)) => {
            if loaded.rewritten {
                if let Some(ref oracle) = job.oracle {
                    oracle.record_invalidation(
                        job.key,
                        &job.path,
                        now,
                        loaded.done_seq,
                        oracle_token,
                    );
                }
                invalidate_cache_with_bg(
                    &job.origin_cache,
                    job.key,
                    &job.path,
                    loaded.done_seq,
                    None,
                    bg_token,
                );
            } else {
                if let Some(ref oracle) = job.oracle {
                    oracle.record_loaded(
                        job.key,
                        &job.path,
                        &loaded,
                        &job.sidecar_buf[..job.sidecar_n],
                        oracle_token,
                    );
                }
                update_cache_with_bg(
                    &job.origin_cache,
                    job.key,
                    &job.path,
                    &loaded,
                    &job.sidecar_buf[..job.sidecar_n],
                    &job.route_cfg.rules,
                    None,
                    bg_token,
                );
            }
        }
        Ok(BlockingResult::NotFound | BlockingResult::AddSlash | BlockingResult::RemoveSlash)
        | Err(_) => {
            if let Some(ref oracle) = job.oracle {
                oracle.record_invalidation(job.key, &job.path, now, done_seq, oracle_token);
            }
            invalidate_cache_with_bg(
                &job.origin_cache,
                job.key,
                &job.path,
                done_seq,
                None,
                bg_token,
            );
        }
    }

    if let Some(mut og) = job.oracle_guard.take() {
        og.disarm();
    }
    job.bg_guard.disarm();
}

pub(super) fn register_route_config(
    cache_arc: &Mutex<FileCache>,
    key: FileCacheKey,
    spec: &FilesSpec,
    rules: &[HeaderOp],
    encode: Option<&Encode>,
) {
    let mut waiters = DeferredNotify::new();
    let mut cache = lock_cache(cache_arc);
    if !cache.sync_generation(key.instance, key.generation, &mut waiters.0) {
        return;
    }
    cache
        .routes
        .entry(key)
        .or_insert_with(|| RouteRefreshConfig {
            spec: Arc::new(spec.clone()),
            rules: Arc::from(rules),
            encode: encode.map(|e| Arc::new(e.clone())),
        });
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn lookup_fast_at(
    cache_arc: &Arc<Mutex<FileCache>>,
    q: &FastStaticQuery<'_>,
    sidecar_cands: &[Coding],
    now: Instant,
) -> Option<FastStaticHit> {
    lookup_fast_with_lease_at(cache_arc, q, sidecar_cands, now).map(|res| res.hit)
}

#[derive(Clone, Copy)]
enum SelectedFastVariant {
    Sidecar(usize),
    Identity,
}

pub(super) fn lookup_fast_with_lease_at(
    cache_arc: &Arc<Mutex<FileCache>>,
    q: &FastStaticQuery<'_>,
    sidecar_cands: &[Coding],
    now: Instant,
) -> Option<FastLookupResult> {
    let mut waiters = DeferredNotify::new();
    // Declare `bg_spawn` strictly BEFORE `cache` so Rust's reverse drop order
    // always drops `MutexGuard<FileCache>` before any `BgRefreshGuard` on early
    // return or unwind (zero reentrant self deadlock hazard).
    let mut bg_spawn: Option<BgRefreshJob> = None;
    let mut cache = lock_cache(cache_arc);
    let revalidate = cache.revalidate;
    let max_stale_age = cache.max_stale_age;
    let bg_swr = cache.bg_swr;
    let jitter = revalidate_jitter(revalidate, cache.worker_id, q.key, q.path);
    let eff_revalidate = revalidate.saturating_sub(jitter);
    let standard_timeouts = revalidate == REVALIDATE_INTERVAL && max_stale_age == MAX_STALE_AGE;
    let tick = cache.next_tick();
    if !cache.sync_generation(q.key.instance, q.key.generation, &mut waiters.0) {
        return None;
    }
    let floor = cache.tombstone_for(q.key, q.path);
    let route_cfg = cache.routes.get(&q.key).cloned();
    let oracle = cache.oracle.clone();
    let lookup = LookupKey(q.key, q.path);

    let (
        selected,
        checked_sidecars,
        mut effective_checked_at,
        base_id,
        local_start_seq,
        mut stale_until,
        mut stale_active,
        bg_active,
    ) = {
        let entry = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)?;

        // Hard fail closed on base age >= max_stale_age.
        let base_age = now.saturating_duration_since(entry.base_checked_at);
        if base_age >= max_stale_age {
            return None;
        }

        // Verify sidecar eligibility & hard max_stale_age before arming any refresh.
        let mut checked_sidecars: [Option<LocalSidecarCheck>; 3] = [None; 3];
        let mut selected: Option<SelectedFastVariant> = None;
        let mut effective_checked_at = entry.base_checked_at;
        if !entry.already_compressed && entry.base_id.len > 0 {
            for &coding in sidecar_cands {
                let Some(slot) = sidecar_slot(coding) else {
                    continue;
                };
                match &entry.sidecars[slot] {
                    SidecarState::Present(sc) => {
                        let sc_age = now.saturating_duration_since(sc.checked_at);
                        if sc_age >= max_stale_age {
                            return None;
                        }
                        checked_sidecars[slot] = Some(LocalSidecarCheck::Present {
                            id: sc.id,
                            start_seq: sc.start_seq,
                        });
                        effective_checked_at = effective_checked_at.min(sc.checked_at);
                        selected = Some(SelectedFastVariant::Sidecar(slot));
                        break;
                    }
                    SidecarState::Missing {
                        checked_at,
                        start_seq,
                    } => {
                        let sc_age = now.saturating_duration_since(*checked_at);
                        if sc_age >= max_stale_age {
                            return None;
                        }
                        checked_sidecars[slot] = Some(LocalSidecarCheck::Missing {
                            start_seq: *start_seq,
                        });
                        effective_checked_at = effective_checked_at.min(*checked_at);
                        continue;
                    }
                    SidecarState::Unknown => return None,
                }
            }
        }

        let selected = match selected {
            Some(sel) => sel,
            None => {
                // Bail to slow path if `compress` would dynamically compress this file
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
                SelectedFastVariant::Identity
            }
        };

        // Ensure fast heads and body residency exist before arming SWR or refresh.
        match selected {
            SelectedFastVariant::Sidecar(slot) => {
                let SidecarState::Present(sc) = &entry.sidecars[slot] else {
                    return None;
                };
                sc.fast_heads.as_ref()?;
                if !q.head_only
                    && sc.id.len > 0
                    && !sc
                        .bytes
                        .as_ref()
                        .is_some_and(|bytes| bytes.len() as u64 == sc.id.len)
                {
                    return None;
                }
            }
            SelectedFastVariant::Identity => {
                entry.identity_heads.as_ref()?;
                if !q.head_only
                    && entry.base_id.len > 0
                    && !entry
                        .identity
                        .as_ref()
                        .is_some_and(|bytes| bytes.len() as u64 == entry.base_id.len)
                {
                    return None;
                }
            }
        }

        let inflight_until = entry
            .inflight
            .map(|(_, until)| until)
            .filter(|&until| now < until);
        let bg_until = entry
            .bg_inflight
            .map(|(_, until)| until)
            .filter(|&until| now < until);
        let handoff_until = entry.fast_handoff_until.filter(|&until| now < until);
        let bg_active = bg_until.is_some();
        let stale_until = inflight_until.or(bg_until).or(handoff_until);
        let stale_active = stale_until.is_some();

        (
            selected,
            checked_sidecars,
            effective_checked_at,
            entry.base_id,
            entry.start_seq,
            stale_until,
            stale_active,
            bg_active,
        )
    };

    let effective_age = now.saturating_duration_since(effective_checked_at);

    if effective_age >= eff_revalidate && !stale_active && !bg_active {
        if !bg_swr {
            // Non worker threads keep synchronous single leader handoff into `files::serve`
            // while concurrent inline requests stay warm during `REVALIDATE_INFLIGHT_WINDOW`.
            if let Some(entry) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) {
                entry.fast_handoff_until = Some(now + REVALIDATE_INFLIGHT_WINDOW);
            }
            return None;
        }

        let can_spawn_bg = route_cfg.is_some();

        let decision = match oracle.as_ref() {
            Some(oracle_arc) => oracle_arc.check_or_claim_probe(
                q.key,
                q.path,
                base_id,
                local_start_seq,
                &checked_sidecars,
                now,
                eff_revalidate,
                max_stale_age,
                floor,
                can_spawn_bg,
            ),
            None => OracleDecision::Stale,
        };

        match decision {
            OracleDecision::FreshMatch {
                base_checked_at,
                start_seq,
                sidecar_checked_at,
            } => {
                let entry = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)?;
                entry.base_checked_at = entry.base_checked_at.max(base_checked_at);
                entry.start_seq = entry.start_seq.max(start_seq);
                effective_checked_at = entry.base_checked_at;
                for (slot, sc_refresh) in sidecar_checked_at.into_iter().enumerate() {
                    if let Some((sc_at, sc_seq)) = sc_refresh {
                        match &mut entry.sidecars[slot] {
                            SidecarState::Present(sc) => {
                                sc.checked_at = sc.checked_at.max(sc_at);
                                sc.start_seq = sc.start_seq.max(sc_seq);
                                effective_checked_at = effective_checked_at.min(sc.checked_at);
                            }
                            SidecarState::Missing {
                                checked_at,
                                start_seq,
                            } => {
                                *checked_at = (*checked_at).max(sc_at);
                                *start_seq = (*start_seq).max(sc_seq);
                                effective_checked_at = effective_checked_at.min(*checked_at);
                            }
                            SidecarState::Unknown => {}
                        }
                    } else if checked_sidecars[slot].is_some() {
                        match &entry.sidecars[slot] {
                            SidecarState::Present(sc) => {
                                effective_checked_at = effective_checked_at.min(sc.checked_at);
                            }
                            SidecarState::Missing { checked_at, .. } => {
                                effective_checked_at = effective_checked_at.min(*checked_at);
                            }
                            SidecarState::Unknown => {}
                        }
                    }
                }
                stale_active = false;
                stale_until = None;
            }
            OracleDecision::Invalidated { done_seq } => {
                cache.invalidate_with_waiters(q.key, q.path, done_seq, None, &mut waiters.0);
                drop(cache);
                waiters.wake();
                front_invalidate_path(q.key, q.path);
                return None;
            }
            OracleDecision::ForceRevalidate => {
                if let Some(removed) = cache.entries.remove(&lookup as &dyn SlotKeyRef) {
                    cache.total_bytes = cache.total_bytes.saturating_sub(removed.bytes_used);
                    cache.maybe_shrink();
                    cache.bump_front_epoch();
                }
                drop(cache);
                front_invalidate_path(q.key, q.path);
                return None;
            }
            OracleDecision::ProbeInFlight { until } => {
                let wait_until = until.min(now + ORACLE_WAIT_WINDOW);
                if let Some(entry) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) {
                    entry.fast_handoff_until = Some(wait_until);
                }
                stale_until = Some(wait_until);
                stale_active = true;
            }
            OracleDecision::Changed { start_seq } => {
                cache.invalidate_changed_with_waiters(q.key, q.path, start_seq, &mut waiters.0);
                drop(cache);
                waiters.wake();
                front_invalidate_path(q.key, q.path);
                return None;
            }
            OracleDecision::ClaimedProbe(_) | OracleDecision::Stale => {
                let oracle_guard = match decision {
                    OracleDecision::ClaimedProbe(g) => Some(g),
                    _ => None,
                };
                if let Some(cfg) = route_cfg {
                    let bg_token = cache.alloc_token();
                    let until = now + REVALIDATE_INFLIGHT_WINDOW;
                    let (hint, want_body) = {
                        let entry = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)?;
                        entry.bg_inflight = Some((bg_token, until));
                        entry.fast_handoff_until = Some(until);
                        let has_body = match selected {
                            SelectedFastVariant::Sidecar(slot) => matches!(
                                &entry.sidecars[slot],
                                SidecarState::Present(sc) if sc.bytes.is_some()
                            ),
                            SelectedFastVariant::Identity => entry.identity.is_some(),
                        };
                        (entry.to_hint(), !q.head_only || has_body)
                    };
                    #[cfg(test)]
                    {
                        cache.bg_spawns += 1;
                    }
                    let mut sidecar_buf = [Coding::Gzip; Coding::ALL.len()];
                    let sidecar_n = sidecar_cands.len().min(sidecar_buf.len());
                    sidecar_buf[..sidecar_n].copy_from_slice(&sidecar_cands[..sidecar_n]);
                    bg_spawn = Some(BgRefreshJob {
                        origin_cache: Arc::clone(cache_arc),
                        oracle: oracle.clone(),
                        key: q.key,
                        path: Box::from(q.path),
                        route_cfg: cfg,
                        sidecar_buf,
                        sidecar_n,
                        can_stream: q.can_stream,
                        want_body,
                        hint,
                        bg_guard: BgRefreshGuard {
                            cache: Arc::clone(cache_arc),
                            key: q.key,
                            path: Box::from(q.path),
                            token: bg_token,
                            active: true,
                        },
                        oracle_guard,
                    });
                    stale_until = Some(until);
                    stale_active = true;
                } else {
                    drop(oracle_guard);
                    if let Some(entry) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) {
                        entry.fast_handoff_until = Some(now + REVALIDATE_INFLIGHT_WINDOW);
                    }
                    return None;
                }
            }
        }
    }

    let front_epoch = Arc::clone(&cache.front_epoch);
    let epoch_snapshot = front_epoch.load(Ordering::Acquire);
    let mut result = {
        let entry = cache.entries.get_mut(&lookup as &dyn SlotKeyRef)?;
        entry.last_used = tick;
        let lease_checked_at = if stale_active {
            effective_checked_at
        } else {
            effective_checked_at
                .checked_sub(jitter)
                .unwrap_or(effective_checked_at)
        };
        let lease = Lease::with_inflight(lease_checked_at, stale_until);

        match selected {
            SelectedFastVariant::Sidecar(slot) => {
                let SidecarState::Present(sc) = &entry.sidecars[slot] else {
                    return None;
                };
                let heads = sc.fast_heads.as_ref()?;
                let cached_body = sc
                    .bytes
                    .as_ref()
                    .filter(|bytes| bytes.len() as u64 == sc.id.len)
                    .map(Arc::clone);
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
                FastLookupResult {
                    hit,
                    front_hit,
                    lease,
                    standard_timeouts,
                    cache_in_front: true,
                    front_epoch,
                    epoch_snapshot,
                }
            }
            SelectedFastVariant::Identity => {
                let heads = entry.identity_heads.as_ref()?;
                let cached_body = entry
                    .identity
                    .as_ref()
                    .filter(|bytes| bytes.len() as u64 == entry.base_id.len)
                    .map(Arc::clone);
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
                FastLookupResult {
                    hit,
                    front_hit,
                    lease,
                    standard_timeouts,
                    cache_in_front: true,
                    front_epoch,
                    epoch_snapshot,
                }
            }
        }
    };

    drop(cache);
    waiters.wake();
    if let Some(job) = bg_spawn
        && !job.spawn()
    {
        // Shared FS pool rejected the refresh job: BgRefreshGuard dropped
        // synchronously, clearing bg_inflight and bumping front_epoch. Do NOT
        // insert a 250ms inflight_until lease into FRONT_CACHE.
        result.cache_in_front = false;
    }
    Some(result)
}

pub(super) fn invalidate_cache(
    cache_arc: &Mutex<FileCache>,
    key: FileCacheKey,
    path: &[u8],
    done_seq: u64,
    guard_token: Option<u64>,
) {
    invalidate_cache_with_bg(cache_arc, key, path, done_seq, guard_token, None);
}

fn invalidate_cache_with_bg(
    cache_arc: &Mutex<FileCache>,
    key: FileCacheKey,
    path: &[u8],
    done_seq: u64,
    guard_token: Option<u64>,
    bg_token: Option<u64>,
) {
    let mut waiters = DeferredNotify::new();
    let oracle = {
        let mut cache = lock_cache(cache_arc);
        cache.invalidate_with_waiters_and_bg(
            key,
            path,
            done_seq,
            guard_token,
            bg_token,
            &mut waiters.0,
        );
        cache.oracle.clone()
    };
    waiters.wake();
    if bg_token.is_none()
        && let Some(oracle) = oracle
    {
        oracle.record_invalidation(key, path, Instant::now(), done_seq, None);
    }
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
    update_cache_with_bg(
        cache_arc,
        key,
        path,
        loaded,
        probe_sidecars,
        rules,
        guard_token,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn update_cache_with_bg(
    cache_arc: &Mutex<FileCache>,
    key: FileCacheKey,
    path: &[u8],
    loaded: &LoadedFile,
    probe_sidecars: &[Coding],
    rules: &[HeaderOp],
    guard_token: Option<u64>,
    bg_token: Option<u64>,
) {
    let mut waiters = DeferredNotify::new();
    let mut cache = lock_cache(cache_arc);
    let oracle = cache.oracle.clone();
    if !cache.sync_generation(key.instance, key.generation, &mut waiters.0) {
        return;
    }
    if loaded.rewritten {
        cache.invalidate_with_waiters_and_bg(
            key,
            path,
            loaded.done_seq,
            guard_token,
            bg_token,
            &mut waiters.0,
        );
        drop(cache);
        waiters.wake();
        if bg_token.is_none()
            && let Some(oracle) = oracle
        {
            oracle.record_invalidation(key, path, loaded.checked_at, loaded.done_seq, None);
        }
        front_invalidate_path(key, path);
        return;
    }

    let lookup = LookupKey(key, path);
    // Reject late publishes whose observation started at or before an
    // invalidation tombstone (or global floor), preventing zombie resurrection.
    let floor = cache.tombstone_for(key, path);
    if loaded.start_seq <= floor {
        let mut cleared = false;
        if let Some(existing) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) {
            if guard_token.is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.inflight = None;
                existing.fast_handoff_until = None;
                cleared = true;
            }
            if bg_token.is_some_and(|t| existing.bg_inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.bg_inflight = None;
                existing.fast_handoff_until = None;
                cleared = true;
            }
        }
        if cleared {
            cache.bump_front_epoch();
        }
        return;
    }

    let tick = cache.next_tick();
    let mut delta_bytes: isize = 0;

    let entry = if let Some(existing) = cache.entries.get_mut(&lookup as &dyn SlotKeyRef) {
        if existing.start_seq > loaded.start_seq {
            let mut cleared = false;
            if guard_token.is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.inflight = None;
                existing.fast_handoff_until = None;
                cleared = true;
            }
            if bg_token.is_some_and(|t| existing.bg_inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.bg_inflight = None;
                existing.fast_handoff_until = None;
                cleared = true;
            }
            if cleared {
                cache.bump_front_epoch();
            }
            return;
        }
        if existing.base_id != loaded.base_id {
            let old_bytes = existing.bytes_used;
            let kept_inflight = existing.inflight.filter(|&(t, _)| guard_token != Some(t));
            let kept_bg_inflight = existing.bg_inflight.filter(|&(t, _)| bg_token != Some(t));
            *existing = CachedEntry::new(
                loaded.checked_at,
                loaded.start_seq,
                loaded.base_id,
                &loaded.base_path,
                path.len(),
                tick,
            );
            existing.inflight = kept_inflight;
            existing.bg_inflight = kept_bg_inflight;
            delta_bytes += existing.bytes_used as isize - old_bytes as isize;
        } else {
            existing.base_checked_at = existing.base_checked_at.max(loaded.checked_at);
            existing.start_seq = loaded.start_seq;
            if guard_token.is_some_and(|t| existing.inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.inflight = None;
            }
            if bg_token.is_some_and(|t| existing.bg_inflight.is_some_and(|(cur, _)| cur == t)) {
                existing.bg_inflight = None;
            }
            existing.fast_handoff_until = None;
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
        cache.remove_entry_with_waiters(key, path, &mut waiters.0);
    } else {
        cache.evict_if_needed(key, path);
    }
    cache.bump_front_epoch();
    drop(cache);
    waiters.wake();
    if bg_token.is_none()
        && let Some(oracle) = oracle
    {
        oracle.record_loaded(key, path, loaded, probe_sidecars, None);
    }
    front_invalidate_path(key, path);
}

#[cfg(test)]
mod h2_gold_tests {
    use std::collections::HashSet;

    use caph_config::{HeaderAction, HeaderOp, Pos, Template};

    use super::*;

    fn op(action: HeaderAction, name: &str, value: &str) -> HeaderOp {
        HeaderOp {
            action,
            name: name.to_owned(),
            value: Template::parse(value, &Pos::default()).unwrap(),
        }
    }

    #[test]
    fn static_h2_fields_match_prebuilt_and_support_minimal_cl_and_overflow() {
        let rules = vec![
            op(
                HeaderAction::Default,
                "Strict-Transport-Security",
                "max-age=31536000",
            ),
            op(HeaderAction::Set, "Cache-Control", " public, max-age=300 "),
            op(HeaderAction::Add, "X-Custom-Tag", "alpha"),
        ];
        let heads = build_prebuilt_heads(
            "\"etag-1\"",
            "Mon, 21 Oct 2024 12:00:00 GMT",
            "text/javascript; charset=utf-8",
            Some(Coding::Br),
            4096,
            &rules,
        )
        .unwrap();
        assert_ne!(heads.head_id(), 0);
        let with_cl: Vec<(&[u8], &[u8])> = heads
            .h2_fields(true, Some(b"h3=\":443\"; ma=86400"))
            .unwrap()
            .collect();
        assert!(with_cl.contains(&(&b"etag"[..], &b"\"etag-1\""[..])));
        assert!(with_cl.contains(&(&b"content-type"[..], &b"text/javascript; charset=utf-8"[..])));
        assert!(with_cl.contains(&(&b"content-encoding"[..], &b"br"[..])));
        assert!(with_cl.contains(&(&b"vary"[..], &b"Accept-Encoding"[..])));
        assert!(with_cl.contains(&(&b"content-length"[..], &b"4096"[..])));
        assert!(with_cl.contains(&(&b"alt-svc"[..], &b"h3=\":443\"; ma=86400"[..])));
        assert!(with_cl.contains(&(&b"cache-control"[..], &b"public, max-age=300"[..])));
        assert!(with_cl.contains(&(&b"X-Custom-Tag"[..], &b"alpha"[..])));

        let minimal: Vec<(&[u8], &[u8])> = heads.h2_fields(false, None).unwrap().collect();
        assert!(!minimal.iter().any(|(n, _)| *n == b"content-length"));
        assert!(!minimal.iter().any(|(n, _)| *n == b"alt-svc"));
        assert_eq!(minimal.len() + 2, with_cl.len());

        // > 12 headers cleanly spills into h2_overflow and still yields every field.
        let mut many_rules = Vec::new();
        for i in 0..15 {
            many_rules.push(op(HeaderAction::Add, &format!("X-H-{i}"), &format!("v{i}")));
        }
        let overflow_heads = build_prebuilt_heads(
            "\"etag-ov\"",
            "Mon, 21 Oct 2024 12:00:00 GMT",
            "text/plain",
            None,
            12,
            &many_rules,
        )
        .unwrap();
        let fields: Vec<(&[u8], &[u8])> = overflow_heads.h2_fields(true, None).unwrap().collect();
        assert!(fields.len() >= 20);
        assert!(
            heads.heap_bytes()
                >= std::mem::size_of::<PrebuiltHeadsInner>()
                    + heads.0.buf.len()
                    + ARC_ALLOC_OVERHEAD
        );
        assert!(
            overflow_heads.heap_bytes()
                > std::mem::size_of::<PrebuiltHeadsInner>()
                    + overflow_heads.0.buf.len()
                    + ARC_ALLOC_OVERHEAD
        );
    }

    #[test]
    fn cold_fill_single_flight_coalesces_cancels_and_respects_generation_reload() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cache = Arc::new(Mutex::new(FileCache::new(worker_cache_budget())));
            let key = FileCacheKey {
                instance: 500,
                generation: 1,
                site: 0,
                route: 0,
            };
            let cond = Conditions {
                method: b"GET",
                ..Conditions::default()
            };
            let q = CacheQuery {
                key,
                path: b"/vendor.js",
                head_only: false,
                can_stream: true,
                conditions: &cond,
                accept_encoding: None,
                encode: None,
                sidecar_cands: &[],
            };

            // 1. First cold miss acquires the leader LoadGuard.
            let leader = match lookup_cache_singleflight(&cache, &q, true) {
                SingleFlightLookup::Miss {
                    load_guard: Some(lg),
                    ..
                } => lg,
                _ => panic!("expected leader LoadGuard"),
            };

            // 2. Concurrent cold misses coalesce into LoadWaiters.
            let w1 = match lookup_cache_singleflight(&cache, &q, true) {
                SingleFlightLookup::Wait(w) => w,
                _ => panic!("expected coalesced LoadWaiter 1"),
            };
            let w2 = match lookup_cache_singleflight(&cache, &q, true) {
                SingleFlightLookup::Wait(w) => w,
                _ => panic!("expected coalesced LoadWaiter 2"),
            };
            assert_eq!(
                lock_cache(&cache).loading.values().next().unwrap().waiters,
                2
            );

            // Dropping w2 immediately decrements waiter count without disturbing leader.
            drop(w2);
            assert_eq!(
                lock_cache(&cache).loading.values().next().unwrap().waiters,
                1
            );

            // Dropping leader (cancellation) wakes w1 immediately and clears loading slot.
            let waiter_task = tokio::spawn(w1.wait());
            tokio::task::yield_now().await;
            drop(leader);
            tokio::time::timeout(Duration::from_secs(1), waiter_task)
                .await
                .expect("waiter must wake immediately when leader cancels")
                .unwrap();
            assert!(lock_cache(&cache).loading.is_empty());

            // 3. Reload generation bump wakes waiters from older generation immediately.
            let leader2 = match lookup_cache_singleflight(&cache, &q, true) {
                SingleFlightLookup::Miss {
                    load_guard: Some(lg),
                    ..
                } => lg,
                _ => panic!("expected leader2"),
            };
            let w3 = match lookup_cache_singleflight(&cache, &q, true) {
                SingleFlightLookup::Wait(w) => w,
                _ => panic!("expected waiter3"),
            };
            let waiter3_task = tokio::spawn(w3.wait());
            tokio::task::yield_now().await;
            // `sync_generation` collects waiters under the lock and only notifies
            // after `Mutex<FileCache>` is dropped.
            let mut reload_waiters = Vec::new();
            {
                let mut locked = lock_cache(&cache);
                assert!(locked.sync_generation(500, 2, &mut reload_waiters));
                assert_eq!(reload_waiters.len(), 1);
                assert!(!waiter3_task.is_finished());
            }
            for notify in reload_waiters {
                notify.notify_waiters();
            }
            tokio::time::timeout(Duration::from_secs(1), waiter3_task)
                .await
                .expect("generation reload must wake old-generation waiters")
                .unwrap();
            leader2.finish();
            assert!(lock_cache(&cache).loading.is_empty());
        });
    }

    #[test]
    fn stale_while_revalidate_hands_off_single_leader_and_keeps_concurrent_fast_hits_warm() {
        let dir = std::env::temp_dir().join(format!("caph-swr-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.txt");
        std::fs::write(&file, b"VERSION_ONE").unwrap();

        let key = FileCacheKey {
            instance: 701,
            generation: 1,
            site: 0,
            route: 0,
        };
        let t0 = Instant::now();
        let cache = current_cache();
        front_cache_clear();

        let make_loaded = |body: &[u8], checked_at: Instant, seq: u64| {
            let id = FileIdentity::from_metadata(&std::fs::metadata(&file).unwrap()).unwrap();
            let validators = Validators::from_identity(&id);
            LoadedFile {
                checked_at,
                start_seq: seq,
                done_seq: seq + 1,
                rewritten: false,
                base_id: id,
                base_path: file.clone(),
                content_type: mime::content_type(&file),
                base_body: OwnedBody::Memory(Arc::from(body)),
                base_cacheable: true,
                rep: SelectedRep::Identity {
                    etag: validators.etag(),
                    last_modified: validators.last_modified(),
                },
                outcome: FileOutcome::Full,
                missing_sidecars: 0,
            }
        };

        update_cache(
            &cache,
            key,
            b"/app.txt",
            &make_loaded(b"VERSION_ONE", t0, 1),
            &[],
            &[],
            None,
        );
        let q = FastStaticQuery {
            key,
            path: b"/app.txt",
            head_only: false,
            can_stream: true,
            accept_encoding: None,
            encode: None,
            rules: &[],
        };
        let fresh = super::super::try_fast_static_hit(&q, t0 + Duration::from_millis(50))
            .expect("warm hit before revalidate_at");
        assert_eq!(fresh.body.as_deref(), Some(&b"VERSION_ONE"[..]));

        // Modify file on disk, then cross REVALIDATE_INTERVAL.
        let tmp = dir.join("app.txt.tmp");
        std::fs::write(&tmp, b"VERSION_TWO_REFRESHED").unwrap();
        std::fs::rename(&tmp, &file).unwrap();

        let t_stale = t0 + REVALIDATE_INTERVAL;
        // 1. First request past revalidate_at misses fast path to act as leader.
        assert!(
            super::super::try_fast_static_hit(&q, t_stale).is_none(),
            "first request past revalidate_at must hand off to disk revalidation"
        );
        // 2. Concurrent inline requests in the same batch remain on the fast path!
        for step in 0..200u64 {
            let hit =
                super::super::try_fast_static_hit(&q, t_stale + Duration::from_micros(step * 100))
                    .expect(
                        "concurrent inline requests during single flight handoff must stay fast",
                    );
            assert_eq!(hit.body.as_deref(), Some(&b"VERSION_ONE"[..]));
        }

        // 3. Leader enters `lookup_cache_singleflight_at` and acquires `RevalidateGuard`.
        let cond = Conditions {
            method: b"GET",
            ..Conditions::default()
        };
        let cq = CacheQuery {
            key,
            path: b"/app.txt",
            head_only: false,
            can_stream: true,
            conditions: &cond,
            accept_encoding: None,
            encode: None,
            sidecar_cands: &[],
        };
        let mut guard = match lookup_cache_singleflight_at(&cache, &cq, t_stale, true, true) {
            SingleFlightLookup::Miss { guard: Some(g), .. } => g,
            _ => panic!("leader must acquire RevalidateGuard to refresh disk changes"),
        };

        // 4. While `inflight` is active (`revalidating == true`), concurrent inline
        //    requests STILL stay on the fast path within MAX_STALE_AGE!
        let during = super::super::try_fast_static_hit(&q, t_stale + Duration::from_millis(50))
            .expect("concurrent inline hits must stay fast while revalidating");
        assert_eq!(during.body.as_deref(), Some(&b"VERSION_ONE"[..]));

        // 5. Hard MAX_STALE_AGE (2s) still refuses stale hits even while revalidating.
        assert!(
            super::super::try_fast_static_hit(&q, t0 + MAX_STALE_AGE).is_none(),
            "hard MAX_STALE_AGE cap must never serve stale hits"
        );

        // 6. Leader publishes refreshed disk bytes; next fast hit serves VERSION_TWO!
        let t_refresh = t_stale + Duration::from_millis(60);
        let token = Some(guard.token);
        update_cache(
            &cache,
            key,
            b"/app.txt",
            &make_loaded(b"VERSION_TWO_REFRESHED", t_refresh, 10),
            &[],
            &[],
            token,
        );
        guard.disarm();
        let refreshed = super::super::try_fast_static_hit(&q, t_refresh + Duration::from_millis(5))
            .expect("refreshed entry must serve immediately on fast path");
        assert_eq!(
            refreshed.body.as_deref(),
            Some(&b"VERSION_TWO_REFRESHED"[..])
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_revalidation_jitter_staggers_workers_within_850_to_1000ms_and_keeps_2s_max_stale() {
        let key = FileCacheKey {
            instance: 700,
            generation: 1,
            site: 0,
            route: 0,
        };
        // Non-worker thread gets zero jitter (preserving deterministic 1s tests).
        assert_eq!(
            revalidate_jitter(REVALIDATE_INTERVAL, None, key, b"/app.js"),
            Duration::ZERO
        );
        // Custom non-default revalidate interval gets zero jitter.
        assert_eq!(
            revalidate_jitter(Duration::from_millis(500), Some(3), key, b"/app.js"),
            Duration::ZERO
        );

        let mut distinct = HashSet::new();
        for wid in 0..64usize {
            let jitter = revalidate_jitter(REVALIDATE_INTERVAL, Some(wid), key, b"/vendor.js");
            let eff = REVALIDATE_INTERVAL - jitter;
            assert!(
                (Duration::from_millis(850)..=Duration::from_millis(1000)).contains(&eff),
                "worker {wid} eff revalidate out of range: {eff:?}"
            );
            distinct.insert(eff.as_millis());
        }
        assert!(
            distinct.len() >= 32,
            "64 workers must spread across 850..=1000ms window, got only {} distinct values",
            distinct.len()
        );
    }

    #[test]
    fn prebuilt_h2_dyn_header_upper_bound_dominates_encoded_len_across_all_variants() {
        use caph_http::hpack::Encoder;

        let empty_rules: Vec<HeaderOp> = Vec::new();
        let custom_rules = vec![
            op(
                HeaderAction::Default,
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            ),
            op(
                HeaderAction::Set,
                "Cache-Control",
                "  public, max-age=86400, immutable  ",
            ),
            op(HeaderAction::Add, "Set-Cookie", "sid=secret_never_indexed"),
            op(HeaderAction::Add, "X-Custom-One", "value-alpha"),
            op(HeaderAction::Add, "X-Custom-Two", "value-beta"),
        ];
        let mut overflow_rules = Vec::new();
        for i in 0..16 {
            overflow_rules.push(op(
                HeaderAction::Add,
                &format!("X-Overflow-Header-{i}"),
                &format!("payload-value-{i}-0123456789abcdef"),
            ));
        }

        let cases: [(&str, Option<Coding>, u64, &[HeaderOp]); 4] = [
            ("identity-default", None, 67_294, &empty_rules),
            ("brotli-custom", Some(Coding::Br), 14_336, &custom_rules),
            ("zstd-zero", Some(Coding::Zstd), 0, &custom_rules),
            (
                "overflow-custom",
                Some(Coding::Gzip),
                123_456,
                &overflow_rules,
            ),
        ];
        let alt_svcs: [Option<&[u8]>; 2] = [None, Some(b"h3=\":443\"; ma=86400")];
        let date_epoch = 1_760_000_000i64;

        for (label, coding, body_len, rules) in cases {
            let heads = build_prebuilt_heads(
                "\"0123456789abcdef0123456789abcdef\"",
                "Mon, 21 Oct 2024 12:00:00 GMT",
                "text/javascript; charset=utf-8",
                coding,
                body_len,
                rules,
            )
            .expect("prebuilt heads");
            let hit = FastStaticHit {
                heads: heads.clone(),
                body: None,
                body_len,
            };

            for include_cl in [true, false] {
                for alt_svc in alt_svcs {
                    let bound = hit.h2_dyn_header_upper_bound(include_cl, alt_svc);
                    assert_eq!(bound, heads.h2_dyn_header_upper_bound(include_cl, alt_svc));

                    // Verify exact pure conservative formula parity over emitted fields.
                    let fields: Vec<(&[u8], &[u8])> =
                        hit.h2_fields(include_cl, alt_svc).unwrap().collect();
                    let formula = H2_DYN_BASE_UPPER_BOUND
                        + fields
                            .iter()
                            .map(|(n, v)| h2_dyn_field_upper_bound(n.len(), v.len()))
                            .sum::<usize>();
                    assert_eq!(
                        bound, formula,
                        "{label} include_cl={include_cl} alt_svc={alt_svc:?} formula parity"
                    );

                    // Verify bound >= actual encoded wire bytes across every dynamic
                    // HPACK encoder state (cold, warm, disabled table, double table
                    // size update prefix, and mid-block dynamic table eviction) for
                    // both default and StableRepresentation admission modes.
                    for stable in [false, true] {
                        let mut states: Vec<(&str, Encoder)> = Vec::new();

                        states.push(("cold-4096", Encoder::new()));

                        let mut warm = Encoder::new();
                        let mut scratch = Vec::new();
                        for _ in 0..3 {
                            scratch.clear();
                            warm.encode_response_tracked(
                                200,
                                hit.h2_fields(include_cl, alt_svc).unwrap(),
                                Some(date_epoch),
                                stable,
                                &mut scratch,
                            );
                        }
                        states.push(("warm-4096", warm));

                        let mut zero_tbl = Encoder::new();
                        zero_tbl.set_peer_max(0);
                        states.push(("table-zero-pending-update", zero_tbl));

                        let mut double_update = Encoder::new();
                        double_update.set_peer_max(64);
                        double_update.set_peer_max(4096);
                        states.push(("double-table-update", double_update));

                        let mut evicting = Encoder::new();
                        evicting.set_peer_max(192);
                        scratch.clear();
                        evicting.encode_response_tracked(
                            200,
                            hit.h2_fields(true, Some(b"h3=\":8443\"; ma=60")).unwrap(),
                            Some(date_epoch - 1),
                            stable,
                            &mut scratch,
                        );
                        states.push(("mid-block-evicting-192", evicting));

                        for (state_name, mut enc) in states {
                            let mut out = Vec::new();
                            enc.encode_response_tracked(
                                200,
                                hit.h2_fields(include_cl, alt_svc).unwrap(),
                                Some(date_epoch),
                                stable,
                                &mut out,
                            );
                            assert!(
                                bound >= out.len(),
                                "{label} state={state_name} stable={stable} include_cl={include_cl} alt_svc={alt_svc:?}: bound={bound} < actual={}",
                                out.len()
                            );
                        }
                    }
                }
            }
            assert!(
                hit.h2_dyn_header_upper_bound(true, None)
                    > hit.h2_dyn_header_upper_bound(false, None),
                "{label}: including content-length must increase upper bound"
            );
            let alt = b"h3=\":443\"; ma=86400";
            assert_eq!(
                hit.h2_dyn_header_upper_bound(true, Some(alt))
                    - hit.h2_dyn_header_upper_bound(true, None),
                h2_dyn_field_upper_bound(b"alt-svc".len(), alt.len()),
                "{label}: alt svc delta must match exact conservative formula"
            );
        }
    }

    #[test]
    fn encoded_7bit_int_len_matches_rfc7541_boundaries_up_to_usize_max() {
        assert_eq!(encoded_7bit_int_len(0), 1);
        assert_eq!(encoded_7bit_int_len(126), 1);
        assert_eq!(encoded_7bit_int_len(127), 2);
        assert_eq!(encoded_7bit_int_len(127 + 127), 2);
        assert_eq!(encoded_7bit_int_len(127 + 128), 3);
        assert_eq!(encoded_7bit_int_len(127 + (1usize << 14) - 1), 3);
        assert_eq!(encoded_7bit_int_len(127 + (1usize << 14)), 4);
        assert_eq!(encoded_7bit_int_len(127 + (1usize << 28) - 1), 5);
        assert_eq!(encoded_7bit_int_len(127 + (1usize << 28)), 6);

        let expected_half_max = 1 + ((usize::BITS - 1) as usize).div_ceil(7);
        let expected_max = 1 + (usize::BITS as usize).div_ceil(7);
        assert_eq!(encoded_7bit_int_len(usize::MAX / 2), expected_half_max);
        assert_eq!(encoded_7bit_int_len(usize::MAX), expected_max);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(encoded_7bit_int_len(usize::MAX / 2), 10);
            assert_eq!(encoded_7bit_int_len(usize::MAX), 11);
        }

        // Cross check field upper bound against `caph_http::hpack::estimate_response_block_upper_bound`
        // across empty, short, and multi byte 7 bit length boundaries.
        let empty_base =
            caph_http::hpack::estimate_response_block_upper_bound(200, std::iter::empty(), false);
        for name_len in [0usize, 1, 7, 126, 127, 255] {
            let name = vec![b'a'; name_len];
            for val_len in [0usize, 1, 126, 127, 255, 16_511] {
                let val = vec![b'v'; val_len];
                let hpack_est = caph_http::hpack::estimate_response_block_upper_bound(
                    200,
                    std::iter::once((name.as_slice(), val.as_slice())),
                    false,
                ) - empty_base;
                assert_eq!(
                    h2_dyn_field_upper_bound(name_len, val_len),
                    hpack_est,
                    "field bound mismatch for name_len={name_len}, val_len={val_len}"
                );
            }
        }

        // Saturating arithmetic handles extreme usize inputs without overflow.
        let half = usize::MAX / 2;
        assert_eq!(
            h2_dyn_field_upper_bound(half, 0),
            1 + expected_half_max + half + 1
        );
        assert_eq!(h2_dyn_field_upper_bound(usize::MAX, usize::MAX), usize::MAX);
    }

    #[test]
    fn fast_plan_inline_avoids_body_arc_clone_up_to_256b_and_shares_larger_bodies_zero_copy() {
        let dir = std::env::temp_dir().join(format!("caph-inline-body-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(H2_INLINE_BODY_MAX, 256);
        assert_eq!(H2_INLINE_BODY_MAX, caph_http::h2::server::TERMINAL_BODY_MAX);

        let small_bytes = vec![b'S'; H2_INLINE_BODY_MAX];
        let boundary_bytes = vec![b'B'; H2_INLINE_BODY_MAX + 1];
        let medium_735 = vec![b'M'; 735];
        let medium_3899 = vec![b'L'; 3899];
        let small_file = dir.join("small.bin");
        let boundary_file = dir.join("boundary.bin");
        let medium_735_file = dir.join("m735.bin");
        let medium_3899_file = dir.join("m3899.bin");
        std::fs::write(&small_file, &small_bytes).unwrap();
        std::fs::write(&boundary_file, &boundary_bytes).unwrap();
        std::fs::write(&medium_735_file, &medium_735).unwrap();
        std::fs::write(&medium_3899_file, &medium_3899).unwrap();

        let key = FileCacheKey {
            instance: 702,
            generation: 1,
            site: 0,
            route: 0,
        };
        let t0 = Instant::now();
        let cache = current_cache();
        front_cache_clear();

        for (path, file, body, seq) in [
            (&b"/small.bin"[..], &small_file, &small_bytes, 1u64),
            (&b"/boundary.bin"[..], &boundary_file, &boundary_bytes, 3u64),
            (&b"/m735.bin"[..], &medium_735_file, &medium_735, 5u64),
            (&b"/m3899.bin"[..], &medium_3899_file, &medium_3899, 7u64),
        ] {
            let id = FileIdentity::from_metadata(&std::fs::metadata(file).unwrap()).unwrap();
            let validators = Validators::from_identity(&id);
            let loaded = LoadedFile {
                checked_at: t0,
                start_seq: seq,
                done_seq: seq + 1,
                rewritten: false,
                base_id: id,
                base_path: file.clone(),
                content_type: mime::content_type(file),
                base_body: OwnedBody::Memory(Arc::from(body.as_slice())),
                base_cacheable: true,
                rep: SelectedRep::Identity {
                    etag: validators.etag(),
                    last_modified: validators.last_modified(),
                },
                outcome: FileOutcome::Full,
                missing_sidecars: 0,
            };
            update_cache(&cache, key, path, &loaded, &[], &[], None);
        }

        let make_query = |path: &'static [u8]| FastStaticQuery {
            key,
            path,
            head_only: false,
            can_stream: true,
            accept_encoding: None,
            encode: None,
            rules: &[],
        };
        let q_small = make_query(b"/small.bin");
        let q_boundary = make_query(b"/boundary.bin");
        let q_735 = make_query(b"/m735.bin");
        let q_3899 = make_query(b"/m3899.bin");

        let now = t0 + Duration::from_millis(10);
        // Warm FRONT_CACHE and capture baseline Arc handles to inspect refcounts.
        let base_small = super::super::try_fast_static_hit(&q_small, now).expect("warm small");
        let base_boundary =
            super::super::try_fast_static_hit(&q_boundary, now).expect("warm boundary");
        let base_735 = super::super::try_fast_static_hit(&q_735, now).expect("warm 735");
        let base_3899 = super::super::try_fast_static_hit(&q_3899, now).expect("warm 3899");
        let small_head_base = base_small.heads_strong_count();
        let small_body_base = Arc::strong_count(base_small.body.as_ref().unwrap());

        // 1. Small body (exact 256 B == H2_INLINE_BODY_MAX) inlined inside
        //    FRONT_CACHE.with: ZERO Arc::clone on BOTH heads and body!
        let mut observed_len = 0usize;
        let inlined = q_small.try_fast_plan_inline::<u32>(now, |hid, len, inline_body| {
            assert_eq!(hid, base_small.head_id());
            assert_eq!(len, H2_INLINE_BODY_MAX as u64);
            let slice = inline_body.expect("256 B body must be inline eligible");
            assert_eq!(slice, small_bytes.as_slice());
            observed_len = slice.len();
            assert_eq!(
                base_small.heads_strong_count(),
                small_head_base,
                "heads Arc must not be cloned on inline hit"
            );
            assert_eq!(
                Arc::strong_count(base_small.body.as_ref().unwrap()),
                small_body_base,
                "body Arc must not be cloned on inline hit"
            );
            Some(None)
        });
        assert!(matches!(inlined, Some(None)));
        assert_eq!(observed_len, H2_INLINE_BODY_MAX);
        assert_eq!(base_small.heads_strong_count(), small_head_base);
        assert_eq!(
            Arc::strong_count(base_small.body.as_ref().unwrap()),
            small_body_base
        );

        // 2. Small body when caller declines inline (e.g. insufficient window):
        //    clones ONLY body Arc for Planned fallback (heads still uncloned).
        let fallback = q_small.try_fast_plan_inline(now, |_hid, _len, inline_body| {
            assert!(inline_body.is_some());
            Some(Some(77u32))
        });
        match fallback {
            Some(Some(FastStaticPlanHit::Planned {
                plan,
                body,
                body_len,
            })) => {
                assert_eq!(plan, 77);
                assert_eq!(body_len, H2_INLINE_BODY_MAX as u64);
                assert_eq!(base_small.heads_strong_count(), small_head_base);
                assert_eq!(
                    Arc::strong_count(base_small.body.as_ref().unwrap()),
                    small_body_base + 1
                );
                assert_eq!(body.as_deref(), Some(small_bytes.as_slice()));
            }
            _ => panic!("expected Planned fallback"),
        }
        assert_eq!(
            Arc::strong_count(base_small.body.as_ref().unwrap()),
            small_body_base
        );

        // 3. Bodies > 256 B (257 B, 735 B, 3899 B): `inline_body` is None,
        //    returning Planned with zero copy Arc<[u8]> (heads still uncloned).
        for (q, base, expected_bytes, tag) in [
            (&q_boundary, &base_boundary, &boundary_bytes, 88u32),
            (&q_735, &base_735, &medium_735, 89u32),
            (&q_3899, &base_3899, &medium_3899, 90u32),
        ] {
            let head_base = base.heads_strong_count();
            let body_base = Arc::strong_count(base.body.as_ref().unwrap());
            let shared_hit = q.try_fast_plan_inline(now, |hid, len, inline_body| {
                assert_eq!(hid, base.head_id());
                assert_eq!(len, expected_bytes.len() as u64);
                assert!(
                    inline_body.is_none(),
                    "{} B body must stay zero copy shared",
                    expected_bytes.len()
                );
                Some(Some(tag))
            });
            match shared_hit {
                Some(Some(FastStaticPlanHit::Planned {
                    plan,
                    body,
                    body_len,
                })) => {
                    assert_eq!(plan, tag);
                    assert_eq!(body_len, expected_bytes.len() as u64);
                    assert_eq!(base.heads_strong_count(), head_base);
                    assert_eq!(
                        Arc::strong_count(base.body.as_ref().unwrap()),
                        body_base + 1
                    );
                    assert_eq!(body.as_deref(), Some(expected_bytes.as_slice()));
                }
                _ => panic!("expected Planned for > 256 B body"),
            }
            assert_eq!(Arc::strong_count(base.body.as_ref().unwrap()), body_base);
        }

        drop(base_small);
        drop(base_boundary);
        drop(base_735);
        drop(base_3899);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_worker_cache_for_test(
        worker_id: usize,
        oracle: Arc<StatOracle>,
        revalidate: Duration,
        max_stale_age: Duration,
    ) -> Arc<Mutex<FileCache>> {
        let mut fc = FileCache::new(worker_cache_budget());
        fc.worker_id = Some(worker_id);
        fc.bg_swr = true;
        fc.oracle = Some(oracle);
        fc.revalidate = revalidate;
        fc.max_stale_age = max_stale_age;
        Arc::new(Mutex::new(fc))
    }

    fn make_loaded_identity(file: &Path, body: &[u8], checked_at: Instant, seq: u64) -> LoadedFile {
        let id = FileIdentity::from_metadata(&std::fs::metadata(file).unwrap()).unwrap();
        let validators = Validators::from_identity(&id);
        LoadedFile {
            checked_at,
            start_seq: seq,
            done_seq: seq + 1,
            rewritten: false,
            base_id: id,
            base_path: file.to_path_buf(),
            content_type: mime::content_type(file),
            base_body: OwnedBody::Memory(Arc::from(body)),
            base_cacheable: true,
            rep: SelectedRep::Identity {
                etag: validators.etag(),
                last_modified: validators.last_modified(),
            },
            outcome: FileOutcome::Full,
            missing_sidecars: 0,
        }
    }

    #[test]
    fn non_blocking_swr_serves_inline_with_at_most_one_background_refresh() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-bg-swr-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("bundle.js");
            std::fs::write(&file, b"BUNDLE_V1").unwrap();

            let spec = FilesSpec {
                root: dir.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let key = FileCacheKey {
                instance: 703,
                generation: 1,
                site: 0,
                route: 0,
            };
            let oracle = Arc::new(StatOracle::new());
            let cache = make_worker_cache_for_test(
                0,
                Arc::clone(&oracle),
                Duration::from_millis(30),
                Duration::from_secs(2),
            );
            register_route_config(&cache, key, &spec, &[], None);

            let t0 = Instant::now();
            let s0 = super::super::next_obs_seq();
            update_cache(
                &cache,
                key,
                b"/bundle.js",
                &make_loaded_identity(&file, b"BUNDLE_V1", t0, s0),
                &[],
                &[],
                None,
            );

            // Overwrite on disk via atomic rename.
            let tmp = dir.join("bundle.js.tmp");
            std::fs::write(&tmp, b"BUNDLE_V2_RELOADED").unwrap();
            std::fs::rename(&tmp, &file).unwrap();

            tokio::time::sleep(Duration::from_millis(45)).await;
            let q = FastStaticQuery {
                key,
                path: b"/bundle.js",
                head_only: false,
                can_stream: true,
                accept_encoding: None,
                encode: None,
                rules: &[],
            };

            // 50 inline lookups right after `revalidate` MUST ALL serve inline (ZERO misses),
            // advance monotonically from V1 to V2 if the shared OS pool finishes during the
            // burst, and spawn AT MOST ONE background refresh task!
            let t_stale = Instant::now();
            let mut saw_v2 = false;
            for step in 0..50u64 {
                let res = lookup_fast_with_lease_at(
                    &cache,
                    &q,
                    &[],
                    t_stale + Duration::from_micros(step * 10),
                )
                .expect("SWR during [revalidate, max_stale_age) must always serve inline");
                let body = res.hit.body.as_deref();
                if step == 0 {
                    assert_eq!(
                        body,
                        Some(&b"BUNDLE_V1"[..]),
                        "first lookup must serve stale V1 immediately without blocking on disk"
                    );
                } else if saw_v2 {
                    assert_eq!(
                        body,
                        Some(&b"BUNDLE_V2_RELOADED"[..]),
                        "once V2 is published, lookups must never regress back to V1"
                    );
                } else if body == Some(&b"BUNDLE_V2_RELOADED"[..]) {
                    saw_v2 = true;
                } else {
                    assert_eq!(body, Some(&b"BUNDLE_V1"[..]));
                }
            }
            assert_eq!(
                lock_cache(&cache).bg_spawns,
                1,
                "must spawn strictly <= 1 background refresh per key"
            );
            assert_eq!(oracle.probe_claims(), 1);

            // Wait for the single background refresh to land; next lookup serves V2 inline!
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let res = lookup_fast_with_lease_at(&cache, &q, &[], Instant::now())
                    .expect("refreshed entry stays on fast path");
                if res.hit.body.as_deref() == Some(&b"BUNDLE_V2_RELOADED"[..]) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "background SWR refresh failed to publish V2"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(lock_cache(&cache).bg_spawns, 1);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn non_blocking_swr_hard_fails_closed_at_max_stale_age() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir =
                std::env::temp_dir().join(format!("caph-swr-failclosed-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("app.css");
            std::fs::write(&file, b"body{color:red}").unwrap();

            let spec = FilesSpec {
                root: dir.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let key = FileCacheKey {
                instance: 704,
                generation: 1,
                site: 0,
                route: 0,
            };
            let oracle = Arc::new(StatOracle::new());
            let cache = make_worker_cache_for_test(
                1,
                Arc::clone(&oracle),
                REVALIDATE_INTERVAL,
                MAX_STALE_AGE,
            );
            register_route_config(&cache, key, &spec, &[], None);

            let t0 = Instant::now();
            let s0 = super::super::next_obs_seq();
            update_cache(
                &cache,
                key,
                b"/app.css",
                &make_loaded_identity(&file, b"body{color:red}", t0, s0),
                &[],
                &[],
                None,
            );

            // Simulate a stuck background refresh with long handoff deadline.
            {
                let mut c = lock_cache(&cache);
                let entry = c.entries.values_mut().next().unwrap();
                entry.bg_inflight = Some((999, t0 + Duration::from_secs(10)));
                entry.fast_handoff_until = Some(t0 + Duration::from_secs(10));
            }
            let q = FastStaticQuery {
                key,
                path: b"/app.css",
                head_only: false,
                can_stream: true,
                accept_encoding: None,
                encode: None,
                rules: &[],
            };

            // Just before MAX_STALE_AGE -> still serves inline.
            assert!(
                lookup_fast_with_lease_at(
                    &cache,
                    &q,
                    &[],
                    t0 + MAX_STALE_AGE - Duration::from_millis(1)
                )
                .is_some()
            );
            // At exact MAX_STALE_AGE and past it -> HARD FAIL CLOSED (None), never serving stale!
            assert!(
                lookup_fast_with_lease_at(&cache, &q, &[], t0 + MAX_STALE_AGE).is_none(),
                "exact MAX_STALE_AGE must fail closed even with active bg_inflight"
            );
            assert!(
                lookup_fast_with_lease_at(
                    &cache,
                    &q,
                    &[],
                    t0 + MAX_STALE_AGE + Duration::from_secs(1)
                )
                .is_none(),
                "age > MAX_STALE_AGE must always fail closed"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn stat_oracle_deduplicates_concurrent_workers_and_propagates_modifications_and_deletions() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-oracle-dedup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("vendor.js");
            std::fs::write(&file, b"VENDOR_PAYLOAD_V1").unwrap();

            let spec = FilesSpec {
                root: dir.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let key = FileCacheKey {
                instance: 705,
                generation: 1,
                site: 0,
                route: 0,
            };
            let oracle = Arc::new(StatOracle::new());
            let revalidate = Duration::from_millis(40);
            let max_stale = Duration::from_secs(2);

            // Create 8 independent worker caches sharing one StatOracle, each
            // holding its own private worker local `Arc<[u8]>` body buffer.
            let workers: Vec<Arc<Mutex<FileCache>>> = (0..8)
                .map(|wid| {
                    let c = make_worker_cache_for_test(wid, Arc::clone(&oracle), revalidate, max_stale);
                    register_route_config(&c, key, &spec, &[], None);
                    c
                })
                .collect();

            let t0 = Instant::now();
            let init_seq = super::super::next_obs_seq();
            for w in &workers {
                // Distinct Arc<[u8]> allocation per worker (zero cross CCD sharing).
                update_cache(
                    w,
                    key,
                    b"/vendor.js",
                    &make_loaded_identity(&file, b"VENDOR_PAYLOAD_V1", t0, init_seq),
                    &[],
                    &[],
                    None,
                );
            }
            let ptr0 = Arc::as_ptr(lock_cache(&workers[0]).entries.values().next().unwrap().identity.as_ref().unwrap());
            let ptr1 = Arc::as_ptr(lock_cache(&workers[1]).entries.values().next().unwrap().identity.as_ref().unwrap());
            assert_ne!(ptr0, ptr1, "each worker must keep a private Arc<[u8]> buffer");

            let q = FastStaticQuery {
                key,
                path: b"/vendor.js",
                head_only: false,
                can_stream: true,
                accept_encoding: None,
                encode: None,
                rules: &[],
            };

            // 1. Unchanged file past `revalidate`: ALL 8 workers hit concurrently.
            //    ONLY Worker 0 claims the StatOracle disk probe and spawns 1 bg task;
            //    Workers 1..7 serve inline while probe is in flight with ZERO spawns!
            tokio::time::sleep(Duration::from_millis(55)).await;
            let t_wave1 = Instant::now();
            for (wid, w) in workers.iter().enumerate() {
                let res = lookup_fast_with_lease_at(w, &q, &[], t_wave1)
                    .expect("every worker must serve inline on SWR");
                assert_eq!(res.hit.body.as_deref(), Some(&b"VENDOR_PAYLOAD_V1"[..]));
                if wid == 0 {
                    assert_eq!(lock_cache(w).bg_spawns, 1);
                } else {
                    assert_eq!(
                        lock_cache(w).bg_spawns,
                        0,
                        "sibling worker {wid} must NOT spawn duplicate disk probe while oracle probe is in flight"
                    );
                }
            }
            assert_eq!(
                oracle.probe_claims(),
                1,
                "across all 8 workers, StatOracle must deduplicate to exactly 1 disk probe"
            );

            // Wait for Worker 0's single probe to complete and refresh StatOracle.
            let deadline = Instant::now() + Duration::from_secs(2);
            while lock_cache(&workers[0]).entries.values().next().unwrap().bg_inflight.is_some() {
                assert!(Instant::now() < deadline, "worker 0 probe timed out");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let refreshed_t = lock_cache(&workers[0]).entries.values().next().unwrap().base_checked_at;
            assert!(refreshed_t > t0);

            // Now clear sibling workers' short wait leases and look up again:
            // every sibling worker MUST refresh its local `base_checked_at` inline
            // directly from StatOracle with ZERO extra probes and ZERO bg spawns,
            // while preserving its private `Arc<[u8]>` pointer!
            for (wid, w) in workers.iter().enumerate().skip(1) {
                {
                    let mut c = lock_cache(w);
                    c.entries.values_mut().next().unwrap().fast_handoff_until = None;
                }
                let res = lookup_fast_with_lease_at(w, &q, &[], refreshed_t + Duration::from_millis(5))
                    .expect("sibling worker must refresh inline from StatOracle");
                assert_eq!(res.hit.body.as_deref(), Some(&b"VENDOR_PAYLOAD_V1"[..]));
                assert_eq!(lock_cache(w).bg_spawns, 0, "sibling {wid} must spawn 0 bg tasks on unchanged file");
                let local_checked = lock_cache(w).entries.values().next().unwrap().base_checked_at;
                assert_eq!(
                    local_checked, refreshed_t,
                    "sibling {wid} local checked_at must advance inline to oracle timestamp"
                );
            }
            assert_eq!(oracle.probe_claims(), 1);
            let ptr1_after = Arc::as_ptr(lock_cache(&workers[1]).entries.values().next().unwrap().identity.as_ref().unwrap());
            assert_eq!(ptr1, ptr1_after, "inline StatOracle refresh must preserve worker private buffer");

            // 2. Real file modification on disk: Worker 0 probes V2 -> StatOracle records V2;
            //    Worker 1 sees `Changed` -> reloads its own private V2 buffer!
            let tmp = dir.join("vendor.js.tmp");
            std::fs::write(&tmp, b"VENDOR_PAYLOAD_V2_DEPLOYED").unwrap();
            std::fs::rename(&tmp, &file).unwrap();
            tokio::time::sleep(Duration::from_millis(55)).await;

            let _ = lookup_fast_with_lease_at(&workers[0], &q, &[], Instant::now()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let hit = lookup_fast_with_lease_at(&workers[0], &q, &[], Instant::now()).unwrap();
                if hit.hit.body.as_deref() == Some(&b"VENDOR_PAYLOAD_V2_DEPLOYED"[..]) {
                    break;
                }
                assert!(Instant::now() < deadline, "worker 0 failed to load V2");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Worker 1 checks past its local revalidate interval: detects Changed from StatOracle,
            // invalidates locally immediately, and returns None (zero V1 version flapping!) so the
            // caller loads V2 straight from disk into its own distinct private Arc<[u8]>.
            assert!(
                lookup_fast_with_lease_at(&workers[1], &q, &[], Instant::now()).is_none(),
                "OracleDecision::Changed must invalidate locally and return None without serving stale V1"
            );
            assert!(
                lock_cache(&workers[1]).entries.is_empty(),
                "local stale V1 entry must be evicted immediately on OracleDecision::Changed"
            );
            // Slow path reloads V2 into worker 1 with a fresh observation sequence.
            let v2_seq_w1 = super::super::next_obs_seq();
            update_cache(
                &workers[1],
                key,
                b"/vendor.js",
                &make_loaded_identity(&file, b"VENDOR_PAYLOAD_V2_DEPLOYED", Instant::now(), v2_seq_w1),
                &[],
                &[],
                None,
            );
            let hit_w1 = lookup_fast_with_lease_at(&workers[1], &q, &[], Instant::now()).unwrap();
            assert_eq!(hit_w1.hit.body.as_deref(), Some(&b"VENDOR_PAYLOAD_V2_DEPLOYED"[..]));
            let p0_v2 = Arc::as_ptr(lock_cache(&workers[0]).entries.values().next().unwrap().identity.as_ref().unwrap());
            let p1_v2 = Arc::as_ptr(lock_cache(&workers[1]).entries.values().next().unwrap().identity.as_ref().unwrap());
            assert_ne!(p0_v2, p1_v2, "reloaded V2 buffers must remain strictly worker local");

            // 3. Real file deletion on disk: Worker 0 probes -> invalidates & tombstones StatOracle;
            //    Worker 1 sees `Invalidated` and immediately evicts its local entry (returns None)!
            std::fs::remove_file(&file).unwrap();
            tokio::time::sleep(Duration::from_millis(55)).await;
            let _ = lookup_fast_with_lease_at(&workers[0], &q, &[], Instant::now());
            let deadline = Instant::now() + Duration::from_secs(2);
            while !lock_cache(&workers[0]).entries.is_empty() {
                assert!(Instant::now() < deadline, "worker 0 failed to invalidate deleted file");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Worker 1 checks once -> immediately observes StatOracle Invalidated -> returns None and evicts!
            let res_del = lookup_fast_with_lease_at(&workers[1], &q, &[], Instant::now());
            assert!(
                res_del.is_none(),
                "deleted file propagated via StatOracle must fail closed immediately on sibling workers"
            );
            assert!(lock_cache(&workers[1]).entries.is_empty());

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn stat_oracle_and_swr_monotonic_obs_seq_blocks_stale_overwrites() {
        let dir = std::env::temp_dir().join(format!("caph-oracle-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join("f1.txt");
        let f2 = dir.join("f2.txt");
        std::fs::write(&f1, b"OLD_DATA").unwrap();
        std::fs::write(&f2, b"NEW_DATA_LONGER").unwrap();

        let key = FileCacheKey {
            instance: 706,
            generation: 1,
            site: 0,
            route: 0,
        };
        let oracle = Arc::new(StatOracle::new());
        let t0 = Instant::now();
        let t_new = t0 + Duration::from_millis(500);

        let loaded_old =
            make_loaded_identity(&f1, b"OLD_DATA", t0 + Duration::from_millis(900), 10);
        let loaded_new = make_loaded_identity(&f2, b"NEW_DATA_LONGER", t_new, 20);

        // Publish newer seq=20 first, then attempt delayed stale overwrite with seq=10.
        oracle.record_loaded(key, b"/item.txt", &loaded_new, &[], None);
        oracle.record_loaded(key, b"/item.txt", &loaded_old, &[], None);

        // Oracle MUST retain seq=20 (`f2`'s identity), never overwritten by delayed seq=10!
        let check_new = oracle.check_or_claim_probe(
            key,
            b"/item.txt",
            loaded_new.base_id,
            20,
            &[None; 3],
            t_new + Duration::from_millis(100),
            REVALIDATE_INTERVAL,
            MAX_STALE_AGE,
            0,
            false,
        );
        assert!(
            matches!(check_new, OracleDecision::FreshMatch { start_seq: 20, .. }),
            "delayed seq=10 write must not overwrite newer seq=20 snapshot in StatOracle"
        );

        // Record invalidation at done_seq=30, then attempt zombie resurrection at seq=25.
        oracle.record_invalidation(
            key,
            b"/item.txt",
            t_new + Duration::from_millis(200),
            30,
            None,
        );
        let loaded_zombie =
            make_loaded_identity(&f1, b"OLD_DATA", t_new + Duration::from_millis(300), 25);
        oracle.record_loaded(key, b"/item.txt", &loaded_zombie, &[], None);

        // Worker with older local start_seq=20 MUST observe Invalidated { done_seq: 30 }.
        let check_inv = oracle.check_or_claim_probe(
            key,
            b"/item.txt",
            loaded_new.base_id,
            20,
            &[None; 3],
            t_new + Duration::from_millis(350),
            REVALIDATE_INTERVAL,
            MAX_STALE_AGE,
            0,
            false,
        );
        assert!(
            matches!(check_inv, OracleDecision::Invalidated { done_seq: 30 }),
            "delayed seq=25 must never resurrect seq=30 tombstoned entry in StatOracle"
        );

        // Worker that already has an even newer snapshot (local start_seq=40 > 30)
        // MUST NOT be invalidated by the older done_seq=30 tombstone!
        let check_newer_worker = oracle.check_or_claim_probe(
            key,
            b"/item.txt",
            loaded_new.base_id,
            40,
            &[None; 3],
            t_new + Duration::from_millis(350),
            REVALIDATE_INTERVAL,
            MAX_STALE_AGE,
            0,
            false,
        );
        assert!(
            matches!(check_newer_worker, OracleDecision::Stale),
            "older invalidation seq=30 must not wipe a worker holding newer seq=40"
        );

        // Same monotonic obs_seq protection inside FileCache::update_cache_with_bg!
        let cache =
            make_worker_cache_for_test(0, Arc::clone(&oracle), REVALIDATE_INTERVAL, MAX_STALE_AGE);
        let loaded_v40 = make_loaded_identity(&f2, b"NEW_DATA_LONGER", t_new, 40);
        update_cache(&cache, key, b"/item.txt", &loaded_v40, &[], &[], None);
        update_cache(&cache, key, b"/item.txt", &loaded_old, &[], &[], None);
        let stored_body = lock_cache(&cache)
            .entries
            .values()
            .next()
            .unwrap()
            .identity
            .as_ref()
            .unwrap()
            .clone();
        assert_eq!(stored_body.as_ref(), b"NEW_DATA_LONGER");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_oracle_404_flood_never_evicts_hot_entries_and_blocks_stale_concurrent_loads() {
        let dir =
            std::env::temp_dir().join(format!("caph-oracle-404-flood-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hot_file = dir.join("hot.js");
        std::fs::write(&hot_file, b"HOT_STATIC_ASSET").unwrap();

        let key = FileCacheKey {
            instance: 707,
            generation: 1,
            site: 0,
            route: 0,
        };
        let oracle = Arc::new(StatOracle::new());
        let t0 = Instant::now();

        // Populate 128 hot entries across the oracle shards.
        let mut hot_entries = Vec::new();
        for i in 0..128usize {
            let path = format!("/assets/hot-{i}.js");
            let loaded = make_loaded_identity(&hot_file, b"HOT_STATIC_ASSET", t0, 10 + i as u64);
            oracle.record_loaded(key, path.as_bytes(), &loaded, &[], None);
            hot_entries.push((path, loaded.base_id, 10 + i as u64));
        }
        assert_eq!(oracle.total_entries(), 128);

        // Flood 1,000 random absent 404/SPA paths through record_invalidation.
        let flood_base_seq = 1_000u64;
        for i in 0..1_000usize {
            let path = format!("/not-found/random-{i}-scan");
            oracle.record_invalidation(
                key,
                path.as_bytes(),
                t0 + Duration::from_millis(10),
                flood_base_seq + i as u64,
                None,
            );
        }

        // ZERO hot entries evicted and ZERO 404 tombstone entries allocated in shards!
        assert_eq!(
            oracle.total_entries(),
            128,
            "1,000 absent 404 invalidations must never allocate shard entries or evict hot metadata"
        );
        for (path, base_id, seq) in &hot_entries {
            let decision = oracle.check_or_claim_probe(
                key,
                path.as_bytes(),
                *base_id,
                *seq,
                &[None; 3],
                t0 + Duration::from_millis(50),
                REVALIDATE_INTERVAL,
                MAX_STALE_AGE,
                0,
                false,
            );
            assert!(
                matches!(decision, OracleDecision::FreshMatch { .. }),
                "hot entry {path} must remain cached and fresh after 1,000 404 invalidations"
            );
        }

        // Stale concurrent record_loaded for any 404 path (start_seq <= done_seq) MUST be rejected!
        for i in [0usize, 17, 511, 999] {
            let path = format!("/not-found/random-{i}-scan");
            let stale_loaded = make_loaded_identity(
                &hot_file,
                b"STALE_BEFORE_404",
                t0 + Duration::from_millis(20),
                flood_base_seq + i as u64 - 1,
            );
            oracle.record_loaded(key, path.as_bytes(), &stale_loaded, &[], None);
        }
        assert_eq!(
            oracle.total_entries(),
            128,
            "stale concurrent record_loaded for invalidated absent paths must be rejected"
        );

        // A genuinely newer load (start_seq > done_seq) for a previously 404 path succeeds cleanly.
        let fresh_path = b"/not-found/random-42-scan";
        let fresh_loaded = make_loaded_identity(
            &hot_file,
            b"NEWLY_CREATED",
            t0 + Duration::from_millis(30),
            flood_base_seq + 5_000,
        );
        oracle.record_loaded(key, fresh_path, &fresh_loaded, &[], None);
        assert_eq!(oracle.total_entries(), 129);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_bg_inflight_token_is_treated_as_inactive_without_extending_stale_lease() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-bg-expiry-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("stale.txt");
            std::fs::write(&file, b"V1_BODY").unwrap();

            let spec = FilesSpec {
                root: dir.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let key = FileCacheKey {
                instance: 708,
                generation: 1,
                site: 0,
                route: 0,
            };
            let oracle = Arc::new(StatOracle::new());
            let cache = make_worker_cache_for_test(
                0,
                Arc::clone(&oracle),
                Duration::from_millis(50),
                Duration::from_secs(2),
            );
            register_route_config(&cache, key, &spec, &[], None);

            let t0 = Instant::now();
            let s0 = super::super::next_obs_seq();
            update_cache(
                &cache,
                key,
                b"/stale.txt",
                &make_loaded_identity(&file, b"V1_BODY", t0, s0),
                &[],
                &[],
                None,
            );

            // Simulate a hung bg_inflight whose REVALIDATE_INFLIGHT_WINDOW already expired.
            let expired_until = t0 + Duration::from_millis(80);
            {
                let mut c = lock_cache(&cache);
                let entry = c.entries.values_mut().next().unwrap();
                entry.bg_inflight = Some((777, expired_until));
                entry.fast_handoff_until = Some(expired_until);
            }

            let q = FastStaticQuery {
                key,
                path: b"/stale.txt",
                head_only: false,
                can_stream: true,
                accept_encoding: None,
                encode: None,
                rules: &[],
            };

            // Before expiry: bg_inflight is active -> zero new spawns.
            let hit_active =
                lookup_fast_with_lease_at(&cache, &q, &[], t0 + Duration::from_millis(60))
                    .expect("serves inline while bg_inflight is unexpired");
            assert_eq!(hit_active.hit.body.as_deref(), Some(&b"V1_BODY"[..]));
            assert_eq!(lock_cache(&cache).bg_spawns, 0);

            // At/after expiry (still < MAX_STALE_AGE): expired bg_inflight is treated as
            // inactive -> spawns a fresh refresh instead of looping stale extensions!
            let hit_expired = lookup_fast_with_lease_at(
                &cache,
                &q,
                &[],
                expired_until + Duration::from_millis(5),
            )
            .expect("serves inline while triggering fresh bg refresh");
            assert_eq!(hit_expired.hit.body.as_deref(), Some(&b"V1_BODY"[..]));
            assert_eq!(
                lock_cache(&cache).bg_spawns,
                1,
                "expired bg_inflight must be treated as inactive and allow fresh refresh"
            );

            // Wait briefly for the spawned bg task to finish cleanly.
            let deadline = Instant::now() + Duration::from_secs(2);
            while lock_cache(&cache)
                .entries
                .values()
                .next()
                .is_some_and(|e| e.bg_inflight.is_some())
            {
                assert!(Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn stat_oracle_evicted_tombstone_forces_revalidation_and_404_flood_preserves_hot_refresh() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "caph-oracle-tomb-force-reval-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("hot.txt");
            std::fs::write(&file, b"HOT_V1").unwrap();
            let spec = FilesSpec {
                root: dir.clone(),
                try_files: Vec::new(),
                index: vec!["index.html".to_owned()],
            };
            let key = FileCacheKey {
                instance: 709,
                generation: 1,
                site: 0,
                route: 0,
            };
            let oracle = Arc::new(StatOracle::new());
            let cache = make_worker_cache_for_test(
                0,
                Arc::clone(&oracle),
                Duration::from_millis(50),
                Duration::from_secs(2),
            );
            register_route_config(&cache, key, &spec, &[], None);

            let t0 = Instant::now();
            let s0 = super::super::next_obs_seq();
            let loaded_v1 = make_loaded_identity(&file, b"HOT_V1", t0, s0);
            update_cache(&cache, key, b"/hot.txt", &loaded_v1, &[], &[], None);

            // 1. Deterministically find an unrelated 404 path colliding with `/hot.txt`
            //    in BOTH shard index and tombstone bucket, then bump that exact bucket
            //    and confirm the present hot entry still refreshes via its own `min_load_seq`.
            let hot_h = StatOracle::key_hash(key, b"/hot.txt");
            let hot_shard = StatOracle::shard_index_from_hash(hot_h);
            let hot_tomb = StatOracle::tombstone_index_from_hash(hot_h);
            let mut collider = None;
            for i in 0..100_000usize {
                let p = format!("/missing-collider-{i}");
                let h = StatOracle::key_hash(key, p.as_bytes());
                if StatOracle::shard_index_from_hash(h) == hot_shard
                    && StatOracle::tombstone_index_from_hash(h) == hot_tomb
                {
                    collider = Some(p);
                    break;
                }
            }
            let collider = collider.expect("found deterministic same shard/bucket 404 collider");
            let mid_seq = super::super::next_obs_seq();
            let flood_seq = super::super::next_obs_seq();
            oracle.record_invalidation(key, collider.as_bytes(), t0, flood_seq, None);

            let t1 = t0 + Duration::from_millis(60);
            let mut mid_refresh = make_loaded_identity(&file, b"HOT_V1", t1, mid_seq);
            mid_refresh.start_seq = mid_seq;
            assert!(mid_refresh.start_seq < flood_seq);
            oracle.record_loaded(key, b"/hot.txt", &mid_refresh, &[], None);
            let dec = oracle.check_or_claim_probe(
                key,
                b"/hot.txt",
                loaded_v1.base_id,
                s0,
                &[None, None, None],
                t1 + Duration::from_millis(5),
                Duration::from_millis(50),
                Duration::from_secs(2),
                0,
                true,
            );
            assert!(
                matches!(dec, OracleDecision::FreshMatch { .. }),
                "exact same bucket 404 collision must not suppress hot oracle refreshes"
            );

            // 2. Inside a Tokio runtime (`can_spawn_bg == true`), an absent oracle slot
            //    whose hashed tombstone floor exceeds `local_start_seq` returns
            //    `ForceRevalidate` and removes the stale local entry (without tombstoning)
            //    so concurrent lookups also miss and coalesce on singleflight.
            let stale_file = dir.join("evicted.txt");
            std::fs::write(&stale_file, b"OLD_V1").unwrap();
            let s_old = super::super::next_obs_seq();
            let loaded_old = make_loaded_identity(&stale_file, b"OLD_V1", t0, s_old);
            lock_cache(&cache).oracle = None;
            update_cache(&cache, key, b"/evicted.txt", &loaded_old, &[], &[], None);
            lock_cache(&cache).oracle = Some(Arc::clone(&oracle));

            let inv_seq = super::super::next_obs_seq();
            oracle.record_invalidation(key, b"/evicted.txt", t0, inv_seq, None);

            let direct_dec = oracle.check_or_claim_probe(
                key,
                b"/evicted.txt",
                loaded_old.base_id,
                s_old,
                &[None, None, None],
                t0 + Duration::from_millis(80),
                Duration::from_millis(50),
                Duration::from_secs(2),
                0,
                true,
            );
            assert!(
                matches!(direct_dec, OracleDecision::ForceRevalidate),
                "absent oracle slot below tombstone floor must return ForceRevalidate"
            );

            let q = FastStaticQuery {
                key,
                path: b"/evicted.txt",
                head_only: false,
                can_stream: true,
                accept_encoding: None,
                encode: None,
                rules: &[],
            };
            assert!(
                lookup_fast_with_lease_at(&cache, &q, &[], t0 + Duration::from_millis(80))
                    .is_none(),
                "ForceRevalidate must refuse stale SWR even when Tokio runtime is active"
            );
            // Local entry was evicted without creating a local tombstone, so a concurrent
            // second request also misses cleanly instead of serving stale V1!
            let lookup = LookupKey(key, b"/evicted.txt");
            {
                let c = lock_cache(&cache);
                assert!(
                    !c.entries.contains_key(&lookup as &dyn SlotKeyRef),
                    "ForceRevalidate must remove stale local entry so concurrent requests coalesce"
                );
                assert!(
                    c.tombstones.is_empty(),
                    "ForceRevalidate must not insert a local tombstone on a bucket collision"
                );
            }
            assert!(
                lookup_fast_with_lease_at(&cache, &q, &[], t0 + Duration::from_millis(81))
                    .is_none(),
                "concurrent second lookup must also miss instead of serving stale V1"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn sidecar_changed_after_base_fresh_match_evicts_stale_local_entry() {
        let dir = std::env::temp_dir().join(format!(
            "caph-oracle-sidecar-changed-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_file = dir.join("app.js");
        let gz_file = dir.join("app.js.gz");
        std::fs::write(&base_file, b"console.log(1);").unwrap();
        std::fs::write(&gz_file, b"GZIP_V1_BYTES").unwrap();
        let spec = FilesSpec {
            root: dir.clone(),
            try_files: Vec::new(),
            index: vec!["index.html".to_owned()],
        };
        let key = FileCacheKey {
            instance: 710,
            generation: 1,
            site: 0,
            route: 0,
        };
        let oracle = Arc::new(StatOracle::new());
        let cache = make_worker_cache_for_test(
            0,
            Arc::clone(&oracle),
            Duration::from_millis(50),
            Duration::from_secs(2),
        );
        register_route_config(&cache, key, &spec, &[], None);

        let make_sidecar_loaded = |gz_body: &[u8], checked_at: Instant, seq: u64| {
            let mut loaded = make_loaded_identity(&base_file, b"console.log(1);", checked_at, seq);
            let gz_id = FileIdentity::from_metadata(&std::fs::metadata(&gz_file).unwrap()).unwrap();
            let gz_val = Validators::from_identity(&gz_id);
            loaded.rep = SelectedRep::Sidecar {
                coding: Coding::Gzip,
                id: gz_id,
                etag: gz_val.etag(),
                last_modified: gz_val.last_modified(),
                validators: gz_val,
                body: OwnedBody::Memory(Arc::from(gz_body)),
                cacheable: true,
            };
            loaded
        };

        let t0 = Instant::now();
        let s10 = super::super::next_obs_seq();
        let loaded_v1 = make_sidecar_loaded(b"GZIP_V1_BYTES", t0, s10);
        update_cache(
            &cache,
            key,
            b"/app.js",
            &loaded_v1,
            &[Coding::Gzip],
            &[],
            None,
        );

        // Worker B observes unchanged base + updated gzip sidecar at s20.
        std::fs::write(&gz_file, b"GZIP_V2_UPDATED_BYTES").unwrap();
        let t1 = t0 + Duration::from_millis(60);
        let s20 = super::super::next_obs_seq();
        let loaded_v2 = make_sidecar_loaded(b"GZIP_V2_UPDATED_BYTES", t1, s20);
        oracle.record_loaded(key, b"/app.js", &loaded_v2, &[Coding::Gzip], None);

        // Worker A first serves an identity request: FreshMatch advances local
        // `entry.start_seq` to `s20` without touching `entry.sidecars[Gzip]` (still `s10`).
        let q_id = FastStaticQuery {
            key,
            path: b"/app.js",
            head_only: false,
            can_stream: true,
            accept_encoding: None,
            encode: None,
            rules: &[],
        };
        let hit_id = lookup_fast_with_lease_at(&cache, &q_id, &[], t1 + Duration::from_millis(5))
            .expect("identity FreshMatch succeeds");
        assert_eq!(hit_id.hit.body.as_deref(), Some(&b"console.log(1);"[..]));
        assert_eq!(
            lock_cache(&cache)
                .entries
                .values()
                .next()
                .unwrap()
                .start_seq,
            s20
        );

        // Worker A then serves a gzip request: oracle returns `Changed { start_seq: s20 }`,
        // which MUST remove the stale local entry even though `entry.start_seq == s20`.
        let q_gz = FastStaticQuery {
            key,
            path: b"/app.js",
            head_only: false,
            can_stream: true,
            accept_encoding: Some(b"gzip"),
            encode: None,
            rules: &[],
        };
        assert!(
            lookup_fast_with_lease_at(
                &cache,
                &q_gz,
                &[Coding::Gzip],
                t1 + Duration::from_millis(10)
            )
            .is_none(),
            "sidecar Changed must miss fast path and force reload"
        );
        assert!(
            lock_cache(&cache).entries.is_empty(),
            "stale local entry with equal base start_seq must be evicted on sidecar Changed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_thread_pool_mutation_deletion_and_rejected_bg_refresh_sync_front_cache() {
        let dir = std::env::temp_dir().join(format!(
            "caph-front-cross-thread-{}-{}",
            std::process::id(),
            super::super::next_obs_seq()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.js");
        std::fs::write(&file, b"console.log('v1');").unwrap();

        let key = FileCacheKey {
            instance: 991_001,
            generation: 1,
            site: 0,
            route: 0,
        };
        let t0 = Instant::now();
        let origin_cache = current_cache();
        {
            let mut c = lock_cache(&origin_cache);
            *c = FileCache::new(worker_cache_budget());
            c.bg_swr = true;
            c.oracle = None;
        }
        front_cache_clear();

        let spec = FilesSpec {
            root: dir.clone(),
            index: vec!["index.html".to_owned()],
            try_files: Vec::new(),
        };
        register_route_config(&origin_cache, key, &spec, &[], None);

        let s1 = super::super::next_obs_seq();
        let v1 = make_loaded_identity(&file, b"console.log('v1');", t0, s1);
        update_cache(&origin_cache, key, b"/app.js", &v1, &[], &[], None);

        let q = FastStaticQuery {
            key,
            path: b"/app.js",
            head_only: false,
            can_stream: true,
            accept_encoding: None,
            encode: None,
            rules: &[],
        };
        // Warm worker thread's FRONT_CACHE with V1.
        let warm = lookup_fast_front(&q, t0 + Duration::from_millis(50))
            .expect("warm FRONT_CACHE with V1");
        assert_eq!(warm.body.as_deref(), Some(&b"console.log('v1');"[..]));
        assert_eq!(front_cache_len(), 1);

        // 1. Mutation from a DIFFERENT thread (simulating `caph-fs-*` pool
        //    thread) MUST immediately invalidate this thread's FRONT_CACHE!
        std::fs::write(&file, b"console.log('v2-cross-thread');").unwrap();
        let s2 = super::super::next_obs_seq();
        let v2 = make_loaded_identity(
            &file,
            b"console.log('v2-cross-thread');",
            t0 + Duration::from_millis(80),
            s2,
        );
        let cache_for_pool = Arc::clone(&origin_cache);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        assert!(super::super::try_submit_fs_bg(move || {
            update_cache(&cache_for_pool, key, b"/app.js", &v2, &[], &[], None);
            let _ = done_tx.send(());
        }));
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let after_update = lookup_fast_front(&q, t0 + Duration::from_millis(100))
            .expect("must see V2 immediately after cross thread update");
        assert_eq!(
            after_update.body.as_deref(),
            Some(&b"console.log('v2-cross-thread');"[..])
        );

        // 2. When a stale lookup triggers BgRefreshJob and the FS pool rejects
        //    submission, FRONT_CACHE MUST NOT insert a 250ms inflight_until lease.
        let stale_t = t0 + Duration::from_millis(1200);
        let stale_hit = super::super::with_test_reject_fs_bg(|| lookup_fast_front(&q, stale_t))
            .expect("stale hit still serves current request");
        assert_eq!(
            stale_hit.body.as_deref(),
            Some(&b"console.log('v2-cross-thread');"[..])
        );
        assert_eq!(
            front_cache_len(),
            0,
            "rejected BgRefreshJob must not insert a 250ms inflight lease into FRONT_CACHE"
        );

        // Rewarm FRONT_CACHE, then delete/invalidate from a `caph-fs-*` pool
        // thread and verify immediate invalidation on the worker thread.
        let _ = lookup_fast_front(&q, t0 + Duration::from_millis(120)).unwrap();
        assert_eq!(front_cache_len(), 1);
        let del_seq = super::super::next_obs_seq();
        let cache_for_del = Arc::clone(&origin_cache);
        let (del_tx, del_rx) = std::sync::mpsc::channel();
        assert!(super::super::try_submit_fs_bg(move || {
            invalidate_cache(&cache_for_del, key, b"/app.js", del_seq, None);
            let _ = del_tx.send(());
        }));
        del_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        assert!(
            lookup_fast_front(&q, t0 + Duration::from_millis(130)).is_none(),
            "deletion on caph-fs-* pool thread must immediately invalidate worker FRONT_CACHE"
        );

        // Clean up thread local cache state for subsequent tests on this thread.
        {
            let mut c = lock_cache(&origin_cache);
            *c = FileCache::new(worker_cache_budget());
        }
        front_cache_clear();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
