//! Shared HTTP/2 connection protocol state, connection local caches
//! (`RouteMemo`, `CodingKeyMemo`, `StaticPlanCache`, `ModulePlanSlot`),
//! inline fast path dispatch, and single pass backward `IoSlice` record
//! alignment shared by both Tokio `Driver` ([`super`]) and the dedicated per
//! worker `H2Reactor` ([`super::reactor`]).

use std::{
    io::IoSlice,
    panic::Location,
    sync::Arc,
    time::{Duration, Instant},
};

use caph_config::{Handler, HeaderAction, HeaderOp, Http2AltSvc, Http2ContentLength};
use caph_files::front::{CodingKey, hash_path};
use caph_http::h2::{
    Config, Connection, ErrorCode,
    server::{AdmissionHint, FastH2Responder, IndexedFieldPlan},
};
use caph_obs::trace::Trace;

use crate::{
    conn::{authority_port, host_without_port},
    downstream::ConnInfo,
    files, headers,
    module::{self, ModuleHeaders, ModuleRequest, PooledModuleScratch},
    runtime::{Runtime, Shared as Server},
    slow::RateWatch,
};

/// How long a graceful shutdown waits for the client to acknowledge the
/// first GOAWAY before naming the last stream anyway.
pub(super) const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// Maximum time a slow aborted connection attempts to flush `GOAWAY(ENHANCE_YOUR_CALM)`
/// before forcing an immediate TCP RST (`SO_LINGER(1, 0)`).
pub(super) const ABORT_FLUSH: Duration = Duration::from_millis(100);
/// Per connection `TCP_NOTSENT_LOWAT` applied to default buffered `rustls`
/// downstream HTTP/2 sockets (`64 KiB`, keeping full `64 KiB` plaintext /
/// `65.6 KiB` ciphertext bursts pipelined without premature `EPOLLOUT` stalls
/// while bounding kernel unsent queues under slow readers).
pub(super) const H2_TCP_NOTSENT_LOWAT: u32 = 64 * 1024;
/// Per connection `TCP_NOTSENT_LOWAT` applied to opt in Linux kTLS HTTP/2
/// sockets (`128 KiB`).
pub(super) const H2_KTLS_TCP_NOTSENT_LOWAT: u32 = 128 * 1024;
/// Bounded TLS write buffer limit on negotiated downstream HTTP/2 TLS streams
/// (`68 KiB = 69,632 B`, matching `caph_tls::H2_TLS_CIPHER_SLAB`; note
/// `rustls::ServerConnection::set_buffer_limit` caps plaintext side staging
/// before record overhead, while normal `H2_TLS_PLAINTEXT_BATCH` `64 KiB`
/// reactor bursts stay strictly within `68 KiB` ciphertext).
pub(super) const H2_TLS_BUFFER_LIMIT: usize = caph_tls::H2_TLS_CIPHER_SLAB;
/// Plaintext batch cap per userspace HTTP/2 TLS write visit (`4 * 16,384 B = 64 KiB`).
pub(super) const H2_TLS_PLAINTEXT_BATCH: usize = 64 * 1024;
/// Plaintext batch cap per opt in Linux kTLS HTTP/2 write pass (`16 * 16,384 B = 256 KiB`).
pub(super) const H2_KTLS_PLAINTEXT_BATCH: usize = 256 * 1024;
/// Maximum TLS 1.3 record plaintext payload (`16,384 B`, RFC 8446 section 5.1).
pub(super) const H2_TLS_RECORD_LEN: usize = 16 * 1024;
/// Strict upper bound for per connection HTTP/2 receive buffer allocation
/// (`32 KiB`), enforced across bounded size classes `0 / 8 KiB / 16 KiB / 32 KiB`.
pub(super) const H2_INPUT_CAP: usize = 32 * 1024;
/// Desired contiguous spare capacity before reading into per connection `input`,
/// triggering prefix compaction strictly before any size class growth.
pub(super) const H2_INPUT_DESIRED_SPARE: usize = 8 * 1024;
const _: () = assert!(H2_TLS_PLAINTEXT_BATCH.is_multiple_of(H2_TLS_RECORD_LEN));
const _: () = assert!(H2_KTLS_PLAINTEXT_BATCH.is_multiple_of(H2_TLS_RECORD_LEN));
const _: () = assert!(
    H2_TLS_BUFFER_LIMIT
        >= H2_TLS_PLAINTEXT_BATCH + (H2_TLS_PLAINTEXT_BATCH / H2_TLS_RECORD_LEN) * 22
);
const _: () = assert!(H2_INPUT_CAP == 32 * 1024);
/// Maximum `IoSlice` descriptors gathered per userspace TLS or generic vectored write pass.
pub(super) const OUTPUT_IOV_LIMIT: usize = 32;
/// Maximum `IoSlice` descriptors gathered per vectored write pass
/// (matching `caph_http::h2::server::OUTPUT_IOV_LIMIT` and `caph_sys::ktls::MAX_SEND_IOV`).
pub(super) const KTLS_OUTPUT_IOV_LIMIT: usize = 64;
const _: () = assert!(KTLS_OUTPUT_IOV_LIMIT == caph_http::h2::server::OUTPUT_IOV_LIMIT);
/// Stack coalescing threshold for tiny multi slice TLS staging bursts so
/// `rustls::Writer::write_vectored` takes its zero alloc `OutboundChunks::Single`
/// path without inflating the caller stack frame on single slice bursts.
pub(super) const H2_TLS_COALESCE_LIMIT: usize = 512;
/// Idle duration with zero active streams and zero buffered or pending output
/// after which connection local `RouteMemoL1`, `StaticPlanCache`, and empty
/// receive buffer heap allocations are released.
pub(super) const IDLE_CACHE_TRIM: Duration = Duration::from_secs(2);
/// Bounded cooperative TX quantum budget per bulk reactor slot visit (`1`
/// `64 KiB` quantum per visit before rotating to the tail of `ready_queue`
/// for strict FIFO fairness across slots).
pub(super) const H2_SERVICE_BUDGET: usize = 1;

/// Maps a needed receive buffer byte length to the smallest bounded HTTP/2
/// input size class (`0 / 8 KiB / 16 KiB / 32 KiB`, capped at [`H2_INPUT_CAP`]).
#[inline]
pub(super) const fn next_input_class(needed: usize) -> usize {
    if needed == 0 {
        0
    } else if needed <= 8 * 1024 {
        8 * 1024
    } else if needed <= 16 * 1024 {
        16 * 1024
    } else {
        H2_INPUT_CAP
    }
}

/// Fast path validated `serveFiles` request that missed `FRONT_CACHE` and
/// `FILE_CACHE`, recorded during [`H2ConnCore::process_input_with_grace_and_misses`]
/// so [`super::reactor::H2Reactor`] loads it asynchronously on the shared FS
/// pool without escalating the HTTP/2 connection to Tokio.
pub(super) struct StaticCacheMiss {
    pub(super) stream_id: u32,
    pub(super) site: usize,
    pub(super) route: usize,
    pub(super) head_only: bool,
    pub(super) path: Box<[u8]>,
    pub(super) accept_encoding: Option<Box<[u8]>>,
    pub(super) authority: Box<[u8]>,
}
/// Maximum distinct origins advertised via RFC 7838 `ALTSVC` frames on one H2
/// connection.
pub(super) const MAX_ALTSVC_ORIGINS: usize = 16;
/// Maximum authority length cached in [`RouteMemo`].
pub(super) const MAX_MEMO_AUTH: usize = 128;
/// Maximum canonical path length cached in [`RouteMemo`].
pub(super) const MAX_MEMO_PATH: usize = 128;
/// Set count for lazily allocated L1 associative [`RouteMemo`] (`16 x 4 = 64` slots).
pub(super) const ROUTE_L1_SETS: usize = 16;
/// Ways per set in [`RouteMemoL1`].
pub(super) const ROUTE_L1_WAYS: usize = 4;
/// Set count for lazily allocated connection local static [`IndexedFieldPlan`]
/// cache (`16 x 4 = 64` slots).
pub(super) const STATIC_PLAN_SETS: usize = 16;
/// Ways per set in [`StaticPlanCache`].
pub(super) const STATIC_PLAN_WAYS: usize = 4;
/// Maximum raw `accept-encoding` header value length cached in [`CodingKeyMemo`].
const MAX_MEMO_ACCEPT_ENCODING: usize = 64;

/// Computes the single pass backward trim plan `(new_count, last_keep)` for
/// `slices[..count]` (whose lengths sum to `offered`) to reach exact total byte
/// length `target` (`0 < target <= offered`): `slices[..new_count - 1]` remain
/// untouched and `slices[new_count - 1]` is truncated to `last_keep` bytes
/// (`1 <= last_keep <= slices[new_count - 1].len()`).
///
/// Strictly preserves byte order and leaves zero empty slices while avoiding a
/// redundant second `fill_output_slices_capped` pass.
#[inline]
pub(super) fn plan_backward_trim(
    slices: &[IoSlice<'_>],
    mut count: usize,
    offered: usize,
    target: usize,
) -> (usize, usize) {
    debug_assert!(target > 0 && target <= offered);
    let mut excess = offered - target;
    while excess > 0 && count > 0 {
        let last_len = slices[count - 1].len();
        if excess >= last_len {
            excess -= last_len;
            count -= 1;
        } else {
            return (count, last_len - excess);
        }
    }
    let last_keep = if count > 0 {
        slices[count - 1].len()
    } else {
        0
    };
    (count, last_keep)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FastRouteId {
    Static { site: usize, route: usize },
    Module { site: usize, route: usize },
}

#[inline]
fn route_memo_hash_with_path_hash(authority: &[u8], path_hash: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in authority {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= path_hash.rotate_left(17);
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

#[derive(Clone, Copy)]
struct RouteMemoL1Tag {
    hash: u64,
    path_hash: u64,
    auth_len: u8,
    path_len: u8,
    route_id: FastRouteId,
}

impl RouteMemoL1Tag {
    const EMPTY: Self = Self {
        hash: 0,
        path_hash: 0,
        auth_len: 0,
        path_len: 0,
        route_id: FastRouteId::Static { site: 0, route: 0 },
    };
}

#[derive(Clone, Copy)]
struct RouteMemoL1Key {
    auth: [u8; MAX_MEMO_AUTH],
    path: [u8; MAX_MEMO_PATH],
}

impl RouteMemoL1Key {
    const EMPTY: Self = Self {
        auth: [0; MAX_MEMO_AUTH],
        path: [0; MAX_MEMO_PATH],
    };
}

#[derive(Clone, Copy)]
struct RouteMemoL1Set {
    tags: [RouteMemoL1Tag; ROUTE_L1_WAYS],
    keys: [RouteMemoL1Key; ROUTE_L1_WAYS],
    next_victim: u8,
}

impl RouteMemoL1Set {
    const EMPTY: Self = Self {
        tags: [RouteMemoL1Tag::EMPTY; ROUTE_L1_WAYS],
        keys: [RouteMemoL1Key::EMPTY; ROUTE_L1_WAYS],
        next_victim: 0,
    };
}

/// Lazily allocated 16x4 (64 slot) associative L1 route cache behind [`RouteMemo`]'s
/// inline L0 slot, invalidated whenever `instance` or `generation` changes.
pub(super) struct RouteMemoL1 {
    instance: u64,
    generation: u64,
    sets: [RouteMemoL1Set; ROUTE_L1_SETS],
}

impl RouteMemoL1 {
    #[cold]
    #[inline(never)]
    fn new_boxed(instance: u64, generation: u64) -> Box<Self> {
        Box::new(Self {
            instance,
            generation,
            sets: [RouteMemoL1Set::EMPTY; ROUTE_L1_SETS],
        })
    }

    fn reset(&mut self, instance: u64, generation: u64) {
        self.instance = instance;
        self.generation = generation;
        for set in &mut self.sets {
            for tag in &mut set.tags {
                tag.auth_len = 0;
                tag.path_len = 0;
            }
            set.next_victim = 0;
        }
    }

    #[inline]
    fn lookup(&self, authority: &[u8], path: &[u8]) -> Option<(FastRouteId, u64)> {
        if authority.is_empty()
            || authority.len() > MAX_MEMO_AUTH
            || path.is_empty()
            || path.len() > MAX_MEMO_PATH
        {
            return None;
        }
        let path_hash = hash_path(path);
        let hash = route_memo_hash_with_path_hash(authority, path_hash);
        let set = &self.sets[(hash as usize) & (ROUTE_L1_SETS - 1)];
        let auth_len = authority.len() as u8;
        let path_len = path.len() as u8;
        for way in 0..ROUTE_L1_WAYS {
            let tag = &set.tags[way];
            if tag.auth_len == auth_len
                && tag.path_len == path_len
                && tag.hash == hash
                && tag.path_hash == path_hash
                && &set.keys[way].auth[..authority.len()] == authority
                && &set.keys[way].path[..path.len()] == path
            {
                return Some((tag.route_id, path_hash));
            }
        }
        None
    }

    fn insert(&mut self, authority: &[u8], path: &[u8], path_hash: u64, route_id: FastRouteId) {
        let hash = route_memo_hash_with_path_hash(authority, path_hash);
        let set = &mut self.sets[(hash as usize) & (ROUTE_L1_SETS - 1)];
        let auth_len = authority.len() as u8;
        let path_len = path.len() as u8;
        let mut empty_way = None;
        for way in 0..ROUTE_L1_WAYS {
            let tag = &set.tags[way];
            if tag.auth_len == 0 {
                if empty_way.is_none() {
                    empty_way = Some(way);
                }
                continue;
            }
            if tag.auth_len == auth_len
                && tag.path_len == path_len
                && tag.hash == hash
                && tag.path_hash == path_hash
                && &set.keys[way].auth[..authority.len()] == authority
                && &set.keys[way].path[..path.len()] == path
            {
                set.tags[way].route_id = route_id;
                return;
            }
        }
        let target = match empty_way {
            Some(way) => way,
            None => {
                let victim = (set.next_victim as usize) & (ROUTE_L1_WAYS - 1);
                set.next_victim = set.next_victim.wrapping_add(1) & (ROUTE_L1_WAYS as u8 - 1);
                victim
            }
        };
        set.tags[target] = RouteMemoL1Tag {
            hash,
            path_hash,
            auth_len,
            path_len,
            route_id,
        };
        set.keys[target].auth[..authority.len()].copy_from_slice(authority);
        set.keys[target].path[..path.len()].copy_from_slice(path);
    }
}

/// Instance and generation tagged connection local route and site memo:
/// inline 1 slot L0 used directly on single URI connections (like `baseline-h2`,
/// zero hashing and zero heap allocation), backed by a lazily allocated `16x4`
/// (64 slot) associative L1 cache checked FIRST once allocated so rotating
/// static URIs skip redundant L0 misses and reuse the exact `hash_path(path)`
/// tag directly in `StaticFrontCache::get_with_lease`.
///
/// Strictly verifies exact `instance`, `generation`, `authority`, and `path`
/// byte equality before reusing a resolved `(site, route)` index and NEVER
/// caches response bytes, headers, or bodies.
pub(super) struct RouteMemo {
    site_instance: u64,
    site_gen: u64,
    site_auth_len: u8,
    site_auth: [u8; MAX_MEMO_AUTH],
    site_index: usize,
    route_instance: u64,
    route_gen: u64,
    route_auth_len: u8,
    route_auth: [u8; MAX_MEMO_AUTH],
    route_path_len: u8,
    route_path: [u8; MAX_MEMO_PATH],
    route_path_hash: u64,
    route_id: FastRouteId,
    pub(super) l1: Option<Box<RouteMemoL1>>,
}

impl RouteMemo {
    pub(super) const fn new() -> Self {
        Self {
            site_instance: 0,
            site_gen: 0,
            site_auth_len: 0,
            site_auth: [0; MAX_MEMO_AUTH],
            site_index: 0,
            route_instance: 0,
            route_gen: 0,
            route_auth_len: 0,
            route_auth: [0; MAX_MEMO_AUTH],
            route_path_len: 0,
            route_path: [0; MAX_MEMO_PATH],
            route_path_hash: 0,
            route_id: FastRouteId::Static { site: 0, route: 0 },
            l1: None,
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.site_auth_len = 0;
        self.route_auth_len = 0;
        self.route_path_len = 0;
        self.l1 = None;
    }

    #[inline]
    pub(super) fn has_l1(&self) -> bool {
        self.l1.is_some()
    }

    /// Drops the lazily allocated 16x4 associative L1 table while keeping the
    /// inline 1 slot L0 cache intact.
    pub(super) fn clear_l1(&mut self) {
        self.l1 = None;
    }

    #[inline]
    pub(super) fn lookup_route_l0_with_hash(
        &self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
    ) -> Option<(FastRouteId, u64)> {
        if self.route_instance == instance
            && self.route_gen == generation
            && self.route_auth_len != 0
            && self.route_path_len != 0
            && authority.len() == usize::from(self.route_auth_len)
            && path.len() == usize::from(self.route_path_len)
            && &self.route_auth[..usize::from(self.route_auth_len)] == authority
            && &self.route_path[..usize::from(self.route_path_len)] == path
        {
            Some((self.route_id, self.route_path_hash))
        } else {
            None
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn lookup_route_l0(
        &self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
    ) -> Option<FastRouteId> {
        self.lookup_route_l0_with_hash(instance, generation, authority, path)
            .map(|(id, _)| id)
    }

    #[cfg(test)]
    pub(super) fn lookup_l1_only(
        &self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
    ) -> Option<FastRouteId> {
        self.l1
            .as_deref()
            .filter(|l1| l1.instance == instance && l1.generation == generation)
            .and_then(|l1| l1.lookup(authority, path))
            .map(|(id, _)| id)
    }

    #[inline]
    pub(super) fn lookup_route_with_hash(
        &self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
    ) -> Option<(FastRouteId, u64)> {
        if let Some(l1) = self.l1.as_deref()
            && l1.instance == instance
            && l1.generation == generation
        {
            if let Some(hit) = l1.lookup(authority, path) {
                return Some(hit);
            }
            return self.lookup_route_l0_with_hash(instance, generation, authority, path);
        }
        self.lookup_route_l0_with_hash(instance, generation, authority, path)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn lookup_route(
        &self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
    ) -> Option<FastRouteId> {
        self.lookup_route_with_hash(instance, generation, authority, path)
            .map(|(id, _)| id)
    }

    #[inline]
    fn lookup_site(&self, instance: u64, generation: u64, authority: &[u8]) -> Option<usize> {
        if self.site_instance == instance
            && self.site_gen == generation
            && self.site_auth_len != 0
            && authority.len() == usize::from(self.site_auth_len)
            && &self.site_auth[..usize::from(self.site_auth_len)] == authority
        {
            Some(self.site_index)
        } else {
            None
        }
    }

    #[inline]
    fn record_site(&mut self, instance: u64, generation: u64, authority: &[u8], site: usize) {
        if !authority.is_empty() && authority.len() <= MAX_MEMO_AUTH {
            self.site_instance = instance;
            self.site_gen = generation;
            self.site_auth_len = authority.len() as u8;
            self.site_auth[..authority.len()].copy_from_slice(authority);
            self.site_index = site;
        }
    }

    #[inline]
    fn record_route_l0(
        &mut self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
        path_hash: u64,
        id: FastRouteId,
    ) {
        self.route_instance = instance;
        self.route_gen = generation;
        self.route_auth_len = authority.len() as u8;
        self.route_auth[..authority.len()].copy_from_slice(authority);
        self.route_path_len = path.len() as u8;
        self.route_path[..path.len()].copy_from_slice(path);
        self.route_path_hash = path_hash;
        self.route_id = id;
    }

    #[inline]
    pub(super) fn record_route(
        &mut self,
        instance: u64,
        generation: u64,
        authority: &[u8],
        path: &[u8],
        path_hash: u64,
        id: FastRouteId,
    ) {
        if authority.is_empty()
            || authority.len() > MAX_MEMO_AUTH
            || path.is_empty()
            || path.len() > MAX_MEMO_PATH
        {
            return;
        }
        if let Some(l1) = self.l1.as_deref_mut() {
            if l1.instance != instance || l1.generation != generation {
                l1.reset(instance, generation);
            }
            l1.insert(authority, path, path_hash, id);
        } else if self.route_auth_len != 0
            && self.route_path_len != 0
            && self.route_instance == instance
            && self.route_gen == generation
        {
            // Promote the displaced L0 entry alongside the new distinct route
            // so single URI connections never allocate L1.
            let mut l1 = RouteMemoL1::new_boxed(instance, generation);
            let prev_auth = &self.route_auth[..usize::from(self.route_auth_len)];
            let prev_path = &self.route_path[..usize::from(self.route_path_len)];
            l1.insert(prev_auth, prev_path, self.route_path_hash, self.route_id);
            l1.insert(authority, path, path_hash, id);
            self.l1 = Some(l1);
        }
        self.record_route_l0(instance, generation, authority, path, path_hash, id);
    }

    #[inline]
    pub(super) fn resolve_with_path_hash(
        &mut self,
        runtime: &Runtime,
        info: &ConnInfo,
        authority: &[u8],
        path: &[u8],
    ) -> Option<(FastRouteId, u64)> {
        let instance = runtime.instance;
        let generation = runtime.generation;
        if let Some(hit) = self.lookup_route_with_hash(instance, generation, authority, path) {
            return Some(hit);
        }
        let site_index = match self.lookup_site(instance, generation, authority) {
            Some(idx) => idx,
            None => {
                let idx = resolve_fast_site_slow(runtime, info, authority)?;
                self.record_site(instance, generation, authority, idx);
                idx
            }
        };
        let site = &runtime.config.sites[site_index];
        for (route_index, route) in site.routes.iter().enumerate() {
            if !route.paths.matches(path) {
                continue;
            }
            let id = match &route.handler {
                Handler::Files(_) => FastRouteId::Static {
                    site: site_index,
                    route: route_index,
                },
                Handler::Module(_) => {
                    if site.encode.is_some() || runtime.module(site_index, route_index).is_none() {
                        return None;
                    }
                    FastRouteId::Module {
                        site: site_index,
                        route: route_index,
                    }
                }
                Handler::Rewrite { .. }
                | Handler::Proxy(_)
                | Handler::Respond { .. }
                | Handler::Redirect { .. } => return None,
            };
            let path_hash = hash_path(path);
            self.record_route(instance, generation, authority, path, path_hash, id);
            return Some((id, path_hash));
        }
        None
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn resolve(
        &mut self,
        runtime: &Runtime,
        info: &ConnInfo,
        authority: &[u8],
        path: &[u8],
    ) -> Option<FastRouteId> {
        self.resolve_with_path_hash(runtime, info, authority, path)
            .map(|(id, _)| id)
    }
}

/// Connection local 1 slot cache mapping `(instance, generation, site, raw
/// accept-encoding bytes)` to the exact resolved [`CodingKey`], eliminating
/// repeated `AcceptEncodingMemo` hashing and byte scans on steady HTTP/2
/// static bursts while remaining strictly scoped to `(instance, generation,
/// site)` and exact raw header byte equality.
pub(super) struct CodingKeyMemo {
    instance: u64,
    generation: u64,
    site: usize,
    valid: bool,
    present: bool,
    len: u8,
    buf: [u8; MAX_MEMO_ACCEPT_ENCODING],
    coding: CodingKey,
}

impl CodingKeyMemo {
    pub(super) const fn new() -> Self {
        Self {
            instance: 0,
            generation: 0,
            site: 0,
            valid: false,
            present: false,
            len: 0,
            buf: [0; MAX_MEMO_ACCEPT_ENCODING],
            coding: CodingKey::IDENTITY,
        }
    }

    #[inline]
    pub(super) fn invalidate(&mut self) {
        self.valid = false;
    }

    #[inline]
    pub(super) fn lookup(
        &self,
        instance: u64,
        generation: u64,
        site: usize,
        accept_encoding: Option<&[u8]>,
    ) -> Option<CodingKey> {
        if !self.valid
            || self.instance != instance
            || self.generation != generation
            || self.site != site
        {
            return None;
        }
        match (self.present, accept_encoding) {
            (false, None) => Some(self.coding),
            (true, Some(raw))
                if raw.len() == usize::from(self.len)
                    && &self.buf[..usize::from(self.len)] == raw =>
            {
                Some(self.coding)
            }
            _ => None,
        }
    }

    #[inline]
    pub(super) fn record(
        &mut self,
        instance: u64,
        generation: u64,
        site: usize,
        accept_encoding: Option<&[u8]>,
        coding: CodingKey,
    ) {
        match accept_encoding {
            None => {
                self.instance = instance;
                self.generation = generation;
                self.site = site;
                self.valid = true;
                self.present = false;
                self.len = 0;
                self.coding = coding;
            }
            Some(raw) if raw.len() <= MAX_MEMO_ACCEPT_ENCODING => {
                self.instance = instance;
                self.generation = generation;
                self.site = site;
                self.valid = true;
                self.present = true;
                self.len = raw.len() as u8;
                self.buf[..raw.len()].copy_from_slice(raw);
                self.coding = coding;
            }
            Some(_) => {}
        }
    }
}

#[cold]
#[inline(never)]
fn resolve_fast_site_slow(runtime: &Runtime, info: &ConnInfo, raw_host: &[u8]) -> Option<usize> {
    if raw_host.is_empty() {
        return None;
    }
    let config = &runtime.config;
    let trusted = config.global.trusts(info.peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != info.port
        && explicit_port != info.local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    let site_index = config.listener(info.port)?.hosts.lookup(&host)?;
    if info.tls {
        let Some(sni) = info.sni.as_deref() else {
            // Bail to slow path on no SNI fallback connections so
            // `prepare_request` enforces RFC 9110 section 7.4 against the
            // negotiated leaf certificate.
            return None;
        };
        if !sni.eq_ignore_ascii_case(&host) {
            // Bail to slow path on SNI mismatch (including coalesced SAN certs)
            // so the cert store lock stays off the hot path.
            return None;
        }
    }
    let site = &config.sites[site_index];
    if !site.rate_limits.is_empty() || !headers::is_static_response_rules(&site.response_headers) {
        return None;
    }
    Some(site_index)
}

#[derive(Clone, Copy)]
pub(super) struct ModulePlanSlot {
    generation: u64,
    site: usize,
    status: u16,
    content_type: Option<&'static [u8]>,
    content_length: Option<usize>,
    has_alt_svc_header: bool,
    plan: IndexedFieldPlan,
}

#[derive(Clone, Copy)]
struct StaticPlanSlot {
    head_id: u64,
    include_content_length: bool,
    has_alt_svc_header: bool,
    plan: Option<IndexedFieldPlan>,
}

impl StaticPlanSlot {
    const EMPTY: Self = Self {
        head_id: 0,
        include_content_length: false,
        has_alt_svc_header: false,
        plan: None,
    };
}

#[derive(Clone, Copy)]
struct StaticPlanSet {
    ways: [StaticPlanSlot; STATIC_PLAN_WAYS],
    next_victim: u8,
}

impl StaticPlanSet {
    const EMPTY: Self = Self {
        ways: [StaticPlanSlot::EMPTY; STATIC_PLAN_WAYS],
        next_victim: 0,
    };
}

/// Lazily allocated 16x4 (64 slot) set associative connection local cache for
/// static file [`IndexedFieldPlan`] replays.
pub(super) struct StaticPlanCache {
    sets: [StaticPlanSet; STATIC_PLAN_SETS],
}

impl StaticPlanCache {
    #[cold]
    #[inline(never)]
    pub(super) fn new_boxed() -> Box<Self> {
        Box::new(Self {
            sets: [StaticPlanSet::EMPTY; STATIC_PLAN_SETS],
        })
    }

    #[inline]
    pub(super) fn set_index(head_id: u64) -> usize {
        const _: () = assert!(STATIC_PLAN_SETS == 16);
        // `head_id` is 1 based (`0` marks an empty slot); shifting to 0 based
        // and XOR folding four 4 bit nibbles gives an exact 4 per set spread
        // for 64 IDs across every power of 2 worker stride from 1 to 4096.
        let id = head_id.wrapping_sub(1);
        ((id ^ (id >> 4) ^ (id >> 8) ^ (id >> 12)) as usize) & (STATIC_PLAN_SETS - 1)
    }

    #[inline]
    pub(super) fn lookup(
        &self,
        head_id: u64,
        include_content_length: bool,
        has_alt_svc_header: bool,
        date_epoch: i64,
        is_valid: impl Fn(&IndexedFieldPlan) -> bool,
    ) -> Option<IndexedFieldPlan> {
        let set = &self.sets[Self::set_index(head_id)];
        for slot in &set.ways {
            if slot.head_id == head_id
                && slot.include_content_length == include_content_length
                && slot.has_alt_svc_header == has_alt_svc_header
                && let Some(plan) = slot.plan
                && plan.date_epoch() == Some(date_epoch)
                && is_valid(&plan)
            {
                return Some(plan);
            }
        }
        None
    }

    pub(super) fn insert(
        &mut self,
        head_id: u64,
        include_content_length: bool,
        has_alt_svc_header: bool,
        plan: IndexedFieldPlan,
    ) {
        let set = &mut self.sets[Self::set_index(head_id)];
        let mut empty_way = None;
        for (way, slot) in set.ways.iter_mut().enumerate() {
            if slot.plan.is_none() {
                if empty_way.is_none() {
                    empty_way = Some(way);
                }
                continue;
            }
            if slot.head_id == head_id
                && slot.include_content_length == include_content_length
                && slot.has_alt_svc_header == has_alt_svc_header
            {
                slot.plan = Some(plan);
                return;
            }
        }
        let target = match empty_way {
            Some(way) => way,
            None => {
                let victim = (set.next_victim as usize) & (STATIC_PLAN_WAYS - 1);
                set.next_victim = set.next_victim.wrapping_add(1) & (STATIC_PLAN_WAYS as u8 - 1);
                victim
            }
        };
        set.ways[target] = StaticPlanSlot {
            head_id,
            include_content_length,
            has_alt_svc_header,
            plan: Some(plan),
        };
    }
}

pub(super) enum FlushOutcome {
    Done,
    Running {
        wrote_bytes: usize,
        out_empty: bool,
        flush_pending: bool,
    },
}

pub(super) enum StallPoll {
    Continue,
    Aborted,
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StallNotsent {
    /// Progress occurred while already stalled; sample `SIOCOUTQNSD` lazily on
    /// the first half wait timer wakeup only if the socket stalls again.
    Unsampled,
    /// Non TCP stream, closing connection, or `SIOCOUTQNSD` unavailable/failed
    /// (strictly distinct from a confirmed zero byte kernel queue `Baseline(0)`).
    Unavailable,
    /// Confirmed Linux TCP `SIOCOUTQNSD` sample (including `Baseline(0)` when
    /// the kernel unsent queue is confirmed empty).
    Baseline(u32),
}

/// Active absolute deadlines transferred cleanly when `H2Reactor` escalates
/// a live connection to Tokio [`super::Driver`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct EscalatedDeadlines {
    pub(super) grace_deadline: Option<Instant>,
    pub(super) eof_deadline: Option<Instant>,
    pub(super) abort_deadline: Option<Instant>,
    pub(super) write_deadline: Option<Instant>,
}

#[cold]
#[inline(never)]
pub(super) fn report_connection_failure(
    error: ErrorCode,
    location: &'static Location<'static>,
    remote: &str,
    trace: &Trace,
) {
    // Internal errors are ours; every other connection error answers
    // something the client sent.
    let blame = if error == ErrorCode::Internal {
        caph_obs::trace::Blame::Ours
    } else {
        caph_obs::trace::Blame::Peer
    };
    let file = location
        .file()
        .rsplit('/')
        .next()
        .unwrap_or(location.file());
    caph_obs::trace::anomaly(
        blame,
        &format!("h2: we sent GOAWAY {error} ({file}:{})", location.line()),
        &format!("connection from {remote}"),
        Some(trace),
    );
}

#[inline]
pub(super) fn format_decimal(mut value: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &buf[i..];
        }
    }
}

/// Computes effective `content-type` and `Default` (`?Name`) presence bitmask
/// across `Date`, `Content-Type`, and validated module `extra_headers` against
/// static `site_headers` (matching `module::prepare_static_module_headers`).
#[inline]
fn prepare_static_module_headers(
    resp: &module::ModuleResponse,
    site_headers: &[HeaderOp],
) -> (Option<&'static [u8]>, u64) {
    let ct = module::valid_content_type(resp.content_type);
    if site_headers.is_empty() {
        return (ct, 0);
    }
    let pass_ct = if ct.is_some() && headers::site_overrides(site_headers, b"content-type") {
        None
    } else {
        ct
    };
    let mut present: u64 = 0;
    headers::mark_default_present(site_headers, b"date", &mut present);
    if pass_ct.is_some() {
        headers::mark_default_present(site_headers, b"content-type", &mut present);
    }
    for (name, value) in &resp.extra_headers {
        if module::is_valid_module_header(name, value)
            && !headers::site_overrides(site_headers, name)
        {
            headers::mark_default_present(site_headers, name, &mut present);
        }
    }
    (pass_ct, present)
}

/// Zero allocation cloneable iterator over inline module response headers for
/// dynamic HPACK encoding (`content-type`, `content-length`, validated
/// `extra_headers`, static `site_headers`, and optional `alt-svc`).
#[derive(Clone)]
struct ModuleDynamicFields<'a> {
    content_type: Option<&'a [u8]>,
    content_length: Option<&'a [u8]>,
    extra: &'a [(Vec<u8>, Vec<u8>)],
    extra_idx: usize,
    site_headers: &'a [HeaderOp],
    site_idx: usize,
    present: u64,
    alt_svc: Option<&'a [u8]>,
}

impl<'a> Iterator for ModuleDynamicFields<'a> {
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(ct) = self.content_type.take() {
            return Some((b"content-type", ct));
        }
        if let Some(cl) = self.content_length.take() {
            return Some((b"content-length", cl));
        }
        while let Some((name, value)) = self.extra.get(self.extra_idx) {
            self.extra_idx += 1;
            if module::is_valid_module_header(name, value)
                && (self.site_headers.is_empty()
                    || !headers::site_overrides(self.site_headers, name))
            {
                return Some((name.as_slice(), value.as_slice()));
            }
        }
        while let Some(op) = self.site_headers.get(self.site_idx) {
            let i = self.site_idx;
            self.site_idx += 1;
            let same = |other: &HeaderOp| other.name.eq_ignore_ascii_case(&op.name);
            let skip = match op.action {
                HeaderAction::Remove => true,
                HeaderAction::Set => self.site_headers[i + 1..]
                    .iter()
                    .filter(|o| same(o))
                    .any(|later| matches!(later.action, HeaderAction::Set | HeaderAction::Remove)),
                HeaderAction::Add => false,
                HeaderAction::Default => {
                    i >= 64
                        || (self.present & (1 << i)) != 0
                        || self
                            .site_headers
                            .iter()
                            .filter(|o| same(o))
                            .any(|other| other.action != HeaderAction::Default)
                        || self.site_headers[i + 1..].iter().any(same)
                }
            };
            if !skip && let Some(literal) = op.value.as_literal() {
                return Some((op.name.as_bytes(), literal.as_bytes()));
            }
        }
        if let Some(alt_svc) = self.alt_svc.take() {
            return Some((b"alt-svc", alt_svc));
        }
        None
    }
}

#[inline]
pub(super) fn matches_altsvc_origin(origin: &[u8], tls: bool, authority: &[u8]) -> bool {
    let scheme: &[u8] = if tls { b"https://" } else { b"http://" };
    let Some(rest) = origin.strip_prefix(scheme) else {
        return false;
    };
    let default_suffix: &[u8] = if tls { b":443" } else { b":80" };
    let trimmed = authority
        .strip_suffix(default_suffix)
        .filter(|prefix| !prefix.is_empty() && !prefix.ends_with(b":"))
        .unwrap_or(authority);
    rest.len() == trimmed.len() && rest.eq_ignore_ascii_case(trimmed)
}

#[cold]
#[inline(never)]
pub(super) fn format_altsvc_origin(tls: bool, authority: &[u8]) -> Option<Box<[u8]>> {
    if authority.is_empty() || authority.len() > usize::from(u16::MAX) - 8 {
        return None;
    }
    let default_suffix: &[u8] = if tls { b":443" } else { b":80" };
    let trimmed = authority
        .strip_suffix(default_suffix)
        .filter(|prefix| !prefix.is_empty() && !prefix.ends_with(b":"))
        .unwrap_or(authority);
    let scheme: &[u8] = if tls { b"https://" } else { b"http://" };
    let mut origin = Vec::with_capacity(scheme.len() + trimmed.len());
    origin.extend_from_slice(scheme);
    origin.extend(trimmed.iter().map(u8::to_ascii_lowercase));
    (origin.len() <= usize::from(u16::MAX)).then(|| origin.into_boxed_slice())
}

#[inline]
fn maybe_queue_altsvc_fast(
    resp: &mut FastH2Responder<'_>,
    info: &ConnInfo,
    alt_svc_val: Option<&[u8]>,
    authority: &[u8],
    sent_origins: &mut Vec<Box<[u8]>>,
) {
    let Some(val) = alt_svc_val.filter(|v| !v.is_empty()) else {
        return;
    };
    if authority.is_empty()
        || sent_origins.len() >= MAX_ALTSVC_ORIGINS
        || sent_origins
            .iter()
            .any(|o| matches_altsvc_origin(o, info.tls, authority))
    {
        return;
    }
    if let Some(origin) = format_altsvc_origin(info.tls, authority)
        && resp.send_altsvc(&origin, val)
    {
        sent_origins.push(origin);
    }
}

#[cold]
#[inline(never)]
fn send_fast_module_panic_500(
    resp: &mut FastH2Responder<'_>,
    head_only: bool,
    site_headers: &[HeaderOp],
    alt_svc_hpack: &[u8],
    minimal_content_length: bool,
) {
    let err_body = b"500 Internal Server Error\n";
    let err_resp = module::ModuleResponse {
        status: 500,
        content_type: Some(b"text/plain; charset=utf-8"),
        extra_headers: Vec::new(),
        body: Vec::new(),
    };
    let cl = (!minimal_content_length || head_only).then_some(err_body.len());
    let mut err_hdr = Vec::with_capacity(64);
    module::encode_h2_module_headers(500, &err_resp, cl, site_headers, &mut err_hdr);
    let sent = if alt_svc_hpack.is_empty() {
        resp.send_preencoded_inline(&[&err_hdr], err_body)
    } else {
        resp.send_preencoded_inline(&[&err_hdr, alt_svc_hpack], err_body)
    };
    if !sent {
        let body_arc = (!head_only).then(|| Arc::<[u8]>::from(&err_body[..]));
        if alt_svc_hpack.is_empty() {
            resp.queue_preencoded(&[&err_hdr], body_arc);
        } else {
            resp.queue_preencoded(&[&err_hdr, alt_svc_hpack], body_arc);
        }
    }
}

#[cold]
#[inline(never)]
fn queue_fast_module_fallback<'f>(
    resp: &mut FastH2Responder<'_>,
    head_only: bool,
    status: u16,
    fields: ModuleDynamicFields<'f>,
    date_epoch: i64,
    body: &[u8],
) {
    // Never decline back to `Event::Request` after `Module::handle`
    // ran: queue the already produced response directly (allocating
    // `Arc` only on this fallback) so `handle` executes at most once.
    let shared_body = (!head_only && !body.is_empty()).then(|| Arc::<[u8]>::from(body));
    resp.queue_dynamic_with_date(status, fields, Some(date_epoch), shared_body);
}

/// Transport independent HTTP/2 connection protocol and fast path core shared
/// between Tokio [`super::Driver`] and [`super::reactor::H2Reactor`], enabling
/// zero copy escalation from the reactor to Tokio with zero lost bytes or state.
pub(super) struct H2ConnCore {
    pub(super) server: Arc<Server>,
    /// Connection cached config snapshot, refreshed only when `server.generation()` changes.
    pub(super) runtime: Arc<Runtime>,
    pub(super) seen_gen: u64,
    /// Per connection pre encoded stateless HPACK `alt-svc` field (empty when none).
    pub(super) alt_svc_hpack: Box<[u8]>,
    /// Connection local instance and generation tagged route and site memo.
    pub(super) route_memo: RouteMemo,
    /// Connection local `accept-encoding` -> `CodingKey` memo.
    pub(super) coding_memo: CodingKeyMemo,
    /// Single slot epoch validated indexed HPACK replay plan for repeated module responses.
    pub(super) module_plan: Option<ModulePlanSlot>,
    /// Lazily allocated 16x4 (64 slot) set associative indexed HPACK replay plan cache for static files.
    pub(super) static_plans: Option<Box<StaticPlanCache>>,
    /// Origins already advertised via RFC 7838 `ALTSVC` frames on this connection.
    pub(super) sent_altsvc_origins: Vec<Box<[u8]>>,
    /// Bounded deduplicated slow path authoritative origins queued to emit `ALTSVC`.
    pub(super) pending_altsvc_origins: Vec<Box<[u8]>>,
    pub(super) shutting_down: bool,
    pub(super) info: Arc<ConnInfo>,
    pub(super) conn: Connection,
    pub(super) input: Vec<u8>,
    /// Read cursor inside `self.input` (`&self.input[self.input_pos..]` is unconsumed).
    pub(super) input_pos: usize,
    /// True when `recv_with_fast_path` / `recv` paused mid batch with complete
    /// frames still sitting in `self.input[self.input_pos..]`.
    pub(super) buffered_input_ready: bool,
    pub(super) idle: Duration,
    pub(super) read_header: Duration,
    /// Hard deadline for the HTTP/2 client preface + initial `SETTINGS` frame
    /// (RFC 9113 section 3.4); never reset on partial bytes.
    pub(super) preface_deadline: Option<Instant>,
    /// Start time of an incomplete buffered HTTP/2 frame in `self.input`.
    pub(super) partial_frame_started: Option<Instant>,
    /// True once active streams ran since the last idle check.
    pub(super) idle_dirty: bool,
    /// True while idle checking is armed for cache trimming ahead of full `idle`.
    pub(super) idle_cache_armed: bool,
    /// Timestamp of the last inline fast path response or active stream drain.
    pub(super) last_fast_activity: Option<Instant>,
    /// Sustained throughput meter for socket/flow control write stalls.
    pub(super) write_watch: RateWatch,
    /// When the current write or flow control stall began.
    pub(super) write_stall_at: Option<Instant>,
    /// Whether the previous poll pass ended with transport backpressure.
    pub(super) was_socket_stalled: bool,
    /// Cold path Linux `SIOCOUTQNSD` kernel unsent queue state.
    pub(super) stall_notsent: StallNotsent,
    /// Bytes already credited via `SIOCOUTQNSD` kernel drain during the current stall.
    pub(super) notsent_credited_bytes: usize,
    pub(super) aborted_slow: bool,
    pub(super) force_linger_abort: bool,
    /// True once `shutdown_now` was sent (idle timeout, peer EOF, or shutdown grace).
    pub(super) closing: bool,
    pub(super) eof: bool,
}

impl H2ConnCore {
    pub(super) fn new(server: Arc<Server>, info: ConnInfo, now: Instant) -> Self {
        let runtime = server.current();
        let seen_gen = runtime.generation;
        let timeouts = runtime.config.global.timeouts;
        let idle = timeouts.idle;
        let read_header = timeouts.read_header;
        let write_watch = RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle);
        let alt_svc_hpack: Box<[u8]> = info
            .alt_svc
            .as_deref()
            .map(|value| {
                let mut out = Vec::with_capacity(value.len() + 16);
                caph_http::hpack::encode_stateless_field(
                    b"alt-svc",
                    headers::trim_ows(value.as_bytes()),
                    false,
                    &mut out,
                );
                out.into_boxed_slice()
            })
            .unwrap_or_default();
        let shutting_down = server.is_shutting_down();
        Self {
            server,
            runtime,
            seen_gen,
            alt_svc_hpack,
            route_memo: RouteMemo::new(),
            coding_memo: CodingKeyMemo::new(),
            module_plan: None,
            static_plans: None,
            sent_altsvc_origins: Vec::new(),
            pending_altsvc_origins: Vec::new(),
            shutting_down,
            info: Arc::new(info),
            conn: Connection::new(Config::default()),
            input: Vec::new(),
            input_pos: 0,
            buffered_input_ready: false,
            idle,
            read_header,
            preface_deadline: now.checked_add(read_header),
            partial_frame_started: None,
            idle_dirty: false,
            idle_cache_armed: false,
            last_fast_activity: Some(now),
            write_watch,
            write_stall_at: None,
            was_socket_stalled: false,
            stall_notsent: StallNotsent::Unavailable,
            notsent_credited_bytes: 0,
            aborted_slow: false,
            force_linger_abort: false,
            closing: false,
            eof: false,
        }
    }

    #[inline]
    pub(super) fn unconsumed_input(&self) -> &[u8] {
        &self.input[self.input_pos..]
    }

    #[inline]
    pub(super) fn has_unconsumed_input(&self) -> bool {
        self.input_pos < self.input.len()
    }

    #[inline]
    pub(super) fn buffered_has_complete_frame(&self) -> bool {
        !self.conn.is_awaiting_preface()
            && caph_http::h2::server::buffered_input_has_complete_frame(self.unconsumed_input())
    }

    #[inline]
    pub(super) fn can_process_buffered_input(&self) -> bool {
        self.can_process_buffered_input_below(caph_http::h2::server::INTAKE_PAUSE_WATER)
    }

    #[inline]
    pub(super) fn can_process_buffered_input_below(&self, intake_cap: usize) -> bool {
        self.buffered_input_ready
            && self.conn.wants_read()
            && self.conn.pending_output_len() < intake_cap
    }

    /// Moves unconsumed input bytes `self.input[self.input_pos..]` to offset 0
    /// without reallocating, preserving byte order identically (Proof #25
    /// `h2_input_compaction_bound`, formally verified via `nxmath` `lean_check`
    /// Lean 4.36.0 record `94d0bb4b9a09-5cj0zgky` rather than
    /// `verification/src/proofs.rs`).
    #[inline]
    pub(super) fn compact_input(&mut self) {
        if self.input_pos == self.input.len() {
            self.input.clear();
            self.input_pos = 0;
        } else if self.input_pos > 0 {
            let rem = self.input.len() - self.input_pos;
            self.input.copy_within(self.input_pos.., 0);
            self.input.truncate(rem);
            self.input_pos = 0;
        }
    }

    /// Compacts consumed prefix bytes BEFORE growing `self.input` strictly
    /// within bounded size classes `0 / 8 KiB / 16 KiB / 32 KiB`
    /// ([`H2_INPUT_CAP`]) whenever `cap - len < desired`, returning the exact
    /// byte ceiling that the caller may append without exceeding
    /// [`H2_INPUT_CAP`] (Proof #25 `h2_input_compaction_bound`, `nxmath`
    /// `lean_check` Lean 4.36.0 record `94d0bb4b9a09-5cj0zgky`).
    #[inline]
    pub(super) fn prepare_input_for_read(&mut self, desired: usize) -> usize {
        if self.input_pos == self.input.len() {
            self.input.clear();
            self.input_pos = 0;
        }
        let desired = desired.min(H2_INPUT_CAP);
        if self.input.capacity().saturating_sub(self.input.len()) < desired {
            if self.input_pos > 0 {
                self.compact_input();
            }
            let cap = self.input.capacity();
            let len = self.input.len();
            if cap.saturating_sub(len) < desired && cap < H2_INPUT_CAP {
                let needed = len.saturating_add(desired).min(H2_INPUT_CAP);
                let target = next_input_class(needed).min(H2_INPUT_CAP);
                if target > cap {
                    self.input.reserve_exact(target - len);
                }
            }
        }
        let cap_limit = self.input.capacity().min(H2_INPUT_CAP);
        cap_limit.saturating_sub(self.input.len())
    }

    /// Shrinks an idle empty receive buffer cleanly back to size class `0`.
    #[inline]
    pub(super) fn shrink_idle_input(&mut self) {
        if self.input_pos == self.input.len() {
            self.input.clear();
            self.input_pos = 0;
            if self.input.capacity() > 0 {
                self.input = Vec::new();
            }
        }
    }

    #[inline]
    pub(super) fn idle_cache_trim_delay(&self) -> Duration {
        (self.idle / 2).min(IDLE_CACHE_TRIM)
    }

    #[inline]
    pub(super) fn has_trimmable_caches(&self) -> bool {
        self.route_memo.has_l1()
            || self.static_plans.is_some()
            || (self.input_pos == self.input.len() && self.input.capacity() > 0)
    }

    #[inline]
    pub(super) fn trim_idle_caches(&mut self) {
        self.route_memo.clear_l1();
        self.static_plans = None;
        self.shrink_idle_input();
        self.idle_cache_armed = false;
    }

    #[cold]
    #[inline(never)]
    pub(super) fn refresh_runtime(&mut self) {
        self.runtime = self.server.current();
        self.seen_gen = self.runtime.generation;
        self.route_memo.invalidate();
        self.coding_memo.invalidate();
        self.module_plan = None;
        self.static_plans = None;
        self.idle_cache_armed = false;
    }

    #[inline]
    pub(super) fn stall_timer_wait(&self, wait: Duration, has_fd: bool) -> Duration {
        if self.stall_notsent == StallNotsent::Unsampled
            && !self.closing
            && self.write_watch.is_enabled()
            && has_fd
            && wait >= Duration::from_millis(20)
        {
            wait / 2
        } else {
            wait
        }
    }

    /// Exact byte conservation accounting across `SIOCOUTQNSD` kernel drain
    /// credit (`debt = notsent_credited_bytes`) and subsequent userspace writes.
    pub(super) fn take_net_progress_with(
        &mut self,
        progress_bytes: usize,
        wrote_bytes: usize,
        keep_stalled: bool,
        query_notsent: impl FnOnce() -> Option<u32>,
    ) -> usize {
        if progress_bytes == 0 {
            return 0;
        }
        if self.notsent_credited_bytes == 0 {
            self.stall_notsent = if keep_stalled {
                StallNotsent::Unsampled
            } else {
                StallNotsent::Unavailable
            };
            return progress_bytes;
        }
        if let StallNotsent::Baseline(q1) = self.stall_notsent
            && let Some(q2) = query_notsent()
        {
            let q1_u = q1 as usize;
            let q2_u = q2 as usize;
            let debt = self.notsent_credited_bytes;
            let dw = if wrote_bytes > 0 {
                wrote_bytes
            } else {
                progress_bytes
            };
            if let Some(next_debt) = q1_u.saturating_add(debt).checked_sub(q2_u) {
                let wire_tx = q1_u.saturating_add(dw).saturating_sub(q2_u);
                self.notsent_credited_bytes = next_debt;
                self.stall_notsent = if next_debt > 0 || (keep_stalled && q2 > 0) {
                    StallNotsent::Baseline(q2)
                } else if keep_stalled {
                    StallNotsent::Unsampled
                } else {
                    StallNotsent::Unavailable
                };
                return wire_tx;
            }
            self.notsent_credited_bytes = 0;
            self.stall_notsent = if keep_stalled {
                StallNotsent::Baseline(q2)
            } else {
                StallNotsent::Unavailable
            };
            return progress_bytes.saturating_sub(debt);
        }
        let dedup = progress_bytes.min(self.notsent_credited_bytes);
        self.notsent_credited_bytes -= dedup;
        self.stall_notsent = if keep_stalled {
            StallNotsent::Unsampled
        } else {
            StallNotsent::Unavailable
        };
        progress_bytes - dedup
    }

    pub(super) fn next_header_deadline(&self) -> Option<Instant> {
        if self.aborted_slow || self.conn.is_finished() || self.eof {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };
        if self.conn.is_awaiting_preface()
            && let Some(d) = self.preface_deadline
        {
            consider(d);
        }
        if let Some(d) = self.conn.next_header_deadline(self.read_header) {
            consider(d);
        }
        if self.conn.wants_read()
            && self.has_unconsumed_input()
            && let Some(started) = self.partial_frame_started
            && let Some(d) = started.checked_add(self.read_header)
        {
            consider(d);
        }
        earliest
    }

    #[cold]
    #[inline(never)]
    pub(super) fn mark_aborted_slow(&mut self, already_failed: bool) {
        self.aborted_slow = true;
        self.trim_idle_caches();
        self.write_stall_at = None;
        self.was_socket_stalled = false;
        self.stall_notsent = StallNotsent::Unavailable;
        self.notsent_credited_bytes = 0;
        if !already_failed {
            self.conn.fail_connection(ErrorCode::EnhanceYourCalm);
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn flush_pending_altsvc(&mut self) {
        if self.pending_altsvc_origins.is_empty() {
            return;
        }
        if let Some(val) = self
            .info
            .alt_svc
            .as_deref()
            .map(|v| headers::trim_ows(v.as_bytes()))
            .filter(|v| !v.is_empty())
        {
            for origin in self.pending_altsvc_origins.drain(..) {
                if self.sent_altsvc_origins.len() >= MAX_ALTSVC_ORIGINS {
                    break;
                }
                if self.sent_altsvc_origins.iter().any(|o| o == &origin) {
                    continue;
                }
                if self.conn.send_altsvc(&origin, val) {
                    self.sent_altsvc_origins.push(origin);
                }
            }
        } else {
            self.pending_altsvc_origins.clear();
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn dispatch_goaway(&self, code: ErrorCode) {
        caph_obs::debug!("{} sent GOAWAY ({code})", self.info.remote);
        // A client only sends an error in GOAWAY when it thinks we
        // broke HTTP/2 (RFC 9113 section 5.4.1).
        if !matches!(code, ErrorCode::NoError | ErrorCode::Cancel) {
            caph_obs::trace::anomaly(
                caph_obs::trace::Blame::Ours,
                &format!("h2: peer sent GOAWAY {code}"),
                &format!("connection from {}", self.info.remote),
                Some(self.conn.trace()),
            );
        }
    }

    /// Emits a completed `200 OK` [`files::FastStaticHit`] directly onto open
    /// stream `stream_id` inside `H2Reactor` (zero escalation, zero body copy)
    /// and marks the stream `app_done` so `Connection` reclaims its concurrency
    /// slot as soon as `END_STREAM` drains or the peer resets.
    pub(super) fn emit_static_hit_on_stream(
        &mut self,
        stream_id: u32,
        hit: &files::FastStaticHit,
        head_only: bool,
        authority: &[u8],
        now: Instant,
    ) -> bool {
        if self.server.generation() != self.seen_gen {
            self.refresh_runtime();
        }
        let http2_cfg = self.runtime.config.global.http2;
        let alt_svc_val = self
            .info
            .alt_svc
            .as_deref()
            .map(|value| headers::trim_ows(value.as_bytes()));
        let alt_svc_header = match http2_cfg.alt_svc {
            Http2AltSvc::Header => alt_svc_val,
            Http2AltSvc::Frame | Http2AltSvc::Off => None,
        };
        let alt_svc_hpack: &[u8] = if http2_cfg.alt_svc == Http2AltSvc::Header {
            &self.alt_svc_hpack
        } else {
            &[]
        };
        let minimal_cl = http2_cfg.content_length == Http2ContentLength::Minimal;
        let emit_altsvc_frame = http2_cfg.alt_svc == Http2AltSvc::Frame;

        let body = if head_only {
            None
        } else {
            hit.body.as_ref().filter(|b| !b.is_empty()).map(Arc::clone)
        };
        let has_body = body.is_some();
        let include_cl = !minimal_cl || head_only || !has_body;
        let end_stream = !has_body;

        let accepted = if let Some(fields) = hit.h2_fields(include_cl, alt_svc_header) {
            let date = caph_codec::time::http_date_now();
            let all_fields = [(&b"date"[..], &date[..])].into_iter().chain(fields);
            self.conn
                .send_response(stream_id, 200, all_fields, end_stream)
        } else {
            let (date_buf, date_len) = caph_http::hpack::http_date_hpack_field();
            if alt_svc_hpack.is_empty() {
                let blocks: [&[u8]; 2] = [hit.h2_head(), &date_buf[..date_len]];
                self.conn
                    .send_preencoded_response(stream_id, &blocks, end_stream)
            } else {
                let blocks: [&[u8]; 3] = [hit.h2_head(), &date_buf[..date_len], alt_svc_hpack];
                self.conn
                    .send_preencoded_response(stream_id, &blocks, end_stream)
            }
        };

        if !accepted {
            self.conn.app_done(stream_id);
            return false;
        }
        if let Some(body) = body {
            let _ = self.conn.queue_data_shared(stream_id, body, 0);
            let _ = self.conn.queue_end(stream_id, std::iter::empty());
        }
        self.conn.app_done(stream_id);

        if emit_altsvc_frame
            && let Some(val) = alt_svc_val.filter(|v| !v.is_empty())
            && !authority.is_empty()
            && self.sent_altsvc_origins.len() < MAX_ALTSVC_ORIGINS
            && !self
                .sent_altsvc_origins
                .iter()
                .any(|o| matches_altsvc_origin(o, self.info.tls, authority))
            && let Some(origin) = format_altsvc_origin(self.info.tls, authority)
            && self.conn.send_altsvc(&origin, val)
        {
            self.sent_altsvc_origins.push(origin);
        }
        self.last_fast_activity = Some(now);
        true
    }

    /// Decodes complete frames from `&self.input[self.input_pos..]` using the
    /// inline static and module fast paths when eligible, advancing
    /// `self.input_pos` and returning the exact number of bytes consumed.
    pub(super) fn process_input_with_grace(&mut self, now: Instant, grace_active: bool) -> usize {
        self.process_input_with_grace_and_misses_capped(
            now,
            grace_active,
            None,
            caph_http::h2::server::INTAKE_PAUSE_WATER,
        )
    }

    /// Like [`Self::process_input_with_grace`], additionally recording any fast
    /// validated `serveFiles` cache misses into `static_misses` and capping
    /// proactive new `HEADERS` intake at `intake_pause_water` (clamped to
    /// `<= INTAKE_PAUSE_WATER`) so [`super::reactor::H2Reactor`] keeps
    /// materialized `OutputQueue` depth aligned to its TX quantum.
    pub(super) fn process_input_with_grace_and_misses_capped(
        &mut self,
        now: Instant,
        grace_active: bool,
        mut static_misses: Option<&mut Vec<StaticCacheMiss>>,
        intake_pause_water: usize,
    ) -> usize {
        let intake_cap = intake_pause_water.min(caph_http::h2::server::INTAKE_PAUSE_WATER);
        if self.server.generation() != self.seen_gen {
            self.refresh_runtime();
        }
        let fast_allowed = !self.closing
            && !self.aborted_slow
            && !grace_active
            && !self.shutting_down
            && !self.runtime.config.global.access_log;
        let mut fast_handled = false;
        let unconsumed = &self.input[self.input_pos..];
        let used = if fast_allowed {
            let runtime = &self.runtime;
            let info = &self.info;
            let http2_cfg = runtime.config.global.http2;
            let alt_svc_val = info
                .alt_svc
                .as_deref()
                .map(|value| headers::trim_ows(value.as_bytes()));
            let alt_svc_header = match http2_cfg.alt_svc {
                Http2AltSvc::Header => alt_svc_val,
                Http2AltSvc::Frame | Http2AltSvc::Off => None,
            };
            let alt_svc_hpack: &[u8] = if http2_cfg.alt_svc == Http2AltSvc::Header {
                &self.alt_svc_hpack
            } else {
                &[]
            };
            let minimal_cl = http2_cfg.content_length == Http2ContentLength::Minimal;
            let emit_altsvc_frame = http2_cfg.alt_svc == Http2AltSvc::Frame;
            let route_memo = &mut self.route_memo;
            let coding_memo = &mut self.coding_memo;
            let module_plan = &mut self.module_plan;
            let static_plans = &mut self.static_plans;
            let sent_altsvc_origins = &mut self.sent_altsvc_origins;
            let mut batch_date_epoch: Option<i64> = None;
            let mut batch_static_date: Option<([u8; 40], usize)> = None;
            let mut batch_scratch: Option<PooledModuleScratch> = None;
            self.conn
                .recv_with_fast_path_capped(unconsumed, now, intake_cap, |req, resp| {
                    let Some((route_id, path_hash)) =
                        route_memo.resolve_with_path_hash(runtime, info, req.authority, req.path)
                    else {
                        return;
                    };
                    match route_id {
                        FastRouteId::Static { site, route } => {
                            if req.has_query() {
                                return;
                            }
                            let site_cfg = &runtime.config.sites[site];
                            let cache_key = files::FileCacheKey {
                                instance: runtime.instance,
                                generation: runtime.generation,
                                site,
                                route,
                            };
                            let head_only = req.method.is_head();
                            let has_alt_svc_hdr = alt_svc_header.is_some();
                            let cached_coding = coding_memo.lookup(
                                runtime.instance,
                                runtime.generation,
                                site,
                                req.accept_encoding,
                            );
                            let mut resolved_coding = None;
                            let query = files::FastStaticQuery {
                                key: cache_key,
                                path: req.path,
                                head_only,
                                can_stream: true,
                                accept_encoding: req.accept_encoding,
                                encode: site_cfg.encode.as_ref(),
                                rules: &site_cfg.response_headers,
                            };
                            let plan_outcome_opt = query.try_fast_plan_inline_memo(
                                now,
                                path_hash,
                                cached_coding,
                                &mut resolved_coding,
                                |head_id, body_len, inline_body| {
                                    let plans = static_plans.as_deref()?;
                                    let include_cl = !minimal_cl || head_only || body_len == 0;
                                    let date_epoch = *batch_date_epoch
                                        .get_or_insert_with(caph_http::hpack::unix_seconds_now);
                                    let plan = plans.lookup(
                                        head_id,
                                        include_cl,
                                        has_alt_svc_hdr,
                                        date_epoch,
                                        |p| resp.is_plan_valid(p),
                                    )?;
                                    if let Some(slice) = inline_body {
                                        let body_opt = (!slice.is_empty()).then_some(slice);
                                        if resp.send_indexed_plan_inline(&plan, body_opt) {
                                            return Some(None);
                                        }
                                    }
                                    Some(Some(plan))
                                },
                            );
                            if let Some(coding) = resolved_coding {
                                coding_memo.record(
                                    runtime.instance,
                                    runtime.generation,
                                    site,
                                    req.accept_encoding,
                                    coding,
                                );
                            }
                            let Some(plan_outcome) = plan_outcome_opt else {
                                if let Some(misses) = static_misses.as_mut() {
                                    misses.push(StaticCacheMiss {
                                        stream_id: req.stream_id,
                                        site,
                                        route,
                                        head_only,
                                        path: Box::from(req.path),
                                        accept_encoding: req.accept_encoding.map(Box::from),
                                        authority: if emit_altsvc_frame {
                                            Box::from(req.authority)
                                        } else {
                                            Box::default()
                                        },
                                    });
                                }
                                return;
                            };

                            let sent = match plan_outcome {
                                None => true,
                                Some(files::FastStaticPlanHit::Planned { plan, body, .. }) => {
                                    resp.send_indexed_plan_shared(&plan, body)
                                }
                                Some(files::FastStaticPlanHit::Full(mut hit)) => {
                                    let body = (!head_only).then(|| hit.body.take()).flatten();
                                    let has_body = body.as_ref().is_some_and(|b| !b.is_empty());
                                    let include_cl = !minimal_cl || head_only || !has_body;
                                    let date_epoch = *batch_date_epoch
                                        .get_or_insert_with(caph_http::hpack::unix_seconds_now);
                                    let head_id = hit.head_id();

                                    let cached_plan = static_plans.as_deref().and_then(|plans| {
                                        plans.lookup(
                                            head_id,
                                            include_cl,
                                            has_alt_svc_hdr,
                                            date_epoch,
                                            |p| resp.is_plan_valid(p),
                                        )
                                    });

                                    if let Some(plan) = cached_plan {
                                        let inlined = match body.as_deref() {
                                            None => resp.send_indexed_plan_inline(&plan, None),
                                            Some(slice)
                                                if slice.len()
                                                    <= files::FastStaticQuery::H2_INLINE_BODY_MAX =>
                                            {
                                                resp.send_indexed_plan_inline(
                                                    &plan,
                                                    (!slice.is_empty()).then_some(slice),
                                                )
                                            }
                                            Some(_) => false,
                                        };
                                        if inlined {
                                            true
                                        } else {
                                            resp.send_indexed_plan_shared(&plan, body)
                                        }
                                    } else if let Some(fields) =
                                        hit.h2_fields(include_cl, alt_svc_header)
                                    {
                                        let header_bound = hit
                                            .h2_dyn_header_upper_bound(include_cl, alt_svc_header);
                                        let mut new_plan = None;
                                        let ok = resp.send_dynamic_shared_with_date_hint_bound(
                                            200,
                                            fields,
                                            Some(date_epoch),
                                            AdmissionHint::StableRepresentation,
                                            header_bound,
                                            body,
                                            &mut new_plan,
                                        );
                                        if ok && let Some(plan) = new_plan {
                                            let plans = static_plans
                                                .get_or_insert_with(StaticPlanCache::new_boxed);
                                            plans.insert(
                                                head_id,
                                                include_cl,
                                                has_alt_svc_hdr,
                                                plan,
                                            );
                                        }
                                        ok
                                    } else {
                                        // Defensive stateless fallback (preserves RFC invariants).
                                        let (date_buf, date_len) = *batch_static_date
                                            .get_or_insert_with(
                                                caph_http::hpack::http_date_hpack_field,
                                            );
                                        let mut send_stateless =
                                            |blocks: &[&[u8]], body: Option<Arc<[u8]>>| {
                                                let inlined = match body.as_deref() {
                                                    None => resp.send_preencoded_inline(blocks, &[]),
                                                    Some(slice)
                                                        if slice.len()
                                                            <= files::FastStaticQuery::H2_INLINE_BODY_MAX =>
                                                    {
                                                        resp.send_preencoded_inline(blocks, slice)
                                                    }
                                                    Some(_) => false,
                                                };
                                                if inlined {
                                                    true
                                                } else {
                                                    resp.send_preencoded(blocks, body)
                                                }
                                            };
                                        if alt_svc_hpack.is_empty() {
                                            let blocks: [&[u8]; 2] =
                                                [hit.h2_head(), &date_buf[..date_len]];
                                            send_stateless(&blocks, body)
                                        } else {
                                            let blocks: [&[u8]; 3] = [
                                                hit.h2_head(),
                                                &date_buf[..date_len],
                                                alt_svc_hpack,
                                            ];
                                            send_stateless(&blocks, body)
                                        }
                                    }
                                }
                            };
                            if sent {
                                if emit_altsvc_frame {
                                    maybe_queue_altsvc_fast(
                                        resp,
                                        info,
                                        alt_svc_val,
                                        req.authority,
                                        sent_altsvc_origins,
                                    );
                                }
                                fast_handled = true;
                            }
                        }
                        FastRouteId::Module { site, route } => {
                            let Some(matched_mod) = runtime.module(site, route) else {
                                return;
                            };
                            if !resp.can_try_inline() {
                                return;
                            }
                            let site_headers = &runtime.config.sites[site].response_headers;
                            if req.has_multi_cookie {
                                match module::invoke_needs_headers(
                                    matched_mod.as_ref(),
                                    format_args!(
                                        "h2 stream {} from {}",
                                        req.stream_id, info.remote
                                    ),
                                    None,
                                ) {
                                    Ok(true) => return,
                                    Ok(false) => {}
                                    Err(()) => {
                                        send_fast_module_panic_500(
                                            resp,
                                            req.method.is_head(),
                                            site_headers,
                                            alt_svc_hpack,
                                            minimal_cl,
                                        );
                                        if emit_altsvc_frame {
                                            maybe_queue_altsvc_fast(
                                                resp,
                                                info,
                                                alt_svc_val,
                                                req.authority,
                                                sent_altsvc_origins,
                                            );
                                        }
                                        fast_handled = true;
                                        return;
                                    }
                                }
                            }
                            let mod_req = ModuleRequest {
                                method: req.method_bytes(),
                                path: req.path,
                                query: req.query,
                                headers: ModuleHeaders::Fields {
                                    fields: req.fields,
                                    authority: req.authority,
                                },
                                body: &[],
                                scheme: info.scheme(),
                                port: info.port,
                                remote: info.peer,
                            };
                            let ok = {
                                let scratch_guard =
                                    batch_scratch.get_or_insert_with(PooledModuleScratch::take);
                                scratch_guard.resp.reset();
                                module::invoke_module(
                                    matched_mod.as_ref(),
                                    &mod_req,
                                    &mut scratch_guard.resp,
                                    format_args!(
                                        "h2 stream {} from {}",
                                        req.stream_id, info.remote
                                    ),
                                    None,
                                )
                                .is_ok()
                            };
                            if !ok {
                                if let Some(tainted) = batch_scratch.take() {
                                    tainted.discard();
                                }
                                send_fast_module_panic_500(
                                    resp,
                                    req.method.is_head(),
                                    site_headers,
                                    alt_svc_hpack,
                                    minimal_cl,
                                );
                                if emit_altsvc_frame {
                                    maybe_queue_altsvc_fast(
                                        resp,
                                        info,
                                        alt_svc_val,
                                        req.authority,
                                        sent_altsvc_origins,
                                    );
                                }
                                fast_handled = true;
                                return;
                            }
                            let date_epoch = *batch_date_epoch
                                .get_or_insert_with(caph_http::hpack::unix_seconds_now);
                            let mod_resp = &batch_scratch
                                .as_ref()
                                .expect("batch scratch initialized")
                                .resp;
                            let status = module::sanitize_status(mod_resp.status);
                            // RFC 9110 section 8.6 (204/304) and section 15.3.6 (205).
                            let no_content_status = matches!(status, 204 | 304);
                            let suppress_body = no_content_status || status == 205;
                            let body: &[u8] = if suppress_body { &[] } else { &mod_resp.body };
                            let omit_cl = minimal_cl
                                && !req.method.is_head()
                                && !body.is_empty()
                                && status >= 200
                                && !matches!(status, 204 | 205 | 206 | 304);
                            let include_cl = !no_content_status && !omit_cl;
                            let cl_key = include_cl.then_some(body.len());
                            let has_alt_svc_hdr = alt_svc_header.is_some();
                            let body_opt = (!body.is_empty()).then_some(body);

                            let mut sent = false;
                            if mod_resp.extra_headers.is_empty()
                                && let Some(slot) = module_plan.as_ref()
                                && slot.generation == runtime.generation
                                && slot.site == site
                                && slot.status == status
                                && slot.content_type == mod_resp.content_type
                                && slot.content_length == cl_key
                                && slot.has_alt_svc_header == has_alt_svc_hdr
                                && slot.plan.date_epoch() == Some(date_epoch)
                                && resp.is_plan_valid(&slot.plan)
                            {
                                sent = resp.send_indexed_plan_inline(&slot.plan, body_opt);
                            }

                            if !sent {
                                let mut cl_buf = [0u8; 20];
                                let content_length =
                                    include_cl.then(|| format_decimal(body.len(), &mut cl_buf));
                                let (pass_ct, present) =
                                    prepare_static_module_headers(mod_resp, site_headers);
                                let fields = ModuleDynamicFields {
                                    content_type: pass_ct,
                                    content_length,
                                    extra: &mod_resp.extra_headers,
                                    extra_idx: 0,
                                    site_headers,
                                    site_idx: 0,
                                    present,
                                    alt_svc: alt_svc_header,
                                };
                                let mut next_plan = None;
                                if resp.send_dynamic_headers_with_date_plan(
                                    status,
                                    fields.clone(),
                                    Some(date_epoch),
                                    body_opt,
                                    &mut next_plan,
                                ) {
                                    if mod_resp.extra_headers.is_empty()
                                        && let Some(plan) = next_plan
                                    {
                                        *module_plan = Some(ModulePlanSlot {
                                            generation: runtime.generation,
                                            site,
                                            status,
                                            content_type: mod_resp.content_type,
                                            content_length: cl_key,
                                            has_alt_svc_header: has_alt_svc_hdr,
                                            plan,
                                        });
                                    }
                                } else {
                                    queue_fast_module_fallback(
                                        resp,
                                        req.method.is_head(),
                                        status,
                                        fields,
                                        date_epoch,
                                        body,
                                    );
                                }
                            }
                            if emit_altsvc_frame && status >= 200 && status != 400 && status != 421
                            {
                                maybe_queue_altsvc_fast(
                                    resp,
                                    info,
                                    alt_svc_val,
                                    req.authority,
                                    sent_altsvc_origins,
                                );
                            }
                            fast_handled = true;
                        }
                    }
                })
        } else {
            self.conn.recv(unconsumed, now)
        };
        if fast_handled {
            self.last_fast_activity = Some(now);
        }
        self.input_pos += used;
        if self.input_pos == self.input.len() {
            self.input.clear();
            self.input_pos = 0;
        } else if self.input_pos > 0
            && self.input.capacity().saturating_sub(self.input.len()) < H2_INPUT_DESIRED_SPARE
        {
            self.compact_input();
        }
        if !self.conn.is_awaiting_preface() {
            self.preface_deadline = None;
        }
        let rem_len = self.input.len().saturating_sub(self.input_pos);
        let has_complete = !self.conn.is_awaiting_preface()
            && caph_http::h2::server::buffered_input_has_complete_frame(
                &self.input[self.input_pos..],
            );
        let paused_for_output =
            !self.conn.wants_read() || self.conn.pending_output_len() >= intake_cap;
        if rem_len > 0 && (paused_for_output || (used > 0 && has_complete)) {
            // Output hit OUTPUT_HIGH_WATER / INTAKE_PAUSE_WATER or decode hit
            // H2_TURN_FRAME_BUDGET mid batch: keep buffered frames ready to
            // resume without calling `recvmsg` or falsely starting a partial
            // frame header deadline.
            self.buffered_input_ready = true;
            self.partial_frame_started = None;
        } else {
            self.buffered_input_ready = false;
            if rem_len == 0 || self.conn.is_awaiting_preface() {
                self.partial_frame_started = None;
            } else if used > 0 {
                self.partial_frame_started = Some(now);
            } else {
                self.partial_frame_started.get_or_insert(now);
            }
        }
        used
    }
}
