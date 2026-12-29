//! Shared HTTP/2 connection protocol state, connection local caches
//! (`RouteMemo`, `CodingKeyMemo`, `StaticPlanCache`, `ModulePlanSlot`),
//! inline fast path dispatch, and single pass backward `IoSlice` record
//! alignment shared by both Tokio `Driver` ([`super`]) and the dedicated per
//! worker `H2Reactor` ([`super::reactor`]).

use std::{
    cell::RefCell,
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
/// Maximum unconsumed RX tail length detached from a loaned `8 KiB` worker
/// scratch buffer into an exact sized per connection buffer so the worker's
/// `8 KiB` scratch returns immediately without `8 KiB` per connection retention
/// or allocator churn on small partial frames or paused `HEADERS`.
pub(super) const H2_RX_TAIL_DETACH_MAX: usize = 1024;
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
/// after which connection local `StaticPlanCache` and empty receive buffer
/// heap allocations are released.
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
/// Set count for worker owned L1 associative [`WorkerRouteMemo`] (`16 x 4 = 64` slots).
pub(super) const ROUTE_L1_SETS: usize = 16;
/// Ways per set in [`WorkerRouteMemo`].
pub(super) const ROUTE_L1_WAYS: usize = 4;
/// Set count for lazily allocated connection local static plan cache (`16 x 4 = 64` slots).
pub(super) const STATIC_PLAN_SETS: usize = 16;
/// Ways per set in [`StaticPlanCache`].
pub(super) const STATIC_PLAN_WAYS: usize = 4;
/// Maximum HPACK indexed field block byte length stored per compact
/// [`StaticPlanCache`] slot (`22 B` holds 11 to 22 indexed header fields per
/// static response while packing each 4 way set into an exact `128 B` two
/// cache line footprint; longer blocks fall back transparently to live dynamic
/// encoding with identical wire output).
pub(super) const COMPACT_STATIC_PLAN_BYTES: usize = 22;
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

const WORKER_ROUTE_FLAG_TLS: u8 = 1 << 0;
const WORKER_ROUTE_FLAG_TRUSTED: u8 = 1 << 1;
const WORKER_ROUTE_FLAG_HAS_SNI: u8 = 1 << 2;

/// Complete immutable connection routing context enforced for exact equality on
/// worker shared [`WorkerRouteMemo`] lookups and insertions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WorkerRouteContext<'a> {
    pub(super) instance: u64,
    pub(super) generation: u64,
    pub(super) port: u16,
    pub(super) local_port: u16,
    pub(super) tls: bool,
    pub(super) trusted: bool,
    pub(super) sni: Option<&'a [u8]>,
}

impl<'a> WorkerRouteContext<'a> {
    #[inline]
    pub(super) fn from_conn(runtime: &Runtime, info: &'a ConnInfo) -> Self {
        Self {
            instance: runtime.instance,
            generation: runtime.generation,
            port: info.port,
            local_port: info.local_port,
            tls: info.tls,
            trusted: runtime.config.global.trusts(info.peer),
            sni: info.sni.as_deref().map(str::as_bytes),
        }
    }

    #[inline]
    const fn flags(&self) -> u8 {
        let mut f = 0u8;
        if self.tls {
            f |= WORKER_ROUTE_FLAG_TLS;
        }
        if self.trusted {
            f |= WORKER_ROUTE_FLAG_TRUSTED;
        }
        if self.sni.is_some() {
            f |= WORKER_ROUTE_FLAG_HAS_SNI;
        }
        f
    }
}

#[inline]
fn worker_route_memo_hash(
    port: u16,
    local_port: u16,
    flags: u8,
    sni: &[u8],
    authority: &[u8],
    path_hash: u64,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let ctx_word = (u64::from(port) << 24) | (u64::from(local_port) << 8) | u64::from(flags);
    h ^= ctx_word;
    h = h.wrapping_mul(0x0100_0000_01b3);
    for &b in sni {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x0100_0000_01b3);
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
struct WorkerRouteMemoTag {
    hash: u64,
    path_hash: u64,
    port: u16,
    local_port: u16,
    flags: u8,
    sni_len: u8,
    auth_len: u8,
    path_len: u8,
    route_id: FastRouteId,
}

impl WorkerRouteMemoTag {
    const EMPTY: Self = Self {
        hash: 0,
        path_hash: 0,
        port: 0,
        local_port: 0,
        flags: 0,
        sni_len: 0,
        auth_len: 0,
        path_len: 0,
        route_id: FastRouteId::Static { site: 0, route: 0 },
    };
}

#[derive(Clone, Copy)]
struct WorkerRouteMemoKey {
    sni: [u8; MAX_MEMO_AUTH],
    auth: [u8; MAX_MEMO_AUTH],
    path: [u8; MAX_MEMO_PATH],
}

impl WorkerRouteMemoKey {
    const EMPTY: Self = Self {
        sni: [0; MAX_MEMO_AUTH],
        auth: [0; MAX_MEMO_AUTH],
        path: [0; MAX_MEMO_PATH],
    };
}

#[derive(Clone, Copy)]
struct WorkerRouteMemoSet {
    tags: [WorkerRouteMemoTag; ROUTE_L1_WAYS],
    keys: [WorkerRouteMemoKey; ROUTE_L1_WAYS],
    next_victim: u8,
}

impl WorkerRouteMemoSet {
    const EMPTY: Self = Self {
        tags: [WorkerRouteMemoTag::EMPTY; ROUTE_L1_WAYS],
        keys: [WorkerRouteMemoKey::EMPTY; ROUTE_L1_WAYS],
        next_victim: 0,
    };
}

/// Worker owned 16x4 (64 slot) associative L1 route cache shared across all
/// HTTP/2 connections on one worker thread with zero cross worker locks or
/// atomics.
///
/// Enforces exact context equality on `(instance, generation, port, local_port,
/// tls, trusted, sni, authority, path)` and resets cleanly whenever `instance`
/// or `generation` changes. Never caches response bytes, headers, or bodies.
pub(super) struct WorkerRouteMemo {
    instance: u64,
    generation: u64,
    sets: [WorkerRouteMemoSet; ROUTE_L1_SETS],
}

impl WorkerRouteMemo {
    #[cold]
    #[inline(never)]
    pub(super) fn new_boxed(instance: u64, generation: u64) -> Box<Self> {
        Box::new(Self {
            instance,
            generation,
            sets: [WorkerRouteMemoSet::EMPTY; ROUTE_L1_SETS],
        })
    }

    pub(super) fn reset(&mut self, instance: u64, generation: u64) {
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
    pub(super) fn lookup(
        &self,
        ctx: &WorkerRouteContext<'_>,
        authority: &[u8],
        path: &[u8],
    ) -> Option<(FastRouteId, u64)> {
        if self.instance != ctx.instance || self.generation != ctx.generation {
            return None;
        }
        let sni = ctx.sni.unwrap_or(&[]);
        if authority.is_empty()
            || authority.len() > MAX_MEMO_AUTH
            || path.is_empty()
            || path.len() > MAX_MEMO_PATH
            || sni.len() > MAX_MEMO_AUTH
        {
            return None;
        }
        let flags = ctx.flags();
        let path_hash = hash_path(path);
        let hash =
            worker_route_memo_hash(ctx.port, ctx.local_port, flags, sni, authority, path_hash);
        let set = &self.sets[(hash as usize) & (ROUTE_L1_SETS - 1)];
        let sni_len = sni.len() as u8;
        let auth_len = authority.len() as u8;
        let path_len = path.len() as u8;
        for way in 0..ROUTE_L1_WAYS {
            let tag = &set.tags[way];
            if tag.auth_len == auth_len
                && tag.path_len == path_len
                && tag.sni_len == sni_len
                && tag.port == ctx.port
                && tag.local_port == ctx.local_port
                && tag.flags == flags
                && tag.hash == hash
                && tag.path_hash == path_hash
                && &set.keys[way].sni[..sni.len()] == sni
                && &set.keys[way].auth[..authority.len()] == authority
                && &set.keys[way].path[..path.len()] == path
            {
                return Some((tag.route_id, path_hash));
            }
        }
        None
    }

    pub(super) fn insert(
        &mut self,
        ctx: &WorkerRouteContext<'_>,
        authority: &[u8],
        path: &[u8],
        path_hash: u64,
        route_id: FastRouteId,
    ) {
        let sni = ctx.sni.unwrap_or(&[]);
        if authority.is_empty()
            || authority.len() > MAX_MEMO_AUTH
            || path.is_empty()
            || path.len() > MAX_MEMO_PATH
            || sni.len() > MAX_MEMO_AUTH
        {
            return;
        }
        if self.instance != ctx.instance || self.generation != ctx.generation {
            self.reset(ctx.instance, ctx.generation);
        }
        let flags = ctx.flags();
        let hash =
            worker_route_memo_hash(ctx.port, ctx.local_port, flags, sni, authority, path_hash);
        let set = &mut self.sets[(hash as usize) & (ROUTE_L1_SETS - 1)];
        let sni_len = sni.len() as u8;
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
                && tag.sni_len == sni_len
                && tag.port == ctx.port
                && tag.local_port == ctx.local_port
                && tag.flags == flags
                && tag.hash == hash
                && tag.path_hash == path_hash
                && &set.keys[way].sni[..sni.len()] == sni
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
        set.tags[target] = WorkerRouteMemoTag {
            hash,
            path_hash,
            port: ctx.port,
            local_port: ctx.local_port,
            flags,
            sni_len,
            auth_len,
            path_len,
            route_id,
        };
        set.keys[target].sni[..sni.len()].copy_from_slice(sni);
        set.keys[target].auth[..authority.len()].copy_from_slice(authority);
        set.keys[target].path[..path.len()].copy_from_slice(path);
    }
}

thread_local! {
    /// Worker local associative L1 route cache for Tokio `Driver` connections
    /// (zero per connection heap allocation and zero cross worker locks).
    static TOKIO_WORKER_ROUTE_MEMO: RefCell<Option<Box<WorkerRouteMemo>>> = const { RefCell::new(None) };
}

/// Runs `f` with a mutable borrow of this worker thread's [`WorkerRouteMemo`]
/// slot for Tokio `Driver` paths, falling back cleanly to `None` if already
/// borrowed reentrantly.
#[inline]
pub(super) fn with_tokio_worker_route_memo<R>(
    f: impl FnOnce(Option<&mut Option<Box<WorkerRouteMemo>>>) -> R,
) -> R {
    TOKIO_WORKER_ROUTE_MEMO.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => f(Some(&mut *guard)),
        Err(_) => f(None),
    })
}

/// Instance and generation tagged connection local inline 1 slot L0 route and
/// site memo (`0 B` heap per connection).
///
/// Single URI connections (like `baseline-h2`) stay strictly in inline L0 with
/// zero hashing and zero heap allocation; rotating multi URI connections
/// (`multi_route == true`) consult the worker owned [`WorkerRouteMemo`] L1
/// FIRST while keeping L0 untouched as a fallback.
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
    /// True once this connection observed more than one distinct route within
    /// the current `(instance, generation)`, causing lookups to probe the
    /// worker owned [`WorkerRouteMemo`] first instead of missing L0 repeatedly.
    multi_route: bool,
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
            multi_route: false,
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.site_auth_len = 0;
        self.route_auth_len = 0;
        self.route_path_len = 0;
        self.multi_route = false;
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn is_multi_route(&self) -> bool {
        self.multi_route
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

    #[inline]
    pub(super) fn lookup_route_with_hash(
        &mut self,
        ctx: &WorkerRouteContext<'_>,
        worker_l1: Option<&WorkerRouteMemo>,
        authority: &[u8],
        path: &[u8],
    ) -> Option<(FastRouteId, u64)> {
        if self.multi_route {
            if let Some(l1) = worker_l1
                && let Some(hit) = l1.lookup(ctx, authority, path)
            {
                return Some(hit);
            }
            return self.lookup_route_l0_with_hash(ctx.instance, ctx.generation, authority, path);
        }
        if let Some(hit) =
            self.lookup_route_l0_with_hash(ctx.instance, ctx.generation, authority, path)
        {
            return Some(hit);
        }
        if let Some(l1) = worker_l1
            && let Some((id, path_hash)) = l1.lookup(ctx, authority, path)
        {
            let l0_has_other = self.route_auth_len != 0
                && self.route_path_len != 0
                && self.route_instance == ctx.instance
                && self.route_gen == ctx.generation;
            if l0_has_other {
                self.multi_route = true;
            } else if authority.len() <= MAX_MEMO_AUTH && path.len() <= MAX_MEMO_PATH {
                self.record_route_l0(ctx.instance, ctx.generation, authority, path, path_hash, id);
            }
            return Some((id, path_hash));
        }
        None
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
        ctx: &WorkerRouteContext<'_>,
        worker_l1: Option<&mut Option<Box<WorkerRouteMemo>>>,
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
        let l0_same_gen = self.route_auth_len != 0
            && self.route_path_len != 0
            && self.route_instance == ctx.instance
            && self.route_gen == ctx.generation;
        if let Some(worker_slot) = worker_l1 {
            if let Some(l1) = worker_slot.as_deref_mut() {
                if l0_same_gen {
                    self.multi_route = true;
                }
                l1.insert(ctx, authority, path, path_hash, id);
            } else if l0_same_gen {
                // First multi URI miss on this worker: allocate ONE shared
                // `WorkerRouteMemo` lazily and seed both the displaced L0
                // entry and the newly resolved route so single URI workers
                // (like `baseline-h2`) never allocate L1 at all.
                self.multi_route = true;
                let mut l1 = WorkerRouteMemo::new_boxed(ctx.instance, ctx.generation);
                let prev_auth = &self.route_auth[..usize::from(self.route_auth_len)];
                let prev_path = &self.route_path[..usize::from(self.route_path_len)];
                l1.insert(
                    ctx,
                    prev_auth,
                    prev_path,
                    self.route_path_hash,
                    self.route_id,
                );
                l1.insert(ctx, authority, path, path_hash, id);
                *worker_slot = Some(l1);
            }
        } else if l0_same_gen {
            self.multi_route = true;
        }
        if !self.multi_route || !l0_same_gen {
            self.record_route_l0(ctx.instance, ctx.generation, authority, path, path_hash, id);
        }
    }

    #[inline]
    pub(super) fn resolve_with_path_hash<'a>(
        &mut self,
        runtime: &Runtime,
        info: &'a ConnInfo,
        ctx_slot: &mut Option<WorkerRouteContext<'a>>,
        mut worker_l1: Option<&mut Option<Box<WorkerRouteMemo>>>,
        authority: &[u8],
        path: &[u8],
    ) -> Option<(FastRouteId, u64)> {
        if !self.multi_route
            && let Some(hit) = self.lookup_route_l0_with_hash(
                runtime.instance,
                runtime.generation,
                authority,
                path,
            )
        {
            return Some(hit);
        }
        let ctx = *ctx_slot.get_or_insert_with(|| WorkerRouteContext::from_conn(runtime, info));
        let l1_ref = worker_l1.as_deref().and_then(|opt| opt.as_deref());
        if let Some(hit) = self.lookup_route_with_hash(&ctx, l1_ref, authority, path) {
            return Some(hit);
        }
        let site_index = match self.lookup_site(ctx.instance, ctx.generation, authority) {
            Some(idx) => idx,
            None => {
                let idx = resolve_fast_site_slow(runtime, info, authority)?;
                self.record_site(ctx.instance, ctx.generation, authority, idx);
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
            self.record_route(
                &ctx,
                worker_l1.as_deref_mut(),
                authority,
                path,
                path_hash,
                id,
            );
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
        worker_l1: Option<&mut Option<Box<WorkerRouteMemo>>>,
        authority: &[u8],
        path: &[u8],
    ) -> Option<FastRouteId> {
        let mut ctx_slot = None;
        self.resolve_with_path_hash(runtime, info, &mut ctx_slot, worker_l1, authority, path)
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

const PLAN_META_INCLUDE_CL: u8 = 0x80;
const PLAN_META_ALT_SVC: u8 = 0x40;
const PLAN_META_LEN_MASK: u8 = 0x3F;
const PLAN_META_FLAGS_MASK: u8 = PLAN_META_INCLUDE_CL | PLAN_META_ALT_SVC;

/// Compact validated HPACK indexed field block returned by
/// [`StaticPlanCache::lookup`] after verifying the parent cache's hoisted
/// `(encoder_id, table_epoch, date_epoch)` anchor against the live encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CompactStaticPlan {
    len: u8,
    bytes: [u8; COMPACT_STATIC_PLAN_BYTES],
}

impl CompactStaticPlan {
    #[inline]
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StaticPlanSet {
    head_ids: [u64; STATIC_PLAN_WAYS],
    meta: [u8; STATIC_PLAN_WAYS],
    next_victim: u8,
    _pad: [u8; 3],
    bytes: [[u8; COMPACT_STATIC_PLAN_BYTES]; STATIC_PLAN_WAYS],
}

impl StaticPlanSet {
    const EMPTY: Self = Self {
        head_ids: [0; STATIC_PLAN_WAYS],
        meta: [0; STATIC_PLAN_WAYS],
        next_victim: 0,
        _pad: [0; 3],
        bytes: [[0; COMPACT_STATIC_PLAN_BYTES]; STATIC_PLAN_WAYS],
    };
}

/// Lazily allocated compact 16x4 (64 slot) set associative connection local
/// cache for static file indexed HPACK replays.
///
/// Hoists connection wide epoch metadata (`encoder_id`, `table_epoch`,
/// `date_epoch`) out of all 64 slots into ONE parent `anchor` (`IndexedFieldPlan`)
/// and packs each 4 way set into an exact `128 B` (2 cache line) SoA block,
/// shrinking per connection storage from `5,760 B` down to `2,120 B` (`-63.2%`)
/// while invalidating all slots cleanly whenever any hoisted epoch changes.
pub(super) struct StaticPlanCache {
    anchor: Option<IndexedFieldPlan>,
    sets: [StaticPlanSet; STATIC_PLAN_SETS],
}

const _: () = assert!(std::mem::size_of::<StaticPlanSet>() == 128);
const _: () = assert!(std::mem::size_of::<StaticPlanCache>() == 2120);

impl StaticPlanCache {
    #[cold]
    #[inline(never)]
    pub(super) fn new_boxed() -> Box<Self> {
        Box::new(Self {
            anchor: None,
            sets: [StaticPlanSet::EMPTY; STATIC_PLAN_SETS],
        })
    }

    #[inline]
    fn clear_slots(&mut self) {
        for set in &mut self.sets {
            set.meta = [0; STATIC_PLAN_WAYS];
            set.next_victim = 0;
        }
    }

    #[inline]
    const fn pack_flags(include_content_length: bool, has_alt_svc_header: bool) -> u8 {
        let mut flags = 0u8;
        if include_content_length {
            flags |= PLAN_META_INCLUDE_CL;
        }
        if has_alt_svc_header {
            flags |= PLAN_META_ALT_SVC;
        }
        flags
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
        is_valid: impl FnOnce(&IndexedFieldPlan) -> bool,
    ) -> Option<CompactStaticPlan> {
        if head_id == 0 {
            return None;
        }
        let anchor = self.anchor.as_ref()?;
        if anchor.date_epoch() != Some(date_epoch) || !is_valid(anchor) {
            return None;
        }
        let want_flags = Self::pack_flags(include_content_length, has_alt_svc_header);
        let set = &self.sets[Self::set_index(head_id)];
        for way in 0..STATIC_PLAN_WAYS {
            let meta = set.meta[way];
            let len = meta & PLAN_META_LEN_MASK;
            if len != 0
                && set.head_ids[way] == head_id
                && (meta & PLAN_META_FLAGS_MASK) == want_flags
            {
                return Some(CompactStaticPlan {
                    len,
                    bytes: set.bytes[way],
                });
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
        let same_epoch = self.anchor.as_ref().is_some_and(|a| {
            a.encoder_id() == plan.encoder_id()
                && a.table_epoch() == plan.table_epoch()
                && a.date_epoch() == plan.date_epoch()
        });
        if !same_epoch {
            self.clear_slots();
            self.anchor = Some(plan);
        }
        let plan_bytes = plan.as_bytes();
        if head_id == 0
            || plan.date_epoch().is_none()
            || plan_bytes.is_empty()
            || plan_bytes.len() > COMPACT_STATIC_PLAN_BYTES
        {
            return;
        }
        let want_flags = Self::pack_flags(include_content_length, has_alt_svc_header);
        let set = &mut self.sets[Self::set_index(head_id)];
        let mut empty_way = None;
        for way in 0..STATIC_PLAN_WAYS {
            let meta = set.meta[way];
            let len = meta & PLAN_META_LEN_MASK;
            if len == 0 {
                if empty_way.is_none() {
                    empty_way = Some(way);
                }
                continue;
            }
            if set.head_ids[way] == head_id && (meta & PLAN_META_FLAGS_MASK) == want_flags {
                set.meta[way] = want_flags | (plan_bytes.len() as u8);
                set.bytes[way][..plan_bytes.len()].copy_from_slice(plan_bytes);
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
        set.head_ids[target] = head_id;
        set.meta[target] = want_flags | (plan_bytes.len() as u8);
        set.bytes[target][..plan_bytes.len()].copy_from_slice(plan_bytes);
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

    /// Temporarily borrows the worker's reusable `8 KiB` RX scratch into
    /// `self.input` when `self.input` holds no `8 KiB` buffer yet (either empty
    /// with `0 B` capacity or carrying a tiny detached tail `<= H2_RX_TAIL_DETACH_MAX`).
    /// Returns `true` when `scratch` was loaned into `self.input`.
    #[inline]
    pub(super) fn borrow_worker_rx_scratch(&mut self, scratch: &mut Vec<u8>) -> bool {
        if self.input_pos == self.input.len() {
            self.input.clear();
            self.input_pos = 0;
        }
        if self.input.is_empty() && self.input.capacity() == 0 {
            if scratch.capacity() != H2_INPUT_DESIRED_SPARE {
                *scratch = Vec::with_capacity(H2_INPUT_DESIRED_SPARE);
            }
            debug_assert!(scratch.is_empty());
            std::mem::swap(&mut self.input, scratch);
            self.input_pos = 0;
            return true;
        }
        let rem_len = self.input.len().saturating_sub(self.input_pos);
        if rem_len > 0
            && rem_len <= H2_RX_TAIL_DETACH_MAX
            && self.input.capacity() < H2_INPUT_DESIRED_SPARE
        {
            if scratch.capacity() != H2_INPUT_DESIRED_SPARE {
                *scratch = Vec::with_capacity(H2_INPUT_DESIRED_SPARE);
            }
            debug_assert!(scratch.is_empty());
            scratch.extend_from_slice(&self.input[self.input_pos..]);
            self.input = std::mem::take(scratch);
            self.input_pos = 0;
            return true;
        }
        false
    }

    /// Releases the worker's `8 KiB` RX scratch at the end of an RX turn while
    /// preserving exact unconsumed byte conservation (`consumed ++ suffix == stream`):
    ///
    /// * When all bytes were consumed (`input_pos == input.len()`), returns an
    ///   `8 KiB` buffer cleanly to `scratch` (or drops an oversized empty
    ///   buffer), leaving `self.input` at `0 B` capacity.
    /// * When unconsumed bytes remain (`input_pos < input.len()`), small tails
    ///   `<= H2_RX_TAIL_DETACH_MAX` detach cleanly into an exact sized buffer
    ///   so `scratch` returns to the worker immediately, while larger tails
    ///   compact in place cleanly strictly within `H2_INPUT_CAP` (`32 KiB`).
    #[inline]
    pub(super) fn release_worker_rx_scratch(&mut self, scratch: &mut Vec<u8>, loaned: bool) {
        if self.input_pos == self.input.len() {
            self.input.clear();
            self.input_pos = 0;
            if self.input.capacity() == H2_INPUT_DESIRED_SPARE
                && scratch.capacity() != H2_INPUT_DESIRED_SPARE
            {
                scratch.clear();
                std::mem::swap(&mut self.input, scratch);
                self.input = Vec::new();
            } else if self.input.capacity() > 0 {
                self.input = Vec::new();
            }
            return;
        }
        let rem_len = self.input.len() - self.input_pos;
        if loaned
            && rem_len <= H2_RX_TAIL_DETACH_MAX
            && self.input.capacity() == H2_INPUT_DESIRED_SPARE
            && scratch.capacity() != H2_INPUT_DESIRED_SPARE
        {
            let tail = self.input[self.input_pos..].to_vec();
            self.input.clear();
            scratch.clear();
            std::mem::swap(&mut self.input, scratch);
            self.input = tail;
            self.input_pos = 0;
        } else {
            self.compact_input();
        }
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
        self.static_plans.is_some()
            || (self.input_pos == self.input.len() && self.input.capacity() > 0)
    }

    #[inline]
    pub(super) fn trim_idle_caches(&mut self) {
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
    /// inline static and module fast paths when eligible (borrowing this
    /// worker thread's [`WorkerRouteMemo`] for Tokio `Driver` paths), advancing
    /// `self.input_pos` and returning the exact number of bytes consumed.
    pub(super) fn process_input_with_grace(&mut self, now: Instant, grace_active: bool) -> usize {
        with_tokio_worker_route_memo(|worker_l1| {
            self.process_input_with_grace_and_misses_capped(
                now,
                grace_active,
                None,
                worker_l1,
                caph_http::h2::server::INTAKE_PAUSE_WATER,
            )
        })
    }

    /// Like [`Self::process_input_with_grace`], additionally recording any fast
    /// validated `serveFiles` cache misses into `static_misses`, accepting a
    /// worker owned [`WorkerRouteMemo`] slot, and capping proactive new
    /// `HEADERS` intake at `intake_pause_water` (clamped to
    /// `<= INTAKE_PAUSE_WATER`) so [`super::reactor::H2Reactor`] keeps
    /// materialized `OutputQueue` depth aligned to its TX quantum.
    pub(super) fn process_input_with_grace_and_misses_capped(
        &mut self,
        now: Instant,
        grace_active: bool,
        mut static_misses: Option<&mut Vec<StaticCacheMiss>>,
        mut worker_route_memo: Option<&mut Option<Box<WorkerRouteMemo>>>,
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
            let mut route_ctx: Option<WorkerRouteContext<'_>> = None;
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
                    let Some((route_id, path_hash)) = route_memo.resolve_with_path_hash(
                        runtime,
                        info,
                        &mut route_ctx,
                        worker_route_memo.as_deref_mut(),
                        req.authority,
                        req.path,
                    ) else {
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
                                        |anchor| resp.is_plan_valid(anchor),
                                    )?;
                                    if let Some(slice) = inline_body
                                        && resp.send_preencoded_inline(&[plan.as_bytes()], slice)
                                    {
                                        return Some(None);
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
                                    resp.send_preencoded(&[plan.as_bytes()], body)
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
                                            |anchor| resp.is_plan_valid(anchor),
                                        )
                                    });

                                    if let Some(plan) = cached_plan {
                                        let inlined = match body.as_deref() {
                                            None => {
                                                resp.send_preencoded_inline(&[plan.as_bytes()], &[])
                                            }
                                            Some(slice)
                                                if slice.len()
                                                    <= files::FastStaticQuery::H2_INLINE_BODY_MAX =>
                                            {
                                                resp.send_preencoded_inline(
                                                    &[plan.as_bytes()],
                                                    slice,
                                                )
                                            }
                                            Some(_) => false,
                                        };
                                        if inlined {
                                            true
                                        } else {
                                            resp.send_preencoded(&[plan.as_bytes()], body)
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
