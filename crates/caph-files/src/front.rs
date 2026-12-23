//! Zero lock worker local front cache and bounded `Accept-Encoding` memoizer
//! for hot immutable static file representations.
//!
//! Designed to live in a per worker `thread_local! RefCell<...>` in front of
//! `FileCache` without breaking disk following revalidation (`1s` revalidate,
//! `2s` hard max stale cap) or config reload clearing:
//!
//! - [`AcceptEncodingMemo`] caches parsed RFC 9110 section 12.5.3 coding
//!   weights and default sidecar preference order (`zstd` > `br` > `gzip`) in a
//!   bounded 32 slot 4 way table with inline byte keys (zero heap allocations)
//!   and exact byte verification.
//! - [`StaticFrontCache`] is a 64 slot (16 sets x 4 ways) zero lock set
//!   associative front cache keyed by `(site_id, path_hash, coding)` with
//!   config `(instance, generation)` epoch enforcement, exact byte for byte
//!   path and coding verification, and explicit [`Lease`] freshness checks.

use std::time::{Duration, Instant};

/// Default interval after which a cached representation must revalidate against
/// disk (`1s`, matching `caph-proxy`'s `FileCache`).
pub const DEFAULT_REVALIDATE_INTERVAL: Duration = Duration::from_secs(1);

/// Hard cap on how stale a representation may remain even while another task
/// holds a revalidation lease (`2s`, matching `caph-proxy`'s `FileCache`).
pub const DEFAULT_MAX_STALE_AGE: Duration = Duration::from_secs(2);

/// Number of sets in [`StaticFrontCache`].
pub const FRONT_CACHE_SETS: usize = 16;
/// Associativity (ways per set) in [`StaticFrontCache`].
pub const FRONT_CACHE_WAYS: usize = 4;
/// Total slot capacity of [`StaticFrontCache`] (`16 * 4 = 64`).
pub const FRONT_CACHE_SLOTS: usize = FRONT_CACHE_SETS * FRONT_CACHE_WAYS;
/// Maximum request path length stored in [`StaticFrontCache`]. Longer paths
/// bypass the front cache and fall through to `FileCache`.
pub const MAX_FRONT_CACHE_PATH: usize = 1024;
/// Inline path buffer capacity per slot (avoids heap allocation for common
/// static asset paths).
const INLINE_PATH_CAP: usize = 80;

/// Number of sets in [`AcceptEncodingMemo`].
const MEMO_SETS: usize = 8;
/// Associativity (ways per set) in [`AcceptEncodingMemo`].
const MEMO_WAYS: usize = 4;
/// Total slot capacity of [`AcceptEncodingMemo`] (`8 * 4 = 32`).
pub const ACCEPT_ENCODING_MEMO_SLOTS: usize = MEMO_SETS * MEMO_WAYS;
/// Maximum `Accept-Encoding` header length memoized inline. Longer headers
/// parse directly without polluting the memo table.
pub const MAX_ACCEPT_ENCODING_MEMO_LEN: usize = 64;

/// Content coding negotiated from `Accept-Encoding` (RFC 9110 section 8.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Coding {
    Zstd = 1,
    Br = 2,
    Gzip = 3,
    Deflate = 4,
}

impl Coding {
    /// All supported content codings in canonical order.
    pub const ALL: [Coding; 4] = [Coding::Zstd, Coding::Br, Coding::Gzip, Coding::Deflate];

    /// Default tie break preference for precompressed static sidecars:
    /// `zstd` > `br` > `gzip`.
    pub const DEFAULT_SIDECAR_ORDER: [Coding; 3] = [Coding::Zstd, Coding::Br, Coding::Gzip];

    /// Registered HTTP `Content-Encoding` token.
    #[inline]
    pub const fn token(self) -> &'static str {
        match self {
            Coding::Zstd => "zstd",
            Coding::Br => "br",
            Coding::Gzip => "gzip",
            Coding::Deflate => "deflate",
        }
    }

    /// Precompressed sidecar file extension without the leading dot.
    #[inline]
    pub const fn sidecar_ext(self) -> Option<&'static str> {
        match self {
            Coding::Zstd => Some("zst"),
            Coding::Br => Some("br"),
            Coding::Gzip => Some("gz"),
            Coding::Deflate => None,
        }
    }

    /// Compact non zero tag (`1..=4`).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Inverse of [`Self::as_u8`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Coding> {
        match v {
            1 => Some(Coding::Zstd),
            2 => Some(Coding::Br),
            3 => Some(Coding::Gzip),
            4 => Some(Coding::Deflate),
            _ => None,
        }
    }

    #[inline]
    const fn index(self) -> usize {
        (self as usize) - 1
    }

    /// Parses one `Accept-Encoding` coding token (ASCII case insensitive;
    /// `x-gzip` aliases `gzip` per RFC 9110 section 8.4.1.3).
    #[inline]
    pub fn parse(token: &[u8]) -> Option<Coding> {
        match token.len() {
            2 if token.eq_ignore_ascii_case(b"br") => Some(Coding::Br),
            4 if token.eq_ignore_ascii_case(b"zstd") => Some(Coding::Zstd),
            4 if token.eq_ignore_ascii_case(b"gzip") => Some(Coding::Gzip),
            6 if token.eq_ignore_ascii_case(b"x-gzip") => Some(Coding::Gzip),
            7 if token.eq_ignore_ascii_case(b"deflate") => Some(Coding::Deflate),
            _ => None,
        }
    }
}

/// Compact lossless key identifying either identity (`0`), a single selected
/// [`Coding`], or an exact ordered sidecar preference list (up to 4 codings
/// packed into 4 nibbles).
///
/// Keying the front cache by the negotiated preference order avoids serving a
/// lower preference sidecar (such as `.br`) to a client whose higher preference
/// sidecar (such as `.zst`) has not yet been probed in `FileCache`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CodingKey(u16);

impl CodingKey {
    /// Identity representation (no content coding).
    pub const IDENTITY: CodingKey = CodingKey(0);

    /// Key for one optional content coding (`None` maps to [`Self::IDENTITY`]).
    #[inline]
    pub const fn single(coding: Option<Coding>) -> CodingKey {
        match coding {
            None => CodingKey::IDENTITY,
            Some(c) => CodingKey(c.as_u8() as u16),
        }
    }

    /// Key for a single content coding.
    #[inline]
    pub const fn from_coding(coding: Coding) -> CodingKey {
        CodingKey(coding.as_u8() as u16)
    }

    /// Packs up to 4 ordered codings losslessly into a `CodingKey`.
    #[inline]
    pub fn from_order(order: &[Coding]) -> CodingKey {
        let mut packed = 0u16;
        let limit = order.len().min(4);
        let mut i = 0usize;
        while i < limit {
            packed |= (order[i].as_u8() as u16) << (i * 4);
            i += 1;
        }
        CodingKey(packed)
    }

    /// Unpacks the stored coding sequence into `(codings, len)`.
    #[inline]
    pub fn codings(self) -> ([Coding; 4], usize) {
        let mut out = [Coding::Zstd; 4];
        let mut len = 0usize;
        let mut raw = self.0;
        while len < 4 {
            let nibble = (raw & 0x0f) as u8;
            let Some(coding) = Coding::from_u8(nibble) else {
                break;
            };
            out[len] = coding;
            len += 1;
            raw >>= 4;
        }
        (out, len)
    }

    /// The first (highest priority) coding in this key, or `None` for identity.
    #[inline]
    pub const fn first(self) -> Option<Coding> {
        Coding::from_u8((self.0 & 0x0f) as u8)
    }

    /// Raw packed representation.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

impl From<Coding> for CodingKey {
    #[inline]
    fn from(c: Coding) -> Self {
        CodingKey::from_coding(c)
    }
}

impl From<Option<Coding>> for CodingKey {
    #[inline]
    fn from(c: Option<Coding>) -> Self {
        CodingKey::single(c)
    }
}

const WEIGHT_UNSET: u16 = u16::MAX;

/// Parsed RFC 9110 section 12.5.3 `Accept-Encoding` quality weights in
/// thousandths (`0..=1000`), plus the optional wildcard `*` weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodingWeights {
    named: [u16; Coding::ALL.len()],
    any: u16,
}

impl CodingWeights {
    /// Weights when no `Accept-Encoding` header is present.
    pub const EMPTY: CodingWeights = CodingWeights {
        named: [WEIGHT_UNSET; Coding::ALL.len()],
        any: WEIGHT_UNSET,
    };

    /// Parses an `Accept-Encoding` field value according to RFC 9110 section
    /// 12.5.3 (matching `caph-proxy`'s `encode::parse_weights`).
    pub fn parse(field: &[u8]) -> CodingWeights {
        let mut named = [WEIGHT_UNSET; Coding::ALL.len()];
        let mut any = WEIGHT_UNSET;
        for item in field.split(|&b| b == b',') {
            let mut parts = item.split(|&b| b == b';');
            let token = parts.next().unwrap_or_default().trim_ascii();
            let mut weight = Some(1000u16);
            for param in parts {
                let param = param.trim_ascii();
                if let Some(q) = param
                    .strip_prefix(b"q=")
                    .or_else(|| param.strip_prefix(b"Q="))
                {
                    weight = parse_qvalue(q);
                }
            }
            let Some(weight) = weight else {
                continue;
            };
            if token == b"*" {
                any = weight;
            } else if let Some(coding) = Coding::parse(token) {
                let slot = &mut named[coding.index()];
                // `x-gzip` and `gzip` alias the same coding; keep the higher weight.
                *slot = if *slot == WEIGHT_UNSET {
                    weight
                } else {
                    (*slot).max(weight)
                };
            }
        }
        CodingWeights { named, any }
    }

    /// Effective client weight in thousandths (`0..=1000`) for `coding`,
    /// applying explicit `q=0` refusal before wildcard `*` fallback.
    #[inline]
    pub const fn weight(&self, coding: Coding) -> u16 {
        let explicit = self.named[coding.index()];
        if explicit != WEIGHT_UNSET {
            explicit
        } else if self.any != WEIGHT_UNSET {
            self.any
        } else {
            0
        }
    }

    /// Best accepted coding among `offered` (highest q value wins; ties broken
    /// by `offered` order).
    #[inline]
    pub fn negotiate(&self, offered: &[Coding]) -> Option<Coding> {
        let mut best: Option<(Coding, u16)> = None;
        for &coding in offered {
            let w = self.weight(coding);
            if w > 0 && best.is_none_or(|(_, bw)| w > bw) {
                best = Some((coding, w));
            }
        }
        best.map(|(coding, _)| coding)
    }

    /// All accepted codings (`q > 0`) from `offered`, sorted by descending
    /// client q value with `offered` order breaking ties.
    pub fn negotiate_order(&self, offered: &[Coding]) -> ([Coding; Coding::ALL.len()], usize) {
        let mut out = [Coding::Gzip; Coding::ALL.len()];
        let mut weighted: [(Coding, u16); Coding::ALL.len()] =
            [(Coding::Gzip, 0); Coding::ALL.len()];
        let mut count = 0usize;
        for &coding in offered {
            if count == Coding::ALL.len() || weighted[..count].iter().any(|(c, _)| *c == coding) {
                continue;
            }
            let w = self.weight(coding);
            if w > 0 {
                // Stable insertion sort preserves `offered` order on equal weights.
                let mut pos = count;
                while pos > 0 && weighted[pos - 1].1 < w {
                    weighted[pos] = weighted[pos - 1];
                    pos -= 1;
                }
                weighted[pos] = (coding, w);
                count += 1;
            }
        }
        let mut i = 0usize;
        while i < count {
            out[i] = weighted[i].0;
            i += 1;
        }
        (out, count)
    }

    /// Best accepted sidecar coding under the default `zstd` > `br` > `gzip`
    /// tie break order.
    #[inline]
    pub fn best_default(&self) -> Option<Coding> {
        self.negotiate(&Coding::DEFAULT_SIDECAR_ORDER)
    }

    /// Ordered sidecar candidates under the default `zstd` > `br` > `gzip`
    /// tie break order.
    #[inline]
    pub fn default_sidecar_order(&self) -> ([Coding; 3], usize) {
        let (full, n) = self.negotiate_order(&Coding::DEFAULT_SIDECAR_ORDER);
        ([full[0], full[1], full[2]], n.min(3))
    }
}

/// RFC 9110 section 12.4.2: `0`, `0.` plus up to three digits, or `1` with up
/// to three zero decimals, scaled to thousandths.
fn parse_qvalue(q: &[u8]) -> Option<u16> {
    let (int, frac) = match q.iter().position(|&b| b == b'.') {
        Some(dot) => (&q[..dot], &q[dot + 1..]),
        None => (q, &b""[..]),
    };
    if frac.len() > 3 || !frac.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut thousandths = 0u16;
    for i in 0..3 {
        thousandths = thousandths * 10 + frac.get(i).map_or(0, |d| u16::from(d - b'0'));
    }
    match int {
        b"0" => Some(thousandths),
        b"1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

const MEMO_EMPTY_LEN: u8 = u8::MAX;

#[derive(Clone, Copy, Debug)]
struct MemoSlot {
    hash: u64,
    len: u8,
    default_len: u8,
    default_order: [Coding; 3],
    default_key: CodingKey,
    weights: CodingWeights,
    key: [u8; MAX_ACCEPT_ENCODING_MEMO_LEN],
}

impl MemoSlot {
    const EMPTY: MemoSlot = MemoSlot {
        hash: 0,
        len: MEMO_EMPTY_LEN,
        default_len: 0,
        default_order: [Coding::Zstd; 3],
        default_key: CodingKey::IDENTITY,
        weights: CodingWeights::EMPTY,
        key: [0u8; MAX_ACCEPT_ENCODING_MEMO_LEN],
    };
}

/// Bounded zero lock, zero allocation per worker `Accept-Encoding` memoizer.
///
/// Stores up to [`ACCEPT_ENCODING_MEMO_SLOTS`] (`32`) distinct header values
/// up to [`MAX_ACCEPT_ENCODING_MEMO_LEN`] (`64`) bytes inline in an 8 set x
/// 4 way cache with exact byte verification. Longer headers parse directly
/// without allocating or evicting warm slots.
#[derive(Clone, Debug)]
pub struct AcceptEncodingMemo {
    sets: [[MemoSlot; MEMO_WAYS]; MEMO_SETS],
    next_way: [u8; MEMO_SETS],
}

impl Default for AcceptEncodingMemo {
    fn default() -> Self {
        Self::new()
    }
}

impl AcceptEncodingMemo {
    /// Creates an empty memoizer with zero heap allocation.
    pub const fn new() -> Self {
        Self {
            sets: [[MemoSlot::EMPTY; MEMO_WAYS]; MEMO_SETS],
            next_way: [0u8; MEMO_SETS],
        }
    }

    /// Drops every memoized entry.
    pub fn clear(&mut self) {
        self.sets = [[MemoSlot::EMPTY; MEMO_WAYS]; MEMO_SETS];
        self.next_way = [0u8; MEMO_SETS];
    }

    #[inline]
    fn probe(&self, field: &[u8]) -> Option<&MemoSlot> {
        let len = field.len();
        if len > MAX_ACCEPT_ENCODING_MEMO_LEN {
            return None;
        }
        let hash = hash_path(field);
        let set_idx = (hash as usize) & (MEMO_SETS - 1);
        for slot in &self.sets[set_idx] {
            if slot.len as usize == len && slot.hash == hash && &slot.key[..len] == field {
                return Some(slot);
            }
        }
        None
    }

    /// Read only memo lookup of [`CodingWeights`] usable under `RefCell::borrow()`.
    /// Returns `Some(CodingWeights::EMPTY)` when `field` is `None`, `Some` on
    /// memo hit, or `None` on miss or oversized header.
    #[inline]
    pub fn peek_weights(&self, field: Option<&[u8]>) -> Option<CodingWeights> {
        match field {
            None => Some(CodingWeights::EMPTY),
            Some(bytes) => self.probe(bytes).map(|slot| slot.weights),
        }
    }

    /// Read only memo lookup of the default `zstd` > `br` > `gzip` sidecar
    /// order, usable under `RefCell::borrow()`.
    #[inline]
    pub fn peek_default_sidecars(&self, field: Option<&[u8]>) -> Option<([Coding; 3], usize)> {
        match field {
            None => Some(([Coding::Zstd; 3], 0)),
            Some(bytes) => self
                .probe(bytes)
                .map(|slot| (slot.default_order, slot.default_len as usize)),
        }
    }

    /// Read only memo lookup of the precomputed default [`CodingKey`], usable
    /// under `RefCell::borrow()` together with [`StaticFrontCache::get`].
    #[inline]
    pub fn peek_default_coding_key(&self, field: Option<&[u8]>) -> Option<CodingKey> {
        match field {
            None => Some(CodingKey::IDENTITY),
            Some(bytes) => self.probe(bytes).map(|slot| slot.default_key),
        }
    }

    #[inline]
    fn probe_or_insert(&mut self, field: &[u8]) -> Option<&MemoSlot> {
        let len = field.len();
        if len > MAX_ACCEPT_ENCODING_MEMO_LEN {
            return None;
        }
        let hash = hash_path(field);
        let set_idx = (hash as usize) & (MEMO_SETS - 1);
        let set = &self.sets[set_idx];
        for (way, slot) in set.iter().enumerate() {
            if slot.len as usize == len && slot.hash == hash && &slot.key[..len] == field {
                return Some(&self.sets[set_idx][way]);
            }
        }
        // Miss: parse once and store in an empty way or round robin victim.
        let weights = CodingWeights::parse(field);
        let (default_order, default_len) = weights.default_sidecar_order();
        let default_key = CodingKey::from_order(&default_order[..default_len]);

        let victim = self.sets[set_idx]
            .iter()
            .position(|s| s.len == MEMO_EMPTY_LEN)
            .unwrap_or_else(|| {
                let w = self.next_way[set_idx] as usize;
                self.next_way[set_idx] = ((w + 1) & (MEMO_WAYS - 1)) as u8;
                w
            });
        let slot = &mut self.sets[set_idx][victim];
        slot.hash = hash;
        slot.len = len as u8;
        slot.default_len = default_len as u8;
        slot.default_order = default_order;
        slot.default_key = default_key;
        slot.weights = weights;
        slot.key[..len].copy_from_slice(field);
        Some(&self.sets[set_idx][victim])
    }

    /// Returns parsed [`CodingWeights`] for `field`, using the bounded memo
    /// cache for headers up to [`MAX_ACCEPT_ENCODING_MEMO_LEN`] bytes.
    #[inline]
    pub fn lookup_weights(&mut self, field: Option<&[u8]>) -> CodingWeights {
        let Some(field) = field else {
            return CodingWeights::EMPTY;
        };
        if let Some(slot) = self.probe_or_insert(field) {
            slot.weights
        } else {
            CodingWeights::parse(field)
        }
    }

    /// Negotiates the single best coding among `offered` for `field`.
    #[inline]
    pub fn negotiate(&mut self, offered: &[Coding], field: Option<&[u8]>) -> Option<Coding> {
        let field = field?;
        if let Some(slot) = self.probe_or_insert(field) {
            slot.weights.negotiate(offered)
        } else {
            CodingWeights::parse(field).negotiate(offered)
        }
    }

    /// Negotiates the full accepted coding order among `offered` for `field`.
    #[inline]
    pub fn negotiate_order(
        &mut self,
        offered: &[Coding],
        field: Option<&[u8]>,
    ) -> ([Coding; Coding::ALL.len()], usize) {
        let Some(field) = field else {
            return ([Coding::Gzip; Coding::ALL.len()], 0);
        };
        if let Some(slot) = self.probe_or_insert(field) {
            slot.weights.negotiate_order(offered)
        } else {
            CodingWeights::parse(field).negotiate_order(offered)
        }
    }

    /// Negotiates the single top sidecar coding under the default `zstd` >
    /// `br` > `gzip` precedence order.
    #[inline]
    pub fn negotiate_default(&mut self, field: Option<&[u8]>) -> Option<Coding> {
        let field = field?;
        if let Some(slot) = self.probe_or_insert(field) {
            slot.default_key.first()
        } else {
            CodingWeights::parse(field).best_default()
        }
    }

    /// Returns the ordered accepted sidecar codings under the default `zstd` >
    /// `br` > `gzip` precedence order, reading the precomputed order directly
    /// from the memo slot on hit.
    #[inline]
    pub fn negotiate_default_sidecars(&mut self, field: Option<&[u8]>) -> ([Coding; 3], usize) {
        let Some(field) = field else {
            return ([Coding::Zstd; 3], 0);
        };
        if let Some(slot) = self.probe_or_insert(field) {
            (slot.default_order, slot.default_len as usize)
        } else {
            CodingWeights::parse(field).default_sidecar_order()
        }
    }

    /// Returns the packed [`CodingKey`] for `offered` and `field`.
    #[inline]
    pub fn coding_key(&mut self, offered: &[Coding], field: Option<&[u8]>) -> CodingKey {
        let (order, n) = self.negotiate_order(offered, field);
        CodingKey::from_order(&order[..n])
    }

    /// Returns the precomputed packed [`CodingKey`] under the default `zstd` >
    /// `br` > `gzip` precedence order.
    #[inline]
    pub fn default_coding_key(&mut self, field: Option<&[u8]>) -> CodingKey {
        let Some(field) = field else {
            return CodingKey::IDENTITY;
        };
        if let Some(slot) = self.probe_or_insert(field) {
            slot.default_key
        } else {
            let (order, n) = CodingWeights::parse(field).default_sidecar_order();
            CodingKey::from_order(&order[..n])
        }
    }
}

/// Fast, well avalanched 64 bit hash for path and header indexing.
///
/// Both [`AcceptEncodingMemo`] and [`StaticFrontCache`] always verify exact
/// key bytes on hit, so collisions never return the wrong entry.
#[inline]
pub fn hash_path(bytes: &[u8]) -> u64 {
    const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
    const MUL: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = SEED ^ (bytes.len() as u64).wrapping_mul(MUL);
    let (chunks, tail) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let w = u64::from_le_bytes(chunk);
        h = (h ^ w).rotate_left(27).wrapping_mul(MUL);
    }
    if !tail.is_empty() {
        let mut last = 0u64;
        for (i, &b) in tail.iter().enumerate() {
            last |= u64::from(b) << (i * 8);
        }
        h = (h ^ last).rotate_left(27).wrapping_mul(MUL);
    }
    // Murmur3 fmix64 finalizer for full 64 bit avalanche.
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

#[inline]
fn entry_tag(site_id: u64, path_hash: u64, coding: CodingKey) -> u64 {
    let mut h = path_hash
        ^ site_id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (u64::from(coding.as_u16())).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^ (h >> 27)
}

/// Config epoch `(instance, generation)` scoping a worker local front cache.
///
/// Mirrors `FileCache::sync_generation`: advancing `generation` or switching
/// `instance` clears every slot, while an older `generation` on the same
/// `instance` is rejected without disturbing newer slots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CacheEpoch {
    pub instance: u64,
    pub generation: u64,
}

impl CacheEpoch {
    #[inline]
    pub const fn new(instance: u64, generation: u64) -> Self {
        Self {
            instance,
            generation,
        }
    }
}

/// Freshness and bounded stale revalidation lease for one front cache slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    /// Oldest filesystem validation timestamp (`min` across the base file and
    /// any probed or selected sidecars) backing this representation.
    pub checked_at: Instant,
    /// Optional active revalidation lease deadline from `FileCache`. While
    /// `now < inflight_until`, the entry may continue serving between
    /// `revalidate` (1s) and `max_stale_age` (2s) without stampeding disk.
    pub inflight_until: Option<Instant>,
}

impl Lease {
    /// Creates a fresh lease with no in flight stale extension.
    #[inline]
    pub const fn fresh(checked_at: Instant) -> Self {
        Self {
            checked_at,
            inflight_until: None,
        }
    }

    /// Creates a lease with an optional active in flight revalidation deadline.
    #[inline]
    pub const fn with_inflight(checked_at: Instant, inflight_until: Option<Instant>) -> Self {
        Self {
            checked_at,
            inflight_until,
        }
    }

    /// True iff this representation may be served at `now` under
    /// `(revalidate, max_stale_age)` with exact `FileCache` parity.
    #[inline]
    pub fn is_valid(&self, now: Instant, revalidate: Duration, max_stale_age: Duration) -> bool {
        let age = now.saturating_duration_since(self.checked_at);
        if age >= max_stale_age {
            return false;
        }
        if age < revalidate {
            return true;
        }
        self.inflight_until.is_some_and(|until| now < until)
    }
}

/// Lookup and insert key for [`StaticFrontCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontKey<'a> {
    pub epoch: CacheEpoch,
    /// Site and route scope identifier (for example packed `(site, route)`).
    pub site_id: u64,
    /// Canonical decoded request path bytes (verified byte for byte on hit).
    pub path: &'a [u8],
    /// 64 bit hash of `path` (computed via [`hash_path`]).
    pub path_hash: u64,
    /// Content coding or ordered sidecar preference tag.
    pub coding: CodingKey,
}

impl<'a> FrontKey<'a> {
    /// Builds a key, computing [`hash_path`] for `path`.
    #[inline]
    pub fn new(
        epoch: CacheEpoch,
        site_id: u64,
        path: &'a [u8],
        coding: impl Into<CodingKey>,
    ) -> Self {
        Self {
            epoch,
            site_id,
            path,
            path_hash: hash_path(path),
            coding: coding.into(),
        }
    }

    /// Builds a key with a caller supplied `path_hash` (avoids re hashing when
    /// the caller already hashed `path`, and enables deterministic collision
    /// testing).
    #[inline]
    pub fn with_hash(
        epoch: CacheEpoch,
        site_id: u64,
        path: &'a [u8],
        path_hash: u64,
        coding: impl Into<CodingKey>,
    ) -> Self {
        Self {
            epoch,
            site_id,
            path,
            path_hash,
            coding: coding.into(),
        }
    }
}

#[derive(Clone, Debug)]
enum StoredPath {
    Inline { len: u8, buf: [u8; INLINE_PATH_CAP] },
    Heap(Box<[u8]>),
}

impl StoredPath {
    #[inline]
    fn from_slice(path: &[u8]) -> Self {
        if path.len() <= INLINE_PATH_CAP {
            let mut buf = [0u8; INLINE_PATH_CAP];
            buf[..path.len()].copy_from_slice(path);
            StoredPath::Inline {
                len: path.len() as u8,
                buf,
            }
        } else {
            StoredPath::Heap(Box::from(path))
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            StoredPath::Inline { len, buf } => &buf[..*len as usize],
            StoredPath::Heap(b) => b,
        }
    }
}

#[derive(Clone, Debug)]
struct FrontEntry<V> {
    site_id: u64,
    path_hash: u64,
    coding: CodingKey,
    lease: Lease,
    path: StoredPath,
    value: V,
}

#[derive(Debug)]
struct FrontSet<V> {
    occupied: u8,
    next_way: u8,
    tags: [u64; FRONT_CACHE_WAYS],
    ways: [Option<FrontEntry<V>>; FRONT_CACHE_WAYS],
}

impl<V> FrontSet<V> {
    fn new() -> Self {
        Self {
            occupied: 0,
            next_way: 0,
            tags: [0u64; FRONT_CACHE_WAYS],
            ways: std::array::from_fn(|_| None),
        }
    }

    fn clear(&mut self) {
        if self.occupied == 0 {
            return;
        }
        self.occupied = 0;
        self.next_way = 0;
        self.tags = [0u64; FRONT_CACHE_WAYS];
        for slot in &mut self.ways {
            *slot = None;
        }
    }
}

/// Zero lock 4 way set associative (16 sets x 4 ways = 64 slots) worker local
/// front cache for immutable static file representations.
///
/// Store inside a `thread_local! RefCell<StaticFrontCache<V>>` in front of
/// `Arc<Mutex<FileCache>>`:
/// - Hot hits execute [`Self::get`] under a shared borrow (`RefCell::borrow`)
///   with zero mutex locks, zero SipHash calls, and single cache line tag
///   filtering across the 4 ways of the target set.
/// - Every hit verifies `epoch`, `site_id`, `path_hash`, `coding`, exact
///   `path` bytes, and [`Lease`] validity (`1s` revalidate / `2s` max stale).
/// - Config reloads and stale generation rollback protection match
///   `FileCache::sync_generation`.
#[derive(Debug)]
pub struct StaticFrontCache<V> {
    epoch: CacheEpoch,
    revalidate: Duration,
    max_stale_age: Duration,
    sets: [FrontSet<V>; FRONT_CACHE_SETS],
}

impl<V> Default for StaticFrontCache<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> StaticFrontCache<V> {
    /// Creates an empty front cache with the standard `1s` revalidate and `2s`
    /// max stale lease intervals.
    pub fn new() -> Self {
        Self::with_timeouts(DEFAULT_REVALIDATE_INTERVAL, DEFAULT_MAX_STALE_AGE)
    }

    /// Creates an empty front cache with custom `(revalidate, max_stale_age)`
    /// intervals.
    pub fn with_timeouts(revalidate: Duration, max_stale_age: Duration) -> Self {
        Self {
            epoch: CacheEpoch::default(),
            revalidate,
            max_stale_age,
            sets: std::array::from_fn(|_| FrontSet::new()),
        }
    }

    #[inline]
    pub const fn revalidate_interval(&self) -> Duration {
        self.revalidate
    }

    #[inline]
    pub const fn max_stale_age(&self) -> Duration {
        self.max_stale_age
    }

    #[inline]
    pub const fn epoch(&self) -> CacheEpoch {
        self.epoch
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        FRONT_CACHE_SLOTS
    }

    /// Number of currently occupied slots (including any whose lease has since
    /// expired).
    pub fn len(&self) -> usize {
        self.sets
            .iter()
            .map(|s| s.occupied.count_ones() as usize)
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.sets.iter().all(|s| s.occupied == 0)
    }

    /// Drops every cached entry while preserving the current [`CacheEpoch`].
    pub fn clear(&mut self) {
        for set in &mut self.sets {
            set.clear();
        }
    }

    /// Synchronizes the front cache to `epoch`.
    ///
    /// Returns `false` if `epoch` belongs to an older generation of the current
    /// instance so late in flight completions never roll back or pollute a
    /// newer reload generation. Switching `instance` or advancing `generation`
    /// clears every cached slot and returns `true`.
    #[inline]
    pub fn sync_epoch(&mut self, epoch: CacheEpoch) -> bool {
        if self.epoch.instance == epoch.instance && epoch.generation < self.epoch.generation {
            return false;
        }
        if self.epoch != epoch {
            self.clear();
            self.epoch = epoch;
        }
        true
    }

    /// Looks up a fresh cached representation at `now` without mutating the
    /// cache (usable under `RefCell::borrow()`).
    #[inline]
    pub fn get(&self, key: FrontKey<'_>, now: Instant) -> Option<&V> {
        self.get_with_lease(key, now).map(|(v, _)| v)
    }

    /// Looks up a fresh cached representation and its [`Lease`] at `now`.
    #[inline]
    pub fn get_with_lease(&self, key: FrontKey<'_>, now: Instant) -> Option<(&V, Lease)> {
        if self.epoch != key.epoch {
            return None;
        }
        let tag = entry_tag(key.site_id, key.path_hash, key.coding);
        let set = &self.sets[(tag as usize) & (FRONT_CACHE_SETS - 1)];
        let occ = set.occupied;
        if occ == 0 {
            return None;
        }
        for w in 0..FRONT_CACHE_WAYS {
            if (occ & (1 << w)) == 0 || set.tags[w] != tag {
                continue;
            }
            if let Some(entry) = &set.ways[w]
                && entry.site_id == key.site_id
                && entry.path_hash == key.path_hash
                && entry.coding == key.coding
                && entry.path.as_slice() == key.path
            {
                return entry
                    .lease
                    .is_valid(now, self.revalidate, self.max_stale_age)
                    .then_some((&entry.value, entry.lease));
            }
        }
        None
    }

    /// Inserts or replaces one front cache slot.
    ///
    /// Returns `false` without mutating the cache if `key.epoch` is an older
    /// generation, `key.path.len() > MAX_FRONT_CACHE_PATH`, or `lease` is
    /// already expired at `now`.
    pub fn insert(&mut self, key: FrontKey<'_>, lease: Lease, value: V, now: Instant) -> bool {
        if !self.sync_epoch(key.epoch) {
            return false;
        }
        if key.path.len() > MAX_FRONT_CACHE_PATH
            || !lease.is_valid(now, self.revalidate, self.max_stale_age)
        {
            return false;
        }
        let tag = entry_tag(key.site_id, key.path_hash, key.coding);
        let set = &mut self.sets[(tag as usize) & (FRONT_CACHE_SETS - 1)];

        // 1. Update matching entry in place so duplicates can never accumulate.
        let mut empty_way = None;
        let mut expired_way = None;
        for w in 0..FRONT_CACHE_WAYS {
            if (set.occupied & (1 << w)) == 0 {
                empty_way.get_or_insert(w);
                continue;
            }
            if let Some(entry) = &mut set.ways[w] {
                if set.tags[w] == tag
                    && entry.site_id == key.site_id
                    && entry.path_hash == key.path_hash
                    && entry.coding == key.coding
                    && entry.path.as_slice() == key.path
                {
                    entry.lease = lease;
                    entry.value = value;
                    return true;
                }
                if expired_way.is_none()
                    && !entry
                        .lease
                        .is_valid(now, self.revalidate, self.max_stale_age)
                {
                    expired_way = Some(w);
                }
            }
        }

        // 2. Prefer an empty slot, then an expired slot, then round robin victim.
        let way = empty_way.or(expired_way).unwrap_or_else(|| {
            let w = set.next_way as usize;
            set.next_way = ((w + 1) & (FRONT_CACHE_WAYS - 1)) as u8;
            w
        });
        set.tags[way] = tag;
        set.occupied |= 1 << way;
        set.ways[way] = Some(FrontEntry {
            site_id: key.site_id,
            path_hash: key.path_hash,
            coding: key.coding,
            lease,
            path: StoredPath::from_slice(key.path),
            value,
        });
        true
    }

    /// Updates only the [`Lease`] on an existing matching slot without
    /// reallocating or replacing `value`. Returns `true` if a slot was updated.
    pub fn update_lease(&mut self, key: FrontKey<'_>, lease: Lease) -> bool {
        if self.epoch != key.epoch {
            return false;
        }
        let tag = entry_tag(key.site_id, key.path_hash, key.coding);
        let set = &mut self.sets[(tag as usize) & (FRONT_CACHE_SETS - 1)];
        let occ = set.occupied;
        if occ == 0 {
            return false;
        }
        for w in 0..FRONT_CACHE_WAYS {
            if (occ & (1 << w)) == 0 || set.tags[w] != tag {
                continue;
            }
            if let Some(entry) = &mut set.ways[w]
                && entry.site_id == key.site_id
                && entry.path_hash == key.path_hash
                && entry.coding == key.coding
                && entry.path.as_slice() == key.path
            {
                entry.lease = lease;
                return true;
            }
        }
        false
    }

    /// Removes one specific `(site_id, path, coding)` variant.
    pub fn invalidate_variant(&mut self, key: FrontKey<'_>) -> bool {
        if !self.sync_epoch(key.epoch) {
            return false;
        }
        let tag = entry_tag(key.site_id, key.path_hash, key.coding);
        let set = &mut self.sets[(tag as usize) & (FRONT_CACHE_SETS - 1)];
        let occ = set.occupied;
        if occ == 0 {
            return false;
        }
        for w in 0..FRONT_CACHE_WAYS {
            if (occ & (1 << w)) == 0 || set.tags[w] != tag {
                continue;
            }
            if let Some(entry) = &set.ways[w]
                && entry.site_id == key.site_id
                && entry.path_hash == key.path_hash
                && entry.coding == key.coding
                && entry.path.as_slice() == key.path
            {
                set.ways[w] = None;
                set.occupied &= !(1 << w);
                set.tags[w] = 0;
                return true;
            }
        }
        false
    }

    /// Invalidates every cached coding variant for `(site_id, path)` within
    /// `epoch`, returning the number of slots cleared.
    pub fn invalidate_path(&mut self, epoch: CacheEpoch, site_id: u64, path: &[u8]) -> usize {
        self.invalidate_path_with_hash(epoch, site_id, path, hash_path(path))
    }

    /// Same as [`Self::invalidate_path`] using a caller supplied `path_hash`.
    pub fn invalidate_path_with_hash(
        &mut self,
        epoch: CacheEpoch,
        site_id: u64,
        path: &[u8],
        path_hash: u64,
    ) -> usize {
        if !self.sync_epoch(epoch) {
            return 0;
        }
        let mut removed = 0usize;
        for set in &mut self.sets {
            let occ = set.occupied;
            if occ == 0 {
                continue;
            }
            for w in 0..FRONT_CACHE_WAYS {
                if (occ & (1 << w)) == 0 {
                    continue;
                }
                if let Some(entry) = &set.ways[w]
                    && entry.site_id == site_id
                    && entry.path_hash == path_hash
                    && entry.path.as_slice() == path
                {
                    set.ways[w] = None;
                    set.occupied &= !(1 << w);
                    set.tags[w] = 0;
                    removed += 1;
                }
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn accept_encoding_precedence_and_qvalue_parity() {
        let mut memo = AcceptEncodingMemo::new();

        // Default preference order: zstd > br > gzip.
        assert_eq!(
            memo.negotiate_default(Some(b"gzip, deflate, br, zstd")),
            Some(Coding::Zstd)
        );
        let (order, n) = memo.negotiate_default_sidecars(Some(b"gzip, deflate, br, zstd"));
        assert_eq!(&order[..n], &[Coding::Zstd, Coding::Br, Coding::Gzip]);

        assert_eq!(
            memo.negotiate_default(Some(b"gzip, deflate, br")),
            Some(Coding::Br)
        );
        let (order, n) = memo.negotiate_default_sidecars(Some(b"gzip, deflate, br"));
        assert_eq!(&order[..n], &[Coding::Br, Coding::Gzip]);

        assert_eq!(memo.negotiate_default(Some(b"gzip")), Some(Coding::Gzip));
        assert_eq!(memo.negotiate_default(Some(b"x-gzip")), Some(Coding::Gzip));
        assert_eq!(memo.negotiate_default(Some(b"deflate")), None);
        assert_eq!(memo.negotiate_default(None), None);
        assert_eq!(memo.negotiate_default(Some(b"")), None);

        // Explicit q values override default tie break order.
        let (order, n) = memo.negotiate_default_sidecars(Some(b"zstd;q=0.4, br;q=0.8, gzip;q=0.9"));
        assert_eq!(&order[..n], &[Coding::Gzip, Coding::Br, Coding::Zstd]);
        assert_eq!(
            memo.negotiate_default(Some(b"zstd;q=0.4, br;q=0.8, gzip;q=0.9")),
            Some(Coding::Gzip)
        );

        // Equal q values tie break by offered order (zstd > br > gzip).
        let (order, n) = memo.negotiate_default_sidecars(Some(b"gzip;Q=0.75, BR;q=0.750"));
        assert_eq!(&order[..n], &[Coding::Br, Coding::Gzip]);

        // Explicit q=0 refuses coding even when wildcard `*` is present.
        let (order, n) = memo.negotiate_default_sidecars(Some(b"zstd;q=0, *;q=0.5"));
        assert_eq!(&order[..n], &[Coding::Br, Coding::Gzip]);
        assert_eq!(
            memo.negotiate_default(Some(b"zstd;q=0, br;q=0, gzip;q=0, *")),
            None
        );

        // Wildcard with explicit lower weight for one coding.
        let (order, n) = memo.negotiate_default_sidecars(Some(b"*;q=0.6, zstd;q=0.2"));
        assert_eq!(&order[..n], &[Coding::Br, Coding::Gzip, Coding::Zstd]);

        // `x-gzip` and `gzip` keep the higher weight.
        let (order, n) =
            memo.negotiate_default_sidecars(Some(b"x-gzip;q=0.9, gzip;q=0.2, br;q=0.5"));
        assert_eq!(&order[..n], &[Coding::Gzip, Coding::Br]);

        // Malformed q values are ignored cleanly.
        assert_eq!(
            memo.negotiate_default(Some(b"zstd;q=1.5, br;q=0.1234, gzip;q=0.5")),
            Some(Coding::Gzip)
        );
        assert_eq!(memo.negotiate_default(Some(b"zstd;q=abc, br;q=-0.1")), None);

        // Custom offered order (including deflate) respects caller's tie break.
        let offered = [Coding::Gzip, Coding::Deflate, Coding::Br];
        let (full, n) = memo.negotiate_order(&offered, Some(b"deflate, br, gzip"));
        assert_eq!(&full[..n], &[Coding::Gzip, Coding::Deflate, Coding::Br]);
        assert_eq!(
            memo.negotiate(&offered, Some(b"deflate;q=1.0, gzip;q=0.8")),
            Some(Coding::Deflate)
        );
    }

    #[test]
    fn accept_encoding_memo_handles_eviction_and_oversized_headers_with_exact_parity() {
        let mut memo = AcceptEncodingMemo::new();

        // Populate well beyond 32 slots to exercise 4 way set eviction.
        for i in 0..120u32 {
            let q = format!("0.{:03}", (i % 900) + 100);
            let hdr = format!("gzip;q={q}, br;q=0.5, zstd;q=0.25, x-pad-{i}");
            let expected = CodingWeights::parse(hdr.as_bytes());
            let first = memo.lookup_weights(Some(hdr.as_bytes()));
            let second = memo.lookup_weights(Some(hdr.as_bytes()));
            assert_eq!(first, expected);
            assert_eq!(second, expected);
            assert_eq!(
                memo.negotiate_default_sidecars(Some(hdr.as_bytes())),
                expected.default_sidecar_order()
            );
        }

        // Oversized (> 64 B) header bypasses memo without corrupting existing entries.
        let warm = b"gzip, deflate, br, zstd";
        assert_eq!(memo.negotiate_default(Some(warm)), Some(Coding::Zstd));
        let huge = format!("{}, br;q=0.9", "unknown-coding, ".repeat(12));
        assert!(huge.len() > MAX_ACCEPT_ENCODING_MEMO_LEN);
        assert_eq!(
            memo.negotiate_default(Some(huge.as_bytes())),
            Some(Coding::Br)
        );
        assert_eq!(memo.negotiate_default(Some(warm)), Some(Coding::Zstd));

        memo.clear();
        assert_eq!(memo.negotiate_default(Some(warm)), Some(Coding::Zstd));
    }

    #[test]
    fn coding_key_round_trips_orders_and_single_codings() {
        assert_eq!(CodingKey::IDENTITY.codings().1, 0);
        assert_eq!(CodingKey::IDENTITY.first(), None);
        assert_eq!(CodingKey::from(None), CodingKey::IDENTITY);

        for c in Coding::ALL {
            let key = CodingKey::from(c);
            assert_eq!(key.first(), Some(c));
            let (out, n) = key.codings();
            assert_eq!(&out[..n], &[c]);
            assert_eq!(CodingKey::from(Some(c)), key);
        }

        let order = [Coding::Zstd, Coding::Br, Coding::Gzip, Coding::Deflate];
        let key = CodingKey::from_order(&order);
        let (out, n) = key.codings();
        assert_eq!(&out[..n], &order);
        assert_ne!(
            CodingKey::from_order(&[Coding::Br]),
            CodingKey::from_order(&[Coding::Zstd, Coding::Br])
        );
    }

    #[test]
    fn front_cache_enforces_generation_and_instance_invalidation() {
        let t0 = Instant::now();
        let e1 = CacheEpoch::new(1, 1);
        let e2 = CacheEpoch::new(1, 2);
        let other_inst = CacheEpoch::new(2, 1);

        let mut cache = StaticFrontCache::new();
        let k1 = FrontKey::new(e1, 7, b"/app.js", Some(Coding::Br));
        assert!(cache.insert(k1, Lease::fresh(t0), "gen1-br", t0));
        assert_eq!(cache.get(k1, t0), Some(&"gen1-br"));
        assert_eq!(cache.len(), 1);

        // Querying with a newer generation misses immediately without serving stale data.
        let k2 = FrontKey::new(e2, 7, b"/app.js", Some(Coding::Br));
        assert_eq!(cache.get(k2, t0), None);

        // Inserting for generation 2 clears all generation 1 slots.
        let k2_other = FrontKey::new(e2, 7, b"/style.css", CodingKey::IDENTITY);
        assert!(cache.insert(k2_other, Lease::fresh(t0), "gen2-css", t0));
        assert_eq!(cache.epoch(), e2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(k1, t0), None);
        assert_eq!(cache.get(k2_other, t0), Some(&"gen2-css"));

        // Older generation inserts must be rejected without wiping generation 2.
        assert!(!cache.insert(k1, Lease::fresh(t0), "zombie-gen1", t0));
        assert_eq!(cache.epoch(), e2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(k2_other, t0), Some(&"gen2-css"));

        // Switching to another server instance resets cleanly even if generation is lower.
        let k_inst2 = FrontKey::new(other_inst, 7, b"/index.html", CodingKey::IDENTITY);
        assert_eq!(cache.get(k_inst2, t0), None);
        assert!(cache.insert(k_inst2, Lease::fresh(t0), "inst2-html", t0));
        assert_eq!(cache.epoch(), other_inst);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(k2_other, t0), None);
        assert_eq!(cache.get(k_inst2, t0), Some(&"inst2-html"));
    }

    #[test]
    fn front_cache_enforces_revalidate_inflight_and_max_stale_leases() {
        let t0 = Instant::now();
        let epoch = CacheEpoch::new(1, 1);
        let mut cache = StaticFrontCache::new();
        let key = FrontKey::new(epoch, 1, b"/reset.css", Some(Coding::Gzip));

        // 1. Fresh entry valid strictly below 1s revalidate interval.
        assert!(cache.insert(key, Lease::fresh(t0), "v1", t0));
        assert_eq!(cache.get(key, t0), Some(&"v1"));
        assert_eq!(cache.get(key, t0 + Duration::from_millis(999)), Some(&"v1"));
        // Earlier timestamp than checked_at saturates to 0 age (safe with batch clocks).
        if let Some(before) = t0.checked_sub(Duration::from_millis(5)) {
            assert_eq!(cache.get(key, before), Some(&"v1"));
        }
        // At exact 1.000s without an active in flight lease -> miss!
        assert_eq!(cache.get(key, t0 + Duration::from_secs(1)), None);

        // 2. Active in flight revalidation lease extends serving up to inflight_until.
        let lease_inflight = Lease::with_inflight(t0, Some(t0 + Duration::from_millis(1_250)));
        assert!(cache.update_lease(key, lease_inflight));
        assert_eq!(
            cache.get(key, t0 + Duration::from_millis(1_100)),
            Some(&"v1")
        );
        assert_eq!(
            cache.get(key, t0 + Duration::from_millis(1_249)),
            Some(&"v1")
        );
        // Once past inflight_until -> miss!
        assert_eq!(cache.get(key, t0 + Duration::from_millis(1_250)), None);

        // 3. Hard 2s max stale cap overrides even a longer inflight_until deadline.
        let long_inflight = Lease::with_inflight(t0, Some(t0 + Duration::from_secs(5)));
        assert!(cache.update_lease(key, long_inflight));
        assert_eq!(
            cache.get(key, t0 + Duration::from_millis(1_999)),
            Some(&"v1")
        );
        assert_eq!(cache.get(key, t0 + Duration::from_secs(2)), None);
        assert_eq!(cache.get(key, t0 + Duration::from_millis(2_500)), None);

        // 4. Attempting to insert an already expired entry is rejected cleanly.
        assert!(!cache.insert(key, Lease::fresh(t0), "stale", t0 + Duration::from_secs(2)));

        // 5. Inserting into a full 4 way set with one expired way reuses the
        // expired way instead of evicting any live way.
        let mut set_cache = StaticFrontCache::new();
        let h = 0x1234_5678_9abc_def0;
        let k0 = FrontKey::with_hash(epoch, 1, b"/0", h, CodingKey::IDENTITY);
        let k1 = FrontKey::with_hash(epoch, 1, b"/1", h, CodingKey::IDENTITY);
        let k2 = FrontKey::with_hash(epoch, 1, b"/2", h, CodingKey::IDENTITY);
        let k3 = FrontKey::with_hash(epoch, 1, b"/3", h, CodingKey::IDENTITY);
        let k4 = FrontKey::with_hash(epoch, 1, b"/4", h, CodingKey::IDENTITY);
        let t_later = t0 + Duration::from_millis(700);
        assert!(set_cache.insert(k0, Lease::fresh(t_later), "live-0", t_later));
        assert!(set_cache.insert(k1, Lease::fresh(t0), "expiring-1", t0));
        assert!(set_cache.insert(k2, Lease::fresh(t_later), "live-2", t_later));
        assert!(set_cache.insert(k3, Lease::fresh(t_later), "live-3", t_later));
        let t_check = t0 + Duration::from_millis(1_100);
        // At t_check, k1 is expired (age 1.1s >= 1s) while k0, k2, k3 are fresh (age 0.4s < 1s).
        assert!(set_cache.insert(k4, Lease::fresh(t_check), "fresh-4", t_check));
        assert_eq!(set_cache.get(k0, t_check), Some(&"live-0"));
        assert_eq!(set_cache.get(k1, t_check), None);
        assert_eq!(set_cache.get(k2, t_check), Some(&"live-2"));
        assert_eq!(set_cache.get(k3, t_check), Some(&"live-3"));
        assert_eq!(set_cache.get(k4, t_check), Some(&"fresh-4"));
    }

    #[test]
    fn front_cache_is_safe_under_forced_hash_collisions_and_invalidation() {
        let t0 = Instant::now();
        let epoch = CacheEpoch::new(1, 3);
        let mut cache = StaticFrontCache::new();
        let forced_hash = 0xdead_beef_cafe_babe;

        let ka = FrontKey::with_hash(epoch, 42, b"/a.js", forced_hash, Some(Coding::Br));
        let kb = FrontKey::with_hash(epoch, 42, b"/b.js", forced_hash, Some(Coding::Br));
        let kc = FrontKey::with_hash(epoch, 42, b"/c.js", forced_hash, Some(Coding::Br));
        let kd = FrontKey::with_hash(epoch, 42, b"/d.js", forced_hash, Some(Coding::Br));
        let ke = FrontKey::with_hash(epoch, 42, b"/e.js", forced_hash, Some(Coding::Br));
        let other_site = FrontKey::with_hash(epoch, 99, b"/a.js", forced_hash, Some(Coding::Br));
        let other_coding =
            FrontKey::with_hash(epoch, 42, b"/a.js", forced_hash, Some(Coding::Gzip));

        // Four distinct paths with identical (site_id, path_hash, coding) coexist in 4 ways.
        assert!(cache.insert(ka, Lease::fresh(t0), "A", t0));
        assert!(cache.insert(kb, Lease::fresh(t0), "B", t0));
        assert!(cache.insert(kc, Lease::fresh(t0), "C", t0));
        assert!(cache.insert(kd, Lease::fresh(t0), "D", t0));
        assert!(cache.insert(other_site, Lease::fresh(t0), "SITE99", t0));
        assert!(cache.insert(other_coding, Lease::fresh(t0), "A-GZIP", t0));

        assert_eq!(cache.get(ka, t0), Some(&"A"));
        assert_eq!(cache.get(kb, t0), Some(&"B"));
        assert_eq!(cache.get(kc, t0), Some(&"C"));
        assert_eq!(cache.get(kd, t0), Some(&"D"));
        assert_eq!(cache.get(ke, t0), None);
        assert_eq!(cache.get(other_site, t0), Some(&"SITE99"));
        assert_eq!(cache.get(other_coding, t0), Some(&"A-GZIP"));

        // Invalidating `/a.js` on site 42 removes both Br and Gzip variants for `/a.js`
        // without disturbing colliding `/b.js`, `/c.js`, `/d.js`, or site 99 `/a.js`.
        assert_eq!(
            cache.invalidate_path_with_hash(epoch, 42, b"/a.js", forced_hash),
            2
        );
        assert_eq!(cache.get(ka, t0), None);
        assert_eq!(cache.get(other_coding, t0), None);
        assert_eq!(cache.get(kb, t0), Some(&"B"));
        assert_eq!(cache.get(kc, t0), Some(&"C"));
        assert_eq!(cache.get(kd, t0), Some(&"D"));
        assert_eq!(cache.get(other_site, t0), Some(&"SITE99"));

        // Inserting `/e.js` reuses the freed way 0 cleanly; inserting `/a.js`
        // again evicts round robin victim way 0 (`ke`), and inserting `/e.js`
        // next evicts way 1 (`kb`).
        assert!(cache.insert(ke, Lease::fresh(t0), "E", t0));
        assert_eq!(cache.get(ke, t0), Some(&"E"));
        assert!(cache.insert(ka, Lease::fresh(t0), "A2", t0));
        assert_eq!(cache.get(ka, t0), Some(&"A2"));
        assert_eq!(cache.get(ke, t0), None);
        assert_eq!(cache.get(kb, t0), Some(&"B"));
        assert!(cache.insert(ke, Lease::fresh(t0), "E2", t0));
        assert_eq!(cache.get(ke, t0), Some(&"E2"));
        assert_eq!(cache.get(kb, t0), None);
        assert!(cache.invalidate_variant(kc));
        assert_eq!(cache.get(kc, t0), None);
        assert!(!cache.invalidate_variant(kc));
        assert_eq!(cache.get(kd, t0), Some(&"D"));
    }

    #[test]
    fn front_cache_handles_heap_paths_oversized_paths_and_refcell_thread_local() {
        let t0 = Instant::now();
        let epoch = CacheEpoch::new(1, 1);

        // Long path (> INLINE_PATH_CAP = 80, <= MAX_FRONT_CACHE_PATH = 1024).
        let long_path = format!("/assets/{}/bundle.js", "sub/".repeat(30));
        assert!(long_path.len() > INLINE_PATH_CAP && long_path.len() <= MAX_FRONT_CACHE_PATH);
        let too_long = format!("/{}", "a".repeat(MAX_FRONT_CACHE_PATH + 1));

        thread_local! {
            static WORKER_FRONT: RefCell<(AcceptEncodingMemo, StaticFrontCache<&'static str>)> =
                RefCell::new((AcceptEncodingMemo::new(), StaticFrontCache::new()));
        }

        WORKER_FRONT.with(|cell| {
            // Cold miss on peek, then warm via borrow_mut, then zero mut hot hit.
            assert_eq!(
                cell.borrow()
                    .0
                    .peek_default_coding_key(Some(b"gzip, br, zstd")),
                None
            );
            assert_eq!(
                cell.borrow().0.peek_default_coding_key(None),
                Some(CodingKey::IDENTITY)
            );
            let coding_key = {
                let mut guard = cell.borrow_mut();
                guard.0.default_coding_key(Some(b"gzip, br, zstd"))
            };
            let key = FrontKey::new(epoch, 3, long_path.as_bytes(), coding_key);
            assert!(
                cell.borrow_mut()
                    .1
                    .insert(key, Lease::fresh(t0), "bundle-zst", t0)
            );
            // Hot path reads BOTH memo and front cache under a single shared RefCell::borrow().
            let hit = {
                let front = cell.borrow();
                let ck = front
                    .0
                    .peek_default_coding_key(Some(b"gzip, br, zstd"))
                    .expect("warm memo hit");
                let (sidecars, n) = front
                    .0
                    .peek_default_sidecars(Some(b"gzip, br, zstd"))
                    .expect("warm sidecars");
                assert_eq!(&sidecars[..n], &[Coding::Zstd, Coding::Br, Coding::Gzip]);
                assert!(front.0.peek_weights(Some(b"gzip, br, zstd")).is_some());
                let lookup = FrontKey::new(epoch, 3, long_path.as_bytes(), ck);
                front.1.get(lookup, t0).copied()
            };
            assert_eq!(hit, Some("bundle-zst"));

            // Oversized path (> MAX_FRONT_CACHE_PATH) is rejected cleanly.
            let huge_key = FrontKey::new(epoch, 3, too_long.as_bytes(), CodingKey::IDENTITY);
            assert!(
                !cell
                    .borrow_mut()
                    .1
                    .insert(huge_key, Lease::fresh(t0), "too-big", t0)
            );
            assert_eq!(cell.borrow().1.get(huge_key, t0), None);
        });
    }
}
