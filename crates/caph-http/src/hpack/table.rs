//! HPACK's index space (RFC 7541 section 2.3): the 61-entry static table,
//! then the dynamic table, newest entry first.
//!
//! The dynamic table is bounded by size, not count: an entry costs its name
//! and value lengths plus 32 bytes (section 4.1). Inserting evicts the oldest
//! entries until the new one fits; one larger than the whole table empties it
//! and is not stored (section 4.4).
//!
//! Each stored dynamic entry receives a monotonic absolute insertion ID `a`
//! (`1..=N` where `N = inserted()`). While live (`N - a < len()`), its HPACK
//! wire index is `62 + (N - a)`, enabling O(1) validity and index computation
//! without mutating side caches on every insertion or eviction.

use std::collections::VecDeque;

use super::tables::STATIC;

pub const ENTRY_OVERHEAD: usize = 32;

/// Maximum canonical `:path` length accepted on the HTTP/2 request fast path
/// (mirrors `crate::h1::Limits::default().max_target_bytes`).
pub(crate) const MAX_FAST_TARGET_BYTES: usize = 8 * 1024;

/// Lookup table equal to `crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase()`
/// (`1` when allowed, `0` otherwise) for branchless 4-byte-at-a-time checking.
pub(crate) const LOWER_TCHAR: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
        {
            table[i] = 1;
        }
        i += 1;
    }
    table
};

/// Validates an RFC 9113 lowercase HTTP/2 field name (non-empty, lowercase
/// RFC 9110 token characters, never starting with `:`).
#[inline]
pub(crate) fn valid_field_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    let (chunks, tail) = name.as_chunks::<4>();
    for &[a, b, c, d] in chunks {
        if (LOWER_TCHAR[usize::from(a)]
            & LOWER_TCHAR[usize::from(b)]
            & LOWER_TCHAR[usize::from(c)]
            & LOWER_TCHAR[usize::from(d)])
            == 0
        {
            return false;
        }
    }
    let mut ok = 1u8;
    for &b in tail {
        ok &= LOWER_TCHAR[usize::from(b)];
    }
    ok != 0
}

/// Validates an RFC 9110 section 5.5 / RFC 9113 section 8.2.1 field value
/// (VCHAR, obs-text, interior SP/HTAB, no leading or trailing SP/HTAB).
#[inline]
pub(crate) fn valid_field_value(value: &[u8]) -> bool {
    let Some(&first) = value.first() else {
        return true;
    };
    let last = value[value.len() - 1];
    if matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t') {
        return false;
    }
    crate::h1::head::all_field_vchar(value)
}

/// Immutable RFC 9113 request fast-path field name classification cached on
/// static and dynamic HPACK table entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum FieldKind {
    PseudoMethod = 0,
    PseudoScheme = 1,
    PseudoAuthority = 2,
    PseudoPath = 3,
    PseudoOther = 4,
    Te = 5,
    Host = 6,
    Cookie = 7,
    ContentLength = 8,
    AcceptEncoding = 9,
    FastDisallowed = 10,
    Regular = 11,
}

/// Pre-validated immutable bitflags stored in [`EntryMeta::flags`].
pub(crate) const FLAG_VALID_VALUE: u8 = 1 << 0;
pub(crate) const FLAG_VALID_HOST: u8 = 1 << 1;
pub(crate) const FLAG_METHOD_GET: u8 = 1 << 2;
pub(crate) const FLAG_METHOD_HEAD: u8 = 1 << 3;
pub(crate) const FLAG_SCHEME_OK: u8 = 1 << 4;
pub(crate) const FLAG_CANONICAL_PATH: u8 = 1 << 5;
pub(crate) const FLAG_TE_TRAILERS: u8 = 1 << 6;
pub(crate) const FLAG_CL_ZERO: u8 = 1 << 7;

/// Immutable validation and classification metadata cached once upon insertion
/// into a decoder's [`DynamicTable`] (and at compile time for [`STATIC`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntryMeta {
    pub(crate) kind: FieldKind,
    pub(crate) flags: u8,
    /// Canonical 1-based RFC 7541 static table name index (`1..=61`), or `0`
    /// when the field name is not in [`STATIC`].
    pub(crate) static_name_idx: u8,
    /// For `FieldKind::PseudoPath` with `FLAG_CANONICAL_PATH`, byte length of
    /// the canonical origin-form path prefix before `?` (or `value.len()`).
    pub(crate) path_len: u16,
}

impl EntryMeta {
    const UNCLASSIFIED: Self = Self {
        kind: FieldKind::FastDisallowed,
        flags: 0,
        static_name_idx: 0,
        path_len: 0,
    };
}

/// Classifies a field name under RFC 9113 sections 8.2 and 8.3 for the HTTP/2
/// request fast path.
#[inline]
pub(crate) fn classify_name(name: &[u8]) -> FieldKind {
    if let Some((&b':', rest)) = name.split_first() {
        return match rest.len() {
            4 if rest == b"path" => FieldKind::PseudoPath,
            6 if rest == b"method" => FieldKind::PseudoMethod,
            6 if rest == b"scheme" => FieldKind::PseudoScheme,
            9 if rest == b"authority" => FieldKind::PseudoAuthority,
            _ => FieldKind::PseudoOther,
        };
    }
    match name.len() {
        2 if name == b"te" => FieldKind::Te,
        4 if name == b"host" => FieldKind::Host,
        5 if name == b"range" => FieldKind::FastDisallowed,
        6 if name == b"expect" => FieldKind::FastDisallowed,
        6 if name == b"cookie" => FieldKind::Cookie,
        7 if name == b"upgrade" => FieldKind::FastDisallowed,
        8 if name == b"if-match" || name == b"if-range" => FieldKind::FastDisallowed,
        10 if name == b"connection" || name == b"keep-alive" => FieldKind::FastDisallowed,
        13 if name == b"if-none-match" => FieldKind::FastDisallowed,
        14 if name == b"content-length" => FieldKind::ContentLength,
        15 if name == b"accept-encoding" => FieldKind::AcceptEncoding,
        16 if name == b"proxy-connection" => FieldKind::FastDisallowed,
        17 if name == b"transfer-encoding" || name == b"if-modified-since" => {
            FieldKind::FastDisallowed
        }
        19 if name == b"if-unmodified-since" => FieldKind::FastDisallowed,
        _ => {
            if valid_field_name(name) {
                FieldKind::Regular
            } else {
                FieldKind::FastDisallowed
            }
        }
    }
}

/// Computes immutable [`EntryMeta`] for a known `(kind, static_name_idx)` and
/// `value` (skipping name classification when the name came from a static or
/// already-classified dynamic table entry).
#[inline]
pub(crate) fn classify_value_for_kind(
    kind: FieldKind,
    static_name_idx: u8,
    value: &[u8],
) -> EntryMeta {
    let mut flags = 0u8;
    let mut path_len = 0u16;
    match kind {
        FieldKind::PseudoMethod => {
            if value == b"GET" {
                flags = FLAG_VALID_VALUE | FLAG_METHOD_GET;
            } else if value == b"HEAD" {
                flags = FLAG_VALID_VALUE | FLAG_METHOD_HEAD;
            } else if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::PseudoScheme => {
            if value == b"https" || value == b"http" {
                flags = FLAG_VALID_VALUE | FLAG_SCHEME_OK;
            } else if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::PseudoAuthority | FieldKind::Host => {
            if crate::h1::head::valid_host(value) {
                flags = FLAG_VALID_VALUE | FLAG_VALID_HOST;
            } else if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::PseudoPath => {
            if value.len() <= MAX_FAST_TARGET_BYTES
                && let Some((split_path, _)) = crate::uri::split_canonical_origin(value)
            {
                flags = FLAG_VALID_VALUE | FLAG_CANONICAL_PATH;
                path_len = split_path.len() as u16;
            } else if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::Te => {
            if value.eq_ignore_ascii_case(b"trailers") {
                flags = FLAG_VALID_VALUE | FLAG_TE_TRAILERS;
            } else if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::ContentLength => {
            if crate::h1::head::parse_decimal(value) == Some(0) {
                flags = FLAG_VALID_VALUE | FLAG_CL_ZERO;
            } else if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::Cookie | FieldKind::AcceptEncoding | FieldKind::Regular => {
            if valid_field_value(value) {
                flags = FLAG_VALID_VALUE;
            }
        }
        FieldKind::PseudoOther | FieldKind::FastDisallowed => {}
    }
    EntryMeta {
        kind,
        flags,
        static_name_idx,
        path_len,
    }
}

/// Computes immutable [`EntryMeta`] for `(name, value)` when `known_static_name`
/// is either `1..=61` (name from [`STATIC`]) or `0` (literal/unknown name).
#[inline]
pub(crate) fn classify_entry(name: &[u8], value: &[u8], known_static_name: u8) -> EntryMeta {
    if known_static_name != 0 {
        let base = STATIC_META[usize::from(known_static_name) - 1];
        return classify_value_for_kind(base.kind, base.static_name_idx, value);
    }
    let kind = classify_name(name);
    let static_name_idx = find_static(name, b"").1.unwrap_or(0) as u8;
    classify_value_for_kind(kind, static_name_idx, value)
}

/// Compile-time [`EntryMeta`] for every RFC 7541 Appendix A static table entry
/// (indices `1..=61`, stored 0-based).
pub(crate) const STATIC_META: [EntryMeta; 61] = build_static_meta();

const fn build_static_meta() -> [EntryMeta; 61] {
    let mut table = [EntryMeta::UNCLASSIFIED; 61];
    let mut i = 0usize;
    while i < 61 {
        let idx = (i + 1) as u8;
        table[i] = match idx {
            1 => EntryMeta {
                kind: FieldKind::PseudoAuthority,
                flags: FLAG_VALID_VALUE,
                static_name_idx: 1,
                path_len: 0,
            },
            2 => EntryMeta {
                kind: FieldKind::PseudoMethod,
                flags: FLAG_VALID_VALUE | FLAG_METHOD_GET,
                static_name_idx: 2,
                path_len: 0,
            },
            3 => EntryMeta {
                kind: FieldKind::PseudoMethod,
                flags: FLAG_VALID_VALUE,
                static_name_idx: 2,
                path_len: 0,
            },
            4 => EntryMeta {
                kind: FieldKind::PseudoPath,
                flags: FLAG_VALID_VALUE | FLAG_CANONICAL_PATH,
                static_name_idx: 4,
                path_len: 1,
            },
            5 => EntryMeta {
                kind: FieldKind::PseudoPath,
                flags: FLAG_VALID_VALUE | FLAG_CANONICAL_PATH,
                static_name_idx: 4,
                path_len: 11,
            },
            6 | 7 => EntryMeta {
                kind: FieldKind::PseudoScheme,
                flags: FLAG_VALID_VALUE | FLAG_SCHEME_OK,
                static_name_idx: 6,
                path_len: 0,
            },
            8..=14 => EntryMeta {
                kind: FieldKind::PseudoOther,
                flags: 0,
                static_name_idx: 8,
                path_len: 0,
            },
            16 => EntryMeta {
                kind: FieldKind::AcceptEncoding,
                flags: FLAG_VALID_VALUE,
                static_name_idx: 16,
                path_len: 0,
            },
            28 => EntryMeta {
                kind: FieldKind::ContentLength,
                flags: FLAG_VALID_VALUE,
                static_name_idx: 28,
                path_len: 0,
            },
            32 => EntryMeta {
                kind: FieldKind::Cookie,
                flags: FLAG_VALID_VALUE,
                static_name_idx: 32,
                path_len: 0,
            },
            38 => EntryMeta {
                kind: FieldKind::Host,
                flags: FLAG_VALID_VALUE,
                static_name_idx: 38,
                path_len: 0,
            },
            35 | 39..=43 | 50 | 57 => EntryMeta {
                kind: FieldKind::FastDisallowed,
                flags: 0,
                static_name_idx: idx,
                path_len: 0,
            },
            _ => EntryMeta {
                kind: FieldKind::Regular,
                flags: FLAG_VALID_VALUE,
                static_name_idx: idx,
                path_len: 0,
            },
        };
        i += 1;
    }
    table
}

#[derive(Debug)]
struct DynamicEntry {
    name: Vec<u8>,
    value: Vec<u8>,
    abs_id: u64,
    hits: u32,
    last_used: u32,
    meta: EntryMeta,
}

#[derive(Debug, Default)]
pub struct DynamicTable {
    /// Newest first.
    entries: VecDeque<DynamicEntry>,
    size: usize,
    max: usize,
    /// Monotonic total count `N` of entries stored in this table.
    inserted: u64,
}

impl DynamicTable {
    pub fn new(max: usize) -> DynamicTable {
        DynamicTable {
            max,
            ..DynamicTable::default()
        }
    }

    #[inline]
    pub fn max(&self) -> usize {
        self.max
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Monotonic total count `N` of entries inserted into this table.
    #[inline]
    pub fn inserted(&self) -> u64 {
        self.inserted
    }

    pub fn set_max(&mut self, max: usize) {
        self.max = max;
        self.evict(0);
    }

    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        let _ = self.insert_id(name, value);
    }

    /// Inserts `(name, value)` into the dynamic table per RFC 7541 section 4.4
    /// and returns its monotonic absolute insertion ID `a` (`wire_index = 62 + (N - a)`),
    /// or `None` if the entry exceeds `self.max()` (which empties the table).
    pub fn insert_id(&mut self, name: &[u8], value: &[u8]) -> Option<u64> {
        self.insert_id_at(name, value, 0)
    }

    pub(crate) fn insert_id_at(
        &mut self,
        name: &[u8],
        value: &[u8],
        block_seq: u32,
    ) -> Option<u64> {
        self.insert_with_meta_at(name, value, EntryMeta::UNCLASSIFIED, block_seq)
    }

    /// Inserts `(name, value)` into a decoder's dynamic table, computing and
    /// caching immutable RFC 9113 fast-path validation metadata once.
    pub(crate) fn insert_classified(
        &mut self,
        name: &[u8],
        value: &[u8],
        known_static_name: u8,
    ) -> Option<u64> {
        let meta = classify_entry(name, value, known_static_name);
        self.insert_with_meta_at(name, value, meta, 0)
    }

    /// Inserts `(name, value)` with already-computed immutable [`EntryMeta`].
    pub(crate) fn insert_with_meta(
        &mut self,
        name: &[u8],
        value: &[u8],
        meta: EntryMeta,
    ) -> Option<u64> {
        self.insert_with_meta_at(name, value, meta, 0)
    }

    fn insert_with_meta_at(
        &mut self,
        name: &[u8],
        value: &[u8],
        meta: EntryMeta,
        block_seq: u32,
    ) -> Option<u64> {
        let cost = name.len() + value.len() + ENTRY_OVERHEAD;
        if cost > self.max {
            self.entries.clear();
            self.size = 0;
            return None;
        }
        self.evict(cost);
        self.inserted = self.inserted.wrapping_add(1);
        let abs_id = self.inserted;
        self.entries.push_front(DynamicEntry {
            name: name.to_vec(),
            value: value.to_vec(),
            abs_id,
            hits: 1,
            last_used: block_seq,
            meta,
        });
        self.size += cost;
        Some(abs_id)
    }

    /// Computes the live 1-based HPACK wire index `62 + (N - a)` for absolute
    /// insertion ID `abs_id` in O(1), or `None` if evicted or never inserted.
    #[inline]
    pub fn wire_index(&self, abs_id: u64) -> Option<usize> {
        if abs_id == 0 || abs_id > self.inserted {
            return None;
        }
        let delta = self.inserted - abs_id;
        if delta < self.entries.len() as u64 {
            Some(STATIC.len() + 1 + delta as usize)
        } else {
            None
        }
    }

    /// Looks up a live dynamic entry by absolute insertion ID `abs_id` in O(1).
    #[inline]
    pub fn get_by_id(&self, abs_id: u64) -> Option<(&[u8], &[u8])> {
        if abs_id == 0 || abs_id > self.inserted {
            return None;
        }
        let delta = self.inserted - abs_id;
        if delta < self.entries.len() as u64 {
            self.entries
                .get(delta as usize)
                .map(|e| (e.name.as_slice(), e.value.as_slice()))
        } else {
            None
        }
    }

    /// Records a reuse hit on the live entry `abs_id` for adaptive admission
    /// displacement scoring.
    #[inline]
    pub(crate) fn touch_by_id(&mut self, abs_id: u64, block_seq: u32) {
        if abs_id == 0 || abs_id > self.inserted {
            return;
        }
        let delta = self.inserted - abs_id;
        if delta < self.entries.len() as u64
            && let Some(entry) = self.entries.get_mut(delta as usize)
        {
            entry.hits = entry.hits.saturating_add(1);
            entry.last_used = block_seq;
        }
    }

    /// Estimates the displacement cost (in expected wire bytes lost) of
    /// evicting oldest entries to fit an incoming entry of `incoming_cost`.
    /// Entries stale past `hot_window` blocks or superseded `date` entries
    /// (whose `abs_id != live_date_id`) have zero displacement value.
    pub(crate) fn displaced_value(
        &self,
        incoming_cost: usize,
        block_seq: u32,
        live_date_id: u64,
    ) -> u32 {
        const HOT_WINDOW: u32 = 128;
        if self.size.saturating_add(incoming_cost) <= self.max {
            return 0;
        }
        let mut needed = self.size.saturating_add(incoming_cost) - self.max;
        let mut total_value = 0u32;
        for entry in self.entries.iter().rev() {
            if needed == 0 {
                break;
            }
            let entry_cost = entry.name.len() + entry.value.len() + ENTRY_OVERHEAD;
            needed = needed.saturating_sub(entry_cost);

            // Stale `date` entries from previous seconds are always cold.
            if entry.name.as_slice() == b"date" && entry.abs_id != live_date_id {
                continue;
            }
            let age = block_seq.wrapping_sub(entry.last_used);
            if age > HOT_WINDOW {
                continue;
            }
            // Conservatively estimate byte savings per reuse for this victim.
            let est_saving = (entry.value.len().max(2) as u32).min(48);
            let recent_weight = entry.hits.min(16);
            total_value = total_value.saturating_add(recent_weight.saturating_mul(est_saving));
        }
        total_value
    }

    /// Entry `index` counting from the newest (0).
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        self.entries
            .get(index)
            .map(|e| (e.name.as_slice(), e.value.as_slice()))
    }

    /// Entry `index` (newest = 0) together with its immutable pre-validated
    /// [`EntryMeta`].
    #[inline]
    pub(crate) fn get_with_meta(&self, index: usize) -> Option<(&[u8], &[u8], EntryMeta)> {
        self.entries
            .get(index)
            .map(|e| (e.name.as_slice(), e.value.as_slice(), e.meta))
    }

    /// Field name and immutable classification for dynamic `index` (newest = 0).
    #[inline]
    pub(crate) fn get_name_meta(&self, index: usize) -> Option<(&[u8], FieldKind, u8)> {
        self.entries
            .get(index)
            .map(|e| (e.name.as_slice(), e.meta.kind, e.meta.static_name_idx))
    }

    /// Returns the absolute insertion ID for 0-based `index` (newest = 0).
    #[inline]
    pub(crate) fn abs_id_at(&self, index: usize) -> Option<u64> {
        self.entries.get(index).map(|e| e.abs_id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.entries
            .iter()
            .map(|e| (e.name.as_slice(), e.value.as_slice()))
    }

    fn evict(&mut self, room: usize) {
        while self.size + room > self.max {
            let Some(entry) = self.entries.pop_back() else {
                break;
            };
            self.size -= entry.name.len() + entry.value.len() + ENTRY_OVERHEAD;
        }
    }
}

/// Looks up the combined index space (1-based; static first).
pub fn lookup(table: &DynamicTable, index: usize) -> Option<(&[u8], &[u8])> {
    match index {
        0 => None,
        i if i <= STATIC.len() => {
            let (n, v) = STATIC[i - 1];
            Some((n.as_bytes(), v.as_bytes()))
        }
        i => table.get(i - STATIC.len() - 1),
    }
}

/// Zero-allocation static table lookup (RFC 7541 Appendix A, indices `1..=61`)
/// for a lowercase field name: returns `(exact_index, name_index)`.
#[inline]
pub fn find_static(name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
    #[inline]
    fn empty_val(index: usize, value: &[u8]) -> (Option<usize>, Option<usize>) {
        if value.is_empty() {
            (Some(index), Some(index))
        } else {
            (None, Some(index))
        }
    }

    match name.len() {
        3 => match name {
            b"age" => empty_val(21, value),
            b"via" => empty_val(60, value),
            _ => (None, None),
        },
        4 => match name {
            b"date" => empty_val(33, value),
            b"etag" => empty_val(34, value),
            b"from" => empty_val(37, value),
            b"host" => empty_val(38, value),
            b"link" => empty_val(45, value),
            b"vary" => empty_val(59, value),
            _ => (None, None),
        },
        5 => match name {
            b":path" => match value {
                b"/" => (Some(4), Some(4)),
                b"/index.html" => (Some(5), Some(4)),
                _ => (None, Some(4)),
            },
            b"allow" => empty_val(22, value),
            b"range" => empty_val(50, value),
            _ => (None, None),
        },
        6 => match name {
            b"accept" => empty_val(19, value),
            b"cookie" => empty_val(32, value),
            b"expect" => empty_val(35, value),
            b"server" => empty_val(54, value),
            _ => (None, None),
        },
        7 => match name {
            b":status" => {
                let exact = match value {
                    b"200" => Some(8),
                    b"204" => Some(9),
                    b"206" => Some(10),
                    b"304" => Some(11),
                    b"400" => Some(12),
                    b"404" => Some(13),
                    b"500" => Some(14),
                    _ => None,
                };
                (exact, Some(8))
            }
            b":method" => match value {
                b"GET" => (Some(2), Some(2)),
                b"POST" => (Some(3), Some(2)),
                _ => (None, Some(2)),
            },
            b":scheme" => match value {
                b"http" => (Some(6), Some(6)),
                b"https" => (Some(7), Some(6)),
                _ => (None, Some(6)),
            },
            b"expires" => empty_val(36, value),
            b"referer" => empty_val(51, value),
            b"refresh" => empty_val(52, value),
            _ => (None, None),
        },
        8 => match name {
            b"if-match" => empty_val(39, value),
            b"if-range" => empty_val(42, value),
            b"location" => empty_val(46, value),
            _ => (None, None),
        },
        10 => match name {
            b":authority" => empty_val(1, value),
            b"set-cookie" => empty_val(55, value),
            b"user-agent" => empty_val(58, value),
            _ => (None, None),
        },
        11 => match name {
            b"retry-after" => empty_val(53, value),
            _ => (None, None),
        },
        12 => match name {
            b"content-type" => empty_val(31, value),
            b"max-forwards" => empty_val(47, value),
            _ => (None, None),
        },
        13 => match name {
            b"accept-ranges" => empty_val(18, value),
            b"authorization" => empty_val(23, value),
            b"cache-control" => empty_val(24, value),
            b"content-range" => empty_val(30, value),
            b"if-none-match" => empty_val(41, value),
            b"last-modified" => empty_val(44, value),
            _ => (None, None),
        },
        14 => match name {
            b"accept-charset" => empty_val(15, value),
            b"content-length" => empty_val(28, value),
            _ => (None, None),
        },
        15 => match name {
            b"accept-encoding" => {
                if value == b"gzip, deflate" {
                    (Some(16), Some(16))
                } else {
                    (None, Some(16))
                }
            }
            b"accept-language" => empty_val(17, value),
            _ => (None, None),
        },
        16 => match name {
            b"content-encoding" => empty_val(26, value),
            b"content-language" => empty_val(27, value),
            b"content-location" => empty_val(29, value),
            b"www-authenticate" => empty_val(61, value),
            _ => (None, None),
        },
        17 => match name {
            b"if-modified-since" => empty_val(40, value),
            b"transfer-encoding" => empty_val(57, value),
            _ => (None, None),
        },
        18 => match name {
            b"proxy-authenticate" => empty_val(48, value),
            _ => (None, None),
        },
        19 => match name {
            b"content-disposition" => empty_val(25, value),
            b"if-unmodified-since" => empty_val(43, value),
            b"proxy-authorization" => empty_val(49, value),
            _ => (None, None),
        },
        25 => match name {
            b"strict-transport-security" => empty_val(56, value),
            _ => (None, None),
        },
        27 => match name {
            b"access-control-allow-origin" => empty_val(20, value),
            _ => (None, None),
        },
        _ => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_oldest_by_size_and_tracks_monotonic_ids() {
        let mut table = DynamicTable::new(100);
        assert_eq!(table.inserted(), 0);
        let a1 = table.insert_id(b"a", b"1").unwrap(); // 34
        let a2 = table.insert_id(b"b", b"2").unwrap(); // 68
        assert_eq!((a1, a2, table.inserted()), (1, 2, 2));
        assert_eq!(table.wire_index(a2), Some(62));
        assert_eq!(table.wire_index(a1), Some(63));

        let a3 = table.insert_id(b"c", b"3").unwrap(); // would be 102: "a" goes
        assert_eq!(table.len(), 2);
        assert_eq!(table.wire_index(a1), None, "evicted entry invalidated");
        assert_eq!(table.wire_index(a3), Some(62));
        assert_eq!(table.wire_index(a2), Some(63));
        assert_eq!(table.get_by_id(a1), None);
        assert_eq!(table.get_by_id(a2), Some((&b"b"[..], &b"2"[..])));
        assert_eq!(table.get_by_id(a3), Some((&b"c"[..], &b"3"[..])));
        assert_eq!(table.get(0), Some((&b"c"[..], &b"3"[..])));
        assert_eq!(table.get(1), Some((&b"b"[..], &b"2"[..])));
        assert_eq!(table.size(), 68);

        assert_eq!(table.insert_id(&[b'x'; 80], b""), None); // bigger than table: empties it
        assert!(table.is_empty() && table.size() == 0);
        assert_eq!(table.wire_index(a2), None);
        assert_eq!(table.wire_index(a3), None);

        let a4 = table.insert_id(b"a", b"1").unwrap();
        assert_eq!(table.wire_index(a4), Some(62));
        table.set_max(0);
        assert!(table.is_empty());
        assert_eq!(table.wire_index(a4), None);
    }

    #[test]
    fn combined_index_space() {
        let mut table = DynamicTable::new(4096);
        table.insert(b"custom-key", b"custom-header");
        assert_eq!(lookup(&table, 2), Some((&b":method"[..], &b"GET"[..])));
        assert_eq!(
            lookup(&table, 62),
            Some((&b"custom-key"[..], &b"custom-header"[..]))
        );
        assert_eq!(lookup(&table, 63), None);
        assert_eq!(lookup(&table, 0), None);
        assert_eq!(find_static(b":status", b"404"), (Some(13), Some(8)));
        assert_eq!(find_static(b"content-type", b"text/html"), (None, Some(31)));
        assert_eq!(find_static(b"x-custom", b""), (None, None));
    }

    #[test]
    fn find_static_matches_rfc_table_exhaustively() {
        let ref_lookup = |name: &[u8], value: &[u8]| -> (Option<usize>, Option<usize>) {
            let mut first = None;
            let mut exact = None;
            for (i, (n, v)) in STATIC.iter().enumerate() {
                if n.as_bytes() == name {
                    if first.is_none() {
                        first = Some(i + 1);
                    }
                    if exact.is_none() && v.as_bytes() == value {
                        exact = Some(i + 1);
                    }
                }
            }
            (exact, first)
        };

        for (i, (name, value)) in STATIC.iter().enumerate() {
            let n = name.as_bytes();
            let v = value.as_bytes();
            assert_eq!(
                find_static(n, v),
                ref_lookup(n, v),
                "exact mismatch at static index {}",
                i + 1
            );
            assert_eq!(
                find_static(n, b""),
                ref_lookup(n, b""),
                "empty-value mismatch at static index {}",
                i + 1
            );
            assert_eq!(
                find_static(n, b"__non_matching__"),
                ref_lookup(n, b"__non_matching__"),
                "non-matching mismatch at static index {}",
                i + 1
            );
        }
        assert_eq!(find_static(b"alt-svc", b"h3=\":443\""), (None, None));
        assert_eq!(find_static(b"", b""), (None, None));
    }

    #[test]
    fn static_meta_matches_runtime_classification_exhaustively() {
        for (i, (name, value)) in STATIC.iter().enumerate() {
            let expected = classify_entry(name.as_bytes(), value.as_bytes(), 0);
            assert_eq!(
                STATIC_META[i],
                expected,
                "STATIC_META mismatch at static index {} ({name}: {value})",
                i + 1
            );
        }
    }

    #[test]
    fn dynamic_entry_caches_immutable_rfc9113_validation_metadata() {
        let mut table = DynamicTable::new(4096);
        table.insert_classified(b":authority", b"bench.local:8443", 1);
        table.insert_classified(b":authority", b"bad host!", 1);
        table.insert_classified(b"accept-encoding", b"br, gzip", 16);
        table.insert_classified(b"X-Upper", b"1", 0);
        table.insert_classified(b"connection", b"keep-alive", 0);
        table.insert_classified(b"te", b"Trailers", 0);
        table.insert_classified(b"content-length", b"0", 28);
        table.insert_classified(b"x-custom", b"ok\tval", 0);
        table.insert_classified(b"x-bad-val", b" leading", 0);
        table.insert_classified(b":path", b"/add?a=1&b=2", 4);

        // Newest-first indices 0..10:
        let (_, _, path_meta) = table.get_with_meta(0).unwrap();
        assert_eq!(path_meta.kind, FieldKind::PseudoPath);
        assert_ne!(path_meta.flags & FLAG_CANONICAL_PATH, 0);
        assert_eq!(path_meta.path_len, 4);
        assert_eq!(path_meta.static_name_idx, 4);

        let (_, _, bad_val_meta) = table.get_with_meta(1).unwrap();
        assert_eq!(bad_val_meta.kind, FieldKind::Regular);
        assert_eq!(bad_val_meta.flags & FLAG_VALID_VALUE, 0);

        let (_, _, custom_meta) = table.get_with_meta(2).unwrap();
        assert_eq!(custom_meta.kind, FieldKind::Regular);
        assert_ne!(custom_meta.flags & FLAG_VALID_VALUE, 0);
        assert_eq!(custom_meta.static_name_idx, 0);

        let (_, _, cl_meta) = table.get_with_meta(3).unwrap();
        assert_eq!(cl_meta.kind, FieldKind::ContentLength);
        assert_ne!(cl_meta.flags & FLAG_CL_ZERO, 0);
        assert_eq!(cl_meta.static_name_idx, 28);

        let (_, _, te_meta) = table.get_with_meta(4).unwrap();
        assert_eq!(te_meta.kind, FieldKind::Te);
        assert_ne!(te_meta.flags & FLAG_TE_TRAILERS, 0);

        let (_, _, conn_meta) = table.get_with_meta(5).unwrap();
        assert_eq!(conn_meta.kind, FieldKind::FastDisallowed);

        let (_, _, upper_meta) = table.get_with_meta(6).unwrap();
        assert_eq!(upper_meta.kind, FieldKind::FastDisallowed);

        let (_, _, ae_meta) = table.get_with_meta(7).unwrap();
        assert_eq!(ae_meta.kind, FieldKind::AcceptEncoding);
        assert_ne!(ae_meta.flags & FLAG_VALID_VALUE, 0);
        assert_eq!(ae_meta.static_name_idx, 16);

        let (_, _, bad_auth_meta) = table.get_with_meta(8).unwrap();
        assert_eq!(bad_auth_meta.kind, FieldKind::PseudoAuthority);
        assert_eq!(bad_auth_meta.flags & FLAG_VALID_HOST, 0);

        let (_, _, ok_auth_meta) = table.get_with_meta(9).unwrap();
        assert_eq!(ok_auth_meta.kind, FieldKind::PseudoAuthority);
        assert_ne!(ok_auth_meta.flags & FLAG_VALID_HOST, 0);
        assert_eq!(ok_auth_meta.static_name_idx, 1);
    }
}
