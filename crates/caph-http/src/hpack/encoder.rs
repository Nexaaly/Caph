//! Fields to header blocks (RFC 7541 section 6), for our responses.
//!
//! Policy (epoch-versioned, admission-controlled dynamic HPACK):
//! - O(1) lookup of live dynamic entries via monotonic absolute insertion IDs
//!   `a` (`wire_index = 62 + (N - a)`), backed by a compact 4-way set-associative
//!   cache (64 sets × 4 ways = 256 slots) with a 64-bit overflow fallback mask
//!   guaranteeing 100% recall.
//! - Public non-volatile fields (`content-type`, `alt-svc`, `vary`,
//!   `cache-control`, site security headers, ...) are admitted immediately when
//!   they fit the peer's dynamic table policy.
//! - Volatile-class public fields (`date`, `content-length`, `etag`,
//!   `last-modified`, `content-range`, `age`, `expires`, `location`) use
//!   adaptive reuse admission: one-off or two-off values stay literal without
//!   churning the table, while repeated values (3+ observations, including
//!   per-second `date` epochs, repeated `content-length`, and cached `etag`s)
//!   are admitted when expected wire savings exceed displaced victim value.
//! - Credentials (`set-cookie`, `authorization`, `proxy-authorization`,
//!   `cookie`) are ALWAYS "never indexed" (RFC 7541 section 7.1.3) and never
//!   read from or inserted into the dynamic table.
//!
//! Names are lowercased, as HTTP/2 requires (RFC 9113 section 8.2).

use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    encode_int, encode_str, huffman,
    stateless::{cached_date_parts, connection_specific, format_status, trim_ows},
    table::{DynamicTable, ENTRY_OVERHEAD, find_static},
    tables::STATIC,
};

/// Monotonic identity generator for [`Encoder`] instances (never `0`).
static NEXT_ENCODER_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_encoder_id() -> u64 {
    loop {
        let id = NEXT_ENCODER_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// The table size we use, even if the peer allows more.
const TABLE_SIZE: usize = 4096;

/// Static table index for `date` (RFC 7541 Appendix A, `STATIC[32]`).
const DATE_STATIC_INDEX: usize = 33;

/// Number of observations before a volatile-class field is eligible for
/// dynamic table admission (prevents 1-off/2-off churn while admitting
/// repeated per-second `date`, repeated `content-length`, and hot `etag`s).
const VOLATILE_ADMIT_THRESHOLD: u16 = 3;

/// Number of 4-way associative sets for O(1) dynamic `(name, value)` lookup.
const PAIR_SETS: usize = 64;
const PAIR_WAYS: usize = 4;
const PAIR_SLOTS: usize = PAIR_SETS * PAIR_WAYS;

/// Compact 64-slot (16 sets x 4 ways) candidate filter for volatile-class
/// admission tracking so 20+ static files never thrash before reaching reuse
/// admission.
const CANDIDATE_SETS: usize = 16;
const CANDIDATE_WAYS: usize = 4;
const CANDIDATE_SLOTS: usize = CANDIDATE_SETS * CANDIDATE_WAYS;

/// Admission hint for [`Encoder::encode_response_tracked`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum AdmissionHint {
    /// Adaptive reuse admission for volatile-class fields (`etag`,
    /// `last-modified`, `content-length`, `date`, ...).
    #[default]
    Default,
    /// Stable cached static file representation: representation validators and
    /// length (`etag`, `last-modified`, `content-length`) admit directly when
    /// dynamic table policy allows. Sensitive credentials remain strictly
    /// `NeverIndex`, and `SETTINGS_HEADER_TABLE_SIZE = 0` disables all indexing.
    StableRepresentation,
}

#[inline]
fn is_stable_representation_field(lower_name: &[u8]) -> bool {
    match lower_name.len() {
        4 => lower_name == b"etag",
        13 => lower_name == b"last-modified",
        14 => lower_name == b"content-length",
        _ => false,
    }
}

#[inline]
pub(super) fn is_sensitive(lower_name: &[u8]) -> bool {
    match lower_name.len() {
        6 => lower_name == b"cookie",
        10 => lower_name == b"set-cookie",
        13 => lower_name == b"authorization",
        19 => lower_name == b"proxy-authorization",
        _ => false,
    }
}

#[inline]
fn is_volatile(lower_name: &[u8]) -> bool {
    match lower_name.len() {
        3 => lower_name == b"age",
        4 => lower_name == b"date" || lower_name == b"etag",
        7 => lower_name == b"expires",
        8 => lower_name == b"location",
        13 => lower_name == b"last-modified" || lower_name == b"content-range",
        14 => lower_name == b"content-length",
        _ => false,
    }
}

#[inline]
fn fnv1a_pair(name: &[u8], value: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in name {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x0100_0000_01b3);
    for &b in value {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // Mix high bits down so set index (`h & 63`) and 32-bit tag are well spread.
    h ^ (h >> 33)
}

#[inline]
fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^ (h >> 33)
}

#[derive(Clone, Copy, Debug, Default)]
struct VolatileCandidate {
    hash: u64,
    seen: u16,
    last_block: u32,
}

#[derive(Clone, Copy, Debug)]
struct DateEpochSlot {
    epoch_secs: i64,
    abs_id: u64,
    seen: u16,
}

impl Default for DateEpochSlot {
    fn default() -> Self {
        Self {
            epoch_secs: i64::MIN,
            abs_id: 0,
            seen: 0,
        }
    }
}

#[derive(Debug)]
pub struct Encoder {
    /// Monotonic unique identity for this encoder instance (never `0`).
    encoder_id: u64,
    table: DynamicTable,
    /// Table size changes not yet signalled: the smallest, then the final.
    update: Option<(usize, usize)>,
    /// Reusable fallback buffer for >128-byte uppercase header names.
    name: Vec<u8>,
    /// Monotonic header-block counter for recency/eviction scoring.
    block_seq: u32,
    /// Monotonic dynamic-table mutation epoch (never `0`). Increments on every
    /// dynamic table insertion, resize, clear, or pending `SETTINGS_HEADER_TABLE_SIZE`
    /// change so cached indexed field plans self-invalidate in O(1).
    table_epoch: u64,
    /// 64-set × 4-way O(1) index from `(name, value)` hash -> `abs_id`.
    pair_hashes: [u32; PAIR_SLOTS],
    pair_ids: [u64; PAIR_SLOTS],
    /// Bit `set` is set if a live entry was displaced from `pair_*` set `set`,
    /// enabling exact fallback scan with zero false misses.
    pair_overflow: u64,
    /// Direct-mapped cache for custom dynamic header names (64 slots).
    name_hashes: [u32; 64],
    name_ids: [u64; 64],
    /// Dedicated O(1) 1-second epoch cache for the `date` response header.
    date_slot: DateEpochSlot,
    /// Small reuse filter for adaptive volatile-header admission.
    candidates: [VolatileCandidate; CANDIDATE_SLOTS],
}

impl Default for Encoder {
    fn default() -> Self {
        Encoder::new()
    }
}

impl Encoder {
    /// The peer's decoder starts at 4096 bytes (RFC 7541 section 4.2).
    pub fn new() -> Encoder {
        Encoder {
            encoder_id: next_encoder_id(),
            table: DynamicTable::new(TABLE_SIZE),
            update: None,
            name: Vec::new(),
            block_seq: 0,
            table_epoch: 1,
            pair_hashes: [0; PAIR_SLOTS],
            pair_ids: [0; PAIR_SLOTS],
            pair_overflow: 0,
            name_hashes: [0; 64],
            name_ids: [0; 64],
            date_slot: DateEpochSlot::default(),
            candidates: [VolatileCandidate::default(); CANDIDATE_SLOTS],
        }
    }

    #[inline]
    fn bump_table_epoch(&mut self) {
        self.table_epoch = self.table_epoch.wrapping_add(1);
        if self.table_epoch == 0 {
            self.table_epoch = 1;
        }
    }

    /// Monotonic unique identity for this encoder instance (never `0`).
    #[inline]
    pub fn encoder_id(&self) -> u64 {
        self.encoder_id
    }

    /// Monotonic epoch incremented on every dynamic table insertion, eviction,
    /// clear, or `SETTINGS_HEADER_TABLE_SIZE` change.
    #[inline]
    pub fn table_epoch(&self) -> u64 {
        self.table_epoch
    }

    /// True when a `SETTINGS_HEADER_TABLE_SIZE` update is queued to be emitted
    /// at offset 0 of the next header block.
    #[inline]
    pub fn has_pending_table_update(&self) -> bool {
        self.update.is_some()
    }

    /// True when an indexed-only HPACK replay plan captured from
    /// `plan_encoder_id` at `plan_epoch` is still guaranteed bit-for-bit valid
    /// against this encoder's current dynamic table.
    #[inline]
    pub fn is_plan_valid(&self, plan_encoder_id: u64, plan_epoch: u64) -> bool {
        self.update.is_none()
            && plan_encoder_id != 0
            && self.encoder_id == plan_encoder_id
            && plan_epoch != 0
            && self.table_epoch == plan_epoch
    }

    /// Applies the peer's SETTINGS_HEADER_TABLE_SIZE.
    pub fn set_peer_max(&mut self, max: usize) {
        let size = max.min(TABLE_SIZE);
        if size == self.table.max() && self.update.is_none() {
            return;
        }
        self.table.set_max(size);
        self.bump_table_epoch();
        if self.table.is_empty() {
            self.pair_overflow = 0;
            self.date_slot.abs_id = 0;
        }
        self.update = Some(match self.update {
            Some((smallest, _)) => (smallest.min(size), size),
            None => (size, size),
        });
    }

    /// The encoder's current dynamic table.
    pub fn table(&self) -> &DynamicTable {
        &self.table
    }

    /// Current effective dynamic table capacity (clamped by peer SETTINGS).
    #[inline]
    pub fn max_table_size(&self) -> usize {
        self.table.max()
    }

    /// Writes any pending dynamic table size updates (RFC 7541 sections 4.2
    /// and 6.3) to `out` and clears them. Must be called at offset 0 of any
    /// header block composed from pre-encoded stateless HPACK bytes so the
    /// peer decoder applies `SETTINGS_HEADER_TABLE_SIZE` changes before the
    /// first field.
    pub fn flush_table_size_updates(&mut self, out: &mut Vec<u8>) {
        if let Some((smallest, last)) = self.update.take() {
            if smallest < last {
                encode_int(out, 0x20, 5, smallest as u64);
            }
            encode_int(out, 0x20, 5, last as u64);
        }
    }

    /// Encodes one complete header block.
    pub fn encode<'f>(
        &mut self,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        out: &mut Vec<u8>,
    ) {
        self.block_seq = self.block_seq.wrapping_add(1);
        self.flush_table_size_updates(out);
        for (name, value) in fields {
            self.field(name, value, out);
        }
    }

    /// Encodes a complete HTTP/2 response header block (`:status`, sanitized
    /// `fields` with connection-specific headers stripped and OWS trimmed, and
    /// optional epoch-versioned `date`) through the live dynamic HPACK table,
    /// flushing any pending table size updates at byte 0.
    pub fn encode_response<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        out: &mut Vec<u8>,
    ) {
        let _ = self.encode_response_tracked(status, fields, date_epoch, false, out);
    }

    /// Encodes a cached static file response header block with
    /// `StableRepresentation` admission so stable file metadata (`etag`,
    /// `last-modified`, `content-length`, `content-type`, `content-encoding`,
    /// `vary`) admits cleanly into the dynamic table while keeping sensitive
    /// credentials strictly `NeverIndex` and honoring `SETTINGS_HEADER_TABLE_SIZE = 0`.
    pub fn encode_response_stable<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        out: &mut Vec<u8>,
    ) {
        let _ = self.encode_response_tracked(status, fields, date_epoch, true, out);
    }

    /// Encodes a response header block and returns `true` iff NO table size
    /// update was flushed, NO dynamic table mutation occurred, and EVERY field
    /// was emitted as a pure HPACK indexed representation (`0x80..`), meaning
    /// the emitted slice can safely be replayed while [`Self::is_plan_valid`]
    /// holds for the current [`Self::table_epoch`].
    pub fn encode_response_tracked<'f>(
        &mut self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
        stable_representation: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        let hint = if stable_representation {
            AdmissionHint::StableRepresentation
        } else {
            AdmissionHint::Default
        };
        self.block_seq = self.block_seq.wrapping_add(1);
        let had_update = self.update.is_some();
        let epoch_before = self.table_epoch;
        self.flush_table_size_updates(out);
        let mut all_indexed = !had_update;
        all_indexed &= self.encode_status_field(status, out);
        for (name, value) in fields {
            if connection_specific(name) {
                continue;
            }
            all_indexed &= self.field_with_hint(name, trim_ows(value), hint, out);
        }
        if let Some(epoch) = date_epoch {
            all_indexed &= self.encode_date_epoch_tracked(epoch, out);
        }
        all_indexed && self.table_epoch == epoch_before
    }

    /// Encodes an HTTP `date` header keyed by 1-second Unix `epoch_secs` using
    /// the live dynamic table (O(1) cached hit -> 1-byte indexed field once
    /// admitted within the second). Caller must flush pending table size
    /// updates at offset 0 of the block first.
    pub fn encode_date_epoch(&mut self, epoch_secs: i64, out: &mut Vec<u8>) {
        let _ = self.encode_date_epoch_tracked(epoch_secs, out);
    }

    fn encode_date_epoch_tracked(&mut self, epoch_secs: i64, out: &mut Vec<u8>) -> bool {
        if self.date_slot.epoch_secs == epoch_secs && self.date_slot.abs_id != 0 {
            if let Some(wire_idx) = self.table.wire_index(self.date_slot.abs_id) {
                self.table
                    .touch_by_id(self.date_slot.abs_id, self.block_seq);
                encode_int(out, 0x80, 7, wire_idx as u64);
                return true;
            }
            self.date_slot.abs_id = 0;
        }

        let (imf, val_buf, val_len) = cached_date_parts(epoch_secs);
        let h = fnv1a_pair(b"date", &imf);
        if let Some((wire_idx, abs_id)) = self.lookup_dynamic_pair(b"date", &imf, h) {
            self.table.touch_by_id(abs_id, self.block_seq);
            self.date_slot = DateEpochSlot {
                epoch_secs,
                abs_id,
                seen: VOLATILE_ADMIT_THRESHOLD,
            };
            encode_int(out, 0x80, 7, wire_idx as u64);
            return true;
        }

        if self.date_slot.epoch_secs == epoch_secs {
            self.date_slot.seen = self.date_slot.seen.saturating_add(1);
        } else {
            self.date_slot = DateEpochSlot {
                epoch_secs,
                abs_id: 0,
                seen: 1,
            };
        }

        let cost = 4 + imf.len() + ENTRY_OVERHEAD; // 65 bytes
        let literal_bytes = 2 + val_len;
        if self.date_slot.seen >= VOLATILE_ADMIT_THRESHOLD
            && self.should_admit(cost, literal_bytes, self.date_slot.seen, true)
        {
            // RFC 7541 §6.2.1: Incremental Indexing (0x40), 6-bit prefix,
            // static name index 33 (`date`): 0x40 | 33 = 0x61 (1 byte).
            out.push(0x40 | (DATE_STATIC_INDEX as u8));
            out.extend_from_slice(&val_buf[..val_len]);
            if let Some(abs_id) = self.insert_dynamic(b"date", &imf, h) {
                self.date_slot.abs_id = abs_id;
            }
        } else {
            // RFC 7541 §6.2.2: Literal without Indexing (0x00), 4-bit prefix,
            // static name index 33 (`date`): 0x0f, 33 - 15 = 18.
            out.push(0x0f);
            out.push((DATE_STATIC_INDEX - 15) as u8);
            out.extend_from_slice(&val_buf[..val_len]);
        }
        false
    }

    /// Read-only conservative upper bound (in bytes) for `encode_response`,
    /// mutating ZERO encoder or dynamic table state.
    pub(crate) fn estimate_response_block_len<'f>(
        &self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        has_date: bool,
    ) -> usize {
        estimate_response_block_bound_inner(status, fields, has_date, self.update.is_some())
    }

    /// Read-only tighter upper bound (in bytes) checking static and live
    /// dynamic hits without mutating any encoder or dynamic table state.
    ///
    /// Once any earlier field in the block misses and may insert into the
    /// dynamic table without enough free room to avoid eviction, every later
    /// dynamic hit and trailing `date` field is priced conservatively at
    /// literal length so the bound never underestimates an eviction.
    pub(crate) fn estimate_response_block_len_tight<'f>(
        &self,
        status: u16,
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        date_epoch: Option<i64>,
    ) -> usize {
        let table_max = self.table.max();
        let mut remaining_free = table_max.saturating_sub(self.table.size());
        let mut may_evict = false;
        let mut total = if self.update.is_some() { 6usize } else { 0 };
        total += match status {
            200 | 204 | 206 | 304 | 400 | 404 | 500 => 1,
            _ => {
                if table_max > 0 {
                    // Non-static `:status` (up to 5 digits) may be admitted to the
                    // dynamic table before regular fields are encoded.
                    let status_cost = 7 + 5 + ENTRY_OVERHEAD;
                    if status_cost <= table_max / 2 {
                        if status_cost <= remaining_free {
                            remaining_free -= status_cost;
                        } else {
                            may_evict = true;
                        }
                    }
                }
                6
            }
        };
        let mut stack_name = [0u8; 128];
        for (name, raw_value) in fields {
            if connection_specific(name) {
                continue;
            }
            let value = trim_ows(raw_value);
            let mut heap_name = Vec::new();
            let lower: &[u8] = if !name.iter().any(u8::is_ascii_uppercase) {
                name
            } else if name.len() <= stack_name.len() {
                for (dst, &src) in stack_name.iter_mut().zip(name.iter()) {
                    *dst = src.to_ascii_lowercase();
                }
                &stack_name[..name.len()]
            } else {
                heap_name.extend(name.iter().map(u8::to_ascii_lowercase));
                &heap_name
            };
            if !is_sensitive(lower) {
                let (exact, _) = find_static(lower, value);
                if exact.is_some() {
                    total = total.saturating_add(1);
                    continue;
                }
                if !may_evict {
                    let h = fnv1a_pair(lower, value);
                    if self.lookup_dynamic_pair(lower, value, h).is_some() {
                        total = total.saturating_add(2);
                        continue;
                    }
                    if table_max > 0 {
                        let cost = lower
                            .len()
                            .saturating_add(value.len())
                            .saturating_add(ENTRY_OVERHEAD);
                        if cost <= table_max / 2 {
                            if cost <= remaining_free {
                                remaining_free -= cost;
                            } else {
                                may_evict = true;
                            }
                        }
                    }
                }
            }
            total = total
                .saturating_add(lower.len())
                .saturating_add(value.len())
                .saturating_add(16);
        }
        if let Some(epoch) = date_epoch {
            if !may_evict
                && self.date_slot.epoch_secs == epoch
                && self.date_slot.abs_id != 0
                && self.table.wire_index(self.date_slot.abs_id).is_some()
            {
                total = total.saturating_add(2);
            } else {
                total = total.saturating_add(35);
            }
        }
        total
    }

    #[inline]
    fn encode_status_field(&mut self, status: u16, out: &mut Vec<u8>) -> bool {
        let static_idx = match status {
            200 => Some(8u8),
            204 => Some(9),
            206 => Some(10),
            304 => Some(11),
            400 => Some(12),
            404 => Some(13),
            500 => Some(14),
            _ => None,
        };
        if let Some(idx) = static_idx {
            out.push(0x80 | idx);
            return true;
        }
        let mut buf = [0u8; 5];
        let text = format_status(status, &mut buf);
        self.field_with_hint(b":status", text, AdmissionHint::Default, out)
    }

    fn field(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        let _ = self.field_with_hint(name, value, AdmissionHint::Default, out);
    }

    fn field_with_hint(
        &mut self,
        name: &[u8],
        value: &[u8],
        hint: AdmissionHint,
        out: &mut Vec<u8>,
    ) -> bool {
        if !name.iter().any(u8::is_ascii_uppercase) {
            return self.field_lower(name, value, hint, out);
        }
        let mut stack_name = [0u8; 128];
        if name.len() <= stack_name.len() {
            for (dst, &src) in stack_name[..name.len()].iter_mut().zip(name.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            return self.field_lower(&stack_name[..name.len()], value, hint, out);
        }
        let mut owned = std::mem::take(&mut self.name);
        owned.clear();
        owned.extend(name.iter().map(u8::to_ascii_lowercase));
        let indexed = self.field_lower(&owned, value, hint, out);
        self.name = owned;
        indexed
    }

    fn field_lower(
        &mut self,
        name_bytes: &[u8],
        value: &[u8],
        hint: AdmissionHint,
        out: &mut Vec<u8>,
    ) -> bool {
        let sensitive = is_sensitive(name_bytes);
        let (exact, static_name) = find_static(name_bytes, value);
        if !sensitive {
            if let Some(index) = exact {
                encode_int(out, 0x80, 7, index as u64);
                return true;
            }
            let pair_hash = fnv1a_pair(name_bytes, value);
            if let Some((wire_idx, abs_id)) = self.lookup_dynamic_pair(name_bytes, value, pair_hash)
            {
                self.table.touch_by_id(abs_id, self.block_seq);
                encode_int(out, 0x80, 7, wire_idx as u64);
                return true;
            }
            let name_index = static_name.or_else(|| self.lookup_dynamic_name(name_bytes));
            let volatile = is_volatile(name_bytes)
                && !(hint == AdmissionHint::StableRepresentation
                    && is_stable_representation_field(name_bytes));
            let cost = name_bytes.len() + value.len() + ENTRY_OVERHEAD;
            let seen = if volatile {
                self.observe_volatile(pair_hash)
            } else {
                VOLATILE_ADMIT_THRESHOLD
            };
            let literal_bytes = estimate_literal_len(name_bytes, value, name_index);
            let index_it = (!volatile || seen >= VOLATILE_ADMIT_THRESHOLD)
                && self.should_admit(cost, literal_bytes, seen, volatile);
            let (flags, prefix) = if index_it { (0x40, 6) } else { (0x00, 4) };
            match name_index {
                Some(index) => encode_int(out, flags, prefix, index as u64),
                None => {
                    encode_int(out, flags, prefix, 0);
                    encode_str(out, 0, 7, name_bytes);
                }
            }
            encode_str(out, 0, 7, value);
            if index_it {
                let _ = self.insert_dynamic(name_bytes, value, pair_hash);
            }
            return false;
        }

        // Sensitive credentials: strictly Literal Never Indexed (0x10), never
        // touching or referencing dynamic table values.
        let name_index = static_name.or_else(|| self.lookup_dynamic_name(name_bytes));
        match name_index {
            Some(index) => encode_int(out, 0x10, 4, index as u64),
            None => {
                encode_int(out, 0x10, 4, 0);
                encode_str(out, 0, 7, name_bytes);
            }
        }
        encode_str(out, 0, 7, value);
        false
    }

    fn lookup_dynamic_pair(&self, name: &[u8], value: &[u8], hash: u64) -> Option<(usize, u64)> {
        if self.table.is_empty() {
            return None;
        }
        let set = (hash as usize) & (PAIR_SETS - 1);
        let tag = (hash >> 32) as u32;
        let base = set * PAIR_WAYS;
        for slot in base..base + PAIR_WAYS {
            let abs_id = self.pair_ids[slot];
            if abs_id == 0 || self.pair_hashes[slot] != tag {
                continue;
            }
            if let Some(wire_idx) = self.table.wire_index(abs_id)
                && self.table.get_by_id(abs_id) == Some((name, value))
            {
                return Some((wire_idx, abs_id));
            }
        }
        if (self.pair_overflow >> set) & 1 != 0 {
            for (i, (n, v)) in self.table.iter().enumerate() {
                if n == name && v == value {
                    let abs_id = self.table.abs_id_at(i)?;
                    return Some((STATIC.len() + 1 + i, abs_id));
                }
            }
        }
        None
    }

    fn lookup_dynamic_name(&self, name: &[u8]) -> Option<usize> {
        if self.table.is_empty() {
            return None;
        }
        let hash = fnv1a_bytes(name);
        let slot = (hash as usize) & 63;
        let tag = (hash >> 32) as u32;
        let abs_id = self.name_ids[slot];
        if abs_id != 0
            && self.name_hashes[slot] == tag
            && let Some(wire_idx) = self.table.wire_index(abs_id)
            && self.table.get_by_id(abs_id).is_some_and(|(n, _)| n == name)
        {
            return Some(wire_idx);
        }
        self.table
            .iter()
            .position(|(n, _)| n == name)
            .map(|i| STATIC.len() + 1 + i)
    }

    fn insert_dynamic(&mut self, name: &[u8], value: &[u8], pair_hash: u64) -> Option<u64> {
        self.bump_table_epoch();
        let abs_id = self.table.insert_id_at(name, value, self.block_seq)?;
        let set = (pair_hash as usize) & (PAIR_SETS - 1);
        let tag = (pair_hash >> 32) as u32;
        let base = set * PAIR_WAYS;

        // Prefer an empty or evicted slot; otherwise overwrite the oldest live
        // way and mark `pair_overflow` for that set so recall stays 100%.
        let mut chosen = base;
        let mut oldest_id = u64::MAX;
        let mut displaced_live = true;
        for slot in base..base + PAIR_WAYS {
            let existing = self.pair_ids[slot];
            if existing == 0 || self.table.wire_index(existing).is_none() {
                chosen = slot;
                displaced_live = false;
                break;
            }
            if existing < oldest_id {
                oldest_id = existing;
                chosen = slot;
            }
        }
        if displaced_live {
            self.pair_overflow |= 1u64 << set;
        }
        self.pair_hashes[chosen] = tag;
        self.pair_ids[chosen] = abs_id;

        // Record custom name in the 64-slot name cache.
        let name_hash = fnv1a_bytes(name);
        let name_slot = (name_hash as usize) & 63;
        self.name_hashes[name_slot] = (name_hash >> 32) as u32;
        self.name_ids[name_slot] = abs_id;

        Some(abs_id)
    }

    fn observe_volatile(&mut self, hash: u64) -> u16 {
        const WINDOW: u32 = 4096;
        let now = self.block_seq;
        let set = (hash as usize) & (CANDIDATE_SETS - 1);
        let base = set * CANDIDATE_WAYS;
        let mut victim = base;
        let mut oldest_age = 0u32;
        for (offset, slot) in self.candidates[base..base + CANDIDATE_WAYS]
            .iter_mut()
            .enumerate()
        {
            let i = base + offset;
            if slot.hash == hash && slot.seen > 0 {
                let age = now.wrapping_sub(slot.last_block);
                if age <= WINDOW {
                    slot.seen = slot.seen.saturating_add(1);
                } else {
                    slot.seen = 1;
                }
                slot.last_block = now;
                return slot.seen;
            }
            if slot.seen == 0 {
                victim = i;
                oldest_age = u32::MAX;
            } else if oldest_age < u32::MAX {
                let age = now.wrapping_sub(slot.last_block);
                if age >= oldest_age {
                    oldest_age = age;
                    victim = i;
                }
            }
        }
        self.candidates[victim] = VolatileCandidate {
            hash,
            seen: 1,
            last_block: now,
        };
        1
    }

    /// Adaptive admission decision:
    /// `benefit = expected_reuses * (literal - indexed) - insert_cost - displaced_value`.
    fn should_admit(&self, cost: usize, literal_bytes: usize, seen: u16, volatile: bool) -> bool {
        let max = self.table.max();
        if max == 0 || cost > max / 2 {
            return false;
        }
        // If there is free room in the dynamic table, no live entry is displaced.
        if self.table.size().saturating_add(cost) <= max {
            return true;
        }
        let indexed_bytes = if self.table.len() < 65 { 1usize } else { 2 };
        let saving = literal_bytes.saturating_sub(indexed_bytes);
        if saving == 0 {
            return false;
        }
        // Non-volatile public headers expect steady reuse; volatile headers
        // earn credit proportional to observed repeats.
        let expected_reuses: u32 = if volatile { u32::from(seen).min(16) } else { 8 };
        let benefit = expected_reuses.saturating_mul(saving as u32);
        let displaced = self
            .table
            .displaced_value(cost, self.block_seq, self.date_slot.abs_id);
        benefit > displaced
    }
}

#[inline]
const fn encoded_int_len(prefix_bits: u8, mut value: u64) -> usize {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        return 1;
    }
    value -= max;
    let mut len = 2usize;
    while value >= 128 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Stateless conservative upper bound (in bytes) on the encoded HPACK block
/// produced by [`Encoder::encode_response`] or
/// [`Encoder::encode_response_tracked`] under any dynamic table state (empty,
/// warm, shrinking, or evicting mid-block).
///
/// Accounts for:
/// - Worst-case 6-byte pending `SETTINGS_HEADER_TABLE_SIZE` update prefix
///   (up to two 5-bit integers `<= 4096`),
/// - `:status` field (`1` B for static statuses, up to `5` B for 3-digit HTTP
///   statuses, up to `7` B for arbitrary `u16`),
/// - Every non-connection-specific `(name, value)` field at worst-case literal
///   length (prefix integer + raw name/value bytes, since Huffman is selected
///   only when strictly shorter and OWS trimming never grows `value`),
/// - Worst-case 32-byte literal `date` field when `has_date` is `true`
///   (2-byte 4-bit static name index 33 + 1-byte length + 29-byte raw date).
pub fn estimate_response_block_upper_bound<'f>(
    status: u16,
    fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
    has_date: bool,
) -> usize {
    estimate_response_block_bound_inner(status, fields, has_date, true)
}

fn estimate_response_block_bound_inner<'f>(
    status: u16,
    fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
    has_date: bool,
    include_table_update: bool,
) -> usize {
    // Pending table size updates: at most two 5-bit ints <= 4096 (3 + 3 = 6 B).
    let mut total = if include_table_update { 6usize } else { 0 };
    total += match status {
        200 | 204 | 206 | 304 | 400 | 404 | 500 => 1,
        100..=999 => 5,
        _ => 7,
    };
    if has_date {
        // Literal without indexing (`0x0f, 18`) + 1-byte len + 29-byte IMF-fixdate = 32 B.
        total += 32;
    }
    for (name, value) in fields {
        if connection_specific(name) {
            continue;
        }
        // Worst case between indexed dynamic name (`<= 3` B for 4-bit prefix up to
        // max wire index 61 + 4096/32 = 189) and literal name (`1` B zero-index +
        // 7-bit length prefix + raw name bytes), plus 7-bit length prefix + raw value.
        let name_part = 3usize.max(
            1usize
                .saturating_add(encoded_int_len(7, name.len() as u64))
                .saturating_add(name.len()),
        );
        let value_part = encoded_int_len(7, value.len() as u64).saturating_add(value.len());
        total = total.saturating_add(name_part).saturating_add(value_part);
    }
    total
}

#[inline]
fn estimate_literal_len(name: &[u8], value: &[u8], name_index: Option<usize>) -> usize {
    let name_bytes = match name_index {
        Some(idx) if idx < 15 => 1,
        Some(_) => 2,
        None => 2 + huffman::encoded_len(name).min(name.len()),
    };
    let val_bytes = 1 + huffman::encoded_len(value).min(value.len());
    name_bytes + val_bytes
}

#[cfg(test)]
mod tests {
    use super::super::{Decoder, FieldList};
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn encode(e: &mut Encoder, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        e.encode(
            fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut out,
        );
        out
    }

    #[test]
    fn matches_rfc_7541_c4_byte_for_byte() {
        let mut e = Encoder::new();
        assert_eq!(
            encode(
                &mut e,
                &[
                    (":method", "GET"),
                    (":scheme", "http"),
                    (":path", "/"),
                    (":authority", "www.example.com")
                ]
            ),
            hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")
        );
        assert_eq!(
            encode(
                &mut e,
                &[
                    (":method", "GET"),
                    (":scheme", "http"),
                    (":path", "/"),
                    (":authority", "www.example.com"),
                    ("cache-control", "no-cache")
                ]
            ),
            hex("8286 84be 5886 a8eb 1064 9cbf")
        );
        assert_eq!(
            encode(
                &mut e,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/index.html"),
                    (":authority", "www.example.com"),
                    ("custom-key", "custom-value")
                ]
            ),
            hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")
        );
    }

    #[test]
    fn repeated_headers_shrink_and_round_trip() {
        let csp =
            "default-src 'self'; script-src 'self' https://js.stripe.com; frame-ancestors 'none'";
        let response = [
            (":status", "200"),
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Security-Policy", csp),
            ("Date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("Set-Cookie", "session=secret"),
        ];
        let mut e = Encoder::new();
        let mut d = Decoder::new(4096);
        let first = encode(&mut e, &response);
        let second = encode(&mut e, &response);
        assert!(
            second.len() < first.len() / 2,
            "{} then {} bytes",
            first.len(),
            second.len()
        );
        let mut out = FieldList::default();
        for block in [first, second] {
            d.decode(&block, 1 << 20, &mut out).unwrap();
            let decoded: Vec<(&[u8], &[u8])> = out.iter().collect();
            assert_eq!(
                decoded[1],
                (&b"content-type"[..], &b"text/html; charset=utf-8"[..]),
                "names lowercased"
            );
            assert_eq!(decoded[2].1, csp.as_bytes());
            assert_eq!(decoded[4], (&b"set-cookie"[..], &b"session=secret"[..]));
        }
        assert!(
            !d.table()
                .iter()
                .any(|(n, _)| n == b"set-cookie" || n == b"date"),
            "credentials and volatile values stay out of the table"
        );
    }

    #[test]
    fn signals_table_size_changes() {
        let mut e = Encoder::new();
        e.set_peer_max(0);
        e.set_peer_max(1024);
        let block = encode(&mut e, &[(":status", "200")]);
        // Smallest (0) then final (1024), then the indexed field.
        assert_eq!(block, [0x20, 0x3f, 0xe1, 0x07, 0x88]);
        let mut d = Decoder::new(4096);
        let mut out = FieldList::default();
        d.decode(&block, 1 << 20, &mut out).unwrap();
        assert_eq!(d.table().max(), 1024);
    }

    #[test]
    fn adaptive_epoch_admission_compresses_repeated_public_fields_and_protects_sensitive() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        let epoch = 1_766_467_200i64;
        let expected_date = super::super::imf_fixdate_at(epoch);

        let mut steady_len = 0usize;
        for i in 0..10 {
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (b"content-length", b"2"),
                    (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                ]
                .into_iter(),
                Some(epoch),
                &mut block,
            );
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
            let got: Vec<(&[u8], &[u8])> = out.iter().collect();
            assert_eq!(
                got,
                [
                    (&b":status"[..], &b"200"[..]),
                    (b"content-type", b"text/plain"),
                    (b"content-length", b"2"),
                    (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                    (b"date", &expected_date[..]),
                ]
            );
            if i >= 3 {
                // Every single field is a 1-byte static or dynamic index!
                assert_eq!(block.len(), 5, "steady-state block #{i}: {block:02x?}");
                steady_len = block.len();
            }
        }
        assert_eq!(steady_len, 5);

        // Next second rolls epoch cleanly and compresses to 5 bytes again.
        let next_epoch = epoch + 1;
        let next_date = super::super::imf_fixdate_at(next_epoch);
        for i in 0..6 {
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (b"content-length", b"2"),
                    (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                ]
                .into_iter(),
                Some(next_epoch),
                &mut block,
            );
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
            let got: Vec<(&[u8], &[u8])> = out.iter().collect();
            assert_eq!(got[4], (&b"date"[..], &next_date[..]));
            if i >= 3 {
                assert_eq!(block.len(), 5, "next epoch steady-state #{i}");
            }
        }

        // Sensitive headers MUST stay Literal Never Indexed (0x10) even after
        // 10 identical repeats, and never enter the dynamic table.
        for _ in 0..10 {
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [
                    (&b"Authorization"[..], &b"Bearer topsecret"[..]),
                    (b"Cookie", b"sid=abc123"),
                    (b"Set-Cookie", b"sid=xyz789; HttpOnly"),
                    (b"Proxy-Authorization", b"Basic dXNlcjpwYXNz"),
                ]
                .into_iter(),
                None,
                &mut block,
            );
            // Byte 0 is :status 200 (0x88); next byte is Authorization with 0x10 opcode.
            assert_eq!(block[0], 0x88);
            assert_eq!(block[1] & 0xf0, 0x10, "authorization must be never-indexed");
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
            assert_eq!(out.len(), 5);
        }
        assert!(
            !dec.table().iter().any(|(n, _)| is_sensitive(n)),
            "no sensitive header may ever enter the dynamic table"
        );
    }

    #[test]
    fn peer_table_size_zero_disables_indexing_and_flushes_update() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        enc.set_peer_max(0);
        assert_eq!(enc.max_table_size(), 0);

        for i in 0..8 {
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (b"content-length", b"2"),
                    (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                ]
                .into_iter(),
                Some(1_766_467_200),
                &mut block,
            );
            if i == 0 {
                assert_eq!(block[0], 0x20, "table size update to 0 at byte 0");
            }
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
            assert_eq!(out.len(), 5);
            assert!(enc.table().is_empty());
            assert!(dec.table().is_empty());
        }
    }

    #[test]
    fn unique_volatile_values_do_not_churn_hot_dynamic_entries() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();

        // Populate hot static headers first.
        for _ in 0..5 {
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                ]
                .into_iter(),
                Some(1_766_467_200),
                &mut block,
            );
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
        }
        let table_size_before = enc.table().size();

        // Send 50 unique one-off etag and content-length values.
        for i in 0..50usize {
            let etag = format!("\"unique-etag-{i:04}\"");
            let cl = format!("{}", 1000 + i);
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                    (b"etag", etag.as_bytes()),
                    (b"content-length", cl.as_bytes()),
                ]
                .into_iter(),
                Some(1_766_467_200),
                &mut block,
            );
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
        }
        assert_eq!(
            enc.table().size(),
            table_size_before,
            "one-off volatile headers must not pollute the dynamic table"
        );
    }

    #[test]
    fn property_randomized_interleaved_dynamic_stateless_and_resizes_stay_bit_exact() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut stateless_block = Vec::new();
        super::super::encode_stateless_status(200, &mut stateless_block);
        super::super::encode_stateless_field(
            b"content-type",
            b"application/octet-stream",
            false,
            &mut stateless_block,
        );

        let mut epoch = 1_766_467_200i64;
        for step in 0..500usize {
            let r = next();
            if r % 23 == 0 {
                let sizes = [0usize, 64, 128, 256, 1024, 4096];
                enc.set_peer_max(sizes[(r as usize / 23) % sizes.len()]);
            }
            if r % 41 == 0 {
                epoch += 1;
            }

            let mut block = Vec::new();
            match step % 4 {
                0 => {
                    // Repeated + unique + sensitive + non-static status.
                    let ct = if r & 1 == 0 {
                        &b"text/plain"[..]
                    } else {
                        &b"application/json"[..]
                    };
                    let cl = format!("{}", 2 + (r % 3));
                    let etag = format!("\"e-{}\"", r % 8);
                    let custom_name = format!("X-Hdr-{}", r % 80);
                    let custom_val = format!("v-{}", r % 120);
                    let status = if r % 11 == 0 { 201 } else { 200 };
                    let fields: [(&[u8], &[u8]); 6] = [
                        (b"Content-Type", ct),
                        (b"content-length", cl.as_bytes()),
                        (b"etag", etag.as_bytes()),
                        (b"alt-svc", b"h3=\":443\"; ma=2592000"),
                        (custom_name.as_bytes(), custom_val.as_bytes()),
                        (b"Set-Cookie", b"tok=secret"),
                    ];
                    enc.encode_response(status, fields.into_iter(), Some(epoch), &mut block);
                    dec.decode(&block, 64 * 1024, &mut out).unwrap();
                    let decoded: Vec<(&[u8], &[u8])> = out.iter().collect();
                    assert_eq!(decoded.len(), 8, "step {step}");
                    assert_eq!(decoded[0].0, b":status");
                    assert_eq!(decoded[1], (&b"content-type"[..], ct));
                    assert_eq!(decoded[2], (&b"content-length"[..], cl.as_bytes()));
                    assert_eq!(decoded[3], (&b"etag"[..], etag.as_bytes()));
                    assert_eq!(decoded[6], (&b"set-cookie"[..], &b"tok=secret"[..]));
                    assert_eq!(decoded[7].0, b"date");
                }
                1 => {
                    // Stateless block interleaved with table size update flush.
                    enc.flush_table_size_updates(&mut block);
                    block.extend_from_slice(&stateless_block);
                    dec.decode(&block, 64 * 1024, &mut out).unwrap();
                    assert_eq!(out.len(), 2, "stateless step {step}");
                }
                2 => {
                    // Stress >64 distinct entries to exercise 4-way set overflow fallback.
                    let k = format!("x-k-{}", step % 95);
                    let v = format!("val-{}", step % 95);
                    let fields: [(&[u8], &[u8]); 2] =
                        [(b":status", b"200"), (k.as_bytes(), v.as_bytes())];
                    enc.encode(fields.into_iter(), &mut block);
                    dec.decode(&block, 64 * 1024, &mut out).unwrap();
                    let decoded: Vec<(&[u8], &[u8])> = out.iter().collect();
                    assert_eq!(decoded, fields, "overflow stress step {step}");
                }
                _ => {
                    // Pure repeated epoch baseline response.
                    let fields: [(&[u8], &[u8]); 2] =
                        [(b"content-type", b"text/plain"), (b"content-length", b"2")];
                    enc.encode_response(200, fields.into_iter(), Some(epoch), &mut block);
                    dec.decode(&block, 64 * 1024, &mut out).unwrap();
                    assert_eq!(out.len(), 4);
                }
            }

            // Hard invariant at EVERY step: encoder and decoder tables match bit-for-bit,
            // and no sensitive header ever entered the dynamic table.
            assert_eq!(enc.table().max(), dec.table().max(), "max step {step}");
            assert_eq!(enc.table().size(), dec.table().size(), "size step {step}");
            let enc_entries: Vec<(&[u8], &[u8])> = enc.table().iter().collect();
            let dec_entries: Vec<(&[u8], &[u8])> = dec.table().iter().collect();
            assert_eq!(enc_entries, dec_entries, "entries step {step}");
            assert!(
                !dec.table().iter().any(|(n, _)| is_sensitive(n)),
                "sensitive header leaked at step {step}"
            );
        }
    }

    #[test]
    fn stable_representation_compresses_20_static_files_above_90_percent_and_preserves_security() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        let epoch = 1_766_467_200i64;
        let expected_date = super::super::imf_fixdate_at(epoch);

        let files: Vec<(String, &'static str, String)> = (0..20usize)
            .map(|i| {
                let etag = format!("\"0123456789abcdef{:016x}\"", i + 1);
                let ct = match i % 5 {
                    0 => "text/javascript; charset=utf-8",
                    1 => "text/css; charset=utf-8",
                    2 => "text/html; charset=utf-8",
                    3 => "application/json",
                    _ => "image/svg+xml",
                };
                let cl = format!("{}", 2048 + i * 3317);
                (etag, ct, cl)
            })
            .collect();

        // Warm 20 static files over 2 passes so every file's representation metadata
        // and the per-second Date header admit cleanly into the 4 KiB table.
        let mut cold_bytes = 0usize;
        let mut warm_bytes = 0usize;
        let mut uncompressed_bytes = 0usize;
        for pass in 0..3usize {
            for (etag, ct, cl) in &files {
                let fields: [(&[u8], &[u8]); 7] = [
                    (b"etag", etag.as_bytes()),
                    (b"last-modified", b"Mon, 21 Oct 2024 12:00:00 GMT"),
                    (b"content-type", ct.as_bytes()),
                    (b"content-encoding", b"br"),
                    (b"vary", b"Accept-Encoding"),
                    (b"content-length", cl.as_bytes()),
                    (b"alt-svc", b"h3=\":443\"; ma=86400"),
                ];
                let mut block = Vec::new();
                let all_indexed = enc.encode_response_tracked(
                    200,
                    fields.into_iter(),
                    Some(epoch),
                    true,
                    &mut block,
                );
                dec.decode(&block, 64 * 1024, &mut out).unwrap();
                let decoded: Vec<(&[u8], &[u8])> = out.iter().collect();
                assert_eq!(decoded.len(), 9);
                assert_eq!(decoded[0], (&b":status"[..], &b"200"[..]));
                assert_eq!(decoded[1], (&b"etag"[..], etag.as_bytes()));
                assert_eq!(decoded[6], (&b"content-length"[..], cl.as_bytes()));
                assert_eq!(decoded[8], (&b"date"[..], &expected_date[..]));

                if pass == 0 {
                    cold_bytes += block.len();
                    uncompressed_bytes +=
                        10 + fields.iter().map(|(n, v)| n.len() + v.len()).sum::<usize>() + 4 + 29;
                } else if pass == 2 {
                    assert!(
                        all_indexed,
                        "warm static file must encode strictly as indexed fields, got {block:02x?}"
                    );
                    warm_bytes += block.len();
                }
            }
        }
        let avg_warm = warm_bytes as f64 / files.len() as f64;
        let savings = 1.0 - (warm_bytes as f64 / uncompressed_bytes as f64);
        assert!(
            avg_warm <= 15.0,
            "expected <= 15 B/req warm static HPACK across 20 files, got {avg_warm:.2} B/req (cold={:.1} B)",
            cold_bytes as f64 / files.len() as f64
        );
        assert!(
            savings > 0.90,
            "expected > 90% HPACK header savings across 20 static files, got {:.2}%",
            savings * 100.0
        );

        // Even under StableRepresentation, sensitive headers stay NeverIndex.
        let mut sec_block = Vec::new();
        let all_indexed = enc.encode_response_tracked(
            200,
            [
                (&b"etag"[..], &b"\"sec\""[..]),
                (b"set-cookie", b"sid=topsecret; HttpOnly"),
            ]
            .into_iter(),
            None,
            true,
            &mut sec_block,
        );
        assert!(
            !all_indexed,
            "sensitive header must never produce indexed plan"
        );
        dec.decode(&sec_block, 64 * 1024, &mut out).unwrap();
        assert!(!dec.table().iter().any(|(n, _)| is_sensitive(n)));

        // SETTINGS_HEADER_TABLE_SIZE = 0 disables all indexing even under StableRepresentation.
        enc.set_peer_max(0);
        let mut zero_block = Vec::new();
        let all_indexed = enc.encode_response_tracked(
            200,
            [(&b"etag"[..], &b"\"zero\""[..]), (b"content-length", b"42")].into_iter(),
            Some(epoch),
            true,
            &mut zero_block,
        );
        assert!(!all_indexed);
        dec.decode(&zero_block, 64 * 1024, &mut out).unwrap();
        assert!(enc.table().is_empty());
        assert!(dec.table().is_empty());
    }

    #[test]
    fn indexed_field_plan_tracking_and_epoch_invalidation() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        let epoch = 1_766_467_200i64;
        let fields: [(&[u8], &[u8]); 1] = [(b"content-type", b"text/plain")];

        let mut plan_bytes = Vec::new();
        let mut plan_epoch = 0u64;
        for _ in 0..5 {
            let mut block = Vec::new();
            let all_indexed = enc.encode_response_tracked(
                200,
                fields.into_iter(),
                Some(epoch),
                false,
                &mut block,
            );
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
            if all_indexed {
                plan_bytes = block;
                plan_epoch = enc.table_epoch();
                break;
            }
        }
        assert_eq!(
            plan_bytes.len(),
            3,
            "expected 3 B (:status, content-type, date)"
        );
        let enc_id = enc.encoder_id();
        assert_ne!(enc_id, 0);
        assert!(enc.is_plan_valid(enc_id, plan_epoch));
        assert!(!enc.is_plan_valid(0, plan_epoch));

        // A second Encoder with the exact same table_epoch must NEVER validate
        // a plan captured from `enc`.
        let mut other = Encoder::new();
        assert_ne!(other.encoder_id(), enc_id);
        while other.table_epoch() < plan_epoch {
            let mut tmp = Vec::new();
            let key = format!("x-other-{}", other.table_epoch());
            other.encode_response(
                200,
                [(key.as_bytes(), &b"val"[..])].into_iter(),
                None,
                &mut tmp,
            );
        }
        assert_eq!(other.table_epoch(), plan_epoch);
        assert!(
            !other.is_plan_valid(enc_id, plan_epoch),
            "plans from one Encoder must never validate on another Encoder"
        );

        // Replaying plan_bytes directly decodes bit-exact while epoch matches.
        dec.decode(&plan_bytes, 64 * 1024, &mut out).unwrap();
        assert_eq!(out.len(), 3);

        // Any dynamic table insertion invalidates the plan epoch immediately.
        let mut mut_block = Vec::new();
        enc.encode_response(
            200,
            [(&b"x-new-header"[..], &b"v1"[..])].into_iter(),
            None,
            &mut mut_block,
        );
        dec.decode(&mut_block, 64 * 1024, &mut out).unwrap();
        assert!(!enc.is_plan_valid(enc_id, plan_epoch));

        // Peer SETTINGS_HEADER_TABLE_SIZE invalidates any newer plan immediately too.
        let mut rebuilt = Vec::new();
        assert!(enc.encode_response_tracked(
            200,
            fields.into_iter(),
            Some(epoch),
            false,
            &mut rebuilt
        ));
        let rebuilt_epoch = enc.table_epoch();
        assert!(enc.is_plan_valid(enc_id, rebuilt_epoch));
        enc.set_peer_max(1024);
        assert!(enc.has_pending_table_update());
        assert!(!enc.is_plan_valid(enc_id, rebuilt_epoch));
    }

    #[test]
    fn estimate_response_block_len_tight_stays_conservative_across_mid_block_eviction() {
        let mut enc = Encoder::new();
        enc.set_peer_max(256);
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        let epoch = 1_766_467_200i64;

        // Warm `date` and a cached header until the 256-byte table is nearly full.
        let cached_val = b"v".repeat(60);
        for _ in 0..4 {
            let mut block = Vec::new();
            enc.encode_response(
                200,
                [(&b"x-cached"[..], cached_val.as_slice())].into_iter(),
                Some(epoch),
                &mut block,
            );
            dec.decode(&block, 64 * 1024, &mut out).unwrap();
        }
        // Add one more filler header so free room is small (< 64 bytes).
        let filler_val = b"f".repeat(40);
        let mut fill_block = Vec::new();
        enc.encode_response(
            200,
            [(&b"x-fill"[..], filler_val.as_slice())].into_iter(),
            None,
            &mut fill_block,
        );
        dec.decode(&fill_block, 64 * 1024, &mut out).unwrap();

        // Warm hit block without misses keeps tight bound strictly smaller than loose bound.
        let warm_fields: [(&[u8], &[u8]); 1] = [(b"x-cached", cached_val.as_slice())];
        let warm_tight =
            enc.estimate_response_block_len_tight(200, warm_fields.into_iter(), Some(epoch));
        let warm_loose = enc.estimate_response_block_len(200, warm_fields.into_iter(), true);
        assert!(warm_tight < warm_loose / 2);

        // Now place a new 110-byte miss BEFORE `x-cached` and `date` so inserting it
        // evicts both `x-cached` and `date` mid-block. The tight estimate MUST stay
        // >= actual encoded length!
        let evictor_val = b"E".repeat(80);
        let evicting_fields: [(&[u8], &[u8]); 2] = [
            (b"x-evictor", evictor_val.as_slice()),
            (b"x-cached", cached_val.as_slice()),
        ];
        let tight_bound =
            enc.estimate_response_block_len_tight(200, evicting_fields.into_iter(), Some(epoch));
        let mut actual = Vec::new();
        enc.encode_response(200, evicting_fields.into_iter(), Some(epoch), &mut actual);
        dec.decode(&actual, 64 * 1024, &mut out).unwrap();
        assert!(
            tight_bound >= actual.len(),
            "tight bound {tight_bound} underestimated actual encoded length {} across mid-block eviction",
            actual.len()
        );
    }

    #[test]
    fn estimate_response_block_upper_bound_holds_across_all_table_states() {
        let mut dec = Decoder::new(4096);
        let mut out = FieldList::default();
        let epoch = 1_766_467_200i64;

        let long_name = format!("x-{}", "n".repeat(140));
        let long_val = "v".repeat(300);

        let mut check_case = |enc: &mut Encoder,
                              status: u16,
                              fields: &[(&[u8], &[u8])],
                              date_epoch: Option<i64>,
                              stable: bool,
                              label: &str| {
            let bound = estimate_response_block_upper_bound(
                status,
                fields.iter().copied(),
                date_epoch.is_some(),
            );
            let mut actual = Vec::new();
            let _ = enc.encode_response_tracked(
                status,
                fields.iter().copied(),
                date_epoch,
                stable,
                &mut actual,
            );
            dec.decode(&actual, 64 * 1024, &mut out).unwrap();
            assert!(
                bound >= actual.len(),
                "{label}: upper bound {bound} < actual {}",
                actual.len()
            );
        };

        // 1. Empty table, warm table, and repeated volatile fields.
        let mut enc = Encoder::new();
        let base_fields: Vec<(&[u8], &[u8])> = vec![
            (b"content-type", b"text/javascript; charset=utf-8"),
            (b"etag", b"\"abcdef0123456789\""),
            (b"last-modified", b"Mon, 21 Oct 2024 12:00:00 GMT"),
            (b"content-length", b"67294"),
            (b"alt-svc", b"h3=\":443\"; ma=86400"),
            (b"connection", b"keep-alive"),
            (b"te", b"trailers"),
            (b"set-cookie", b"sid=secret; HttpOnly"),
            (b"authorization", b"Bearer secret"),
            (long_name.as_bytes(), long_val.as_bytes()),
        ];
        for i in 0..5 {
            check_case(
                &mut enc,
                200,
                &base_fields,
                Some(epoch),
                true,
                &format!("warm pass {i}"),
            );
        }

        // 2. Worst-case 6-byte double table size update (shrink to 64 then grow to 4096).
        enc.set_peer_max(64);
        enc.set_peer_max(4096);
        check_case(
            &mut enc,
            200,
            &base_fields,
            Some(epoch + 1),
            false,
            "double table resize update",
        );

        // 3. Peer SETTINGS_HEADER_TABLE_SIZE = 0 (all literals, table disabled).
        enc.set_peer_max(0);
        check_case(
            &mut enc,
            418,
            &base_fields,
            Some(epoch + 2),
            true,
            "table size zero non-static 3-digit status",
        );

        // 4. Extreme status codes + empty field name present in dynamic table.
        enc.set_peer_max(256);
        let empty_name_fields: Vec<(&[u8], &[u8])> = vec![(b"", b"val")];
        for i in 0..3 {
            check_case(
                &mut enc,
                65535,
                &empty_name_fields,
                None,
                false,
                &format!("empty name extreme status {i}"),
            );
        }

        // 5. Evicting mid-block on a 256-byte dynamic table.
        let cached_val = b"c".repeat(60);
        let evictor_val = b"e".repeat(80);
        for _ in 0..4 {
            check_case(
                &mut enc,
                200,
                &[(b"x-cached", cached_val.as_slice())],
                Some(epoch + 3),
                true,
                "pre-evict warmup",
            );
        }
        check_case(
            &mut enc,
            201,
            &[
                (b"x-evictor", evictor_val.as_slice()),
                (b"x-cached", cached_val.as_slice()),
            ],
            Some(epoch + 3),
            false,
            "mid-block eviction",
        );

        // 6. All static statuses + no-date check.
        for status in [200u16, 204, 206, 304, 400, 404, 500, 100, 301, 503] {
            check_case(&mut enc, status, &[], None, false, "status only no date");
            check_case(
                &mut enc,
                status,
                &[],
                Some(epoch + 4),
                false,
                "status only with date",
            );
        }
    }
}
