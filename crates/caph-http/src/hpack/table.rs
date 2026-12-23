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

#[derive(Debug)]
struct DynamicEntry {
    name: Vec<u8>,
    value: Vec<u8>,
    abs_id: u64,
    hits: u32,
    last_used: u32,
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
}
