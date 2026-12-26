//! Header blocks to fields (RFC 7541 section 6).
//!
//! Dynamic table size updates are accepted only at the start of a block and
//! never above the size we advertised (section 4.2). The list size (names +
//! values + 32 per field, RFC 9113 section 6.5.2) is bounded; past the bound
//! the block is still decoded, so the dynamic table stays in step with the
//! peer's, and the caller answers that one stream with 431.

use super::{
    HpackError, decode_int, decode_str,
    table::{DynamicTable, ENTRY_OVERHEAD},
    tables::STATIC,
};

/// Compact decoded field descriptor inside [`FieldList`]: static entries and
/// static field names reference [`STATIC`] directly with zero copies into
/// `FieldList::data`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FieldEntry {
    /// Both name and value come from `STATIC[idx - 1]` (`1..=61`).
    StaticExact(u8),
    /// Name comes from `STATIC[name_idx - 1]` (`1..=61`), value in `data`.
    StaticName {
        name_idx: u8,
        val_start: u32,
        val_end: u32,
    },
    /// Both name and value live in `data`.
    Owned {
        name_start: u32,
        name_end: u32,
        val_start: u32,
        val_end: u32,
    },
}

/// Decoded fields in one reusable buffer.
#[derive(Debug, Default)]
pub struct FieldList {
    data: Vec<u8>,
    fields: Vec<FieldEntry>,
}

impl PartialEq for FieldList {
    fn eq(&self, other: &Self) -> bool {
        self.fields.len() == other.fields.len() && self.iter().eq(other.iter())
    }
}

impl Eq for FieldList {}

impl FieldList {
    pub fn clear(&mut self) {
        self.data.clear();
        self.fields.clear();
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        self.fields.iter().map(|entry| match *entry {
            FieldEntry::StaticExact(idx) => {
                let (n, v) = STATIC[usize::from(idx) - 1];
                (n.as_bytes(), v.as_bytes())
            }
            FieldEntry::StaticName {
                name_idx,
                val_start,
                val_end,
            } => (
                STATIC[usize::from(name_idx) - 1].0.as_bytes(),
                &self.data[val_start as usize..val_end as usize],
            ),
            FieldEntry::Owned {
                name_start,
                name_end,
                val_start,
                val_end,
            } => (
                &self.data[name_start as usize..name_end as usize],
                &self.data[val_start as usize..val_end as usize],
            ),
        })
    }

    /// Iterates decoded entries along with optional 1-based RFC 7541 static
    /// index info (`Some((static_idx, exact_value))`) so validators can
    /// dispatch known fields without redundant `memcmp`s.
    #[inline]
    pub(crate) fn iter_classified(
        &self,
    ) -> impl Iterator<Item = (Option<u8>, &[u8], &[u8])> + Clone {
        self.fields.iter().map(|entry| match *entry {
            FieldEntry::StaticExact(idx) => {
                let (n, v) = STATIC[usize::from(idx) - 1];
                (Some(idx), n.as_bytes(), v.as_bytes())
            }
            FieldEntry::StaticName {
                name_idx,
                val_start,
                val_end,
            } => (
                Some(name_idx),
                STATIC[usize::from(name_idx) - 1].0.as_bytes(),
                &self.data[val_start as usize..val_end as usize],
            ),
            FieldEntry::Owned {
                name_start,
                name_end,
                val_start,
                val_end,
            } => (
                None,
                &self.data[name_start as usize..name_end as usize],
                &self.data[val_start as usize..val_end as usize],
            ),
        })
    }

    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        let name_start = self.data.len() as u32;
        self.data.extend_from_slice(name);
        let name_end = self.data.len() as u32;
        let val_start = name_end;
        self.data.extend_from_slice(value);
        let val_end = self.data.len() as u32;
        self.fields.push(FieldEntry::Owned {
            name_start,
            name_end,
            val_start,
            val_end,
        });
    }

    #[inline]
    pub(crate) fn data(&self) -> &[u8] {
        &self.data
    }

    #[inline]
    pub(crate) fn data_mut(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }

    #[inline]
    pub(crate) fn push_entry(&mut self, entry: FieldEntry) {
        self.fields.push(entry);
    }

    #[inline]
    pub(crate) fn push_static_exact(&mut self, idx: u8) {
        self.fields.push(FieldEntry::StaticExact(idx));
    }

    #[inline]
    pub(crate) fn push_data_bytes(&mut self, bytes: &[u8]) -> (u32, u32) {
        let start = self.data.len() as u32;
        self.data.extend_from_slice(bytes);
        let end = self.data.len() as u32;
        (start, end)
    }

    #[inline]
    pub(crate) fn push_static_name_bytes(&mut self, name_idx: u8, value: &[u8]) -> (u32, u32) {
        let (val_start, val_end) = self.push_data_bytes(value);
        self.fields.push(FieldEntry::StaticName {
            name_idx,
            val_start,
            val_end,
        });
        (val_start, val_end)
    }

    #[inline]
    pub(crate) fn push_dynamic_bytes(&mut self, name: &[u8], value: &[u8], static_name_idx: u8) {
        if static_name_idx != 0 {
            let _ = self.push_static_name_bytes(static_name_idx, value);
        } else {
            self.push(name, value);
        }
    }

    /// Prepends `prefix` entries ahead of any regular entries already stored,
    /// used only on cold bail/fallback paths.
    #[cold]
    pub(crate) fn prepend_entries(&mut self, prefix: &[FieldEntry]) {
        if prefix.is_empty() {
            return;
        }
        if self.fields.is_empty() {
            self.fields.extend_from_slice(prefix);
            return;
        }
        let old_len = self.fields.len();
        let add = prefix.len();
        self.fields
            .resize(old_len + add, FieldEntry::StaticExact(1));
        self.fields.copy_within(0..old_len, add);
        self.fields[..add].copy_from_slice(prefix);
    }
}

#[derive(Debug)]
pub struct Decoder {
    table: DynamicTable,
    /// The SETTINGS_HEADER_TABLE_SIZE we advertised: the ceiling for updates.
    max_allowed: usize,
}

impl Decoder {
    pub fn new(max_allowed: usize) -> Decoder {
        Decoder {
            table: DynamicTable::new(max_allowed),
            max_allowed,
        }
    }

    pub fn table(&self) -> &DynamicTable {
        &self.table
    }

    #[inline]
    pub(crate) fn table_mut(&mut self) -> &mut DynamicTable {
        &mut self.table
    }

    #[inline]
    pub(crate) fn max_allowed(&self) -> usize {
        self.max_allowed
    }

    /// Decodes one complete header block into `out` (cleared first).
    pub fn decode(
        &mut self,
        block: &[u8],
        max_list: usize,
        out: &mut FieldList,
    ) -> Result<(), HpackError> {
        out.clear();
        // RFC 9113 section 10.5.1: bound decompressed work so an HPACK bomb
        // (1-byte references repeating a 4 KiB dynamic entry) cannot burn
        // hundreds of megabytes of memcpy on a single-threaded worker.
        const HARD_LIST_FLOOR: usize = 256 * 1024;
        let hard_limit = max_list.saturating_mul(4).max(HARD_LIST_FLOOR);
        self.decode_remainder(block, 0, max_list, hard_limit, 0, false, false, out)
    }

    /// Decodes HPACK instructions from `&block[start_pos..]` into `out`,
    /// preserving `list_size`, `too_large`, and `fields_started` state (also
    /// used to finish decoding cleanly when the fused single-frame request
    /// fast path bails mid-block).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_remainder(
        &mut self,
        block: &[u8],
        mut pos: usize,
        max_list: usize,
        hard_limit: usize,
        mut list_size: usize,
        mut too_large: bool,
        mut fields_started: bool,
        out: &mut FieldList,
    ) -> Result<(), HpackError> {
        while pos < block.len() {
            let byte = block[pos];
            let mark = out.data.len();
            if byte & 0x80 != 0 {
                // Indexed field (section 6.1).
                let low = byte & 0x7f;
                let index = if low < 0x7f {
                    pos += 1;
                    usize::from(low)
                } else {
                    let (v, used) = decode_int(&block[pos..], 7)?;
                    pos += used;
                    v as usize
                };
                if index == 0 {
                    out.clear();
                    return Err(HpackError::Malformed("index out of range"));
                }
                fields_started = true;
                if index <= STATIC.len() {
                    let (n, v) = STATIC[index - 1];
                    let entry_size = n.len() + v.len() + ENTRY_OVERHEAD;
                    list_size = list_size.saturating_add(entry_size);
                    if list_size > hard_limit {
                        out.clear();
                        return Err(HpackError::Malformed("header list amplification"));
                    }
                    if list_size > max_list {
                        too_large = true;
                    }
                    if !too_large {
                        out.fields.push(FieldEntry::StaticExact(index as u8));
                    }
                } else {
                    let Some((n, v, meta)) = self.table.get_with_meta(index - STATIC.len() - 1)
                    else {
                        out.clear();
                        return Err(HpackError::Malformed("index out of range"));
                    };
                    let entry_size = n.len() + v.len() + ENTRY_OVERHEAD;
                    list_size = list_size.saturating_add(entry_size);
                    if list_size > hard_limit {
                        out.clear();
                        return Err(HpackError::Malformed("header list amplification"));
                    }
                    if list_size > max_list {
                        too_large = true;
                    }
                    if !too_large {
                        out.push_dynamic_bytes(n, v, meta.static_name_idx);
                    }
                }
                continue;
            }
            if byte & 0xe0 == 0x20 {
                // Dynamic table size update (section 6.3).
                if fields_started {
                    return Err(HpackError::Malformed("table size update after a field"));
                }
                let (size, used) = decode_int(&block[pos..], 5)?;
                pos += used;
                if size as usize > self.max_allowed {
                    return Err(HpackError::Malformed(
                        "table size above the advertised limit",
                    ));
                }
                self.table.set_max(size as usize);
                continue;
            }
            // Literal (sections 6.2.1-6.2.3): with incremental indexing
            // (01), without indexing (0000) or never indexed (0001).
            let (index, index_it) = if byte & 0xc0 == 0x40 {
                let low = byte & 0x3f;
                if low < 0x3f {
                    pos += 1;
                    (usize::from(low), true)
                } else {
                    let (v, used) = decode_int(&block[pos..], 6)?;
                    pos += used;
                    (v as usize, true)
                }
            } else {
                let low = byte & 0x0f;
                if low < 0x0f {
                    pos += 1;
                    (usize::from(low), false)
                } else {
                    let (v, used) = decode_int(&block[pos..], 4)?;
                    pos += used;
                    (v as usize, false)
                }
            };
            let (static_name_idx, name_range, name_len) = if index == 0 {
                let start = out.data.len();
                pos += decode_str(&block[pos..], 7, &mut out.data)?;
                let end = out.data.len();
                (0u8, start..end, end - start)
            } else if index <= STATIC.len() {
                let len = STATIC[index - 1].0.len();
                (index as u8, mark..mark, len)
            } else {
                let Some((n, _, s_idx)) = self.table.get_name_meta(index - STATIC.len() - 1) else {
                    out.clear();
                    return Err(HpackError::Malformed("index out of range"));
                };
                let len = n.len();
                if s_idx != 0 {
                    (s_idx, mark..mark, len)
                } else if too_large && !index_it {
                    (0u8, mark..mark, len)
                } else {
                    let start = out.data.len();
                    out.data.extend_from_slice(n);
                    (0u8, start..out.data.len(), len)
                }
            };
            let val_start = out.data.len();
            pos += decode_str(&block[pos..], 7, &mut out.data)?;
            let val_end = out.data.len();
            let entry_size = name_len + (val_end - val_start) + ENTRY_OVERHEAD;
            fields_started = true;
            list_size = list_size.saturating_add(entry_size);
            if list_size > hard_limit {
                out.clear();
                return Err(HpackError::Malformed("header list amplification"));
            }
            if index_it {
                if static_name_idx != 0 {
                    let n = STATIC[usize::from(static_name_idx) - 1].0.as_bytes();
                    self.table
                        .insert_classified(n, &out.data[val_start..val_end], static_name_idx);
                } else {
                    self.table.insert_classified(
                        &out.data[name_range.clone()],
                        &out.data[val_start..val_end],
                        0,
                    );
                }
            }
            if list_size > max_list {
                too_large = true;
            }
            if too_large {
                out.data.truncate(mark); // keep decoding, stop storing
            } else if static_name_idx != 0 {
                out.fields.push(FieldEntry::StaticName {
                    name_idx: static_name_idx,
                    val_start: val_start as u32,
                    val_end: val_end as u32,
                });
            } else {
                out.fields.push(FieldEntry::Owned {
                    name_start: name_range.start as u32,
                    name_end: name_range.end as u32,
                    val_start: val_start as u32,
                    val_end: val_end as u32,
                });
            }
        }
        if too_large {
            out.clear();
            return Err(HpackError::TooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn decode(decoder: &mut Decoder, block: &str) -> Vec<(String, String)> {
        let mut out = FieldList::default();
        decoder.decode(&hex(block), 1 << 20, &mut out).unwrap();
        out.iter()
            .map(|(n, v)| {
                (
                    String::from_utf8(n.to_vec()).unwrap(),
                    String::from_utf8(v.to_vec()).unwrap(),
                )
            })
            .collect()
    }

    fn fields(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn rfc_7541_c3_requests_without_huffman() {
        let mut d = Decoder::new(4096);
        assert_eq!(
            decode(&mut d, "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"),
            fields(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com")
            ])
        );
        assert_eq!(d.table().size(), 57);
        assert_eq!(
            decode(&mut d, "8286 84be 5808 6e6f 2d63 6163 6865"),
            fields(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache")
            ])
        );
        assert_eq!(
            decode(
                &mut d,
                "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65"
            ),
            fields(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value")
            ])
        );
        assert_eq!(d.table().size(), 164);
    }

    #[test]
    fn rfc_7541_c6_responses_with_huffman_and_eviction() {
        let mut d = Decoder::new(256);
        assert_eq!(
            decode(
                &mut d,
                "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3"
            ),
            fields(&[
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com")
            ])
        );
        assert_eq!(d.table().size(), 222);
        assert_eq!(
            decode(&mut d, "4883 640e ffc1 c0bf"),
            fields(&[
                (":status", "307"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com")
            ])
        );
        assert_eq!(d.table().size(), 222);
        assert_eq!(
            decode(
                &mut d,
                "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07"
            ),
            fields(&[
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                ("location", "https://www.example.com"),
                ("content-encoding", "gzip"),
                (
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
                )
            ])
        );
        assert_eq!(d.table().size(), 215);
    }

    #[test]
    fn size_updates_only_first_and_within_the_limit() {
        let mut d = Decoder::new(4096);
        let mut out = FieldList::default();
        assert!(
            d.decode(&[0x3f, 0xe1, 0x1f, 0x82], 1 << 20, &mut out)
                .is_ok(),
            "update to 4096, then a field"
        );
        assert_eq!(
            d.decode(&[0x82, 0x20], 1 << 20, &mut out),
            Err(HpackError::Malformed("table size update after a field"))
        );
        let mut small = Decoder::new(100);
        assert!(
            small.decode(&[0x3f, 0x46], 1 << 20, &mut out).is_err(),
            "above the advertised 100"
        );
    }

    #[test]
    fn oversized_lists_still_update_the_table() {
        let mut d = Decoder::new(4096);
        let mut out = FieldList::default();
        // Literal with indexing: custom-key: custom-header (RFC 7541 C.2.1).
        let block = hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
        assert_eq!(d.decode(&block, 10, &mut out), Err(HpackError::TooLarge));
        assert!(out.is_empty());
        assert_eq!(d.table().len(), 1, "the table entry was still added");
        assert!(
            d.decode(&[0x80], 1 << 20, &mut out).is_err(),
            "index 0 is invalid"
        );
    }

    #[test]
    fn hpack_bomb_is_stopped_before_amplifying() {
        let mut d = Decoder::new(4096);
        let mut out = FieldList::default();
        // Insert one ~4 KiB dynamic entry (index 62), then repeat 0xbe 200 times (~800 KiB).
        // 4000-byte literal value: 7-bit integer 4000 = 127 + 3873.
        let mut block = vec![
            0x40,
            1,
            b'a',
            127,
            (3873 & 0x7f) as u8 | 0x80,
            (3873 >> 7) as u8,
        ];
        block.extend(std::iter::repeat_n(b'x', 4000));
        block.extend(std::iter::repeat_n(0xbe, 200));
        assert_eq!(
            d.decode(&block, 64 * 1024, &mut out),
            Err(HpackError::Malformed("header list amplification"))
        );
        assert!(out.is_empty());
    }
}
