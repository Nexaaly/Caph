//! One Brotli meta-block (RFC 7932 sections 4, 5 and 9.2-9.3): the
//! matcher's sequences become insert-and-copy commands with distances, all
//! under one prefix code per category, or the meta-block is stored
//! uncompressed when that is smaller.
//!
//! Every meta-block uses a single block type per category and a single
//! literal and distance tree (no context map), NPOSTFIX = 0 and
//! NDIRECT = 0. The ring buffer of the last four distances is stream state
//! (section 4), carried across meta-blocks and restored when a meta-block
//! falls back to uncompressed storage, which does not touch it.

use super::code::PrefixCode;
use crate::{
    bits::BitWriter,
    lz::{Matcher, Sequence},
};

const LITERALS: usize = 256;
const COMMANDS: usize = 704;
/// 16 + NDIRECT + (48 << NPOSTFIX) with both parameters zero.
const DISTANCES: usize = 64;

/// Section 5: insert length codes 0..=23 (base, extra bits).
const INSERT: [(u32, u32); 24] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 1),
    (8, 1),
    (10, 2),
    (14, 2),
    (18, 3),
    (26, 3),
    (34, 4),
    (50, 4),
    (66, 5),
    (98, 5),
    (130, 6),
    (194, 7),
    (322, 8),
    (578, 9),
    (1090, 10),
    (2114, 12),
    (6210, 14),
    (22594, 24),
];
/// Section 5: copy length codes 0..=23 (base, extra bits).
const COPY: [(u32, u32); 24] = [
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 1),
    (12, 1),
    (14, 2),
    (18, 2),
    (22, 3),
    (30, 3),
    (38, 4),
    (54, 4),
    (70, 5),
    (102, 5),
    (134, 6),
    (198, 7),
    (326, 8),
    (582, 9),
    (1094, 10),
    (2118, 24),
];
/// Section 4: distance symbols 4..=15 as (ring entry, delta): entry 0 is
/// the last distance, 1 the second-to-last.
const NEAR: [(usize, i64); 12] = [
    (0, -1),
    (0, 1),
    (0, -2),
    (0, 2),
    (0, -3),
    (0, 3),
    (1, -1),
    (1, 1),
    (1, -2),
    (1, 2),
    (1, -3),
    (1, 3),
];

fn code_for(table: &[(u32, u32); 24], len: u32) -> usize {
    table
        .iter()
        .rposition(|&(base, _)| base <= len)
        .expect("the first base is the minimum")
}

/// Section 5's table from an insert and a copy length code to the combined
/// code. Cells 0..127 also mean "distance symbol 0" (the last distance).
fn command_code(insert: usize, copy: usize, last_distance: bool) -> usize {
    let low = (insert & 7) << 3 | (copy & 7);
    if last_distance && insert < 8 && copy < 16 {
        return if copy < 8 { low } else { 64 | low };
    }
    let base = match (insert >> 3, copy >> 3) {
        (0, 0) => 128,
        (0, 1) => 192,
        (0, _) => 384,
        (1, 0) => 256,
        (1, 1) => 320,
        (1, _) => 512,
        (_, 0) => 448,
        (_, 1) => 576,
        _ => 640,
    };
    base + low
}

/// Section 4: the symbol and extra bits for distance `d`, preferring the
/// ring buffer; updates the ring as the decoder will (symbol 0 is not pushed).
fn distance_symbol(ring: &mut [u32; 4], d: u32) -> (usize, u32, u32) {
    let near = || {
        if let Some(i) = ring.iter().position(|&r| r == d) {
            return Some(i);
        }
        NEAR.iter()
            .position(|&(entry, delta)| i64::from(ring[entry]) + delta == i64::from(d))
            .map(|i| i + 4)
    };
    let (symbol, extra, bits) = match near() {
        Some(symbol) => (symbol, 0, 0),
        None => {
            // distance = offset + extra + 1 with offset = ((2 + prefix) << n) - 4.
            let x = d + 3;
            let n = 31 - x.leading_zeros() - 1;
            let prefix = (x >> n) & 1;
            (
                16 + 2 * (n as usize - 1) + prefix as usize,
                x & ((1 << n) - 1),
                n,
            )
        }
    };
    if symbol != 0 {
        *ring = [d, ring[0], ring[1], ring[2]];
    }
    (symbol, extra, bits)
}

struct Command {
    code: usize,
    insert: (u32, u32),
    copy: (u32, u32),
    literals: usize,
    /// Symbol and extra bits, unless implied by the command code or absent.
    distance: Option<(usize, u32, u32)>,
}

/// Reusable buffers, plus the stream's distance ring buffer.
pub struct MetaBlockEncoder {
    sequences: Vec<Sequence>,
    literals: Vec<u8>,
    commands: Vec<Command>,
    scratch: BitWriter,
    ring: [u32; 4],
}

impl MetaBlockEncoder {
    pub fn new() -> MetaBlockEncoder {
        MetaBlockEncoder {
            sequences: Vec::new(),
            literals: Vec::new(),
            commands: Vec::new(),
            scratch: BitWriter::default(),
            // Section 4: last, second-, third- and fourth-to-last.
            ring: [4, 11, 15, 16],
        }
    }

    /// Encodes the next `len` (at least 1) pending bytes as one meta-block.
    pub fn encode(&mut self, matcher: &mut Matcher, len: usize, last: bool, bits: &mut BitWriter) {
        matcher.parse(len, &mut self.sequences, &mut self.literals);
        let saved_ring = self.ring;
        self.build_commands();
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear();
        self.write_compressed(len, last, &mut scratch);
        // Uncompressed: header bits, up to 7 fill bits, then the bytes.
        let raw_bits = 1 + 2 + 4 * nibbles(len) + 1 + 7 + 8 * len;
        if scratch.bit_len() < raw_bits {
            bits.append(&scratch);
        } else {
            self.ring = saved_ring;
            write_uncompressed(matcher.recent(len), bits);
            if last {
                write_last_empty(bits);
            }
        }
        self.scratch = scratch;
    }

    fn build_commands(&mut self) {
        self.commands.clear();
        let mut at = 0;
        for s in &self.sequences {
            let insert = code_for(&INSERT, s.lit_len);
            let copy = code_for(&COPY, s.match_len);
            let (symbol, extra, bits) = distance_symbol(&mut self.ring, s.offset);
            let code = command_code(insert, copy, symbol == 0);
            self.commands.push(Command {
                code,
                insert: (s.lit_len - INSERT[insert].0, INSERT[insert].1),
                copy: (s.match_len - COPY[copy].0, COPY[copy].1),
                literals: s.lit_len as usize,
                // Codes below 128 carry distance symbol 0 implicitly.
                distance: (code >= 128).then_some((symbol, extra, bits)),
            });
            at += s.lit_len as usize;
        }
        let tail = self.literals.len() - at;
        if tail > 0 {
            // Trailing literals: the meta-block ends after them, so the copy
            // length is ignored and no distance is read (section 9.3).
            let insert = code_for(&INSERT, tail as u32);
            self.commands.push(Command {
                code: command_code(insert, 0, true),
                insert: (tail as u32 - INSERT[insert].0, INSERT[insert].1),
                copy: (0, 0),
                literals: tail,
                distance: None,
            });
        }
    }

    /// Section 9.2's header, the three prefix codes, then the commands.
    fn write_compressed(&self, len: usize, last: bool, bits: &mut BitWriter) {
        bits.put(u32::from(last), 1);
        if last {
            bits.put(0, 1); // ISLASTEMPTY
        }
        write_length(len, bits);
        if !last {
            bits.put(0, 1); // ISUNCOMPRESSED
        }
        bits.put(0, 1); // NBLTYPESL = 1
        bits.put(0, 1); // NBLTYPESI = 1
        bits.put(0, 1); // NBLTYPESD = 1
        bits.put(0, 2); // NPOSTFIX
        bits.put(0, 4); // NDIRECT
        bits.put(0, 2); // context mode LSB6 (one tree, so it is never used)
        bits.put(0, 1); // NTREESL = 1
        bits.put(0, 1); // NTREESD = 1

        let mut literal_counts = [0u32; LITERALS];
        let mut command_counts = [0u32; COMMANDS];
        let mut distance_counts = [0u32; DISTANCES];
        for &b in &self.literals {
            literal_counts[usize::from(b)] += 1;
        }
        for c in &self.commands {
            command_counts[c.code] += 1;
            if let Some((symbol, _, _)) = c.distance {
                distance_counts[symbol] += 1;
            }
        }
        let literal_code = PrefixCode::store(&literal_counts, LITERALS, bits);
        let command_code = PrefixCode::store(&command_counts, COMMANDS, bits);
        let distance_code = PrefixCode::store(&distance_counts, DISTANCES, bits);

        let mut literals = self.literals.iter();
        for c in &self.commands {
            command_code.put(c.code, bits);
            bits.put(c.insert.0, c.insert.1);
            bits.put(c.copy.0, c.copy.1);
            for &b in literals.by_ref().take(c.literals) {
                literal_code.put(usize::from(b), bits);
            }
            if let Some((symbol, extra, n)) = c.distance {
                distance_code.put(symbol, bits);
                bits.put(extra, n);
            }
        }
    }
}

/// Nibbles for MLEN - 1: 4, 5 or 6 (section 9.2 forbids a zero top nibble
/// beyond four).
fn nibbles(len: usize) -> usize {
    let used = usize::BITS - (len - 1).leading_zeros();
    (used as usize).div_ceil(4).max(4)
}

/// MNIBBLES (4, 5, 6 are 00, 01, 10) and MLEN - 1.
fn write_length(len: usize, bits: &mut BitWriter) {
    let n = nibbles(len);
    bits.put(n as u32 - 4, 2);
    bits.put(len as u32 - 1, 4 * n as u32);
}

/// An uncompressed meta-block; never the last one (section 9.2).
fn write_uncompressed(raw: &[u8], bits: &mut BitWriter) {
    bits.put(0, 1); // ISLAST
    write_length(raw.len(), bits);
    bits.put(1, 1); // ISUNCOMPRESSED
    bits.align();
    bits.out.extend_from_slice(raw);
}

/// ISLAST and ISLASTEMPTY: the stream ends here.
pub fn write_last_empty(bits: &mut BitWriter) {
    bits.put(0b11, 2);
    bits.align();
}

/// An empty metadata meta-block, which ends on a byte boundary: after it
/// every byte written so far can be decoded (section 11.2).
pub fn write_alignment(bits: &mut BitWriter) {
    if !bits.bit_len().is_multiple_of(8) {
        bits.put(0, 1); // ISLAST
        bits.put(0b11, 2); // MNIBBLES = 0: metadata
        bits.put(0, 1); // reserved
        bits.put(0, 2); // MSKIPBYTES = 0
        bits.align();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_codes_cover_their_ranges() {
        for len in 0..30_000u32 {
            let (base, extra) = INSERT[code_for(&INSERT, len)];
            assert!(len >= base && len - base < 1 << extra, "insert {len}");
        }
        for len in 2..30_000u32 {
            let (base, extra) = COPY[code_for(&COPY, len)];
            assert!(len >= base && len - base < 1 << extra, "copy {len}");
        }
    }

    #[test]
    fn command_codes_follow_the_section_5_table() {
        assert_eq!(command_code(0, 0, true), 0);
        assert_eq!(command_code(7, 15, true), 127);
        assert_eq!(command_code(0, 0, false), 128);
        assert_eq!(
            command_code(8, 0, true),
            256,
            "insert 8.. cannot imply the distance"
        );
        assert_eq!(command_code(23, 23, false), 703);
        assert_eq!(command_code(3, 17, false), 384 + (3 << 3) + 1);
    }

    #[test]
    fn distances_use_the_ring_then_the_formula() {
        let mut ring = [4, 11, 15, 16];
        assert_eq!(distance_symbol(&mut ring, 4), (0, 0, 0));
        assert_eq!(ring, [4, 11, 15, 16], "symbol 0 is not pushed");
        assert_eq!(distance_symbol(&mut ring, 15), (2, 0, 0));
        assert_eq!(ring, [15, 4, 11, 15]);
        assert_eq!(distance_symbol(&mut ring, 17), (7, 0, 0), "last + 2");
        // Decode the formula back for a range of distances.
        for d in 1..100_000u32 {
            let mut ring = [1 << 30; 4];
            let (symbol, extra, n) = distance_symbol(&mut ring, d);
            let h = symbol as u32 - 16;
            let bits = 1 + (h >> 1);
            assert_eq!(n, bits);
            let offset = ((2 + (h & 1)) << bits) - 4;
            assert_eq!(offset + extra + 1, d);
        }
    }
}
