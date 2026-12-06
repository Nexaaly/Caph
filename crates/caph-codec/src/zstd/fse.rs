//! Finite State Entropy (tANS) encoding for zstd (RFC 8878 section 4.1).
//!
//! An FSE table is fully determined by a normalized distribution: counts per
//! symbol that sum to `1 << log`, where -1 means "less than one" (one cell,
//! full state reset). [`Table::new`] builds the same state layout the decoder
//! builds (section 4.1.1: cell spreading, then per-symbol baselines), so the
//! encoder can walk it backwards: given the state the decoder will be in
//! after a symbol, [`Table::step`] finds the state that decodes the symbol and
//! the bits that lead from it to that next state.
//!
//! [`normalize`] turns observed counts into a distribution and
//! [`write_distribution`] serializes one in the table-description format.

use crate::bits::BitWriter;

/// A decoding table, arranged for encoding.
pub struct Table {
    pub log: u32,
    /// Per symbol: cells (with -1 counted as 1), and where its states start in `states`.
    count: Vec<u32>,
    first: Vec<u32>,
    /// Every state, grouped by symbol, ascending within a symbol.
    states: Vec<u16>,
}

impl Table {
    /// Builds the table for `norm` (which must sum to `1 << log`, counting -1 as 1).
    pub fn new(norm: &[i16], log: u32) -> Table {
        let size = 1usize << log;
        let mut symbol_at = vec![0u16; size];
        // Section 4.1.1: "less than 1" symbols take single cells from the end.
        let mut high = size - 1;
        for (s, &n) in norm.iter().enumerate() {
            if n == -1 {
                symbol_at[high] = s as u16;
                high = high.wrapping_sub(1);
            }
        }
        // The rest are spread with a fixed step, skipping those cells.
        let step = (size >> 1) + (size >> 3) + 3;
        let mut pos = 0;
        for (s, &n) in norm.iter().enumerate() {
            for _ in 0..n.max(0) {
                symbol_at[pos] = s as u16;
                pos = (pos + step) & (size - 1);
                while pos > high {
                    pos = (pos + step) & (size - 1);
                }
            }
        }
        debug_assert_eq!(pos, 0, "distribution does not fill the table");

        let count: Vec<u32> = norm
            .iter()
            .map(|&n| if n == -1 { 1 } else { n.max(0) as u32 })
            .collect();
        let mut first = Vec::with_capacity(norm.len());
        let mut total = 0;
        for &c in &count {
            first.push(total);
            total += c;
        }
        let mut cursor = first.clone();
        let mut states = vec![0u16; size];
        for (state, &s) in symbol_at.iter().enumerate() {
            let slot = &mut cursor[usize::from(s)];
            states[*slot as usize] = state as u16;
            *slot += 1;
        }
        Table {
            log,
            count,
            first,
            states,
        }
    }

    /// A state that decodes `symbol`, to end a chain with. It is the symbol's
    /// lowest state, which reads the most bits on its next update: at least
    /// one, as the Huffman weight stream's end-of-stream detection requires.
    pub fn start(&self, symbol: usize) -> u32 {
        u32::from(self.states[self.first[symbol] as usize])
    }

    /// Encodes `symbol` in front of a decoder in `next`: returns the state
    /// that decodes `symbol` and the `(value, bit count)` the decoder reads
    /// to get from it to `next`.
    pub fn step(&self, next: u32, symbol: usize) -> (u32, u32, u32) {
        let count = self.count[symbol];
        debug_assert!(count > 0, "symbol {symbol} is not in the distribution");
        // The decoder's j-th state of this symbol reads nb = log - highbit(count + j)
        // bits and lands in [((count + j) << nb) - size, ((count + j + 1) << nb) - size).
        let v = next + (1 << self.log);
        let max_bits = self.log - (31 - (count.max(2) - 1).leading_zeros());
        let bits = if v >= count << max_bits {
            max_bits
        } else {
            max_bits - 1
        };
        let j = (v >> bits) - count;
        let state = u32::from(self.states[(self.first[symbol] + j) as usize]);
        (state, v & ((1 << bits) - 1), bits)
    }

    /// Estimated bits to code `counts` with this table (unusable symbols make it infinite).
    pub fn cost(&self, counts: &[u32]) -> f64 {
        let mut bits = 0.0;
        for (s, &c) in counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            let cells = self.count.get(s).copied().unwrap_or(0);
            if cells == 0 {
                return f64::INFINITY;
            }
            bits += f64::from(c) * (f64::from(self.log) - f64::from(cells).log2());
        }
        bits
    }
}

/// `FSE_optimalTableLog`: smaller tables for few symbols, but enough cells
/// for every symbol value.
pub fn table_log(max_log: u32, total: usize, max_symbol: usize) -> u32 {
    let highbit = |v: usize| usize::BITS - 1 - v.max(1).leading_zeros();
    let mut log = max_log.min(highbit(total.saturating_sub(1)).saturating_sub(2));
    let min_bits = (highbit(total) + 1).min(highbit(max_symbol) + 2);
    log = log.max(min_bits);
    log.clamp(5, max_log)
}

/// Scales `counts` (at least two nonzero) to a distribution summing to
/// `1 << log` in which every present symbol keeps at least one cell. Rounding
/// error is settled one cell at a time where it costs the fewest bits.
pub fn normalize(counts: &[u32], log: u32) -> Vec<i16> {
    let size = 1u64 << log;
    let total: u64 = counts.iter().map(|&c| u64::from(c)).sum();
    let mut norm: Vec<i16> = counts
        .iter()
        .map(|&c| {
            if c == 0 {
                0
            } else {
                ((u64::from(c) * size + total / 2) / total).max(1) as i16
            }
        })
        .collect();
    let mut sum: i64 = norm.iter().map(|&n| i64::from(n)).sum();
    let bits = |c: u32, n: i16| f64::from(c) * (n as f64).log2();
    while sum != size as i64 {
        let candidates = counts
            .iter()
            .zip(&norm)
            .enumerate()
            .filter(|(_, (c, n))| **c > 0 && (sum < size as i64 || **n > 1));
        let (s, _) = if sum < size as i64 {
            // Grow the symbol that gains the most.
            candidates
                .map(|(s, (&c, &n))| (s, bits(c, n + 1) - bits(c, n)))
                .max_by(|a, b| a.1.total_cmp(&b.1))
        } else {
            // Shrink the symbol that loses the least.
            candidates
                .map(|(s, (&c, &n))| (s, bits(c, n) - bits(c, n - 1)))
                .min_by(|a, b| a.1.total_cmp(&b.1))
        }
        .expect("a symbol can absorb the rounding error");
        let delta = if sum < size as i64 { 1 } else { -1 };
        norm[s] += delta;
        sum += i64::from(delta);
    }
    norm
}

/// Writes a distribution in the table-description format (section 4.1.1),
/// the inverse of the reference `FSE_readNCount`. Returns the bytes written.
pub fn write_distribution(norm: &[i16], log: u32, out: &mut Vec<u8>) -> usize {
    let start = out.len();
    let mut bits = BitWriter::default();
    bits.put(log - 5, 4);
    let mut remaining = (1i32 << log) + 1;
    let mut threshold = 1i32 << log;
    let mut nb = log + 1;
    let mut s = 0;
    let mut previous_zero = false;
    while s < norm.len() && remaining > 1 {
        if previous_zero {
            // Zero probabilities after a zero: a run length in 2-bit flags.
            let run_start = s;
            while norm[s] == 0 {
                s += 1;
            }
            let mut run = s - run_start;
            while run >= 3 {
                bits.put(3, 2);
                run -= 3;
            }
            bits.put(run as u32, 2);
        }
        let n = i32::from(norm[s]);
        s += 1;
        let max = (2 * threshold - 1) - remaining;
        remaining -= n.abs();
        let mut value = n + 1;
        if value >= threshold {
            value += max;
        }
        // Values below `max` need one bit less (Table 20).
        bits.put(value as u32, if value < max { nb - 1 } else { nb });
        previous_zero = value == 1;
        while remaining < threshold {
            nb -= 1;
            threshold >>= 1;
        }
    }
    debug_assert_eq!(remaining, 1, "distribution does not sum to the table size");
    bits.align();
    out.append(&mut bits.out);
    out.len() - start
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decoder side of section 4.1.1, to check `Table` against: each
    /// state's symbol, bit count and baseline.
    fn decode_table(norm: &[i16], log: u32) -> Vec<(usize, u32, u32)> {
        let table = Table::new(norm, log);
        let size = 1u32 << log;
        let mut cells = vec![(0usize, 0u32, 0u32); size as usize];
        for (s, &n) in norm.iter().enumerate() {
            let count = if n == -1 { 1 } else { n.max(0) as u32 };
            for j in 0..count {
                let state = table.states[(table.first[s] + j) as usize];
                let next = count + j;
                let nb = log - (31 - next.leading_zeros());
                cells[usize::from(state)] = (s, nb, (next << nb) - size);
            }
        }
        cells
    }

    #[test]
    fn rfc_baseline_example() {
        // Section 4.1.1, Table 21: a probability of 5 at accuracy log 7.
        let norm = [5i16, 123];
        let cells = decode_table(&norm, 7);
        let mut mine: Vec<(u32, u32)> = cells
            .iter()
            .filter(|c| c.0 == 0)
            .map(|c| (c.1, c.2))
            .collect();
        mine.sort_by_key(|&(_, base)| base);
        assert_eq!(mine, [(4, 0), (4, 16), (5, 32), (5, 64), (5, 96)]);
    }

    #[test]
    fn predefined_tables_match_appendix_a() {
        // RFC 8878 Appendix A.1 (spot checks) and A.3 (the whole offset table).
        let ll = decode_table(&super::super::block::LL_DEFAULT, 6);
        assert_eq!(ll[0], (0, 4, 0));
        assert_eq!(ll[1], (0, 4, 16));
        assert_eq!(ll[2], (1, 5, 32));
        assert_eq!(ll[17], (25, 5, 32));
        assert_eq!(ll[63], (32, 6, 0));
        let of_symbols = [
            0, 6, 9, 15, 21, 3, 7, 12, 18, 23, 5, 8, 14, 20, 2, 7, 11, 17, 22, 4, 8, 13, 19, 1, 6,
            10, 16, 28, 27, 26, 25, 24,
        ];
        let of = decode_table(&super::super::block::OF_DEFAULT, 5);
        for (state, &(symbol, bits, base)) in of.iter().enumerate() {
            assert_eq!(symbol, of_symbols[state], "state {state}");
            let wide = [6, 7, 8].contains(&symbol);
            assert_eq!(bits, if wide { 4 } else { 5 }, "state {state}");
            let second = [15, 20, 24].contains(&state);
            assert_eq!(base, if second { 16 } else { 0 }, "state {state}");
        }
    }

    #[test]
    fn step_inverts_the_decoder() {
        let norm = normalize(&[90, 1, 30, 0, 7, 400, 2], 7);
        assert_eq!(norm.iter().map(|&n| i32::from(n)).sum::<i32>(), 128);
        let table = Table::new(&norm, 7);
        let cells = decode_table(&norm, 7);
        for symbol in [0usize, 1, 2, 4, 5, 6] {
            for next in 0..128u32 {
                let (state, value, bits) = table.step(next, symbol);
                let (s, nb, base) = cells[state as usize];
                assert_eq!((s, nb), (symbol, bits));
                assert_eq!(base + value, next);
            }
        }
    }

    #[test]
    fn normalization_keeps_rare_symbols() {
        let norm = normalize(&[1_000_000, 1, 1, 0, 1], 6);
        assert_eq!(norm.iter().map(|&n| i32::from(n)).sum::<i32>(), 64);
        assert!(norm[1] >= 1 && norm[2] >= 1 && norm[4] >= 1 && norm[3] == 0);
    }

    #[test]
    fn distribution_header_matches_the_predefined_example() {
        // A distribution written then read back by a straightforward port of
        // FSE_readNCount must give the same counts.
        for (norm, log) in [
            (normalize(&[5, 0, 0, 0, 0, 9, 1, 0, 0, 0, 0, 0, 0, 3], 6), 6),
            (super::super::block::LL_DEFAULT.to_vec(), 6),
            (super::super::block::OF_DEFAULT.to_vec(), 5),
        ] {
            let mut out = Vec::new();
            write_distribution(&norm, log, &mut out);
            let (read, read_log, used) = read_distribution(&out);
            assert_eq!(read_log, log);
            assert_eq!(used, out.len());
            let trimmed: Vec<i16> = {
                let last = norm.iter().rposition(|&n| n != 0).unwrap();
                norm[..=last].to_vec()
            };
            assert_eq!(read, trimmed);
        }
    }

    /// Test-only port of the reference `FSE_readNCount`.
    fn read_distribution(input: &[u8]) -> (Vec<i16>, u32, usize) {
        let mut bitpos = 0usize;
        let read = |bitpos: &mut usize, n: usize| -> u32 {
            let mut v = 0u32;
            for k in 0..n {
                let bit = (input[(*bitpos + k) / 8] >> ((*bitpos + k) % 8)) & 1;
                v |= u32::from(bit) << k;
            }
            *bitpos += n;
            v
        };
        let peek = |bitpos: usize, n: usize| -> u32 {
            let mut v = 0u32;
            for k in 0..n {
                let i = (bitpos + k) / 8;
                let bit = if i < input.len() {
                    (input[i] >> ((bitpos + k) % 8)) & 1
                } else {
                    0
                };
                v |= u32::from(bit) << k;
            }
            v
        };
        let log = read(&mut bitpos, 4) + 5;
        let mut remaining = (1i32 << log) + 1;
        let mut threshold = 1i32 << log;
        let mut nb = log as usize + 1;
        let mut norm = Vec::new();
        let mut previous_zero = false;
        while remaining > 1 {
            if previous_zero {
                loop {
                    let r = read(&mut bitpos, 2);
                    norm.extend(std::iter::repeat_n(0, r as usize));
                    if r != 3 {
                        break;
                    }
                }
            }
            let max = (2 * threshold - 1) - remaining;
            let low = peek(bitpos, nb - 1) as i32;
            let mut count = if low < max {
                bitpos += nb - 1;
                low
            } else {
                let v = peek(bitpos, nb) as i32;
                bitpos += nb;
                if v >= threshold { v - max } else { v }
            };
            count -= 1;
            remaining -= count.abs();
            norm.push(count as i16);
            previous_zero = count == 0;
            while remaining < threshold {
                nb -= 1;
                threshold >>= 1;
            }
        }
        (norm, log, bitpos.div_ceil(8))
    }
}
