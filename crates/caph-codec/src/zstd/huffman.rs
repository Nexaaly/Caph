//! Huffman-coded literals for zstd (RFC 8878 sections 3.1.1.3.1 and 4.2).
//!
//! Codes are at most 11 bits and complete. The tree is described by weights
//! (`max_bits + 1 - length`) for every symbol below the last present one;
//! the last weight is implied. Weights go either directly (4 bits each, only
//! when the last symbol is at most 128) or FSE-compressed with two
//! interleaved states, whichever is smaller.
//!
//! Code values are canonical in zstd's order, the reverse of DEFLATE's:
//! sorted by (weight, symbol), longest codes get the lowest values
//! (section 4.2.1.3). Streams are written last symbol first so the decoder,
//! reading backwards, meets the first symbol first.

use super::fse;
use crate::{bits::BitWriter, prefix::code_lengths};

const MAX_BITS: u8 = 11;
/// Section 4.2.1.2: FSE-compressed weights use at most accuracy log 6.
const WEIGHT_MAX_LOG: u32 = 6;

pub struct Code {
    lengths: [u8; 256],
    codes: [u16; 256],
    /// The last present symbol, whose weight the decoder deduces.
    last: usize,
    max_bits: u8,
}

impl Code {
    /// A code for these symbol counts; `None` with fewer than two symbols
    /// (a single repeated byte is an RLE literals block instead).
    pub fn build(counts: &[u32; 256]) -> Option<Code> {
        let last = counts.iter().rposition(|&c| c > 0)?;
        if counts.iter().filter(|&&c| c > 0).count() < 2 {
            return None;
        }
        let used = code_lengths(&counts[..=last], MAX_BITS);
        let mut lengths = [0u8; 256];
        lengths[..=last].copy_from_slice(&used);
        let max_bits = *used.iter().max().expect("two symbols");
        // Section 4.2.1.3: distribute codes by ascending weight, then symbol.
        let mut order: Vec<usize> = (0..=last).filter(|&s| lengths[s] > 0).collect();
        order.sort_by_key(|&s| (std::cmp::Reverse(lengths[s]), s));
        let mut codes = [0u16; 256];
        let mut start = 0u32;
        for s in order {
            let weight = u32::from(max_bits + 1 - lengths[s]);
            codes[s] = (start >> (weight - 1)) as u16;
            start += 1 << (weight - 1);
        }
        debug_assert_eq!(start, 1 << max_bits, "the code is complete");
        Some(Code {
            lengths,
            codes,
            last,
            max_bits,
        })
    }

    fn weight(&self, symbol: usize) -> u8 {
        match self.lengths[symbol] {
            0 => 0,
            len => self.max_bits + 1 - len,
        }
    }

    /// Bytes of Huffman-coded payload for `counts` (without stream padding).
    pub fn payload_len(&self, counts: &[u32; 256]) -> usize {
        let bits: u64 = counts
            .iter()
            .zip(&self.lengths)
            .map(|(&c, &l)| u64::from(c) * u64::from(l))
            .sum();
        bits.div_ceil(8) as usize
    }

    /// Writes the tree description (section 4.2.1). `None` if it cannot be
    /// described: more than 128 weights, and too uniform or too large for FSE.
    pub fn write_description(&self, out: &mut Vec<u8>) -> Option<usize> {
        let weights: Vec<u8> = (0..self.last).map(|s| self.weight(s)).collect();
        let mut compressed = Vec::new();
        let fse_ok = compress_weights(&weights, &mut compressed).is_some();
        let direct_len = (weights.len() <= 128).then(|| 1 + weights.len().div_ceil(2));
        let start = out.len();
        match (fse_ok, direct_len) {
            (true, direct) if direct.is_none_or(|d| compressed.len() + 1 < d) => {
                out.push(compressed.len() as u8);
                out.extend_from_slice(&compressed);
            }
            (_, Some(_)) => {
                // headerByte - 127 weights, two per byte, high nibble first.
                out.push(127 + weights.len() as u8);
                for pair in weights.chunks(2) {
                    out.push(pair[0] << 4 | pair.get(1).copied().unwrap_or(0));
                }
            }
            _ => return None,
        }
        Some(out.len() - start)
    }

    /// Writes one Huffman-coded stream (section 4.2.2).
    pub fn write_stream(&self, literals: &[u8], out: &mut Vec<u8>) {
        let mut bits = BitWriter::default();
        std::mem::swap(&mut bits.out, out);
        for &b in literals.iter().rev() {
            let s = usize::from(b);
            bits.put(u32::from(self.codes[s]), u32::from(self.lengths[s]));
        }
        bits.put(1, 1);
        bits.align();
        std::mem::swap(&mut bits.out, out);
    }
}

/// FSE-compresses Huffman weights (section 4.2.1.2); `None` when FSE cannot
/// describe them (a single weight value) or the result would not fit the
/// 7-bit header.
fn compress_weights(weights: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let n = weights.len();
    if n < 2 {
        return None;
    }
    let mut counts = [0u32; MAX_BITS as usize + 1];
    for &w in weights {
        counts[usize::from(w)] += 1;
    }
    let max_weight = counts.iter().rposition(|&c| c > 0)?;
    if counts.iter().filter(|&&c| c > 0).count() < 2 {
        return None;
    }
    let log = fse::table_log(WEIGHT_MAX_LOG, n, max_weight);
    let norm = fse::normalize(&counts[..=max_weight], log);
    fse::write_distribution(&norm, log, out);
    let table = fse::Table::new(&norm, log);

    // Two states share the table: state 1 codes even indexes, state 2 odd.
    // Both chains end at their last symbol; the decoder then notices the end
    // when the update after weight n-2 runs past the stream, which needs that
    // state to read at least one bit (`Table::start` guarantees it).
    let mut bits = BitWriter::default();
    let mut state = [0u32; 2];
    for i in (0..n).rev() {
        let symbol = usize::from(weights[i]);
        if i >= n - 2 {
            state[i % 2] = table.start(symbol);
        } else {
            let (s, value, count) = table.step(state[i % 2], symbol);
            bits.put(value, count);
            state[i % 2] = s;
        }
    }
    bits.put(state[1], log);
    bits.put(state[0], log);
    bits.put(1, 1);
    bits.align();
    out.append(&mut bits.out);
    (out.len() < 128).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_follow_the_rfc_example() {
        // Section 4.2.1.3, Table 25: weights 4,3,2,0,1,1 give codes
        // 1, 01, 001, -, 0000, 0001.
        let mut counts = [0u32; 256];
        counts[..6].copy_from_slice(&[40, 20, 10, 0, 5, 5]);
        let code = Code::build(&counts).unwrap();
        assert_eq!(&code.lengths[..6], &[1, 2, 3, 0, 4, 4]);
        assert_eq!(&code.codes[..6], &[0b1, 0b01, 0b001, 0, 0b0000, 0b0001]);
        let weights: Vec<u8> = (0..code.last).map(|s| code.weight(s)).collect();
        assert_eq!(weights, [4, 3, 2, 0, 1]);
    }

    #[test]
    fn rfc_stream_example() {
        // Section 4.2.2: "0145" under that code. The RFC's table has 4 and 5
        // swapped relative to Table 25 (a known erratum); with Table 25's codes
        // the stream is 5 (0001), 4 (0000), 1 (01), 0 (1), then the end bit.
        let mut counts = [0u32; 256];
        counts[..6].copy_from_slice(&[40, 20, 10, 0, 5, 5]);
        let code = Code::build(&counts).unwrap();
        let mut out = Vec::new();
        code.write_stream(&[0, 1, 4, 5], &mut out);
        assert_eq!(out, [0b0000_0001, 0b0000_1101]);
    }

    #[test]
    fn uniform_bytes_cannot_be_described() {
        // 256 symbols of equal weight: too many for direct weights, one value for FSE.
        let counts = [7u32; 256];
        let code = Code::build(&counts).unwrap();
        assert!(code.write_description(&mut Vec::new()).is_none());
    }
}
