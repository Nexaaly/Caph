//! Brotli prefix codes (RFC 7932 section 3): canonical codes, stored either
//! as a simple code (up to four symbols listed outright) or as a complex
//! code (code lengths, run-length coded, under a code-length code).

use crate::{
    bits::BitWriter,
    prefix::{canonical_codes, code_lengths},
};

/// Section 3.5: the longest code a complex prefix code can describe.
const MAX_BITS: u8 = 15;
/// Order in which code-length code lengths are stored (section 3.5).
const STORAGE_ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// The fixed code for code-length code lengths 0..=5 (section 3.5), as
/// (value, bits) in stream order.
const LENGTH_CODE: [(u32, u32); 6] = [
    (0b00, 2),
    (0b0111, 4),
    (0b011, 3),
    (0b10, 2),
    (0b01, 2),
    (0b1111, 4),
];
/// Code-length symbols that repeat: the previous non-zero length (2 extra
/// bits) and zero (3 extra bits).
const REPEAT_PREVIOUS: u8 = 16;
const REPEAT_ZERO: u8 = 17;
/// Section 3.5: before any code length, "the previous length" is 8.
const INITIAL_PREVIOUS: u8 = 8;

/// A prefix code over one alphabet, ready to write symbols with.
pub struct PrefixCode {
    lengths: Vec<u8>,
    /// Bit-reversed canonical codes, for our least-significant-first writer.
    codes: Vec<u16>,
}

impl PrefixCode {
    /// Builds an optimal length-limited code for `counts` and writes its
    /// description to `bits`. `alphabet_size` sets the width of symbols in
    /// a simple code.
    pub fn store(counts: &[u32], alphabet_size: usize, bits: &mut BitWriter) -> PrefixCode {
        let used: Vec<usize> = (0..counts.len()).filter(|&s| counts[s] > 0).collect();
        let mut lengths = vec![0u8; counts.len()];
        if used.len() <= 4 {
            // A lone (or absent) symbol costs no bits at all.
            if used.len() > 1 {
                let found = code_lengths(counts, MAX_BITS);
                lengths.copy_from_slice(&found);
            }
            let symbols = if used.is_empty() { vec![0] } else { used };
            write_simple(&symbols, &lengths, alphabet_size, bits);
        } else {
            lengths = code_lengths(counts, MAX_BITS);
            write_complex(&lengths, bits);
        }
        let codes = canonical_codes(&lengths);
        PrefixCode { lengths, codes }
    }

    pub fn put(&self, symbol: usize, bits: &mut BitWriter) {
        bits.put(
            u32::from(self.codes[symbol]),
            u32::from(self.lengths[symbol]),
        );
    }
}

/// Section 3.4: the symbols, shortest code first; with four symbols the
/// tree-select bit says whether the lengths are 2,2,2,2 or 1,2,3,3.
fn write_simple(symbols: &[usize], lengths: &[u8], alphabet_size: usize, bits: &mut BitWriter) {
    let width = usize::BITS - (alphabet_size - 1).leading_zeros();
    let mut sorted = symbols.to_vec();
    sorted.sort_by_key(|&s| (lengths[s], s));
    bits.put(1, 2);
    bits.put(sorted.len() as u32 - 1, 2);
    for &s in &sorted {
        bits.put(s as u32, width);
    }
    if sorted.len() == 4 {
        bits.put(u32::from(lengths[sorted[0]] == 1), 1);
    }
}

/// Section 3.5: code lengths as a run-length coded sequence under a
/// code-length code, itself stored with the fixed code above.
fn write_complex(lengths: &[u8], bits: &mut BitWriter) {
    let runs = run_length_code(lengths);
    let mut histogram = [0u32; 18];
    for &(symbol, _) in &runs {
        histogram[usize::from(symbol)] += 1;
    }
    let distinct = histogram.iter().filter(|&&c| c > 0).count();
    let (cl_lengths, cl_codes) = if distinct == 1 {
        // One code-length symbol: store all 18 lengths with just it
        // non-zero; the decoder then gives it a zero-length code.
        let mut l = [0u8; 18];
        l[histogram.iter().position(|&c| c > 0).expect("one symbol")] = 1;
        (l, [0u16; 18])
    } else {
        let found = code_lengths(&histogram, 5);
        let mut l = [0u8; 18];
        l.copy_from_slice(&found);
        let codes = canonical_codes(&l);
        let mut c = [0u16; 18];
        c.copy_from_slice(&codes);
        (l, c)
    };

    // Trailing zeros in storage order are omitted (the decoder stops once
    // the code is complete), and HSKIP skips up to three leading zeros.
    let stored = if distinct == 1 {
        18
    } else {
        STORAGE_ORDER
            .iter()
            .rposition(|&s| cl_lengths[s] != 0)
            .expect("non-zero")
            + 1
    };
    let skip = if cl_lengths[STORAGE_ORDER[0]] == 0 && cl_lengths[STORAGE_ORDER[1]] == 0 {
        if cl_lengths[STORAGE_ORDER[2]] == 0 {
            3
        } else {
            2
        }
    } else {
        0
    };
    bits.put(skip, 2);
    for &s in &STORAGE_ORDER[skip as usize..stored] {
        let (value, n) = LENGTH_CODE[usize::from(cl_lengths[s])];
        bits.put(value, n);
    }
    let symbol_bits = |s: u8| {
        if distinct == 1 {
            0
        } else {
            u32::from(cl_lengths[usize::from(s)])
        }
    };
    for (symbol, extra) in runs {
        bits.put(
            u32::from(cl_codes[usize::from(symbol)]),
            symbol_bits(symbol),
        );
        match symbol {
            REPEAT_PREVIOUS => bits.put(u32::from(extra), 2),
            REPEAT_ZERO => bits.put(u32::from(extra), 3),
            _ => {}
        }
    }
}

/// Code lengths as code-length symbols with extra bits, trailing zeros
/// dropped (the reference encoder's `BrotliWriteHuffmanTree`).
fn run_length_code(lengths: &[u8]) -> Vec<(u8, u8)> {
    let end = lengths.iter().rposition(|&l| l != 0).map_or(0, |i| i + 1);
    let mut out = Vec::new();
    let mut previous = INITIAL_PREVIOUS;
    let mut i = 0;
    while i < end {
        let value = lengths[i];
        let run = lengths[i..end].iter().take_while(|&&l| l == value).count();
        if value == 0 {
            repeat_zeros(run, &mut out);
        } else {
            repeat_value(previous, value, run, &mut out);
            previous = value;
        }
        i += run;
    }
    out
}

/// A run of one non-zero length. Code 16 repeats the previous non-zero
/// length; consecutive 16s combine as `4 * (count - 2) + 3..6`, so the
/// count is written as base-4 digits, most significant first.
fn repeat_value(previous: u8, value: u8, mut run: usize, out: &mut Vec<(u8, u8)>) {
    if previous != value {
        out.push((value, 0));
        run -= 1;
    }
    if run == 7 {
        // One literal plus a single 16 beats two 16s here.
        out.push((value, 0));
        run -= 1;
    }
    if run < 3 {
        out.extend(std::iter::repeat_n((value, 0), run));
        return;
    }
    let start = out.len();
    run -= 3;
    loop {
        out.push((REPEAT_PREVIOUS, (run & 3) as u8));
        run >>= 2;
        if run == 0 {
            break;
        }
        run -= 1;
    }
    out[start..].reverse();
}

/// A run of zero lengths with code 17: base-8 digits, as above.
fn repeat_zeros(mut run: usize, out: &mut Vec<(u8, u8)>) {
    if run == 11 {
        out.push((0, 0));
        run -= 1;
    }
    if run < 3 {
        out.extend(std::iter::repeat_n((0, 0), run));
        return;
    }
    let start = out.len();
    run -= 3;
    loop {
        out.push((REPEAT_ZERO, (run & 7) as u8));
        run >>= 3;
        if run == 0 {
            break;
        }
        run -= 1;
    }
    out[start..].reverse();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decoder's side of section 3.5's repeat codes.
    fn expand(runs: &[(u8, u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut previous = INITIAL_PREVIOUS;
        let mut last_repeat: Option<(u8, usize)> = None;
        for &(symbol, extra) in runs {
            match symbol {
                REPEAT_PREVIOUS | REPEAT_ZERO => {
                    let (shift, base) = if symbol == REPEAT_PREVIOUS {
                        (2, 3)
                    } else {
                        (3, 3)
                    };
                    let value = if symbol == REPEAT_PREVIOUS {
                        previous
                    } else {
                        0
                    };
                    let count = match last_repeat {
                        Some((s, c)) if s == symbol => {
                            let new = ((c - 2) << shift) + base + usize::from(extra);
                            out.extend(std::iter::repeat_n(value, new - c));
                            new
                        }
                        _ => {
                            let new = base + usize::from(extra);
                            out.extend(std::iter::repeat_n(value, new));
                            new
                        }
                    };
                    last_repeat = Some((symbol, count));
                }
                length => {
                    out.push(length);
                    if length != 0 {
                        previous = length;
                    }
                    last_repeat = None;
                }
            }
        }
        out
    }

    #[test]
    fn rfc_repeat_example() {
        // Section 3.5: 7, 16 (+11), 16 (+10) expands to 22 lengths of 7.
        assert_eq!(expand(&[(7, 0), (16, 3), (16, 2)]), vec![7; 22]);
        let mut runs = Vec::new();
        repeat_value(0, 7, 22, &mut runs);
        assert_eq!(runs, [(7, 0), (16, 3), (16, 2)]);
    }

    #[test]
    fn run_length_coding_round_trips() {
        for lengths in [
            vec![8u8; 256],
            [
                vec![0; 97],
                vec![3; 1],
                vec![0; 11],
                vec![5; 7],
                vec![0; 200],
                vec![9; 40],
                vec![4],
            ]
            .concat(),
            (0..704)
                .map(|i| if i % 5 == 0 { 0 } else { (i % 13) as u8 + 1 })
                .collect(),
            [vec![8; 3], vec![0; 3], vec![8; 3]].concat(),
        ] {
            let runs = run_length_code(&lengths);
            let end = lengths.iter().rposition(|&l| l != 0).unwrap() + 1;
            assert_eq!(expand(&runs), lengths[..end], "{lengths:?}");
        }
    }
}
