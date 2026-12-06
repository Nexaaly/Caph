//! DEFLATE compression (RFC 1951) for `encode gzip`, streaming.
//!
//! The matcher is zlib's "lazy" algorithm at its default level: a 32 KiB
//! sliding window, 3-byte hash chains, and one step of lazy evaluation
//! (a match is only taken if the next position does not start a longer one).
//! Each block is written in whichever form is smallest: stored, fixed
//! Huffman, or dynamic Huffman with length-limited canonical codes.
//!
//! [`Deflater::flush`] ends the output on a byte boundary with an empty
//! stored block (zlib's `Z_SYNC_FLUSH`), so a proxied stream such as SSE can
//! be decoded up to that point without waiting for more input.
//!
//! Every Huffman code we emit is complete (Kraft sum exactly one), and both
//! trees always have at least two codes, which strict inflaters like zlib's
//! require.

use crate::{
    bits::BitWriter,
    lz::common_prefix,
    prefix::{canonical_codes, code_lengths},
};

const WSIZE: usize = 1 << 15;
const WMASK: usize = WSIZE - 1;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
/// Farthest back a match may start, leaving room for the lookahead.
const MAX_DIST: usize = WSIZE - MIN_LOOKAHEAD;
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
/// A 3-byte match farther away than this costs more than three literals.
const TOO_FAR: usize = 4096;
// zlib's level 6 parameters.
const GOOD_LENGTH: usize = 8;
const MAX_LAZY: usize = 16;
const NICE_LENGTH: usize = 128;
const MAX_CHAIN: usize = 128;
const SYMBOLS_PER_BLOCK: usize = 16 * 1024;
const MAX_BITS: u8 = 15;
const MAX_CODE_LENGTH_BITS: u8 = 7;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order in which code-length code lengths are sent (section 3.2.7).
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// A literal (`dist == 0`, `value` is the byte) or a match (`value` is the
/// length, 3 to 258, and `dist` the distance, 1 to 32768).
#[derive(Clone, Copy, Debug)]
struct Symbol {
    value: u16,
    dist: u16,
}

pub struct Deflater {
    window: Box<[u8]>,
    /// Most recent window position per hash, 0 meaning none.
    head: Box<[u16]>,
    /// Previous position with the same hash, indexed by position & WMASK.
    prev: Box<[u16]>,
    strstart: usize,
    lookahead: usize,
    /// Where the current block's raw bytes start; negative once slid away.
    block_start: isize,
    match_length: usize,
    match_start: usize,
    prev_length: usize,
    prev_match: usize,
    match_available: bool,
    symbols: Vec<Symbol>,
    bits: BitWriter,
    finished: bool,
}

impl Default for Deflater {
    fn default() -> Self {
        Deflater::new()
    }
}

impl Deflater {
    pub fn new() -> Deflater {
        Deflater {
            window: vec![0; 2 * WSIZE].into_boxed_slice(),
            head: vec![0; HASH_SIZE].into_boxed_slice(),
            prev: vec![0; WSIZE].into_boxed_slice(),
            strstart: 0,
            lookahead: 0,
            block_start: 0,
            match_length: MIN_MATCH - 1,
            match_start: 0,
            prev_length: MIN_MATCH - 1,
            prev_match: 0,
            match_available: false,
            symbols: Vec::with_capacity(SYMBOLS_PER_BLOCK),
            bits: BitWriter::default(),
            finished: false,
        }
    }

    /// Compresses `input`, appending whatever output is ready to `out`. Some
    /// input may stay buffered until more arrives or [`flush`](Self::flush).
    pub fn write(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        assert!(!self.finished, "write after finish");
        while !input.is_empty() {
            self.fill(&mut input);
            self.compress(false);
        }
        out.append(&mut self.bits.out);
    }

    /// Emits everything written so far and aligns to a byte boundary, so the
    /// output decodes up to here (a sync flush).
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        assert!(!self.finished, "flush after finish");
        self.compress(true);
        self.flush_block(false);
        // An empty stored block: 3 header bits, alignment, LEN=0, NLEN=0xffff.
        self.bits.put(0, 3);
        self.bits.align();
        self.bits.out.extend_from_slice(&[0, 0, 0xff, 0xff]);
        out.append(&mut self.bits.out);
    }

    /// Emits the final block. The deflater accepts no more input afterwards.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        assert!(!self.finished, "finish twice");
        self.compress(true);
        self.flush_block(true);
        self.bits.align();
        self.finished = true;
        out.append(&mut self.bits.out);
    }

    /// Copies as much of `input` as fits into the window, sliding it first
    /// when the current position nears the end.
    fn fill(&mut self, input: &mut &[u8]) {
        if self.strstart >= WSIZE + MAX_DIST {
            self.slide();
        }
        let free = 2 * WSIZE - self.strstart - self.lookahead;
        let n = free.min(input.len());
        let at = self.strstart + self.lookahead;
        self.window[at..at + n].copy_from_slice(&input[..n]);
        self.lookahead += n;
        *input = &input[n..];
    }

    fn slide(&mut self) {
        self.window.copy_within(WSIZE.., 0);
        self.strstart -= WSIZE;
        self.match_start = self.match_start.saturating_sub(WSIZE);
        self.block_start -= WSIZE as isize;
        for entry in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *entry = entry.saturating_sub(WSIZE as u16);
        }
    }

    fn hash(&self, pos: usize) -> usize {
        let w = &self.window;
        let key = u32::from(w[pos]) | u32::from(w[pos + 1]) << 8 | u32::from(w[pos + 2]) << 16;
        (key.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
    }

    /// Links `pos` into its hash chain; returns the previous chain head.
    fn insert(&mut self, pos: usize) -> usize {
        let h = self.hash(pos);
        let head = self.head[h];
        self.prev[pos & WMASK] = head;
        self.head[h] = pos as u16;
        usize::from(head)
    }

    /// zlib's `longest_match`: walks the chain from `cur` for the longest
    /// match at `strstart`, bounded by the lookahead.
    fn longest_match(&self, mut cur: usize) -> (usize, usize) {
        let mut chain = if self.prev_length >= GOOD_LENGTH {
            MAX_CHAIN >> 2
        } else {
            MAX_CHAIN
        };
        let limit = self.strstart.saturating_sub(MAX_DIST);
        let scan_len = MAX_MATCH.min(self.lookahead);
        let nice = NICE_LENGTH.min(scan_len);
        let scan = &self.window[self.strstart..self.strstart + scan_len];
        let mut best_len = self.prev_length;
        let mut best_start = self.match_start;
        loop {
            if cur <= limit {
                break;
            }
            let candidate = &self.window[cur..cur + scan_len];
            if best_len < scan_len && candidate[best_len] == scan[best_len] {
                let len = common_prefix(candidate, scan);
                if len > best_len {
                    best_len = len;
                    best_start = cur;
                    if len >= nice {
                        break;
                    }
                }
            }
            chain -= 1;
            if chain == 0 {
                break;
            }
            cur = usize::from(self.prev[cur & WMASK]);
        }
        (best_len.min(self.lookahead), best_start)
    }

    /// zlib's `deflate_slow`. Without `flush`, stops while the lookahead is
    /// too short to find full-length matches.
    fn compress(&mut self, flush: bool) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD && !flush {
                return;
            }
            if self.lookahead == 0 {
                break;
            }
            let hash_head = if self.lookahead >= MIN_MATCH {
                self.insert(self.strstart)
            } else {
                0
            };
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head != 0
                && self.prev_length < MAX_LAZY
                && self.strstart - hash_head <= MAX_DIST
            {
                let (length, start) = self.longest_match(hash_head);
                self.match_length = length;
                self.match_start = start;
                if self.match_length == MIN_MATCH && self.strstart - self.match_start > TOO_FAR {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                // The previous position's match is at least as good: take it.
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                self.symbols.push(Symbol {
                    value: self.prev_length as u16,
                    dist: (self.strstart - 1 - self.prev_match) as u16,
                });
                self.lookahead -= self.prev_length - 1;
                for _ in 0..self.prev_length - 2 {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert(self.strstart);
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if self.symbols.len() >= SYMBOLS_PER_BLOCK {
                    self.flush_block(false);
                }
            } else if self.match_available {
                self.symbols.push(Symbol {
                    value: u16::from(self.window[self.strstart - 1]),
                    dist: 0,
                });
                if self.symbols.len() >= SYMBOLS_PER_BLOCK {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            self.symbols.push(Symbol {
                value: u16::from(self.window[self.strstart - 1]),
                dist: 0,
            });
            self.match_available = false;
        }
    }

    /// Writes the pending symbols as one block covering
    /// `window[block_start..strstart]`.
    fn flush_block(&mut self, last: bool) {
        let raw = (self.block_start >= 0).then_some(self.block_start as usize..self.strstart);
        let symbols = std::mem::take(&mut self.symbols);
        write_block(&mut self.bits, &symbols, raw.map(|r| &self.window[r]), last);
        self.symbols = symbols;
        self.symbols.clear();
        self.block_start = self.strstart as isize;
    }
}

/// One-shot compression.
pub fn deflate(input: &[u8]) -> Vec<u8> {
    let mut deflater = Deflater::new();
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    deflater.write(input, &mut out);
    deflater.finish(&mut out);
    out
}

/// Length code index (0..=28) for each match length 3..=258, at `length - 3`.
const LENGTH_CODE: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut code = 0;
    while code < 29 {
        let base = LENGTH_BASE[code] as usize - 3;
        let span = if code == 28 {
            1
        } else {
            1 << LENGTH_EXTRA[code]
        };
        let mut i = 0;
        while i < span {
            table[base + i] = code as u8;
            i += 1;
        }
        code += 1;
    }
    table
};

/// zlib's distance table: `d - 1` below 256 indexes it directly, larger
/// distances use `256 + ((d - 1) >> 7)`, since every code there spans a
/// multiple of 128.
const DIST_CODE: [u8; 512] = {
    let mut table = [0u8; 512];
    let mut code = 0;
    while code < 30 {
        let base = DIST_BASE[code] as usize - 1;
        let span = 1usize << DIST_EXTRA[code];
        let mut v = base;
        while v < base + span {
            if v < 256 {
                table[v] = code as u8;
            } else {
                table[256 + (v >> 7)] = code as u8;
            }
            v += 1;
        }
        code += 1;
    }
    table
};

fn length_code(length: u16) -> usize {
    usize::from(LENGTH_CODE[usize::from(length) - 3])
}

fn dist_code(dist: u16) -> usize {
    let d = usize::from(dist) - 1;
    usize::from(if d < 256 {
        DIST_CODE[d]
    } else {
        DIST_CODE[256 + (d >> 7)]
    })
}

fn write_block(bits: &mut BitWriter, symbols: &[Symbol], raw: Option<&[u8]>, last: bool) {
    let mut lit_freq = [0u32; 286];
    let mut dist_freq = [0u32; 30];
    for s in symbols {
        if s.dist == 0 {
            lit_freq[usize::from(s.value)] += 1;
        } else {
            lit_freq[257 + length_code(s.value)] += 1;
            dist_freq[dist_code(s.dist)] += 1;
        }
    }
    lit_freq[256] = 1;
    let lit_lens = code_lengths(&lit_freq, MAX_BITS);
    let dist_lens = code_lengths(&dist_freq, MAX_BITS);
    let header = DynamicHeader::new(&lit_lens, &dist_lens);

    let extra_bits: u64 = symbols
        .iter()
        .filter(|s| s.dist != 0)
        .map(|s| u64::from(LENGTH_EXTRA[length_code(s.value)] + DIST_EXTRA[dist_code(s.dist)]))
        .sum();
    let cost = |lit: &[u8], dist: &[u8]| -> u64 {
        let symbol_bits: u64 = lit_freq
            .iter()
            .zip(lit)
            .map(|(&f, &l)| u64::from(f) * u64::from(l))
            .sum::<u64>()
            + dist_freq
                .iter()
                .zip(dist)
                .map(|(&f, &l)| u64::from(f) * u64::from(l))
                .sum::<u64>();
        symbol_bits + extra_bits
    };
    let (fixed_lit, fixed_dist) = fixed_lengths();
    let fixed_cost = 3 + cost(&fixed_lit, &fixed_dist);
    let dynamic_cost = 3 + header.cost() + cost(&lit_lens, &dist_lens);
    let stored_cost = raw.map(|r| {
        // Header plus alignment, then LEN/NLEN and the bytes, per 64 KiB chunk.
        let chunks = r.len().div_ceil(65_535).max(1) as u64;
        chunks * (3 + 7 + 32) + 8 * r.len() as u64
    });

    if let Some(raw) = raw
        && stored_cost.is_some_and(|c| c < fixed_cost.min(dynamic_cost))
    {
        write_stored(bits, raw, last);
    } else if fixed_cost <= dynamic_cost {
        bits.put(u32::from(last), 1);
        bits.put(1, 2);
        write_symbols(bits, symbols, &fixed_lit, &fixed_dist);
    } else {
        bits.put(u32::from(last), 1);
        bits.put(2, 2);
        header.write(bits);
        write_symbols(bits, symbols, &lit_lens, &dist_lens);
    }
}

fn write_stored(bits: &mut BitWriter, raw: &[u8], last: bool) {
    let mut chunks = raw.chunks(65_535).peekable();
    if chunks.peek().is_none() {
        bits.put(u32::from(last), 1);
        bits.put(0, 2);
        bits.align();
        bits.out.extend_from_slice(&[0, 0, 0xff, 0xff]);
        return;
    }
    while let Some(chunk) = chunks.next() {
        let final_chunk = last && chunks.peek().is_none();
        bits.put(u32::from(final_chunk), 1);
        bits.put(0, 2);
        bits.align();
        let len = chunk.len() as u16;
        bits.out.extend_from_slice(&len.to_le_bytes());
        bits.out.extend_from_slice(&(!len).to_le_bytes());
        bits.out.extend_from_slice(chunk);
    }
}

fn write_symbols(bits: &mut BitWriter, symbols: &[Symbol], lit_lens: &[u8], dist_lens: &[u8]) {
    let lit_codes = canonical_codes(lit_lens);
    let dist_codes = canonical_codes(dist_lens);
    for s in symbols {
        if s.dist == 0 {
            let i = usize::from(s.value);
            bits.put(u32::from(lit_codes[i]), u32::from(lit_lens[i]));
        } else {
            let lc = length_code(s.value);
            bits.put(
                u32::from(lit_codes[257 + lc]),
                u32::from(lit_lens[257 + lc]),
            );
            bits.put(
                u32::from(s.value - LENGTH_BASE[lc]),
                u32::from(LENGTH_EXTRA[lc]),
            );
            let dc = dist_code(s.dist);
            bits.put(u32::from(dist_codes[dc]), u32::from(dist_lens[dc]));
            bits.put(u32::from(s.dist - DIST_BASE[dc]), u32::from(DIST_EXTRA[dc]));
        }
    }
    bits.put(u32::from(lit_codes[256]), u32::from(lit_lens[256]));
}

/// The fixed code lengths of section 3.2.6.
fn fixed_lengths() -> ([u8; 288], [u8; 30]) {
    let mut lit = [8u8; 288];
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    (lit, [5u8; 30])
}

/// The code-length code and run-length encoding of a dynamic block's trees.
struct DynamicHeader {
    hlit: usize,
    hdist: usize,
    hclen: usize,
    cl_lens: Vec<u8>,
    /// (symbol 0..=18, extra value, extra bit count)
    runs: Vec<(u8, u8, u8)>,
}

impl DynamicHeader {
    fn new(lit_lens: &[u8], dist_lens: &[u8]) -> DynamicHeader {
        let hlit = (257..=286)
            .rev()
            .find(|&n| lit_lens[n - 1] != 0)
            .unwrap_or(257);
        let hdist = (1..=30).rev().find(|&n| dist_lens[n - 1] != 0).unwrap_or(1);
        let all: Vec<u8> = lit_lens[..hlit]
            .iter()
            .chain(&dist_lens[..hdist])
            .copied()
            .collect();
        let runs = run_lengths(&all);
        let mut freq = [0u32; 19];
        for &(symbol, _, _) in &runs {
            freq[usize::from(symbol)] += 1;
        }
        let cl_lens = code_lengths(&freq, MAX_CODE_LENGTH_BITS);
        let hclen = (4..=19)
            .rev()
            .find(|&n| cl_lens[CODE_LENGTH_ORDER[n - 1]] != 0)
            .unwrap_or(4);
        DynamicHeader {
            hlit,
            hdist,
            hclen,
            cl_lens,
            runs,
        }
    }

    fn cost(&self) -> u64 {
        14 + 3 * self.hclen as u64
            + self
                .runs
                .iter()
                .map(|&(s, _, extra)| u64::from(self.cl_lens[usize::from(s)] + extra))
                .sum::<u64>()
    }

    fn write(&self, bits: &mut BitWriter) {
        bits.put((self.hlit - 257) as u32, 5);
        bits.put((self.hdist - 1) as u32, 5);
        bits.put((self.hclen - 4) as u32, 4);
        for &symbol in &CODE_LENGTH_ORDER[..self.hclen] {
            bits.put(u32::from(self.cl_lens[symbol]), 3);
        }
        let codes = canonical_codes(&self.cl_lens);
        for &(symbol, value, extra) in &self.runs {
            let s = usize::from(symbol);
            bits.put(u32::from(codes[s]), u32::from(self.cl_lens[s]));
            bits.put(u32::from(value), u32::from(extra));
        }
    }
}

/// Run-length encodes code lengths with symbols 16 (repeat previous 3-6),
/// 17 (zeros 3-10) and 18 (zeros 11-138).
fn run_lengths(lengths: &[u8]) -> Vec<(u8, u8, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lengths.len() {
        let value = lengths[i];
        let run = lengths[i..].iter().take_while(|&&l| l == value).count();
        let mut left = run;
        if value == 0 {
            while left >= 11 {
                let n = left.min(138);
                out.push((18, (n - 11) as u8, 7));
                left -= n;
            }
            if left >= 3 {
                out.push((17, (left - 3) as u8, 3));
                left = 0;
            }
            out.extend(std::iter::repeat_n((0, 0, 0), left));
        } else {
            out.push((value, 0, 0));
            left -= 1;
            while left >= 3 {
                let n = left.min(6);
                out.push((16, (n - 3) as u8, 2));
                left -= n;
            }
            out.extend(std::iter::repeat_n((value, 0, 0), left));
        }
        i += run;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::inflate;

    fn round_trip(input: &[u8]) -> Vec<u8> {
        let compressed = deflate(input);
        assert_eq!(inflate(&compressed).unwrap(), input, "len {}", input.len());
        compressed
    }

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn text(len: usize) -> Vec<u8> {
        let words = [
            "caph ",
            "proxy ",
            "certificate ",
            "the ",
            "a ",
            "request ",
            "header\n",
            "{\"id\":",
            "42,",
            "\"name\":\"",
            "ok\"}",
            "<div class=\"card\">",
            "</div>\n",
        ];
        let mut out = Vec::with_capacity(len);
        let mut x = 7u64;
        while out.len() < len {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.extend_from_slice(words[(x >> 33) as usize % words.len()].as_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn round_trips_edge_sizes() {
        for len in [
            0, 1, 2, 3, 4, 257, 258, 259, 262, 4095, 32_767, 32_768, 32_769, 65_536,
        ] {
            round_trip(&text(len));
            round_trip(&pseudo_random(len, len as u64 + 1));
            round_trip(&vec![b'a'; len]);
        }
    }

    #[test]
    fn compresses_text_and_does_not_expand_noise_much() {
        let input = text(200_000);
        let compressed = round_trip(&input);
        assert!(
            compressed.len() < input.len() / 3,
            "{} bytes",
            compressed.len()
        );
        let noise = pseudo_random(200_000, 99);
        let compressed = round_trip(&noise);
        assert!(
            compressed.len() < noise.len() + noise.len() / 100 + 64,
            "stored blocks cap growth"
        );
        let runs = vec![0u8; 1 << 20];
        assert!(
            round_trip(&runs).len() < 2_000,
            "long runs become repeated max-length matches"
        );
    }

    #[test]
    fn streaming_with_flushes_matches_the_input() {
        let input = text(150_000);
        for chunk in [1, 7, 1000, 40_000] {
            let mut deflater = Deflater::new();
            let mut out = Vec::new();
            for (i, part) in input.chunks(chunk).enumerate() {
                deflater.write(part, &mut out);
                if i % 5 == 0 {
                    let before = out.len();
                    deflater.flush(&mut out);
                    // Everything so far decodes once flushed.
                    assert_eq!(&out[out.len() - 4..], &[0, 0, 0xff, 0xff]);
                    assert!(out.len() > before);
                }
            }
            deflater.finish(&mut out);
            assert_eq!(inflate(&out).unwrap(), input, "chunk {chunk}");
        }
    }

    #[test]
    fn code_tables_match_the_rfc_ranges() {
        for length in 3..=258u16 {
            let c = length_code(length);
            let span = if c == 28 { 1 } else { 1 << LENGTH_EXTRA[c] };
            assert!(
                (LENGTH_BASE[c]..LENGTH_BASE[c] + span).contains(&length),
                "{length}"
            );
        }
        for dist in 1..=32_768u32 {
            let c = dist_code(dist as u16);
            let base = u32::from(DIST_BASE[c]);
            assert!(
                (base..base + (1 << DIST_EXTRA[c])).contains(&dist),
                "{dist}"
            );
        }
    }

    #[test]
    fn run_length_encoding_round_trips() {
        let lengths: Vec<u8> =
            [vec![8; 20], vec![0; 150], vec![5; 3], vec![0; 7], vec![9]].concat();
        let mut decoded = Vec::new();
        for (symbol, value, _) in run_lengths(&lengths) {
            match symbol {
                16 => {
                    let last = *decoded.last().unwrap();
                    decoded.extend(std::iter::repeat_n(last, 3 + usize::from(value)));
                }
                17 => decoded.extend(std::iter::repeat_n(0, 3 + usize::from(value))),
                18 => decoded.extend(std::iter::repeat_n(0, 11 + usize::from(value))),
                s => decoded.push(s),
            }
        }
        assert_eq!(decoded, lengths);
    }

    #[test]
    fn system_gzip_agrees_when_available() {
        let input = text(100_000);
        let body = crate::gzip::gzip(&input);
        let Ok(mut child) = std::process::Command::new("gzip")
            .arg("-dc")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            crate::skip("no gzip binary");
            return;
        };
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || std::io::Write::write_all(&mut stdin, &body));
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, input);
    }
}

/// `cargo test -p caph-codec --release -- --ignored --nocapture ratio`:
/// size and speed on a real text, to compare with `gzip -6`.
#[cfg(test)]
#[test]
#[ignore]
fn ratio_report() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rfc/rfc9110.txt");
    let Ok(input) = std::fs::read(path) else {
        crate::skip("run tools/rfcs.py --fetch first");
        return;
    };
    let started = std::time::Instant::now();
    let out = deflate(&input);
    let elapsed = started.elapsed();
    eprintln!(
        "{} -> {} bytes ({:.1}%), {:.1} MB/s",
        input.len(),
        out.len(),
        100.0 * out.len() as f64 / input.len() as f64,
        input.len() as f64 / elapsed.as_secs_f64() / 1e6
    );
}
