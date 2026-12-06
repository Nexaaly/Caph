//! One zstd block (RFC 8878 section 3.1.1.2): the matcher's sequences become
//! a literals section and a sequences section, or the block falls back to a
//! raw or RLE block when that is not smaller.
//!
//! Each of the three sequence code streams picks its own mode: RLE for a
//! single code, otherwise the predefined table or a fresh FSE table,
//! whichever the cost estimate says is smaller. Treeless literals and
//! Repeat_Mode tables are never used, so every block describes its own
//! tables and only the repeat offsets carry over between blocks.

use super::{fse, huffman::Code};
use crate::{
    bits::BitWriter,
    lz::{Matcher, Sequence},
};
use std::sync::OnceLock;

/// Section 3.1.1.3.2.2: the predefined distributions.
pub const LL_DEFAULT: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
pub const ML_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
pub const OF_DEFAULT: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const LL_DEFAULT_LOG: u32 = 6;
const ML_DEFAULT_LOG: u32 = 6;
const OF_DEFAULT_LOG: u32 = 5;
/// Section 3.1.1.3.2.1: largest accuracy logs a table description may use.
const LL_MAX_LOG: u32 = 9;
const ML_MAX_LOG: u32 = 9;
const OF_MAX_LOG: u32 = 8;

/// Table 16: literals length codes 16..=35.
const LL_BASE: [u32; 36] = {
    let tail = [
        16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
        32768, 65536,
    ];
    let mut t = [0u32; 36];
    let mut i = 0;
    while i < 36 {
        t[i] = if i < 16 { i as u32 } else { tail[i - 16] };
        i += 1;
    }
    t
};
const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
/// Table 17: match length codes, as baselines of the full length.
const ML_BASE: [u32; 53] = {
    let tail = [
        35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387,
        32771, 65539,
    ];
    let mut t = [0u32; 53];
    let mut i = 0;
    while i < 53 {
        t[i] = if i < 32 { i as u32 + 3 } else { tail[i - 32] };
        i += 1;
    }
    t
};
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

fn highbit(v: u32) -> u32 {
    31 - v.leading_zeros()
}

/// Literals length code; lengths from 64 up are one code per power of two.
fn ll_code(len: u32) -> usize {
    if len >= 64 {
        return highbit(len) as usize + 19;
    }
    LL_BASE
        .iter()
        .rposition(|&b| b <= len)
        .expect("0 is a baseline")
}

/// Match length code; lengths from 131 up are one code per power of two.
fn ml_code(len: u32) -> usize {
    let base = len - 3;
    if base >= 128 {
        return highbit(base) as usize + 36;
    }
    ML_BASE
        .iter()
        .rposition(|&b| b <= len)
        .expect("3 is a baseline")
}

/// The predefined tables, built once.
fn predefined() -> &'static [fse::Table; 3] {
    static TABLES: OnceLock<[fse::Table; 3]> = OnceLock::new();
    TABLES.get_or_init(|| {
        [
            fse::Table::new(&LL_DEFAULT, LL_DEFAULT_LOG),
            fse::Table::new(&OF_DEFAULT, OF_DEFAULT_LOG),
            fse::Table::new(&ML_DEFAULT, ML_DEFAULT_LOG),
        ]
    })
}

/// How one code stream is coded (Table 15).
enum Mode {
    Predefined,
    Rle(u8),
    Fse(fse::Table, Vec<u8>),
}

impl Mode {
    fn bits(&self) -> u8 {
        match self {
            Mode::Predefined => 0,
            Mode::Rle(_) => 1,
            Mode::Fse(..) => 2,
        }
    }

    /// The table to code with (`None` for RLE: no state, no bits).
    fn table(&self, stream: usize) -> Option<&fse::Table> {
        match self {
            Mode::Predefined => Some(&predefined()[stream]),
            Mode::Rle(_) => None,
            Mode::Fse(table, _) => Some(table),
        }
    }
}

/// Picks the cheapest mode for one stream of codes.
fn choose_mode(codes: &[u8], alphabet: usize, stream: usize, max_log: u32) -> Mode {
    let mut counts = vec![0u32; alphabet];
    for &c in codes {
        counts[usize::from(c)] += 1;
    }
    let present = counts.iter().filter(|&&c| c > 0).count();
    let last = counts
        .iter()
        .rposition(|&c| c > 0)
        .expect("at least one sequence");
    if present == 1 {
        return Mode::Rle(last as u8);
    }
    let predefined_cost = predefined()[stream].cost(&counts);
    let log = fse::table_log(max_log, codes.len(), last);
    let norm = fse::normalize(&counts[..=last], log);
    let mut header = Vec::new();
    fse::write_distribution(&norm, log, &mut header);
    let table = fse::Table::new(&norm, log);
    let fse_cost = table.cost(&counts) + 8.0 * header.len() as f64;
    if predefined_cost <= fse_cost {
        Mode::Predefined
    } else {
        Mode::Fse(table, header)
    }
}

/// Reusable buffers for encoding blocks, plus the repeat-offset history the
/// decoder keeps across compressed blocks (section 3.1.1.5).
pub struct BlockEncoder {
    sequences: Vec<Sequence>,
    literals: Vec<u8>,
    /// Per sequence: literals length, offset and match length codes.
    codes: [Vec<u8>; 3],
    /// Per sequence: the extra-bit values for the same three.
    extra: [Vec<u32>; 3],
    body: Vec<u8>,
    reps: [u32; 3],
}

impl BlockEncoder {
    pub fn new() -> BlockEncoder {
        BlockEncoder {
            sequences: Vec::new(),
            literals: Vec::new(),
            codes: Default::default(),
            extra: Default::default(),
            body: Vec::new(),
            reps: [1, 4, 8],
        }
    }

    /// Encodes the next `len` pending bytes of `matcher` as one block.
    pub fn encode(&mut self, matcher: &mut Matcher, len: usize, last: bool, out: &mut Vec<u8>) {
        matcher.parse(len, &mut self.sequences, &mut self.literals);
        let raw = matcher.recent(len);
        if len > 1 && raw.iter().all(|&b| b == raw[0]) {
            block_header(out, last, 1, len);
            out.push(raw[0]);
            return;
        }
        let saved_reps = self.reps;
        self.body.clear();
        let mut body = std::mem::take(&mut self.body);
        write_literals(&self.literals, &mut body);
        self.write_sequences(&mut body);
        if body.len() < len {
            block_header(out, last, 2, body.len());
            out.extend_from_slice(&body);
        } else {
            // Raw blocks do not touch the offset history (section 3.1.1.5).
            self.reps = saved_reps;
            block_header(out, last, 0, len);
            out.extend_from_slice(raw);
        }
        self.body = body;
    }

    /// Resolves each sequence's offset against the repeat history and
    /// splits lengths and offsets into codes and extra bits.
    fn prepare(&mut self) {
        for v in self.codes.iter_mut() {
            v.clear();
        }
        for v in self.extra.iter_mut() {
            v.clear();
        }
        for s in &self.sequences {
            let value = offset_value(&mut self.reps, s.lit_len, s.offset);
            let ll = ll_code(s.lit_len);
            let of = highbit(value) as usize;
            let ml = ml_code(s.match_len);
            self.codes[0].push(ll as u8);
            self.codes[1].push(of as u8);
            self.codes[2].push(ml as u8);
            self.extra[0].push(s.lit_len - LL_BASE[ll]);
            self.extra[1].push(value - (1 << of));
            self.extra[2].push(s.match_len - ML_BASE[ml]);
        }
    }

    /// Section 3.1.1.3.2: header, table descriptions, then the bitstream.
    fn write_sequences(&mut self, out: &mut Vec<u8>) {
        let n = self.sequences.len();
        match n {
            0..128 => out.push(n as u8),
            128..0x7f00 => out.extend_from_slice(&[(n >> 8) as u8 + 128, n as u8]),
            _ => {
                let rest = n - 0x7f00;
                out.extend_from_slice(&[255, rest as u8, (rest >> 8) as u8]);
            }
        }
        if n == 0 {
            return;
        }
        self.prepare();
        let modes = [
            choose_mode(&self.codes[0], 36, 0, LL_MAX_LOG),
            choose_mode(&self.codes[1], 32, 1, OF_MAX_LOG),
            choose_mode(&self.codes[2], 53, 2, ML_MAX_LOG),
        ];
        out.push(modes[0].bits() << 6 | modes[1].bits() << 4 | modes[2].bits() << 2);
        for mode in &modes {
            match mode {
                Mode::Rle(symbol) => out.push(*symbol),
                Mode::Fse(_, header) => out.extend_from_slice(header),
                Mode::Predefined => {}
            }
        }
        let tables = [modes[0].table(0), modes[1].table(1), modes[2].table(2)];

        // Written backwards (section 3.1.1.3.2.1.2): the decoder reads the
        // initial states, then per sequence the offset, match and literals
        // extra bits, then updates the literals, match and offset states.
        let mut bits = BitWriter::default();
        std::mem::swap(&mut bits.out, out);
        let mut state = [0u32; 3];
        let extra_bits = |stream: usize, code: u8| -> u32 {
            match stream {
                0 => u32::from(LL_BITS[usize::from(code)]),
                1 => u32::from(code),
                _ => u32::from(ML_BITS[usize::from(code)]),
            }
        };
        for i in (0..n).rev() {
            if i == n - 1 {
                for ((s, table), codes) in state.iter_mut().zip(tables).zip(&self.codes) {
                    if let Some(t) = table {
                        *s = t.start(usize::from(codes[i]));
                    }
                }
            } else {
                for k in [1, 2, 0] {
                    if let Some(t) = tables[k] {
                        let (s, value, count) = t.step(state[k], usize::from(self.codes[k][i]));
                        bits.put(value, count);
                        state[k] = s;
                    }
                }
            }
            for k in [0, 2, 1] {
                bits.put(self.extra[k][i], extra_bits(k, self.codes[k][i]));
            }
        }
        for k in [2, 1, 0] {
            if let Some(t) = tables[k] {
                bits.put(state[k], t.log);
            }
        }
        bits.put(1, 1);
        bits.align();
        std::mem::swap(&mut bits.out, out);
    }
}

/// The Offset_Value for a match (section 3.1.1.5), updating `reps` exactly as
/// the decoder will. Repeat codes are used when the offset is in the history;
/// otherwise the value is `offset + 3`.
fn offset_value(reps: &mut [u32; 3], lit_len: u32, offset: u32) -> u32 {
    if lit_len > 0 {
        match reps.iter().position(|&r| r == offset) {
            Some(0) => return 1,
            Some(1) => {
                reps.swap(0, 1);
                return 2;
            }
            Some(2) => {
                *reps = [reps[2], reps[0], reps[1]];
                return 3;
            }
            _ => {}
        }
    } else if offset == reps[1] {
        // With no literals the codes shift by one: 1 = rep2, 2 = rep3, 3 = rep1 - 1.
        reps.swap(0, 1);
        return 1;
    } else if offset == reps[2] {
        *reps = [reps[2], reps[0], reps[1]];
        return 2;
    } else if offset + 1 == reps[0] {
        *reps = [offset, reps[0], reps[1]];
        return 3;
    }
    *reps = [offset, reps[0], reps[1]];
    offset + 3
}

fn block_header(out: &mut Vec<u8>, last: bool, kind: u32, size: usize) {
    let v = u32::from(last) | kind << 1 | (size as u32) << 3;
    out.extend_from_slice(&v.to_le_bytes()[..3]);
}

/// Section 3.1.1.3.1: raw, RLE or Huffman literals, whichever is smallest.
fn write_literals(literals: &[u8], out: &mut Vec<u8>) {
    let n = literals.len();
    let mut counts = [0u32; 256];
    for &b in literals {
        counts[usize::from(b)] += 1;
    }
    if n > 1 && counts[usize::from(literals[0])] as usize == n {
        raw_header(out, 1, n);
        out.push(literals[0]);
        return;
    }
    // Below this the tree costs more than it saves (the reference's limit).
    if n >= 64
        && let Some(code) = Code::build(&counts)
    {
        let start = out.len();
        if write_huffman(&code, &counts, literals, out) {
            return;
        }
        out.truncate(start);
    }
    raw_header(out, 0, n);
    out.extend_from_slice(literals);
}

/// Raw and RLE literals headers: 5, 12 or 20 size bits.
fn raw_header(out: &mut Vec<u8>, kind: u8, size: usize) {
    match size {
        0..32 => out.push(kind | (size as u8) << 3),
        32..4096 => out.extend_from_slice(&[kind | 0b0100 | (size as u8) << 4, (size >> 4) as u8]),
        _ => out.extend_from_slice(&[
            kind | 0b1100 | (size as u8) << 4,
            (size >> 4) as u8,
            (size >> 12) as u8,
        ]),
    }
}

/// Writes a Compressed_Literals_Block; false (with partial output for the
/// caller to discard) when it would not beat raw literals by a margin.
fn write_huffman(code: &Code, counts: &[u32; 256], literals: &[u8], out: &mut Vec<u8>) -> bool {
    let n = literals.len();
    let single = n < 256;
    // Rough size check before doing the work.
    let min_gain = (n >> 6) + 2;
    if code.payload_len(counts) + 16 >= n - min_gain {
        return false;
    }
    let header_len = if single || n < 1024 {
        3
    } else if n < 16384 {
        4
    } else {
        5
    };
    let header_at = out.len();
    out.resize(header_at + header_len, 0);
    let Some(_) = code.write_description(out) else {
        return false;
    };
    if single {
        code.write_stream(literals, out);
    } else {
        let segment = n.div_ceil(4);
        let jump_at = out.len();
        out.resize(jump_at + 6, 0);
        let mut sizes = [0usize; 3];
        for (k, part) in literals.chunks(segment).enumerate() {
            let before = out.len();
            code.write_stream(part, out);
            if k < 3 {
                sizes[k] = out.len() - before;
            }
        }
        for (k, size) in sizes.iter().enumerate() {
            let Ok(size) = u16::try_from(*size) else {
                return false;
            };
            out[jump_at + 2 * k..jump_at + 2 * k + 2].copy_from_slice(&size.to_le_bytes());
        }
    }
    let compressed = out.len() - header_at - header_len;
    if compressed >= n - min_gain {
        return false;
    }
    // Literals_Section_Header: type 2, size format, then both sizes.
    let (format, shift) = match header_len {
        3 => (u64::from(!single), 14),
        4 => (2, 18),
        _ => (3, 22),
    };
    let v = 2 | format << 2 | (n as u64) << 4 | (compressed as u64) << shift;
    out[header_at..header_at + header_len].copy_from_slice(&v.to_le_bytes()[..header_len]);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_codes_match_tables_16_and_17() {
        for len in 0..=131_071u32 {
            let c = ll_code(len);
            assert!(
                LL_BASE[c] <= len && len - LL_BASE[c] < 1 << LL_BITS[c],
                "ll {len}"
            );
        }
        for len in 3..=131_074u32 {
            let c = ml_code(len);
            assert!(
                ML_BASE[c] <= len && len - ML_BASE[c] < 1 << ML_BITS[c],
                "ml {len}"
            );
        }
    }

    #[test]
    fn repeat_offsets_follow_section_3_1_1_5() {
        // Table 18's rows up to the known erratum at the end.
        let mut reps = [1, 4, 8];
        assert_eq!(offset_value(&mut reps, 11, 1111), 1114);
        assert_eq!(reps, [1111, 1, 4]);
        assert_eq!(offset_value(&mut reps, 22, 1111), 1);
        assert_eq!(reps, [1111, 1, 4]);
        assert_eq!(offset_value(&mut reps, 22, 2222), 2225);
        assert_eq!(offset_value(&mut reps, 111, 1111), 2, "1111 is rep2 now");
        assert_eq!(reps, [1111, 2222, 1]);
        assert_eq!(offset_value(&mut reps, 33, 3333), 3336);
        assert_eq!(reps, [3333, 1111, 2222]);
        assert_eq!(offset_value(&mut reps, 22, 1111), 2);
        assert_eq!(reps, [1111, 3333, 2222]);
        assert_eq!(offset_value(&mut reps, 33, 2222), 3);
        assert_eq!(reps, [2222, 1111, 3333]);
        // No literals: 1 means rep2, 3 means rep1 - 1.
        assert_eq!(offset_value(&mut reps, 0, 1111), 1);
        assert_eq!(reps, [1111, 2222, 3333]);
        assert_eq!(offset_value(&mut reps, 0, 1110), 3);
        assert_eq!(reps, [1110, 1111, 2222]);
        assert_eq!(offset_value(&mut reps, 0, 2222), 2);
        assert_eq!(reps, [2222, 1110, 1111]);
        assert_eq!(
            offset_value(&mut reps, 0, 2222),
            2225,
            "rep1 itself is not codable without literals"
        );
    }
}
