//! The static Huffman code of RFC 7541 section 5.2 and Appendix B, shared by
//! HPACK and QPACK.
//!
//! Decoding uses a compile-time 256-entry (`[u16; 256]` = 512 B, L1d-resident)
//! fast-path lookup table [`FAST_BYTE_LUT`] derived directly from
//! `tables::HUFFMAN`. Every 8-bit prefix whose leading RFC 7541 Huffman code
//! has `5 <= len <= 8` (`0x00..=0xfd`, covering all common ASCII URI and header
//! bytes) decodes one full symbol per lookup in a tight `u64` bit accumulator
//! loop. Longer codes (`0xfe`/`0xff`, `10..=30` bits) and `EOS` fall back
//! seamlessly to the compile-time 256-node binary trie [`TRIE`] (1 KiB), and
//! final `< 8`-bit remainders strictly enforce RFC 7541 section 5.2 padding
//! rules (`0..=7` trailing `1` bits, no `EOS` symbol).

use super::{HpackError, tables::HUFFMAN};

const EOS: u16 = 256;

/// Leaf marker bit in the compile-time binary trie (low 9 bits hold `0..=256`).
const LEAF_BIT: u16 = 0x8000;
const UNASSIGNED: u16 = u16::MAX;

/// Compile-time 256-entry (`512` B, L1d-resident) fast-path Huffman LUT
/// derived directly from RFC 7541 Appendix B (`tables::HUFFMAN`).
///
/// For every 8-bit prefix whose leading Huffman code has `5 <= len <= 8`,
/// stores `((symbol as u16) << 8) | (len as u16)`; otherwise `0` (slow path).
static FAST_BYTE_LUT: [u16; 256] = build_fast_byte_lut();

/// Compile-time full binary trie (256 internal nodes, 1 KiB) for slow-path
/// codes `> 8` bits (`0xfe`/`0xff`) and `EOS` detection.
static TRIE: [[u16; 2]; 256] = build_trie();

/// Trie node reached from root after consuming the 8-bit slow-path prefix
/// `0xfe` (index 0) or `0xff` (index 1).
const SLOW_PREFIX_NODE: [u16; 2] = build_slow_prefix_nodes();

const fn build_fast_byte_lut() -> [u16; 256] {
    let mut lut = [0u16; 256];
    let mut sym = 0usize;
    while sym < 256 {
        let (code, len) = HUFFMAN[sym];
        if len <= 8 {
            assert!(len >= 5, "RFC 7541 shortest Huffman code is 5 bits");
            let shift = 8 - len;
            let base = (code as usize) << shift;
            let count = 1usize << shift;
            let entry = ((sym as u16) << 8) | (len as u16);
            let mut k = 0usize;
            while k < count {
                assert!(lut[base + k] == 0, "overlapping 8-bit Huffman prefix");
                lut[base + k] = entry;
                k += 1;
            }
        }
        sym += 1;
    }
    let mut prefix = 0usize;
    while prefix < 254 {
        assert!(
            lut[prefix] != 0,
            "expected fast LUT entry for prefix < 0xfe"
        );
        prefix += 1;
    }
    assert!(
        lut[0xfe] == 0 && lut[0xff] == 0,
        "0xfe and 0xff prefixes must take slow path"
    );
    lut
}

const fn build_trie() -> [[u16; 2]; 256] {
    // A full binary trie for 257 symbols (0..=255 plus EOS) has exactly 256
    // internal nodes. Pre-assign states 0..=7 to the all-ones spine (0..=7
    // trailing 1-bits from root) so NIBBLE_DFA end-of-input padding validation
    // is simply `row <= (7 << 4)`.
    let mut children = [[UNASSIGNED; 2]; 256];
    let mut s = 0usize;
    while s < 7 {
        children[s][1] = (s + 1) as u16;
        s += 1;
    }
    let mut next_node = 8usize;

    let mut sym = 0usize;
    while sym < 257 {
        let (code, len) = HUFFMAN[sym];
        assert!(len >= 5 && len <= 30, "RFC 7541 Huffman code length bounds");
        let mut node = 0usize;
        let mut bit_idx = len as usize;
        while bit_idx > 1 {
            bit_idx -= 1;
            let bit = ((code >> bit_idx) & 1) as usize;
            let child = children[node][bit];
            if child == UNASSIGNED {
                assert!(next_node < 256, "Huffman trie exceeds 256 internal states");
                children[node][bit] = next_node as u16;
                node = next_node;
                next_node += 1;
            } else {
                assert!(child & LEAF_BIT == 0, "prefix collision in Huffman table");
                node = child as usize;
            }
        }
        let last_bit = (code & 1) as usize;
        assert!(
            children[node][last_bit] == UNASSIGNED,
            "duplicate code in Huffman table"
        );
        children[node][last_bit] = LEAF_BIT | (sym as u16);
        sym += 1;
    }

    // Verify full binary tree (Kraft sum == 1): all 256 internal nodes filled
    // and every edge assigned.
    assert!(
        next_node == 256,
        "Huffman trie must have 256 internal nodes"
    );
    let mut n = 0usize;
    while n < 256 {
        assert!(children[n][0] != UNASSIGNED && children[n][1] != UNASSIGNED);
        n += 1;
    }
    children
}

const fn build_slow_prefix_nodes() -> [u16; 2] {
    let children = build_trie();
    let mut nodes = [0u16; 2];
    let mut i = 0usize;
    while i < 2 {
        let prefix = 0xfeu8 + (i as u8);
        let mut node = 0usize;
        let mut shift = 8usize;
        while shift > 0 {
            shift -= 1;
            let bit = ((prefix >> shift) & 1) as usize;
            let next = children[node][bit];
            assert!(
                next & LEAF_BIT == 0,
                "slow prefix must not terminate within 8 bits"
            );
            node = next as usize;
        }
        nodes[i] = node as u16;
        i += 1;
    }
    nodes
}

/// DFA entry bit layout (packed into `u32`), retained for differential testing
/// against the 8-bit fast-path LUT decoder.
#[cfg(test)]
const NEXT_ROW_MASK: u32 = 0x0ff0;
#[cfg(test)]
const FLAG_FAIL: u32 = 1 << 30;
#[cfg(test)]
const FLAG_EMIT: u32 = 1 << 31;

/// Compile-time flat 256-state × 16-nibble decoding automaton (16 KiB) used
/// as a differential verification oracle in tests.
#[cfg(test)]
static NIBBLE_DFA: [u32; 4096] = build_nibble_dfa();

#[cfg(test)]
const fn build_nibble_dfa() -> [u32; 4096] {
    let children = build_trie();
    let mut dfa = [0u32; 4096];
    let mut state = 0usize;
    while state < 256 {
        let mut nibble = 0usize;
        while nibble < 16 {
            let mut cur = state;
            let mut emitted = false;
            let mut out_byte = 0u8;
            let mut failed = false;

            let mut shift = 4usize;
            while shift > 0 {
                shift -= 1;
                let bit = (nibble >> shift) & 1;
                let next = children[cur][bit];
                if next & LEAF_BIT != 0 {
                    let symbol = next & !LEAF_BIT;
                    if symbol == EOS {
                        failed = true;
                        break;
                    }
                    assert!(!emitted, "two symbols cannot finish in one 4-bit nibble");
                    emitted = true;
                    out_byte = symbol as u8;
                    cur = 0;
                } else {
                    cur = next as usize;
                }
            }

            let mut entry = (cur as u32) << 4;
            if failed {
                entry |= FLAG_FAIL;
            } else if emitted {
                entry |= FLAG_EMIT | ((out_byte as u32) << 16);
            }
            dfa[(state << 4) | nibble] = entry;
            nibble += 1;
        }
        state += 1;
    }
    dfa
}

/// Bytes `input` takes Huffman-encoded.
pub fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&b| usize::from(HUFFMAN[usize::from(b)].1))
        .sum();
    bits.div_ceil(8)
}

pub fn encode(input: &[u8], out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    for &b in input {
        let (code, len) = HUFFMAN[usize::from(b)];
        acc = (acc << len) | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        // Pad with the most significant bits of EOS: ones.
        out.push(((acc << (8 - bits)) | (0xff >> bits)) as u8);
    }
}

/// Huffman-encodes `input` into a fixed buffer `out` with zero heap
/// allocation and returns the number of bytes written.
///
/// Panics if `out.len() < encoded_len(input)`.
pub fn encode_into(input: &[u8], out: &mut [u8]) -> usize {
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut pos = 0usize;
    for &b in input {
        let (code, len) = HUFFMAN[usize::from(b)];
        acc = (acc << len) | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out[pos] = (acc >> bits) as u8;
            pos += 1;
        }
    }
    if bits > 0 {
        // Pad with the most significant bits of EOS: ones.
        out[pos] = ((acc << (8 - bits)) | (0xff >> bits)) as u8;
        pos += 1;
    }
    pos
}

/// Appends the decoded bytes of `input` to `out`.
pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
    if input.is_empty() {
        return Ok(());
    }
    if input.len() > 31 {
        out.reserve(input.len().saturating_add(input.len() >> 1));
    }
    let mut idx = 0usize;
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut buf = [0u8; 64];
    let mut pos = 0usize;

    loop {
        if pos >= 48 {
            out.extend_from_slice(&buf[..pos]);
            pos = 0;
        }
        if bits <= 32 && idx + 4 <= input.len() {
            let word =
                u32::from_be_bytes([input[idx], input[idx + 1], input[idx + 2], input[idx + 3]]);
            acc = (acc << 32) | u64::from(word);
            bits += 32;
            idx += 4;
        }
        while bits <= 56 && idx < input.len() {
            acc = (acc << 8) | u64::from(input[idx]);
            bits += 8;
            idx += 1;
        }

        // Fast path: 8-bit prefix lookup resolves every 5..=8-bit Huffman code
        // (prefixes 0x00..=0xfd) in one L1d lookup + shift with zero unsafe.
        while bits >= 8 {
            let top = ((acc >> (bits - 8)) & 0xff) as usize;
            let entry = FAST_BYTE_LUT[top];
            if entry == 0 {
                break;
            }
            buf[pos & 0x3f] = (entry >> 8) as u8;
            pos += 1;
            bits -= u32::from(entry & 0xff);
        }

        if bits >= 8 {
            // Slow path: leading 8 bits are 0xfe or 0xff (code length >= 10,
            // EOS, or invalid >= 8-bit padding at end of input).
            while bits <= 56 && idx < input.len() {
                acc = (acc << 8) | u64::from(input[idx]);
                bits += 8;
                idx += 1;
            }
            let top = ((acc >> (bits - 8)) & 0xff) as usize;
            debug_assert!(top == 0xfe || top == 0xff);
            let mut node = usize::from(SLOW_PREFIX_NODE[top & 1]);
            let mut consumed = 8u32;
            let mut emitted = false;
            while consumed < bits {
                consumed += 1;
                let bit = ((acc >> (bits - consumed)) & 1) as usize;
                let next = TRIE[node][bit];
                if next & LEAF_BIT != 0 {
                    let sym = next & !LEAF_BIT;
                    if sym == EOS {
                        return Err(HpackError::Huffman("EOS inside a string"));
                    }
                    buf[pos & 0x3f] = sym as u8;
                    pos += 1;
                    bits -= consumed;
                    emitted = true;
                    break;
                }
                node = next as usize;
            }
            if !emitted {
                // Reached end of input with >= 8 uncompleted bits (RFC 7541
                // section 5.2 strictly requires < 8 bits of all-ones padding).
                return Err(HpackError::Huffman("invalid padding"));
            }
            continue;
        }

        if idx == input.len() {
            break;
        }
    }

    // End of input with `0 <= bits <= 7` remaining bits from trie root.
    if bits >= 5 {
        let pad_len = 8 - bits;
        let padded = (((acc << pad_len) | ((1u64 << pad_len) - 1)) & 0xff) as usize;
        let entry = FAST_BYTE_LUT[padded];
        let len = u32::from(entry & 0xff);
        if len != 0 && len <= bits {
            buf[pos & 0x3f] = (entry >> 8) as u8;
            pos += 1;
            bits -= len;
        }
    }
    if bits > 0 {
        let mask = (1u64 << bits) - 1;
        if (acc & mask) != mask {
            return Err(HpackError::Huffman("invalid padding"));
        }
    }
    debug_assert!(pos < buf.len());
    if pos > 0 {
        out.extend_from_slice(&buf[..pos]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_BITS: usize = 30;

    /// Codes per bit length, and symbols sorted by (length, code), for the
    /// bit-by-bit reference decoder.
    const CANONICAL: ([u16; MAX_BITS + 1], [u16; 257]) = {
        let mut count = [0u16; MAX_BITS + 1];
        let mut i = 0;
        while i < 257 {
            count[HUFFMAN[i].1 as usize] += 1;
            i += 1;
        }
        let mut order = [0u16; 257];
        let mut n = 0;
        let mut len = 1;
        while len <= MAX_BITS {
            let mut symbol = 0;
            while symbol < 257 {
                if HUFFMAN[symbol].1 as usize == len {
                    order[n] = symbol as u16;
                    n += 1;
                }
                symbol += 1;
            }
            len += 1;
        }
        (count, order)
    };

    /// Original bit-by-bit scalar reference decoder (RFC 7541 section 5.2).
    fn decode_reference(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
        let (count, order) = &CANONICAL;
        let (mut code, mut first, mut index, mut len) = (0u32, 0u32, 0u32, 0usize);
        let mut all_ones = true;
        for &byte in input {
            for shift in (0..8).rev() {
                let bit = u32::from((byte >> shift) & 1);
                all_ones &= bit == 1;
                code |= bit;
                len += 1;
                let c = u32::from(count[len]);
                if code < first + c {
                    let symbol = order[(index + code - first) as usize];
                    if symbol == EOS {
                        return Err(HpackError::Huffman("EOS inside a string"));
                    }
                    out.push(symbol as u8);
                    (code, first, index, len) = (0, 0, 0, 0);
                    all_ones = true;
                } else {
                    index += c;
                    first = (first + c) << 1;
                    code <<= 1;
                    if len == MAX_BITS {
                        return Err(HpackError::Huffman("invalid code"));
                    }
                }
            }
        }
        if len > 7 || !all_ones {
            return Err(HpackError::Huffman("invalid padding"));
        }
        Ok(())
    }

    /// Previous 4-bit nibble DFA decoder retained as a differential oracle.
    fn decode_nibble_dfa(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
        if input.is_empty() {
            return Ok(());
        }
        let mut row = 0usize;
        let mut buf = [0u8; 64];
        for chunk in input.chunks(31) {
            let mut pos = 0usize;
            let mut failed = 0u32;
            for &byte in chunk {
                let hi = NIBBLE_DFA[(row | usize::from(byte >> 4)) & 0xfff];
                buf[pos & 0x3f] = (hi >> 16) as u8;
                pos += (hi >> 31) as usize;
                failed |= hi;
                row = (hi & NEXT_ROW_MASK) as usize;

                let lo = NIBBLE_DFA[(row | usize::from(byte & 0x0f)) & 0xfff];
                buf[pos & 0x3f] = (lo >> 16) as u8;
                pos += (lo >> 31) as usize;
                failed |= lo;
                row = (lo & NEXT_ROW_MASK) as usize;
            }
            if failed & FLAG_FAIL != 0 {
                return Err(HpackError::Huffman("EOS inside a string"));
            }
            out.extend_from_slice(&buf[..pos]);
        }
        if row > (7 << 4) {
            return Err(HpackError::Huffman("invalid padding"));
        }
        Ok(())
    }

    fn assert_matches_reference(input: &[u8]) {
        let mut fast_out = Vec::new();
        let mut dfa_out = Vec::new();
        let mut ref_out = Vec::new();
        let fast_res = decode(input, &mut fast_out);
        let dfa_res = decode_nibble_dfa(input, &mut dfa_out);
        let ref_res = decode_reference(input, &mut ref_out);
        assert_eq!(
            fast_res, dfa_res,
            "FAST_BYTE_LUT vs NIBBLE_DFA result mismatch on input {:02x?}",
            input
        );
        assert_eq!(
            fast_res, ref_res,
            "FAST_BYTE_LUT vs reference result mismatch on input {:02x?}",
            input
        );
        if fast_res.is_ok() {
            assert_eq!(
                fast_out, dfa_out,
                "FAST_BYTE_LUT vs NIBBLE_DFA bytes mismatch on input {:02x?}",
                input
            );
            assert_eq!(
                fast_out, ref_out,
                "FAST_BYTE_LUT vs reference bytes mismatch on input {:02x?}",
                input
            );
        }
    }

    #[test]
    fn fast_byte_lut_fits_in_512_bytes_and_nibble_dfa_fits_in_16_kib() {
        assert_eq!(std::mem::size_of_val(&FAST_BYTE_LUT), 512);
        assert_eq!(std::mem::size_of_val(&TRIE), 1024);
        assert_eq!(std::mem::size_of_val(&NIBBLE_DFA), 16 * 1024);
    }

    #[test]
    fn the_table_is_canonical() {
        // Rebuild canonical codes from the lengths alone; they must equal the RFC's.
        let (count, order) = &CANONICAL;
        let mut next = [0u32; MAX_BITS + 2];
        let mut code = 0u32;
        for len in 1..=MAX_BITS {
            code = (code + u32::from(count[len - 1])) << 1;
            next[len] = code;
        }
        for &symbol in order.iter() {
            let (expected, len) = HUFFMAN[usize::from(symbol)];
            assert_eq!(next[usize::from(len)], expected, "symbol {symbol}");
            next[usize::from(len)] += 1;
        }
    }

    #[test]
    fn round_trips_every_byte_and_multibyte_utf8() {
        let input: Vec<u8> = (0..=255u8)
            .chain(b"www.example.com".iter().copied())
            .chain("københavn café 日本語 🚀".as_bytes().iter().copied())
            .collect();
        let mut encoded = Vec::new();
        encode(&input, &mut encoded);
        assert_eq!(encoded.len(), encoded_len(&input));
        let mut decoded = Vec::new();
        decode(&encoded, &mut decoded).unwrap();
        assert_eq!(decoded, input);
        assert_matches_reference(&encoded);

        // Each single byte 0..=255 individually (exercises every code length 5..=30).
        for b in 0..=255u8 {
            let mut enc = Vec::new();
            encode(&[b], &mut enc);
            let mut dec = Vec::new();
            decode(&enc, &mut dec).unwrap();
            assert_eq!(dec, [b], "byte {b}");
            assert_matches_reference(&enc);
        }
    }

    #[test]
    fn rfc_example_strings() {
        // RFC 7541 C.4.1: "www.example.com" is f1e3 c2e5 f23a 6ba0 ab90 f4ff.
        let mut out = Vec::new();
        encode(b"www.example.com", &mut out);
        assert_eq!(
            out,
            [
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
        let mut decoded = Vec::new();
        decode(&out, &mut decoded).unwrap();
        assert_eq!(decoded, b"www.example.com");
        assert_matches_reference(&out);
    }

    #[test]
    fn rejects_bad_padding_and_eos_at_all_alignments() {
        // Empty input (0-bit padding) is valid.
        assert_matches_reference(&[]);
        let mut out = Vec::new();
        assert!(decode(&[], &mut out).is_ok());
        assert!(out.is_empty());

        // "a" is 00011 (5 bits); padding with zeros is invalid, ones valid.
        assert!(decode(&[0b0001_1000], &mut out).is_err());
        assert!(decode(&[0b0001_1111], &mut out).is_ok());
        // A whole byte of padding (8+ ones) is too long.
        assert!(decode(&[0b0001_1111, 0xff], &mut out).is_err());
        assert!(decode(&[0xff], &mut out).is_err());
        // EOS encoded explicitly (30 ones) is an error.
        assert!(decode(&[0xff, 0xff, 0xff, 0xfc], &mut out).is_err());

        // Exhaustive padding tests for pad_bits in 0..=7 by prefixing codes
        // whose bit lengths mod 8 cover every residue 0..=7.
        // Pick symbols whose lengths cover every residue mod 8:
        // len 8 (0x26 '&'), len 13 ('\0'), len 10 ('"'), len 11 ('\''),
        // len 12 ('#'), len 5 ('0'), len 6 (' '), len 7 (':').
        let probes: [u8; 8] = [b'&', 0, b'"', b'\'', b'#', b'0', b' ', b':'];
        for &sym in &probes {
            let (code, len) = HUFFMAN[usize::from(sym)];
            let pad_bits = (8 - (len % 8)) % 8;
            let mut valid = Vec::new();
            encode(&[sym], &mut valid);
            assert_matches_reference(&valid);
            let mut dec = Vec::new();
            assert!(decode(&valid, &mut dec).is_ok(), "sym={sym} pad={pad_bits}");
            assert_eq!(dec, [sym]);

            // Appending an extra 0xff byte (> 7 bits of padding) MUST fail.
            let mut overlong = valid.clone();
            overlong.push(0xff);
            assert!(decode(&overlong, &mut Vec::new()).is_err());
            assert_matches_reference(&overlong);

            // Clearing the LSB padding bit (trailing 0) MUST always fail for
            // every pad length 1..=7; clearing any higher padding bit must
            // strictly match the reference decoder and never decode to `[sym]`.
            for bit in 0..pad_bits {
                let mut bad = valid.clone();
                let last = bad.last_mut().unwrap();
                *last &= !(1u8 << bit);
                assert_matches_reference(&bad);
                let mut bad_dec = Vec::new();
                let res = decode(&bad, &mut bad_dec);
                if bit == 0 {
                    assert_eq!(
                        res,
                        Err(HpackError::Huffman("invalid padding")),
                        "sym={sym} code={code:#x} len={len} cleared LSB pad bit"
                    );
                } else {
                    assert!(
                        res.is_err() || bad_dec != [sym],
                        "sym={sym} code={code:#x} len={len} cleared pad bit {bit} still decoded to [sym]"
                    );
                }
            }

            // Explicit EOS immediately after `sym` (at every bit alignment 0..=7).
            let mut acc: u64 = u64::from(code);
            let mut bits = u32::from(len);
            let mut eos_bytes = Vec::new();
            // Append 30 ones (EOS) and pad remaining bits with ones.
            acc = (acc << 30) | 0x3fff_ffff;
            bits += 30;
            while bits >= 8 {
                bits -= 8;
                eos_bytes.push((acc >> bits) as u8);
            }
            if bits > 0 {
                eos_bytes.push(((acc << (8 - bits)) | (0xff >> bits)) as u8);
            }
            assert_eq!(
                decode(&eos_bytes, &mut Vec::new()),
                Err(HpackError::Huffman("EOS inside a string")),
                "EOS after sym={sym} (alignment {})",
                len % 8
            );
            assert_matches_reference(&eos_bytes);
        }
    }

    #[test]
    fn differential_exhaustive_1_and_2_byte_and_prng_corpus() {
        // Every 1-byte input (256 cases).
        for a in 0..=255u8 {
            assert_matches_reference(&[a]);
        }
        // Every 2-byte input (65,536 cases).
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_matches_reference(&[a, b]);
            }
        }
        // Deterministic xorshift64 fuzzing across lengths 3..=64 (4,000 inputs)
        // including dense high-bit strings near EOS.
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut buf = Vec::with_capacity(64);
        for case in 0..4000usize {
            let len = 3 + (next_u64() as usize % 62);
            buf.clear();
            for _ in 0..len {
                let b = (next_u64() & 0xff) as u8;
                // Bias half the corpus toward 1-heavy bytes to stress deep trie & EOS.
                buf.push(if case % 2 == 0 { b } else { b | 0xe0 });
            }
            assert_matches_reference(&buf);
        }

        // Targeted 3-byte and 4-byte boundary, slow-prefix (0xfe/0xff), EOS,
        // and bad-padding parity cases against both NIBBLE_DFA and bit reference.
        let edge_bytes: [u8; 16] = [
            0x00, 0x01, 0x1f, 0x3f, 0x7f, 0x80, 0xc0, 0xe0, 0xf0, 0xf7, 0xf8, 0xfc, 0xfd, 0xfe,
            0xff, 0x55,
        ];
        for &a in &edge_bytes {
            for &b in &edge_bytes {
                for &c in &edge_bytes {
                    assert_matches_reference(&[a, b, c]);
                }
            }
        }
        // Exhaustive 3-byte strings starting with slow prefixes 0xfe and 0xff.
        for a in [0xfeu8, 0xffu8] {
            for b in 0..=255u8 {
                for c in [0x00u8, 0x01, 0x3f, 0x7f, 0x80, 0xc0, 0xfc, 0xfe, 0xff] {
                    assert_matches_reference(&[a, b, c]);
                }
            }
        }
        // Exhaustive 4-byte EOS boundary cases around 30 ones.
        for tail in 0..=255u8 {
            assert_matches_reference(&[0xff, 0xff, 0xff, tail]);
            assert_matches_reference(&[0xfe, 0xff, 0xff, tail]);
            assert_matches_reference(&[0x1f, 0xff, 0xff, tail]);
        }
        // Long strings crossing multiple 48-byte stack-buffer flush boundaries
        // mixing fast 5..=8-bit symbols and slow 10..=30-bit symbols.
        let mut mixed = Vec::new();
        for i in 0..256usize {
            mixed.push(i as u8);
            mixed.extend_from_slice(b"/baseline2/static/vendor.js.br?a=1&b=\"quoted\"");
        }
        let mut mixed_enc = Vec::new();
        encode(&mixed, &mut mixed_enc);
        assert_matches_reference(&mixed_enc);
        let mut mixed_dec = Vec::new();
        decode(&mixed_enc, &mut mixed_dec).unwrap();
        assert_eq!(mixed_dec, mixed);
    }
}
