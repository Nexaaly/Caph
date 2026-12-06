//! Length-limited Huffman code lengths, shared by the DEFLATE, zstd and
//! Brotli encoders: a plain Huffman tree, then (only if it is too deep) a
//! repair that keeps the code complete, since every format here needs a full
//! prefix code.

/// Canonical codes for `lengths` (RFC 1951 section 3.2.2, identical in
/// RFC 7932 section 3.2), bit-reversed because DEFLATE and Brotli send
/// prefix codes most significant bit first into an otherwise
/// least-significant-first stream.
pub(crate) fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut count = [0u16; 16];
    for &l in lengths {
        count[usize::from(l)] += 1;
    }
    count[0] = 0;
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..16 {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                return 0;
            }
            let c = next[usize::from(l)];
            next[usize::from(l)] += 1;
            c.reverse_bits() >> (16 - l)
        })
        .collect()
}

/// Huffman code lengths for `freqs`, limited to `max_bits`, always complete,
/// and with at least two codes (padding unused symbols in if needed).
pub(crate) fn code_lengths(freqs: &[u32], max_bits: u8) -> Vec<u8> {
    let n = freqs.len();
    let mut lengths = vec![0u8; n];
    let mut used: Vec<usize> = (0..n).filter(|&i| freqs[i] > 0).collect();
    if used.len() < 2 {
        // Two codes of one bit: a complete code even for zero or one symbol.
        for i in 0..n {
            if used.len() == 2 {
                break;
            }
            if !used.contains(&i) {
                used.push(i);
            }
        }
        for &i in &used {
            lengths[i] = 1;
        }
        return lengths;
    }

    // Huffman tree with the two-queue method over leaves sorted by weight.
    used.sort_by_key(|&i| (freqs[i], i));
    let m = used.len();
    let mut weight: Vec<u64> = used.iter().map(|&i| u64::from(freqs[i])).collect();
    weight.resize(2 * m - 1, 0);
    let mut parent = vec![0usize; 2 * m - 1];
    let (mut leaf, mut inner) = (0, m);
    for node in m..2 * m - 1 {
        let mut pick = || {
            if leaf < m && (inner >= node || weight[leaf] <= weight[inner]) {
                leaf += 1;
                leaf - 1
            } else {
                inner += 1;
                inner - 1
            }
        };
        let (a, b) = (pick(), pick());
        weight[node] = weight[a] + weight[b];
        parent[a] = node;
        parent[b] = node;
    }
    let mut depth = vec![0u8; 2 * m - 1];
    for node in (0..2 * m - 2).rev() {
        depth[node] = depth[parent[node]] + 1;
    }
    for (k, &symbol) in used.iter().enumerate() {
        lengths[symbol] = depth[k];
    }
    if lengths.iter().any(|&l| l > max_bits) {
        limit_lengths(&mut lengths, freqs, &used, max_bits);
    }
    lengths
}

/// Clamps lengths to `max_bits`, then restores a complete code: lengthen the
/// rarest codes until the Kraft sum fits, then shorten the most frequent
/// longest codes until it is exactly full. `used` is sorted rarest first.
fn limit_lengths(lengths: &mut [u8], freqs: &[u32], used: &[usize], max_bits: u8) {
    let full = 1u64 << max_bits;
    let unit = |len: u8| 1u64 << (max_bits - len);
    for &i in used {
        lengths[i] = lengths[i].min(max_bits);
    }
    let mut kraft: u64 = used.iter().map(|&i| unit(lengths[i])).sum();
    while kraft > full {
        // Lengthening the longest code below max_bits frees the least space,
        // so it overshoots least; take the rarest such code.
        let (&i, _) = used
            .iter()
            .filter(|&&i| lengths[i] < max_bits)
            .map(|i| (i, lengths[*i]))
            .max_by_key(|&(i, len)| (len, std::cmp::Reverse(freqs[*i])))
            .expect("a code below the limit exists while oversubscribed");
        kraft -= unit(lengths[i]) - unit(lengths[i] + 1);
        lengths[i] += 1;
    }
    while kraft < full {
        // The deficit is a multiple of the longest code's unit, so shortening
        // a longest code never overshoots; take the most frequent one.
        let longest = used.iter().map(|&i| lengths[i]).max().unwrap_or(1);
        let &i = used
            .iter()
            .filter(|&&i| lengths[i] == longest && longest > 1)
            .max_by_key(|&&i| freqs[i])
            .expect("a shortenable code exists while incomplete");
        kraft += unit(lengths[i] - 1) - unit(lengths[i]);
        lengths[i] -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_limiting_keeps_codes_complete() {
        // Fibonacci weights force a Huffman depth far beyond 15 bits.
        let mut freqs = vec![0u32; 40];
        let (mut a, mut b) = (1u32, 1u32);
        for f in freqs.iter_mut() {
            *f = a;
            (a, b) = (b, a.saturating_add(b));
        }
        for max in [7u8, 15] {
            let lengths = code_lengths(&freqs, max);
            assert!(lengths.iter().all(|&l| (1..=max).contains(&l)));
            let kraft: u64 = lengths.iter().map(|&l| 1u64 << (max - l)).sum();
            assert_eq!(kraft, 1 << max, "complete code at max {max}");
        }
        assert_eq!(
            code_lengths(&[0, 0, 5, 0], 15),
            [1, 0, 1, 0],
            "one symbol gets a partner"
        );
        assert_eq!(
            code_lengths(&[0, 0, 0], 15),
            [1, 1, 0],
            "none still makes a complete code"
        );
    }
}
