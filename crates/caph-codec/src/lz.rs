//! An LZ77 match finder for the zstd (and later Brotli) encoders, over a
//! sliding window, with two strategies:
//!
//! - [`Strategy::Fast`] is zstd's "double fast" (its level 3, what Caddy's
//!   default zstd level amounts to): one table keyed by 8-byte hashes and one
//!   by 5-byte hashes, no chains. Each position checks the last offset first,
//!   then the long table, then the short one; unmatched stretches are skipped
//!   faster the longer they get, so incompressible data costs little.
//! - [`Strategy::Lazy`] walks hash chains and takes a match only if the next
//!   position does not start a longer one (zlib's lazy algorithm): smaller
//!   output, several times slower.
//!
//! Input is appended with [`Matcher::push`]; [`Matcher::parse`] turns the
//! next stretch of it (one encoder block) into sequences of "copy N literals,
//! then copy M bytes from D back". Matches never cross the end of the
//! stretch, so each block decodes given only the history before it.
//!
//! Tables store stream positions as `u32` (plus one, so zero means empty).
//! After 4 GB an old entry can alias a recent position; that only yields a
//! poor candidate, because every match is verified byte by byte against the
//! buffer, so the output stays correct.

/// One command: `lit_len` literals, then `match_len` bytes from `offset` back.
/// A final run of literals without a match is reported separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sequence {
    pub lit_len: u32,
    pub match_len: u32,
    pub offset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    Fast,
    Lazy,
}

// Fast (zstd level 3 parameters: hashLog 17, chainLog 16, minMatch 5).
const LONG_LOG: u32 = 17;
const SHORT_LOG: u32 = 16;
/// Skip distance grows by one every 2^8 unmatched bytes (`kSearchStrength`).
const SEARCH_STRENGTH: u32 = 8;

// Lazy.
const MIN_MATCH: usize = 4;
const HASH_LOG: u32 = 16;
const MAX_CHAIN: usize = 32;
const NICE_LENGTH: usize = 128;
const GOOD_LENGTH: usize = 16;
const MAX_LAZY: usize = 32;

type Output<'a> = (&'a mut Vec<Sequence>, &'a mut Vec<u8>);

pub struct Matcher {
    /// History plus pending input; `buf[0]` is at stream position `base`.
    buf: Vec<u8>,
    base: u64,
    /// Next position (index into `buf`) not yet parsed.
    pos: usize,
    window: usize,
    /// Farthest match distance: `window - 1` unless the format says less.
    max_dist: usize,
    max_match: usize,
    strategy: Strategy,
    /// Fast: the 5-byte-hash table. Lazy: chain heads.
    short: Vec<u32>,
    short_log: u32,
    /// Fast: the 8-byte-hash table. Lazy: chain links, indexed by
    /// stream position & (window - 1).
    long: Vec<u32>,
    long_log: u32,
    /// Fast: the last two offsets, tried before any table lookup.
    reps: [usize; 2],
}

impl Matcher {
    /// `window_log` bounds match distances; `max_match` bounds lengths.
    pub fn new(window_log: u32, max_match: usize, strategy: Strategy) -> Matcher {
        let window = 1usize << window_log;
        // Tables never need more slots than twice the window (zstd's
        // `ZSTD_adjustCParams`), which keeps small bodies cheap. Zeroed
        // allocations are lazily mapped, so untouched pages cost nothing.
        let fit = |log: u32| log.min(window_log + 1);
        let (short_log, long_log) = match strategy {
            Strategy::Fast => (fit(SHORT_LOG), fit(LONG_LOG)),
            Strategy::Lazy => (fit(HASH_LOG), window_log),
        };
        Matcher {
            buf: Vec::new(),
            base: 0,
            pos: 0,
            window,
            max_dist: window - 1,
            max_match,
            strategy,
            short: vec![0; 1 << short_log],
            short_log,
            long: vec![0; 1 << long_log],
            long_log,
            reps: [0; 2],
        }
    }

    /// Lowers the farthest distance a match may reach (Brotli's window is
    /// 16 bytes short of a power of two).
    pub fn limit_distance(&mut self, max: usize) {
        self.max_dist = self.max_dist.min(max);
    }

    /// Bytes appended but not yet parsed.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The last `len` bytes parsed (for raw and RLE fallbacks).
    pub fn recent(&self, len: usize) -> &[u8] {
        &self.buf[self.pos - len..self.pos]
    }

    pub fn push(&mut self, input: &[u8]) {
        // Keep one window of history before the parse position.
        if self.pos > self.window && self.buf.len() + input.len() > 2 * self.window {
            let drop = self.pos - self.window;
            self.buf.drain(..drop);
            self.pos -= drop;
            self.base += drop as u64;
        }
        self.buf.extend_from_slice(input);
    }

    /// Parses up to `len` pending bytes into `sequences` and `literals`
    /// (both cleared first). Literals after the last match are included in
    /// `literals` without a sequence.
    pub fn parse(&mut self, len: usize, sequences: &mut Vec<Sequence>, literals: &mut Vec<u8>) {
        sequences.clear();
        literals.clear();
        let end = self.pos + len.min(self.pending());
        let anchor = match self.strategy {
            Strategy::Fast => self.parse_fast(end, (sequences, literals)),
            Strategy::Lazy => self.parse_lazy(end, (sequences, literals)),
        };
        literals.extend_from_slice(&self.buf[anchor..end]);
        self.pos = end;
    }

    fn entry(&self, i: usize) -> u32 {
        ((self.base + i as u64) as u32).wrapping_add(1)
    }

    /// The buffer index a table entry refers to, if it is in the window and
    /// strictly before `i`.
    fn candidate(&self, i: usize, entry: u32) -> Option<usize> {
        if entry == 0 {
            return None;
        }
        let dist = self.entry(i).wrapping_sub(entry) as usize;
        (dist > 0 && dist <= self.max_dist && dist <= i).then(|| i - dist)
    }

    fn read32(&self, i: usize) -> u32 {
        u32::from_le_bytes(self.buf[i..i + 4].try_into().expect("4 bytes"))
    }

    fn read64(&self, i: usize) -> u64 {
        u64::from_le_bytes(self.buf[i..i + 8].try_into().expect("8 bytes"))
    }

    /// Length of the match between `i` and `src`, which may run to `end`.
    fn extend(&self, i: usize, src: usize, end: usize) -> usize {
        let max = self.max_match.min(end - i);
        common_prefix(&self.buf[src..src + max], &self.buf[i..i + max])
    }

    fn emit(&self, anchor: usize, at: usize, len: usize, offset: usize, out: &mut Output<'_>) {
        out.1.extend_from_slice(&self.buf[anchor..at]);
        out.0.push(Sequence {
            lit_len: (at - anchor) as u32,
            match_len: len as u32,
            offset: offset as u32,
        });
    }

    fn hash_long(&self, i: usize) -> usize {
        (self.read64(i).wrapping_mul(0xcf1b_bcdc_b7a5_6463) >> (64 - self.long_log)) as usize
    }

    fn hash_short(&self, i: usize) -> usize {
        // The low five bytes only (zstd's `ZSTD_hash5`).
        ((self.read64(i) << 24).wrapping_mul(0xcf_1bbc_dcbb) >> (64 - self.short_log)) as usize
    }

    fn index_both(&mut self, i: usize) {
        let entry = self.entry(i);
        let (hl, hs) = (self.hash_long(i), self.hash_short(i));
        self.long[hl] = entry;
        self.short[hs] = entry;
    }

    /// The "double fast" parse (zstd's `ZSTD_compressBlock_doubleFast`).
    /// Returns where the trailing literals start.
    fn parse_fast(&mut self, end: usize, mut out: Output<'_>) -> usize {
        let mut anchor = self.pos;
        let mut i = self.pos;
        // Hashing reads eight bytes.
        while i + 8 <= end {
            let (hl, hs) = (self.hash_long(i), self.hash_short(i));
            let long = self.candidate(i, self.long[hl]);
            let short = self.candidate(i, self.short[hs]);
            let entry = self.entry(i);
            self.long[hl] = entry;
            self.short[hs] = entry;

            // The last offset, one byte ahead.
            let r = self.reps[0];
            let (start, len) = if r > 0
                && r <= i + 1
                && r <= self.max_dist
                && self.read32(i + 1) == self.read32(i + 1 - r)
            {
                let len = self.extend(i + 1, i + 1 - r, end);
                self.emit(anchor, i + 1, len, r, &mut out);
                (i + 1, len)
            } else {
                let mut found = long
                    .filter(|&c| self.read64(c) == self.read64(i))
                    .map(|c| (i, c));
                if found.is_none()
                    && let Some(c) = short.filter(|&c| self.read32(c) == self.read32(i))
                {
                    // A 4-byte match here; an 8-byte one at the next byte is better.
                    found = Some((i, c));
                    if i + 9 <= end {
                        let h = self.hash_long(i + 1);
                        let next = self.candidate(i + 1, self.long[h]);
                        self.long[h] = self.entry(i + 1);
                        if let Some(c1) = next.filter(|&c1| self.read64(c1) == self.read64(i + 1)) {
                            found = Some((i + 1, c1));
                        }
                    }
                }
                let Some((mut at, mut src)) = found else {
                    i += ((i - anchor) >> SEARCH_STRENGTH) + 1;
                    continue;
                };
                let mut len = self.extend(at, src, end);
                // Grow the match backwards over literals it also covers,
                // staying within the format's maximum match length.
                while at > anchor
                    && src > 0
                    && len < self.max_match
                    && self.buf[at - 1] == self.buf[src - 1]
                {
                    at -= 1;
                    src -= 1;
                    len += 1;
                }
                let offset = at - src;
                self.reps = [offset, self.reps[0]];
                self.emit(anchor, at, len, offset, &mut out);
                (at, len)
            };
            i = start + len;
            anchor = i;
            if i + 8 > end {
                break;
            }
            // Index a few positions of the match, like zstd.
            self.index_both(start + 2);
            let (a, b) = (i - 2, i - 1);
            let (ha, hb) = (self.hash_long(a), self.hash_short(b));
            self.long[ha] = self.entry(a);
            self.short[hb] = self.entry(b);
            // Then take immediate matches at the second-last offset.
            while i + 8 <= end {
                let r = self.reps[1];
                if r == 0 || r > i || r > self.max_dist || self.read32(i) != self.read32(i - r) {
                    break;
                }
                let len = self.extend(i, i - r, end);
                self.reps.swap(0, 1);
                self.index_both(i);
                self.emit(anchor, i, len, r, &mut out);
                i += len;
                anchor = i;
            }
        }
        anchor
    }

    fn hash4(&self, i: usize) -> usize {
        (self.read32(i).wrapping_mul(0x9e37_79b1) >> (32 - self.short_log)) as usize
    }

    /// Links index `i` into its chain; returns the previous head.
    fn insert(&mut self, i: usize) -> Option<usize> {
        let h = self.hash4(i);
        let entry = self.entry(i);
        let old = self.short[h];
        let slot = ((self.base + i as u64) as usize) & (self.window - 1);
        self.long[slot] = old;
        self.short[h] = entry;
        self.candidate(i, old)
    }

    /// Longest match for index `i` among chain candidates, limited to `end`.
    fn longest(
        &self,
        i: usize,
        mut candidate: Option<usize>,
        end: usize,
        prev_len: usize,
    ) -> (usize, usize) {
        let max = self.max_match.min(end - i);
        let (mut best_len, mut best_dist) = (prev_len.max(MIN_MATCH - 1), 0);
        let mut chain = if prev_len >= GOOD_LENGTH {
            MAX_CHAIN / 4
        } else {
            MAX_CHAIN
        };
        while let Some(c) = candidate {
            if best_len < max && self.buf[c + best_len] == self.buf[i + best_len] {
                let len = common_prefix(&self.buf[c..c + max], &self.buf[i..i + max]);
                if len > best_len {
                    best_len = len;
                    best_dist = i - c;
                    if len >= NICE_LENGTH.min(max) {
                        break;
                    }
                }
            }
            chain -= 1;
            if chain == 0 {
                break;
            }
            let slot = ((self.base + c as u64) as usize) & (self.window - 1);
            // Links only ever point further back; anything else is stale.
            candidate = self.candidate(i, self.long[slot]).filter(|&n| n < c);
        }
        if best_dist == 0 {
            (0, 0)
        } else {
            (best_len, best_dist)
        }
    }

    /// Hash chains with one step of lazy evaluation. Returns where the
    /// trailing literals start.
    fn parse_lazy(&mut self, end: usize, mut out: Output<'_>) -> usize {
        let mut anchor = self.pos;
        let mut i = self.pos;
        // A match found at i - 1 that is still waiting for a better one at i.
        let mut pending: Option<(usize, usize)> = None;
        while i < end {
            let can_hash = i + MIN_MATCH <= end;
            let candidate = if can_hash { self.insert(i) } else { None };
            let prev_len = pending.map_or(0, |(l, _)| l);
            let found = if can_hash && prev_len < MAX_LAZY {
                self.longest(i, candidate, end, prev_len)
            } else {
                (0, 0)
            };
            match pending {
                Some((p_len, p_dist)) if found.0 <= p_len => {
                    // The match at i - 1 wins: emit it and skip past it.
                    let at = i - 1;
                    self.emit(anchor, at, p_len, p_dist, &mut out);
                    let stop = at + p_len;
                    for j in i + 1..stop {
                        if j + MIN_MATCH <= end {
                            self.insert(j);
                        }
                    }
                    i = stop;
                    anchor = stop;
                    pending = None;
                }
                _ => {
                    pending = (found.0 >= MIN_MATCH).then_some(found);
                    i += 1;
                }
            }
        }
        if let Some((p_len, p_dist)) = pending {
            let at = i - 1;
            if at + p_len <= end {
                self.emit(anchor, at, p_len, p_dist, &mut out);
                anchor = at + p_len;
            }
        }
        anchor
    }
}

/// Length of the common prefix of two slices, eight bytes at a time.
pub fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let len = a.len().min(b.len());
    let mut i = 0;
    while i + 8 <= len {
        let x = u64::from_le_bytes(a[i..i + 8].try_into().expect("8 bytes"))
            ^ u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        if x != 0 {
            return i + (x.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < len && a[i] == b[i] {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rebuilds the input from sequences, as a decoder would.
    fn replay(history: &mut Vec<u8>, sequences: &[Sequence], literals: &[u8]) {
        let mut lit = 0;
        for s in sequences {
            history.extend_from_slice(&literals[lit..lit + s.lit_len as usize]);
            lit += s.lit_len as usize;
            for _ in 0..s.match_len {
                history.push(history[history.len() - s.offset as usize]);
            }
        }
        history.extend_from_slice(&literals[lit..]);
    }

    fn sample() -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog; "
            .iter()
            .cycle()
            .take(300_000)
            .copied()
            .chain((0..50_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8))
            .chain(b"the quick brown fox again".iter().copied())
            .collect()
    }

    #[test]
    fn sequences_rebuild_the_input_across_blocks() {
        let text = sample();
        for strategy in [Strategy::Fast, Strategy::Lazy] {
            let mut m = Matcher::new(16, 4096, strategy);
            let (mut seqs, mut lits, mut out) = (Vec::new(), Vec::new(), Vec::new());
            for chunk in text.chunks(70_000) {
                m.push(chunk);
                while m.pending() > 0 {
                    m.parse(1 << 17, &mut seqs, &mut lits);
                    assert!(
                        seqs.iter().all(|s| s.offset < 1 << 16 && s.match_len >= 4),
                        "{strategy:?}"
                    );
                    replay(&mut out, &seqs, &lits);
                }
            }
            assert!(out == text, "{strategy:?}");
        }
    }

    #[test]
    fn repetitive_input_becomes_few_long_matches() {
        for strategy in [Strategy::Fast, Strategy::Lazy] {
            let mut m = Matcher::new(16, 1 << 16, strategy);
            m.push(&vec![b'a'; 100_000]);
            let (mut seqs, mut lits) = (Vec::new(), Vec::new());
            m.parse(100_000, &mut seqs, &mut lits);
            assert!(seqs.len() < 5, "{strategy:?}: {} sequences", seqs.len());
            assert!(lits.len() < 10, "{strategy:?}");
        }
    }

    #[test]
    fn tiny_blocks_are_literals() {
        for strategy in [Strategy::Fast, Strategy::Lazy] {
            let mut m = Matcher::new(10, 1024, strategy);
            m.push(b"abcabc");
            let (mut seqs, mut lits) = (Vec::new(), Vec::new());
            m.parse(6, &mut seqs, &mut lits);
            assert!(seqs.is_empty() && lits == b"abcabc", "{strategy:?}");
        }
    }

    #[test]
    fn backward_extension_respects_max_match() {
        const MAX_MATCH: usize = 8;
        let input = b"XabcdefghXabcdefgh";
        let mut m = Matcher::new(10, MAX_MATCH, Strategy::Fast);
        m.push(input);
        let (mut seqs, mut lits, mut out) = (Vec::new(), Vec::new(), Vec::new());

        // Leave the first X unindexed. The next block indexes abcdefgh,
        // whose repeat reaches the cap and can also extend back over X.
        for len in [1, 8, 9] {
            m.parse(len, &mut seqs, &mut lits);
            assert!(
                seqs.iter().all(|s| s.match_len as usize <= MAX_MATCH),
                "match exceeded max_match={MAX_MATCH}: {seqs:?}"
            );
            replay(&mut out, &seqs, &lits);
        }
        assert!(seqs.iter().any(|s| s.match_len as usize == MAX_MATCH));
        assert_eq!(out, input);
    }
}
