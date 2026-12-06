//! Brotli compression (RFC 7932) for `encode br`, streaming.
//!
//! - [`BrotliEncoder`]: the stream header, then meta-blocks written as input
//!   arrives; [`BrotliEncoder::flush`] ends the current meta-block on a byte
//!   boundary so everything so far decodes (SSE and other streams).
//! - [`brotli`] compresses in one shot.
//! - `metablock`: commands, distances and the uncompressed fallback.
//! - `code`: storing prefix codes.
//!
//! The encoder never references the static dictionary (section 8): that is
//! the decoder's feature to support, not the encoder's to use, and leaving
//! it out keeps the 120 KiB word list out of the binary.

mod code;
mod metablock;

use crate::{
    bits::BitWriter,
    lz::{Matcher, Strategy},
};
use metablock::MetaBlockEncoder;

pub use crate::zstd::Level;

/// Meta-blocks this long amortize their prefix codes and still adapt.
const MAX_META_BLOCK: usize = 256 * 1024;
const MIN_WINDOW_BITS: u32 = 10;
const STREAM_WINDOW_BITS: u32 = 20;
/// Section 9.1: WBITS runs from 10 to 24.
const MAX_WINDOW_BITS: u32 = 24;
/// Longest copy the insert-and-copy codes express (code 23).
const MAX_MATCH: usize = 2118 + (1 << 24) - 1;

pub struct BrotliEncoder {
    matcher: Matcher,
    meta: MetaBlockEncoder,
    bits: BitWriter,
    window_bits: u32,
    started: bool,
}

impl BrotliEncoder {
    /// A size hint (such as Content-Length) shrinks the window to fit.
    pub fn new(size_hint: Option<u64>, level: Level) -> BrotliEncoder {
        let bits = size_hint.map_or(STREAM_WINDOW_BITS, |n| {
            window_bits_for(n).min(STREAM_WINDOW_BITS)
        });
        BrotliEncoder::build(bits, level)
    }

    fn build(window_bits: u32, level: Level) -> BrotliEncoder {
        let strategy = match level {
            Level::Fast => Strategy::Fast,
            Level::Small => Strategy::Lazy,
        };
        let mut matcher = Matcher::new(window_bits, MAX_MATCH, strategy);
        // Section 9.1: the window is 16 bytes short of the power of two.
        matcher.limit_distance((1 << window_bits) - 16);
        BrotliEncoder {
            matcher,
            meta: MetaBlockEncoder::new(),
            bits: BitWriter::default(),
            window_bits,
            started: false,
        }
    }

    /// Compresses `input`, appending any complete meta-blocks to `out`.
    pub fn write(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.start();
        self.matcher.push(input);
        // Keep the tail pending so `finish` always has a last meta-block.
        while self.matcher.pending() > MAX_META_BLOCK {
            self.meta
                .encode(&mut self.matcher, MAX_META_BLOCK, false, &mut self.bits);
        }
        out.append(&mut self.bits.out);
    }

    /// Ends the current meta-block on a byte boundary so every byte written
    /// so far can be decoded.
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        self.start();
        while self.matcher.pending() > 0 {
            let len = self.matcher.pending().min(MAX_META_BLOCK);
            self.meta
                .encode(&mut self.matcher, len, false, &mut self.bits);
        }
        metablock::write_alignment(&mut self.bits);
        out.append(&mut self.bits.out);
    }

    /// Writes the remaining input and ends the stream.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.start();
        if self.matcher.pending() == 0 {
            metablock::write_last_empty(&mut self.bits);
        }
        while self.matcher.pending() > 0 {
            let len = self.matcher.pending().min(MAX_META_BLOCK);
            let last = len == self.matcher.pending();
            self.meta
                .encode(&mut self.matcher, len, last, &mut self.bits);
        }
        self.bits.align();
        out.append(&mut self.bits.out);
    }

    /// Section 9.1: WBITS, once, at the very start of the bit stream.
    fn start(&mut self) {
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        let (value, n) = match self.window_bits {
            16 => (0, 1),
            17 => (1, 7),
            w @ 18..=24 => (((w - 17) << 1) | 1, 4),
            w => (((w - 8) << 4) | 1, 7),
        };
        self.bits.put(value, n);
    }
}

/// The smallest window whose 16-byte-short size still spans `len` bytes.
fn window_bits_for(len: u64) -> u32 {
    let need = len.saturating_add(16);
    let bits = if need <= 1 {
        0
    } else {
        64 - (need - 1).leading_zeros()
    };
    bits.clamp(MIN_WINDOW_BITS, MAX_WINDOW_BITS)
}

/// One-shot compression.
pub fn brotli(input: &[u8], level: Level) -> Vec<u8> {
    let mut encoder = BrotliEncoder::build(window_bits_for(input.len() as u64), level);
    let mut out = Vec::with_capacity(input.len() / 3 + 16);
    encoder.write(input, &mut out);
    encoder.finish(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes with the reference `brotli` binary; `None` when it is not installed.
    fn reference_decode(stream: &[u8]) -> Option<Vec<u8>> {
        let mut child = std::process::Command::new("brotli")
            .args(["-d", "-c"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take().unwrap();
        let body = stream.to_vec();
        let writer = std::thread::spawn(move || std::io::Write::write_all(&mut stdin, &body));
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(
            output.status.success(),
            "brotli -d rejected the stream: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(output.stdout)
    }

    fn check(input: &[u8], stream: &[u8], what: &str) -> bool {
        match reference_decode(stream) {
            Some(decoded) => {
                assert!(
                    decoded == input,
                    "{what}: decoded {} bytes, want {}",
                    decoded.len(),
                    input.len()
                );
                true
            }
            None => {
                crate::skip("no brotli binary");
                false
            }
        }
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
            "æøå ",
            "日本 ",
        ];
        let mut out = Vec::with_capacity(len);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        while out.len() < len {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            out.extend_from_slice(words[(seed % words.len() as u64) as usize].as_bytes());
            if seed.is_multiple_of(11) {
                out.extend_from_slice((seed % 100_000).to_string().as_bytes());
            }
        }
        out.truncate(len);
        out
    }

    fn noise(len: usize, mut seed: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (seed >> 33) as u8
            })
            .collect()
    }

    #[test]
    fn empty_input_matches_the_rfc_trivial_compressor() {
        // Section 11.1: the empty stream is the single byte 6 (WBITS 16).
        let mut encoder = BrotliEncoder::build(16, Level::Fast);
        let mut out = Vec::new();
        encoder.finish(&mut out);
        assert_eq!(out, [6]);
        check(b"", &brotli(b"", Level::Fast), "empty");
    }

    #[test]
    fn one_shot_round_trips_through_the_reference_decoder() {
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("one byte", b"x".to_vec()),
            ("short", b"hello hello hello hello".to_vec()),
            ("run", vec![b'a'; 300_000]),
            ("text", text(200_000)),
            ("noise", noise(70_000, 7)),
            (
                "two symbols",
                (0..5000)
                    .map(|i| if i % 3 == 0 { b'a' } else { b'b' })
                    .collect(),
            ),
            (
                "uniform bytes",
                (0..65_536u32).map(|i| (i % 256) as u8).collect(),
            ),
            ("meta-block edge", text(MAX_META_BLOCK + 1)),
        ];
        let mut far = text(50_000);
        far.extend(noise(600_000, 3));
        far.extend(text(50_000));
        cases.push(("far repeat", far));
        for level in [Level::Fast, Level::Small] {
            for (what, input) in &cases {
                let stream = brotli(input, level);
                if !check(input, &stream, &format!("{what} at {level:?}")) {
                    return;
                }
            }
        }
    }

    #[test]
    fn text_compresses_and_noise_barely_expands() {
        for level in [Level::Fast, Level::Small] {
            let input = text(200_000);
            let stream = brotli(&input, level);
            assert!(
                stream.len() < input.len() / 3,
                "{level:?}: {}",
                stream.len()
            );
            let input = noise(200_000, 11);
            let stream = brotli(&input, level);
            assert!(
                stream.len() < input.len() + input.len() / 100 + 64,
                "{level:?}: {}",
                stream.len()
            );
        }
    }

    #[test]
    fn streaming_with_flushes_decodes_at_every_step() {
        let input = text(600_000);
        for (chunk, level) in [
            (1usize, Level::Fast),
            (700, Level::Small),
            (64 * 1024, Level::Fast),
            (300_000, Level::Small),
        ] {
            let mut encoder = BrotliEncoder::new(None, level);
            let mut out = Vec::new();
            let (mut written, mut flushes) = (0, 0);
            for (i, part) in input.chunks(chunk).enumerate() {
                encoder.write(part, &mut out);
                written += part.len();
                if i % 97 == 3 || chunk > 60_000 {
                    encoder.flush(&mut out);
                    flushes += 1;
                    // Decoding every prefix would spawn thousands of processes.
                    if flushes % 40 != 1 {
                        continue;
                    }
                    // A flushed prefix plus the last-empty marker is a whole stream.
                    let mut closed = out.clone();
                    closed.push(3);
                    if !check(&input[..written], &closed, "flushed prefix") {
                        return;
                    }
                }
            }
            encoder.finish(&mut out);
            if !check(&input, &out, &format!("stream in {chunk}-byte writes")) {
                return;
            }
        }
    }

    #[test]
    fn window_bits_follow_section_9_1() {
        for (bits, first) in [
            (10u32, 0x21u8),
            (15, 0x71),
            (17, 0x01),
            (18, 0x03),
            (24, 0x0f),
        ] {
            let mut encoder = BrotliEncoder::build(bits, Level::Fast);
            let mut out = Vec::new();
            encoder.write(b"window", &mut out);
            encoder.finish(&mut out);
            let width = if bits >= 18 { 4 } else { 7 };
            assert_eq!(out[0] & ((1 << width) - 1), first, "WBITS {bits}");
            check(b"window", &out, &format!("WBITS {bits}"));
        }
    }

    #[test]
    fn window_bits_handles_extreme_lengths_without_overflow() {
        assert_eq!(window_bits_for(u64::MAX), MAX_WINDOW_BITS);
        assert_eq!(window_bits_for(u64::MAX - 10), MAX_WINDOW_BITS);
    }
}

/// `cargo test -p caph-codec --release -- --ignored --nocapture brotli_ratio`:
/// size and speed on a real text, next to `brotli -q 5`.
#[cfg(test)]
#[test]
#[ignore]
fn brotli_ratio_report() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rfc/rfc9110.txt");
    let Ok(input) = std::fs::read(path) else {
        crate::skip("run tools/rfcs.py --fetch first");
        return;
    };
    for level in [Level::Fast, Level::Small] {
        let started = std::time::Instant::now();
        let mut out = Vec::new();
        for _ in 0..10 {
            out = brotli(&input, level);
        }
        let elapsed = started.elapsed() / 10;
        eprintln!(
            "{level:?}: {} -> {} bytes ({:.1}%), {:.1} MB/s",
            input.len(),
            out.len(),
            100.0 * out.len() as f64 / input.len() as f64,
            input.len() as f64 / elapsed.as_secs_f64() / 1e6
        );
    }
}
