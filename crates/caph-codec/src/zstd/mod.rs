//! Zstandard compression (RFC 8878) for `encode zstd`, streaming.
//!
//! - [`ZstdEncoder`]: one frame with a window descriptor, written block by
//!   block as input arrives; [`ZstdEncoder::flush`] ends the current block so
//!   everything so far decodes (for SSE and other streamed responses).
//! - [`zstd`]: one-shot, a single-segment frame that records the content size.
//! - `block`: one block's literals and sequences sections.
//! - `huffman`, `fse`: the two entropy coders.
//!
//! RFC 9659 caps the window of the `zstd` content coding at 8 MB; streams use
//! 1 MB (less when the size hint is smaller). No dictionary, no checksum:
//! HTTP bodies ride on TLS or TCP checksums, and browsers ignore it.

mod block;
mod fse;
mod huffman;

use crate::lz::{Matcher, Strategy};
use block::BlockEncoder;

const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// RFC 8878 section 3.1.1.2.4: blocks never exceed 128 KB.
const MAX_BLOCK: usize = 128 * 1024;
const MIN_WINDOW_LOG: u32 = 10;
const STREAM_WINDOW_LOG: u32 = 20;
/// RFC 9659 section 3: the HTTP content coding's window limit (8 MB).
const MAX_WINDOW_LOG: u32 = 23;
/// Longest match (Table 17): code 52's baseline plus 16 extra bits.
const MAX_MATCH: usize = 131_074;

/// Speed against size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level {
    /// zstd's level 3 algorithm ("double fast"): for compressing on the fly.
    #[default]
    Fast,
    /// Lazy hash-chain matching: several times slower, about 8% smaller on
    /// text. For content compressed once and served many times.
    Small,
}

pub struct ZstdEncoder {
    matcher: Matcher,
    block: BlockEncoder,
    /// `None` for a streaming frame; otherwise the exact content size.
    content_size: Option<u64>,
    window_log: u32,
    max_block: usize,
    started: bool,
}

impl ZstdEncoder {
    /// A streaming frame. A size hint (such as Content-Length) only shrinks
    /// the window to fit; the frame does not promise it.
    pub fn new(size_hint: Option<u64>, level: Level) -> ZstdEncoder {
        let log = size_hint.map_or(STREAM_WINDOW_LOG, |n| {
            ceil_log2(n).clamp(MIN_WINDOW_LOG, STREAM_WINDOW_LOG)
        });
        ZstdEncoder::build(log, None, level)
    }

    fn build(window_log: u32, content_size: Option<u64>, level: Level) -> ZstdEncoder {
        let window = 1usize << window_log;
        let strategy = match level {
            Level::Fast => Strategy::Fast,
            Level::Small => Strategy::Lazy,
        };
        ZstdEncoder {
            matcher: Matcher::new(window_log, MAX_MATCH, strategy),
            block: BlockEncoder::new(),
            content_size,
            window_log,
            max_block: window.min(MAX_BLOCK),
            started: false,
        }
    }

    /// Compresses `input`, appending any complete blocks to `out`.
    pub fn write(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.start(out);
        self.matcher.push(input);
        // Keep the tail pending so `finish` always has a last block to mark.
        while self.matcher.pending() > self.max_block {
            self.block
                .encode(&mut self.matcher, self.max_block, false, out);
        }
    }

    /// Ends the current block so every byte written so far can be decoded.
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        self.start(out);
        while self.matcher.pending() > 0 {
            let len = self.matcher.pending().min(self.max_block);
            self.block.encode(&mut self.matcher, len, false, out);
        }
    }

    /// Writes the remaining input as the frame's last block.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.start(out);
        if self.matcher.pending() == 0 {
            // Every frame has a last block; an empty raw one will do.
            out.extend_from_slice(&[1, 0, 0]);
            return;
        }
        while self.matcher.pending() > 0 {
            let len = self.matcher.pending().min(self.max_block);
            let last = len == self.matcher.pending();
            self.block.encode(&mut self.matcher, len, last, out);
        }
    }

    /// Magic number and frame header (section 3.1.1.1), once.
    fn start(&mut self, out: &mut Vec<u8>) {
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        out.extend_from_slice(&MAGIC);
        match self.content_size {
            // Single segment: the window is the content, recorded in 1, 2 or 4 bytes.
            Some(size) => match size {
                0..256 => out.extend_from_slice(&[0x20, size as u8]),
                256..65792 => {
                    out.push(0x60);
                    out.extend_from_slice(&((size - 256) as u16).to_le_bytes());
                }
                _ => {
                    out.push(0xa0);
                    out.extend_from_slice(&(size as u32).to_le_bytes());
                }
            },
            // No content size; Window_Descriptor with mantissa 0 is exactly 2^log.
            None => out.extend_from_slice(&[0, ((self.window_log - MIN_WINDOW_LOG) << 3) as u8]),
        }
    }
}

/// One-shot compression into a single-segment frame. Inputs above the
/// 8 MB window limit become a streaming frame instead.
pub fn zstd(input: &[u8], level: Level) -> Vec<u8> {
    let len = input.len() as u64;
    let mut encoder = if len <= 1 << MAX_WINDOW_LOG {
        ZstdEncoder::build(ceil_log2(len).max(MIN_WINDOW_LOG), Some(len), level)
    } else {
        ZstdEncoder::build(MAX_WINDOW_LOG, None, level)
    };
    // A single segment's Block_Maximum_Size is the content size itself.
    if encoder.content_size.is_some() {
        encoder.max_block = (input.len()).clamp(1, MAX_BLOCK);
    }
    let mut out = Vec::with_capacity(input.len() / 3 + 32);
    encoder.write(input, &mut out);
    encoder.finish(&mut out);
    out
}

fn ceil_log2(n: u64) -> u32 {
    if n <= 1 {
        0
    } else {
        64 - (n - 1).leading_zeros()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes with the reference `zstd` binary; `None` when it is not installed.
    fn reference_decode(frame: &[u8]) -> Option<Vec<u8>> {
        let mut child = std::process::Command::new("zstd")
            .args(["-d", "-c", "-q"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take().unwrap();
        let body = frame.to_vec();
        let writer = std::thread::spawn(move || std::io::Write::write_all(&mut stdin, &body));
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(
            output.status.success(),
            "zstd -d rejected the frame: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(output.stdout)
    }

    fn check(input: &[u8], frame: &[u8], what: &str) -> bool {
        match reference_decode(frame) {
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
                crate::skip("no zstd binary");
                false
            }
        }
    }

    /// Words, markup and numbers: compressible like real responses.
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
    fn empty_input_is_the_minimal_frame() {
        let frame = zstd(b"", Level::Fast);
        assert_eq!(
            frame,
            [0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00]
        );
        check(b"", &frame, "empty");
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
                "binary with high bytes",
                (0..100_000u32)
                    .map(|i| ((i * 7) % 251) as u8 | 0x80)
                    .collect(),
            ),
            ("block edge", text(MAX_BLOCK)),
            ("block edge + 1", text(MAX_BLOCK + 1)),
        ];
        let mut far = text(50_000);
        far.extend(noise(600_000, 3));
        far.extend(text(50_000));
        cases.push(("far repeat", far));
        for level in [Level::Fast, Level::Small] {
            for (what, input) in &cases {
                let frame = zstd(input, level);
                if !check(input, &frame, &format!("{what} at {level:?}")) {
                    return;
                }
            }
        }
    }

    #[test]
    fn text_compresses_and_noise_barely_expands() {
        for level in [Level::Fast, Level::Small] {
            let input = text(200_000);
            let frame = zstd(&input, level);
            assert!(
                frame.len() < input.len() / 3,
                "{level:?}: {} -> {}",
                input.len(),
                frame.len()
            );
            let input = noise(200_000, 11);
            let frame = zstd(&input, level);
            assert!(
                frame.len() < input.len() + input.len() / 100 + 64,
                "{level:?}: {}",
                frame.len()
            );
        }
    }

    #[test]
    fn streaming_with_flushes_decodes_at_every_step() {
        let input = text(400_000);
        for (chunk, level) in [
            (1usize, Level::Fast),
            (700, Level::Small),
            (64 * 1024, Level::Fast),
            (300_000, Level::Small),
        ] {
            let mut encoder = ZstdEncoder::new(None, level);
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
                    // A flushed prefix plus an empty last block is a whole frame.
                    let mut closed = out.clone();
                    closed.extend_from_slice(&[1, 0, 0]);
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
    fn size_hint_shrinks_the_window() {
        let input = text(5_000);
        let mut encoder = ZstdEncoder::new(Some(input.len() as u64), Level::Fast);
        let mut out = Vec::new();
        encoder.write(&input, &mut out);
        encoder.finish(&mut out);
        assert_eq!(out[5], (13 - 10) << 3, "8 KB window for a 5 KB body");
        check(&input, &out, "hinted");
        // A hint that is too small still produces a valid frame.
        let mut encoder = ZstdEncoder::new(Some(10), Level::Fast);
        let mut out = Vec::new();
        encoder.write(&input, &mut out);
        encoder.finish(&mut out);
        check(&input, &out, "under-hinted");
    }
}

/// `cargo test -p caph-codec --release -- --ignored --nocapture zstd_ratio`:
/// size and speed on a real text, next to `zstd -3` (139,060 bytes) and `zstd -6`.
#[cfg(test)]
#[test]
#[ignore]
fn zstd_ratio_report() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rfc/rfc9110.txt");
    let Ok(input) = std::fs::read(path) else {
        crate::skip("run tools/rfcs.py --fetch first");
        return;
    };
    for level in [Level::Fast, Level::Small] {
        let started = std::time::Instant::now();
        let mut out = Vec::new();
        for _ in 0..10 {
            out = zstd(&input, level);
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
