//! zlib framing (RFC 1950) around our DEFLATE encoder, streaming. This is
//! the HTTP `deflate` content coding (RFC 9110 section 8.4.1.2), which is
//! zlib-wrapped, not raw DEFLATE.
//!
//! The header declares a 32 KiB window and the default level; the trailer
//! is the Adler-32 of the input, most significant byte first.

use crate::deflate::Deflater;

/// CMF: CM=8 (deflate), CINFO=7 (32 KiB window). FLG: FLEVEL=2 (default),
/// FCHECK making CMF*256+FLG a multiple of 31, no dictionary.
const HEADER: [u8; 2] = [0x78, 0x9c];

#[derive(Default)]
pub struct ZlibEncoder {
    deflater: Deflater,
    adler: Adler32,
    started: bool,
}

impl ZlibEncoder {
    pub fn new() -> ZlibEncoder {
        ZlibEncoder::default()
    }

    pub fn write(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.start(out);
        self.adler.update(input);
        self.deflater.write(input, out);
    }

    /// Sync flush: everything written so far becomes decodable.
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        self.start(out);
        self.deflater.flush(out);
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.start(out);
        self.deflater.finish(out);
        out.extend_from_slice(&self.adler.value().to_be_bytes());
    }

    fn start(&mut self, out: &mut Vec<u8>) {
        if !self.started {
            out.extend_from_slice(&HEADER);
            self.started = true;
        }
    }
}

/// One-shot zlib.
pub fn zlib(input: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new();
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    encoder.write(input, &mut out);
    encoder.finish(&mut out);
    out
}

/// Adler-32 (RFC 1950 section 2.2): two sums modulo 65521.
pub struct Adler32 {
    a: u32,
    b: u32,
}

impl Default for Adler32 {
    fn default() -> Adler32 {
        Adler32 { a: 1, b: 0 }
    }
}

impl Adler32 {
    pub fn update(&mut self, data: &[u8]) {
        const MOD: u32 = 65_521;
        // zlib's NMAX: the most bytes before `b` could overflow 32 bits.
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                self.a += u32::from(byte);
                self.b += self.a;
            }
            self.a %= MOD;
            self.b %= MOD;
        }
    }

    pub fn value(&self) -> u32 {
        self.b << 16 | self.a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_check_bits_are_valid() {
        assert_eq!((u32::from(HEADER[0]) * 256 + u32::from(HEADER[1])) % 31, 0);
    }

    #[test]
    fn adler32_known_values() {
        let adler = |data: &[u8]| {
            let mut a = Adler32::default();
            a.update(data);
            a.value()
        };
        assert_eq!(adler(b""), 1);
        assert_eq!(adler(b"Wikipedia"), 0x11e6_0398);
        // Long input exercises the modulo reduction: 1 MB of 0xff (value from zlib).
        assert_eq!(adler(&vec![0xff; 1 << 20]), 0x8e88_ef11);
    }

    #[test]
    fn python_zlib_decodes_it_when_available() {
        let input: Vec<u8> = b"deflate is zlib in HTTP, not raw DEFLATE. "
            .iter()
            .cycle()
            .take(200_000)
            .copied()
            .collect();
        let mut encoder = ZlibEncoder::new();
        let mut body = Vec::new();
        for (i, part) in input.chunks(33_333).enumerate() {
            encoder.write(part, &mut body);
            if i == 2 {
                encoder.flush(&mut body);
            }
        }
        encoder.finish(&mut body);
        let script =
            "import sys, zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))";
        let Ok(mut child) = std::process::Command::new("python3")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            crate::skip("no python3");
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
