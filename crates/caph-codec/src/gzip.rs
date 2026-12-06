//! gzip framing (RFC 1952) around our DEFLATE encoder, streaming.
//!
//! The header is the minimal ten bytes: no name, no timestamp (MTIME 0, so
//! identical content compresses to identical bytes), OS "unknown". The
//! trailer is the CRC-32 and the input length modulo 2^32.

use crate::deflate::Deflater;

/// The ten-byte header: magic, CM=8 (deflate), no flags, MTIME=0, XFL=0, OS=255.
const HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];

#[derive(Default)]
pub struct GzipEncoder {
    deflater: Deflater,
    crc: Crc32,
    size: u32,
    started: bool,
}

impl GzipEncoder {
    pub fn new() -> GzipEncoder {
        GzipEncoder::default()
    }

    pub fn write(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.start(out);
        self.crc.update(input);
        self.size = self.size.wrapping_add(input.len() as u32);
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
        out.extend_from_slice(&self.crc.value().to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
    }

    fn start(&mut self, out: &mut Vec<u8>) {
        if !self.started {
            out.extend_from_slice(&HEADER);
            self.started = true;
        }
    }
}

/// One-shot gzip.
pub fn gzip(input: &[u8]) -> Vec<u8> {
    let mut encoder = GzipEncoder::new();
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    encoder.write(input, &mut out);
    encoder.finish(&mut out);
    out
}

/// CRC-32 as gzip uses it (ISO 3309, reflected polynomial 0xEDB88320).
#[derive(Clone, Copy)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Crc32(0xffff_ffff)
    }
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

impl Crc32 {
    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.0;
        for &b in data {
            c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }

    pub fn value(&self) -> u32 {
        self.0 ^ 0xffff_ffff
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::inflate;

    #[test]
    fn crc_check_value() {
        let mut crc = Crc32::default();
        crc.update(b"123456789");
        assert_eq!(crc.value(), 0xcbf4_3926, "the standard CRC-32 check value");
    }

    #[test]
    fn frames_a_gzip_member() {
        let input = b"hello hello hello hello gzip".repeat(50);
        let out = gzip(&input);
        assert_eq!(&out[..10], &HEADER);
        let body = &out[10..out.len() - 8];
        assert_eq!(inflate(body).unwrap(), input);
        let mut crc = Crc32::default();
        crc.update(&input);
        assert_eq!(
            &out[out.len() - 8..out.len() - 4],
            &crc.value().to_le_bytes()
        );
        assert_eq!(&out[out.len() - 4..], &(input.len() as u32).to_le_bytes());
    }

    #[test]
    fn streaming_equals_one_shot_content() {
        let input: Vec<u8> = (0..50_000u32)
            .flat_map(|i| (i % 97).to_le_bytes())
            .collect();
        let mut encoder = GzipEncoder::new();
        let mut out = Vec::new();
        for part in input.chunks(3000) {
            encoder.write(part, &mut out);
            encoder.flush(&mut out);
        }
        encoder.finish(&mut out);
        assert_eq!(inflate(&out[10..out.len() - 8]).unwrap(), input);
    }
}
