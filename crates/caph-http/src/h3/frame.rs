//! HTTP/3 frames (RFC 9114 section 7): `Type (i), Length (i), Payload`,
//! with QUIC variable-length integers (RFC 9000 section 16).
//!
//! [`FrameReader`] parses one stream's bytes incrementally: DATA payloads
//! stream through as they arrive (never buffered whole), other known
//! frames are buffered up to a cap and returned complete, and unknown or
//! reserved frame types are skipped without buffering (section 9). Frame
//! types HTTP/2 used that HTTP/3 reserves are H3_FRAME_UNEXPECTED at once
//! (section 7.2.8).

use super::{H3Error, code};

pub mod kind {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;
    /// PRIORITY, PING, WINDOW_UPDATE and CONTINUATION (section 11.2.1).
    pub const RESERVED_FROM_HTTP2: [u64; 4] = [0x02, 0x06, 0x08, 0x09];
}

/// Reads a QUIC varint from the front of `input`.
pub fn read_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(..len)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |v, &b| v << 8 | u64::from(b));
    Some((value, len))
}

pub fn write_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..64 => out.push(value as u8),
        64..16_384 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        16_384..1_073_741_824 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

pub fn write_header(out: &mut Vec<u8>, ty: u64, len: usize) {
    write_varint(out, ty);
    write_varint(out, len as u64);
}

/// A HEADERS frame around an encoded field section.
pub fn write_headers(out: &mut Vec<u8>, field_section: &[u8]) {
    write_header(out, kind::HEADERS, field_section.len());
    out.extend_from_slice(field_section);
}

pub fn write_settings(out: &mut Vec<u8>, settings: &[(u64, u64)]) {
    let mut payload = Vec::new();
    for &(id, value) in settings {
        write_varint(&mut payload, id);
        write_varint(&mut payload, value);
    }
    write_header(out, kind::SETTINGS, payload.len());
    out.extend_from_slice(&payload);
}

pub fn write_goaway(out: &mut Vec<u8>, id: u64) {
    let mut payload = Vec::new();
    write_varint(&mut payload, id);
    write_header(out, kind::GOAWAY, payload.len());
    out.extend_from_slice(&payload);
}

/// One piece of a stream's frame sequence.
#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    /// A complete non-DATA frame of a known type.
    Frame { ty: u64, payload: Vec<u8> },
    /// Some bytes of a DATA frame's payload.
    Data(Vec<u8>),
    /// A frame of an unknown or reserved type began; its payload is skipped.
    /// Reported so the control stream can insist on SETTINGS first.
    Unknown,
}

#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
    /// Payload bytes left in the DATA frame being read.
    data_left: u64,
    /// Payload bytes left in an ignored frame.
    skip_left: u64,
}

impl FrameReader {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Nothing buffered and no frame half read: a clean place for the
    /// stream to end (section 7.1: a truncated last frame is H3_FRAME_ERROR).
    pub fn at_boundary(&self) -> bool {
        self.buf.is_empty() && self.data_left == 0 && self.skip_left == 0
    }

    /// The next piece, or `None` until more bytes arrive. Known frames
    /// longer than `max_payload` are refused with `too_long`.
    pub fn next(&mut self, max_payload: u64, too_long: H3Error) -> Result<Option<Item>, H3Error> {
        loop {
            if self.data_left > 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let n = (self.data_left as usize).min(self.buf.len());
                self.data_left -= n as u64;
                return Ok(Some(Item::Data(self.buf.drain(..n).collect())));
            }
            if self.skip_left > 0 {
                let n = (self.skip_left as usize).min(self.buf.len());
                self.buf.drain(..n);
                self.skip_left -= n as u64;
                if self.skip_left > 0 {
                    return Ok(None);
                }
            }
            let Some((ty, a)) = read_varint(&self.buf) else {
                return Ok(None);
            };
            let Some((len, b)) = read_varint(&self.buf[a..]) else {
                return Ok(None);
            };
            let header = a + b;
            if kind::RESERVED_FROM_HTTP2.contains(&ty) {
                return Err(H3Error::new(code::FRAME_UNEXPECTED, "HTTP/2 frame type"));
            }
            match ty {
                kind::DATA => {
                    self.buf.drain(..header);
                    if len == 0 {
                        // Report zero-length DATA frames so callers enforce
                        // frame-ordering rules (RFC 9114 sections 4.1, 6.2.1, 7.2.1).
                        return Ok(Some(Item::Data(Vec::new())));
                    }
                    self.data_left = len;
                }
                kind::HEADERS
                | kind::CANCEL_PUSH
                | kind::SETTINGS
                | kind::PUSH_PROMISE
                | kind::GOAWAY
                | kind::MAX_PUSH_ID => {
                    if len > max_payload {
                        return Err(too_long);
                    }
                    let end = header + len as usize;
                    if self.buf.len() < end {
                        return Ok(None);
                    }
                    let payload = self.buf[header..end].to_vec();
                    self.buf.drain(..end);
                    return Ok(Some(Item::Frame { ty, payload }));
                }
                _ => {
                    // Section 9: unknown types, reserved ones included.
                    self.buf.drain(..header);
                    self.skip_left = len;
                    return Ok(Some(Item::Unknown));
                }
            }
        }
    }
}

/// A payload that must be exactly one varint (GOAWAY, MAX_PUSH_ID,
/// CANCEL_PUSH): anything else is H3_FRAME_ERROR (section 7.1).
pub fn single_varint(payload: &[u8]) -> Result<u64, H3Error> {
    match read_varint(payload) {
        Some((value, used)) if used == payload.len() => Ok(value),
        _ => Err(H3Error::new(
            code::FRAME_ERROR,
            "frame payload is not one integer",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: H3Error = H3Error::new(code::EXCESSIVE_LOAD, "too long");

    fn items(reader: &mut FrameReader) -> Vec<Item> {
        let mut out = Vec::new();
        while let Some(item) = reader.next(1024, LIMIT).unwrap() {
            out.push(item);
        }
        out
    }

    #[test]
    fn data_streams_through_and_unknown_frames_are_skipped() {
        let mut bytes = Vec::new();
        write_headers(&mut bytes, b"\0\0");
        write_header(&mut bytes, 0x21, 3); // reserved: skipped
        bytes.extend_from_slice(b"xyz");
        write_header(&mut bytes, kind::DATA, 5);
        bytes.extend_from_slice(b"hello");
        let mut reader = FrameReader::default();
        // One byte at a time: every partial state is exercised.
        let mut got = Vec::new();
        for b in &bytes {
            reader.push(&[*b]);
            got.extend(items(&mut reader));
        }
        assert_eq!(
            got[0],
            Item::Frame {
                ty: kind::HEADERS,
                payload: b"\0\0".to_vec()
            }
        );
        assert_eq!(got[1], Item::Unknown);
        let data: Vec<u8> = got[2..]
            .iter()
            .flat_map(|i| match i {
                Item::Data(d) => d.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(data, b"hello");
        assert!(reader.at_boundary());
    }

    #[test]
    fn http2_frames_and_oversized_frames_are_refused() {
        let mut reader = FrameReader::default();
        reader.push(&[0x06, 0x00]); // PING
        assert_eq!(
            reader.next(1024, LIMIT).unwrap_err().code,
            code::FRAME_UNEXPECTED
        );
        let mut reader = FrameReader::default();
        let mut bytes = Vec::new();
        write_header(&mut bytes, kind::HEADERS, 5000);
        reader.push(&bytes);
        assert_eq!(reader.next(1024, LIMIT), Err(LIMIT));
    }

    #[test]
    fn truncation_is_visible_and_single_integers_are_exact() {
        let mut reader = FrameReader::default();
        reader.push(&[kind::DATA as u8, 4, b'a']);
        assert_eq!(items(&mut reader), [Item::Data(b"a".to_vec())]);
        assert!(!reader.at_boundary(), "three payload bytes are missing");
        assert_eq!(single_varint(&[0x40, 0x10]), Ok(16));
        assert!(single_varint(&[0x10, 0x00]).is_err());
        assert!(single_varint(&[]).is_err());
    }
}
