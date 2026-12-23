//! HTTP/2 frames (RFC 9113 sections 4 and 6): the 9-byte header, the frame
//! types and flags, padding removal, and writers for everything a server
//! sends.

use super::ErrorCode;

pub const HEADER_LEN: usize = 9;

// Section 6 frame types.
pub const DATA: u8 = 0x0;
pub const HEADERS: u8 = 0x1;
pub const PRIORITY: u8 = 0x2;
pub const RST_STREAM: u8 = 0x3;
pub const SETTINGS: u8 = 0x4;
pub const PUSH_PROMISE: u8 = 0x5;
pub const PING: u8 = 0x6;
pub const GOAWAY: u8 = 0x7;
pub const WINDOW_UPDATE: u8 = 0x8;
pub const CONTINUATION: u8 = 0x9;
/// RFC 7838 section 4: ALTSVC frame type.
pub const ALTSVC: u8 = 0xa;

// Flags; each is only meaningful on the frame types that define it.
pub const END_STREAM: u8 = 0x1;
pub const ACK: u8 = 0x1;
pub const END_HEADERS: u8 = 0x4;
pub const PADDED: u8 = 0x8;
pub const PRIORITY_FLAG: u8 = 0x20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: u32,
    pub kind: u8,
    pub flags: u8,
    /// The reserved bit is ignored on receipt (section 4.1).
    pub stream: u32,
}

impl FrameHeader {
    pub fn parse(bytes: &[u8; HEADER_LEN]) -> FrameHeader {
        FrameHeader {
            length: u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]),
            kind: bytes[3],
            flags: bytes[4],
            stream: u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff,
        }
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

pub fn write_header(out: &mut Vec<u8>, length: usize, kind: u8, flags: u8, stream: u32) {
    debug_assert!(length < 1 << 24);
    let len = (length as u32).to_be_bytes();
    out.extend_from_slice(&[len[1], len[2], len[3], kind, flags]);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
}

/// Sections 6.1 and 6.2: where the content sits in `payload` once the Pad
/// Length field and the padding are removed. Padding as long as the payload
/// is a connection error.
pub fn padded_range(header: &FrameHeader, payload: &[u8]) -> Result<(usize, usize), ErrorCode> {
    if !header.has(PADDED) {
        return Ok((0, payload.len()));
    }
    let pad = usize::from(*payload.first().ok_or(ErrorCode::FrameSize)?);
    if pad >= payload.len() {
        return Err(ErrorCode::Protocol);
    }
    Ok((1, payload.len() - pad))
}

pub fn settings(out: &mut Vec<u8>, values: &[(u16, u32)]) {
    write_header(out, values.len() * 6, SETTINGS, 0, 0);
    for &(id, value) in values {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
}

pub fn settings_ack(out: &mut Vec<u8>) {
    write_header(out, 0, SETTINGS, ACK, 0);
}

pub fn ping(out: &mut Vec<u8>, payload: [u8; 8], ack: bool) {
    write_header(out, 8, PING, if ack { ACK } else { 0 }, 0);
    out.extend_from_slice(&payload);
}

pub fn goaway(out: &mut Vec<u8>, last_stream: u32, code: ErrorCode) {
    write_header(out, 8, GOAWAY, 0, 0);
    out.extend_from_slice(&(last_stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(&code.to_u32().to_be_bytes());
}

pub fn rst_stream(out: &mut Vec<u8>, stream: u32, code: ErrorCode) {
    write_header(out, 4, RST_STREAM, 0, stream);
    out.extend_from_slice(&code.to_u32().to_be_bytes());
}

pub fn window_update(out: &mut Vec<u8>, stream: u32, increment: u32) {
    debug_assert!(increment > 0 && increment <= 0x7fff_ffff);
    write_header(out, 4, WINDOW_UPDATE, 0, stream);
    out.extend_from_slice(&increment.to_be_bytes());
}

/// Writes an RFC 7838 section 4 `ALTSVC` frame (`0x0a`) on stream 0
/// advertising `alt_svc` for `origin` (for example `b"https://example.com"`).
///
/// Validates `1 <= origin.len() <= u16::MAX`, `!alt_svc.is_empty()`, and
/// `2 + origin.len() + alt_svc.len() <= max_frame`, returning `false` without
/// writing any bytes if invalid.
pub fn altsvc(out: &mut Vec<u8>, origin: &[u8], alt_svc: &[u8], max_frame: usize) -> bool {
    if origin.is_empty() || alt_svc.is_empty() {
        return false;
    }
    let Ok(origin_len) = u16::try_from(origin.len()) else {
        return false;
    };
    let Some(payload_len) = 2usize
        .checked_add(origin.len())
        .and_then(|n| n.checked_add(alt_svc.len()))
    else {
        return false;
    };
    if payload_len > max_frame || payload_len >= (1 << 24) {
        return false;
    }
    write_header(out, payload_len, ALTSVC, 0, 0);
    out.extend_from_slice(&origin_len.to_be_bytes());
    out.extend_from_slice(origin);
    out.extend_from_slice(alt_svc);
    true
}

pub fn data(out: &mut Vec<u8>, stream: u32, bytes: &[u8], end_stream: bool) {
    write_header(
        out,
        bytes.len(),
        DATA,
        if end_stream { END_STREAM } else { 0 },
        stream,
    );
    out.extend_from_slice(bytes);
}

/// A field block as HEADERS plus as many CONTINUATION frames as
/// `max_frame` requires (section 4.3: contiguous, END_HEADERS on the last).
pub fn headers(out: &mut Vec<u8>, stream: u32, block: &[u8], end_stream: bool, max_frame: usize) {
    let mut chunks = block.chunks(max_frame.max(1)).peekable();
    let first = chunks.next().unwrap_or_default();
    let mut flags = if end_stream { END_STREAM } else { 0 };
    if chunks.peek().is_none() {
        flags |= END_HEADERS;
    }
    write_header(out, first.len(), HEADERS, flags, stream);
    out.extend_from_slice(first);
    while let Some(chunk) = chunks.next() {
        let flags = if chunks.peek().is_none() {
            END_HEADERS
        } else {
            0
        };
        write_header(out, chunk.len(), CONTINUATION, flags, stream);
        out.extend_from_slice(chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips_and_ignores_the_reserved_bit() {
        let mut out = Vec::new();
        write_header(&mut out, 0x01_02_03, HEADERS, END_HEADERS, 5);
        let header = FrameHeader::parse(out[..9].try_into().unwrap());
        assert_eq!(
            header,
            FrameHeader {
                length: 0x01_02_03,
                kind: HEADERS,
                flags: END_HEADERS,
                stream: 5
            }
        );
        let mut raw: [u8; 9] = out[..9].try_into().unwrap();
        raw[5] |= 0x80;
        assert_eq!(FrameHeader::parse(&raw).stream, 5);
    }

    #[test]
    fn padding_is_removed_or_refused() {
        let padded = FrameHeader {
            length: 0,
            kind: DATA,
            flags: PADDED,
            stream: 1,
        };
        assert_eq!(padded_range(&padded, &[2, b'h', b'i', 0, 0]), Ok((1, 3)));
        assert_eq!(
            padded_range(&padded, &[4, 0, 0, 0]),
            Err(ErrorCode::Protocol)
        );
        assert_eq!(padded_range(&padded, &[]), Err(ErrorCode::FrameSize));
    }

    #[test]
    fn large_blocks_are_continued() {
        let mut out = Vec::new();
        headers(&mut out, 3, &[7u8; 40], true, 16);
        let first = FrameHeader::parse(out[..9].try_into().unwrap());
        assert_eq!(
            (first.kind, first.flags, first.length),
            (HEADERS, END_STREAM, 16)
        );
        let second = FrameHeader::parse(out[25..34].try_into().unwrap());
        assert_eq!((second.kind, second.flags), (CONTINUATION, 0));
        let third = FrameHeader::parse(out[50..59].try_into().unwrap());
        assert_eq!(
            (third.kind, third.flags, third.length),
            (CONTINUATION, END_HEADERS, 8)
        );
        assert_eq!(out.len(), 3 * 9 + 40);
    }

    #[test]
    fn altsvc_encodes_rfc_7838_stream_zero_and_validates_bounds() {
        let mut out = Vec::new();
        let origin = b"https://example.com:8443";
        let val = b"h3=\":8443\"; ma=86400";
        assert!(altsvc(&mut out, origin, val, 16_384));
        let hdr = FrameHeader::parse(out[..HEADER_LEN].try_into().unwrap());
        assert_eq!(
            hdr,
            FrameHeader {
                length: (2 + origin.len() + val.len()) as u32,
                kind: ALTSVC,
                flags: 0,
                stream: 0,
            }
        );
        let payload = &out[HEADER_LEN..];
        let origin_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        assert_eq!(origin_len, origin.len());
        assert_eq!(&payload[2..2 + origin_len], origin);
        assert_eq!(&payload[2 + origin_len..], val);

        // Rejects empty origin, empty alt-svc, > max_frame, and > u16::MAX origin without writing.
        let mut bad = Vec::new();
        assert!(!altsvc(&mut bad, b"", val, 16_384));
        assert!(!altsvc(&mut bad, origin, b"", 16_384));
        assert!(!altsvc(
            &mut bad,
            origin,
            val,
            2 + origin.len() + val.len() - 1
        ));
        let huge_origin = vec![b'a'; usize::from(u16::MAX) + 1];
        assert!(!altsvc(&mut bad, &huge_origin, val, 1 << 20));
        assert!(bad.is_empty());
    }
}
