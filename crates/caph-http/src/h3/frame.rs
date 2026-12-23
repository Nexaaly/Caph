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

/// Encodes an HTTP/3 frame prefix whose 1-byte type is `ty < 64` and QUIC
/// variable-length payload length is `payload_len` into a stack buffer with
/// zero heap allocation (RFC 9114 section 7.1, RFC 9000 section 16).
const fn encode_short_frame_prefix(ty: u8, payload_len: usize) -> ([u8; 10], usize) {
    let mut buf = [0u8; 10];
    buf[0] = ty;
    let value = payload_len as u64;
    debug_assert!(value < (1u64 << 62));
    if value < 64 {
        buf[1] = value as u8;
        (buf, 2)
    } else if value < 16_384 {
        let b = ((value as u16) | 0x4000).to_be_bytes();
        buf[1] = b[0];
        buf[2] = b[1];
        (buf, 3)
    } else if value < 1_073_741_824 {
        let b = ((value as u32) | 0x8000_0000).to_be_bytes();
        buf[1] = b[0];
        buf[2] = b[1];
        buf[3] = b[2];
        buf[4] = b[3];
        (buf, 5)
    } else {
        let b = (value | 0xc000_0000_0000_0000).to_be_bytes();
        buf[1] = b[0];
        buf[2] = b[1];
        buf[3] = b[2];
        buf[4] = b[3];
        buf[5] = b[4];
        buf[6] = b[5];
        buf[7] = b[6];
        buf[8] = b[7];
        (buf, 9)
    }
}

/// Encodes an HTTP/3 `HEADERS` frame prefix (frame type `0x01` + QUIC varint
/// `payload_len`) into a stack buffer with zero heap allocation (RFC 9114
/// section 7.2.2).
#[inline]
pub const fn encode_headers_frame_prefix(payload_len: usize) -> ([u8; 10], usize) {
    encode_short_frame_prefix(kind::HEADERS as u8, payload_len)
}

/// Encodes an HTTP/3 `DATA` frame prefix (frame type `0x00` + QUIC varint
/// `payload_len`) into a stack buffer with zero heap allocation (RFC 9114
/// section 7.2.1).
#[inline]
pub const fn encode_data_frame_prefix(payload_len: usize) -> ([u8; 10], usize) {
    encode_short_frame_prefix(kind::DATA as u8, payload_len)
}

/// A HEADERS frame around an encoded field section.
pub fn write_headers(out: &mut Vec<u8>, field_section: &[u8]) {
    write_header(out, kind::HEADERS, field_section.len());
    out.extend_from_slice(field_section);
}

/// Appends ONLY an HTTP/3 `HEADERS` frame carrying a stateless QPACK response
/// (`:status`, optional `content-type`, `content-length`, `extra` headers with
/// connection-specific fields stripped, and the thread-local 1-second cached
/// `date`) directly into `out`.
///
/// Follows RFC 9110 section 8.6 (omitting `content-length` on `1xx`, `204`, and
/// `304`) and section 15.3.6 (emitting `content-length: 0` on `205 Reset Content`).
///
/// Allocates nothing when `out` has sufficient capacity. Returns the RFC 9114
/// section 4.2.2 decoded field-section size so callers can enforce
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` before encoding or copying any `DATA` body.
pub fn write_stateless_headers<'f>(
    out: &mut Vec<u8>,
    status: u16,
    content_type: Option<&[u8]>,
    body_len: usize,
    extra: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
) -> usize {
    // 2 bytes covers the common < 64-byte stateless QPACK response block with
    // zero shift; larger blocks shift once in place with zero allocation.
    const PLACEHOLDER: usize = 2;
    let base = out.len();
    out.extend_from_slice(&[0; PLACEHOLDER]);
    let payload_start = base + PLACEHOLDER;
    // RFC 9110 section 8.6: 1xx, 204, and 304 omit Content-Length and body.
    // RFC 9110 section 15.3.6: 205 suppresses any body and reports length 0.
    let no_content = status < 200 || matches!(status, 204 | 304);
    let effective_len = if no_content || status == 205 {
        0
    } else {
        body_len
    };
    let content_length = (!no_content).then_some(effective_len);
    let decoded_size = crate::qpack::encode_stateless_response_section(
        status,
        content_type,
        content_length,
        extra,
        out,
    );
    let section_len = out.len() - payload_start;
    let (hdr_buf, hdr_len) = encode_headers_frame_prefix(section_len);
    let hdr = &hdr_buf[..hdr_len];
    if hdr_len == PLACEHOLDER {
        out[base..base + PLACEHOLDER].copy_from_slice(hdr);
    } else {
        let extra_bytes = hdr_len - PLACEHOLDER;
        let end = out.len();
        out.resize(end + extra_bytes, 0);
        out.copy_within(payload_start..end, base + hdr_len);
        out[base..base + hdr_len].copy_from_slice(hdr);
    }
    decoded_size
}

/// Appends a complete HTTP/3 `HEADERS` frame carrying a stateless QPACK
/// response (`:status`, optional `content-type`, `content-length`, `extra`
/// headers with connection-specific fields stripped, and the thread-local
/// 1-second cached `date`) directly into `out`, followed by a `DATA` frame
/// carrying `body` when `!head_only && !body.is_empty()` and `status` permits
/// a message body (not `1xx`, `204`, `205`, or `304`).
///
/// Follows RFC 9110 section 8.6 (omitting `content-length` on `1xx`, `204`, and
/// `304`) and section 15.3.6 (emitting `content-length: 0` with no body on
/// `205 Reset Content`).
///
/// Allocates nothing when `out` has sufficient capacity. Returns the RFC 9114
/// section 4.2.2 decoded field-section size of the written `HEADERS` frame so
/// callers can enforce `SETTINGS_MAX_FIELD_SECTION_SIZE` (truncating `out`
/// back to its starting length on overflow).
pub fn write_stateless_response<'f>(
    out: &mut Vec<u8>,
    status: u16,
    content_type: Option<&[u8]>,
    body: &[u8],
    head_only: bool,
    extra: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
) -> usize {
    let decoded_size = write_stateless_headers(out, status, content_type, body.len(), extra);
    let suppress_body = status < 200 || matches!(status, 204 | 205 | 304);
    if !head_only && !suppress_body && !body.is_empty() {
        let (data_buf, data_len) = encode_data_frame_prefix(body.len());
        out.extend_from_slice(&data_buf[..data_len]);
        out.extend_from_slice(body);
    }
    decoded_size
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

/// Zero copy view of one piece of a stream's frame sequence.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ItemRef<'a> {
    /// A complete non-DATA frame of a known type.
    Frame {
        ty: u64,
        payload: &'a [u8],
        at_boundary: bool,
    },
    /// Some bytes of a DATA frame's payload.
    Data {
        payload: &'a [u8],
        /// Declared length of a newly started DATA frame (`Some(0)` for empty
        /// DATA, `Some(len)` on the first slice of a non-empty DATA frame,
        /// `None` on continuation slices of the same frame).
        frame_len: Option<u64>,
        at_boundary: bool,
    },
    /// A frame of an unknown or reserved type began; its payload is skipped.
    Unknown,
}

#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
    /// Read cursor into `buf`; unread bytes live in `buf[pos..]`.
    pos: usize,
    /// Payload bytes left in the DATA frame being read.
    data_left: u64,
    /// Declared length of a newly started DATA frame awaiting its first byte.
    pending_data_len: Option<u64>,
    /// Payload bytes left in an ignored frame.
    skip_left: u64,
}

impl FrameReader {
    pub fn push(&mut self, data: &[u8]) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 0 && !data.is_empty() {
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(self.buf.len() - self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// Nothing buffered and no frame half read: a clean place for the
    /// stream to end (section 7.1: a truncated last frame is H3_FRAME_ERROR).
    pub fn at_boundary(&self) -> bool {
        self.pos == self.buf.len() && self.data_left == 0 && self.skip_left == 0
    }

    /// Zero copy version of [`FrameReader::next`], advancing `pos` in O(1)
    /// without shifting `buf` or allocating per frame.
    pub(crate) fn next_ref(
        &mut self,
        max_payload: u64,
        too_long: H3Error,
    ) -> Result<Option<ItemRef<'_>>, H3Error> {
        if self.data_left > 0 {
            let unread = self.buf.len() - self.pos;
            if unread == 0 {
                self.buf.clear();
                self.pos = 0;
                return Ok(None);
            }
            let n = usize::try_from(self.data_left)
                .unwrap_or(usize::MAX)
                .min(unread);
            let start = self.pos;
            self.pos += n;
            self.data_left -= n as u64;
            let frame_len = self.pending_data_len.take();
            let at_boundary = self.pos == self.buf.len() && self.data_left == 0;
            return Ok(Some(ItemRef::Data {
                payload: &self.buf[start..start + n],
                frame_len,
                at_boundary,
            }));
        }
        if self.skip_left > 0 {
            let unread = self.buf.len() - self.pos;
            let n = usize::try_from(self.skip_left)
                .unwrap_or(usize::MAX)
                .min(unread);
            self.pos += n;
            self.skip_left -= n as u64;
            if self.skip_left > 0 {
                self.buf.clear();
                self.pos = 0;
                return Ok(None);
            }
        }
        let Some((ty, a)) = read_varint(&self.buf[self.pos..]) else {
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(None);
        };
        let Some((len, b)) = read_varint(&self.buf[self.pos + a..]) else {
            return Ok(None);
        };
        let header = a + b;
        if kind::RESERVED_FROM_HTTP2.contains(&ty) {
            return Err(H3Error::new(code::FRAME_UNEXPECTED, "HTTP/2 frame type"));
        }
        match ty {
            kind::DATA => {
                self.pos += header;
                if len == 0 {
                    // Report zero-length DATA frames so callers enforce
                    // frame-ordering rules (RFC 9114 sections 4.1, 6.2.1, 7.2.1).
                    let at_boundary = self.pos == self.buf.len();
                    return Ok(Some(ItemRef::Data {
                        payload: &[],
                        frame_len: Some(0),
                        at_boundary,
                    }));
                }
                let unread = self.buf.len() - self.pos;
                if unread == 0 {
                    self.data_left = len;
                    self.pending_data_len = Some(len);
                    self.buf.clear();
                    self.pos = 0;
                    return Ok(None);
                }
                let n = usize::try_from(len).unwrap_or(usize::MAX).min(unread);
                let start = self.pos;
                self.pos += n;
                self.data_left = len - n as u64;
                let at_boundary = self.pos == self.buf.len() && self.data_left == 0;
                Ok(Some(ItemRef::Data {
                    payload: &self.buf[start..start + n],
                    frame_len: Some(len),
                    at_boundary,
                }))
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
                let payload_len = len as usize;
                let Some(end) = self
                    .pos
                    .checked_add(header)
                    .and_then(|v| v.checked_add(payload_len))
                else {
                    return Ok(None);
                };
                if self.buf.len() < end {
                    return Ok(None);
                }
                let start = self.pos + header;
                self.pos = end;
                let at_boundary = self.pos == self.buf.len();
                Ok(Some(ItemRef::Frame {
                    ty,
                    payload: &self.buf[start..end],
                    at_boundary,
                }))
            }
            _ => {
                // Section 9: unknown types, reserved ones included.
                self.pos += header;
                self.skip_left = len;
                Ok(Some(ItemRef::Unknown))
            }
        }
    }

    /// The next piece, or `None` until more bytes arrive. Known frames
    /// longer than `max_payload` are refused with `too_long`.
    pub fn next(&mut self, max_payload: u64, too_long: H3Error) -> Result<Option<Item>, H3Error> {
        match self.next_ref(max_payload, too_long)? {
            None => Ok(None),
            Some(ItemRef::Frame { ty, payload, .. }) => Ok(Some(Item::Frame {
                ty,
                payload: payload.to_vec(),
            })),
            Some(ItemRef::Data { payload, .. }) => Ok(Some(Item::Data(payload.to_vec()))),
            Some(ItemRef::Unknown) => Ok(Some(Item::Unknown)),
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

    #[test]
    fn stack_frame_prefix_encoders_match_write_header_across_varint_widths() {
        let mut lens: Vec<usize> = vec![
            0,
            1,
            63,
            64,
            127,
            16_383,
            16_384,
            65_535,
            1_073_741_823,
            1_073_741_824,
        ];
        #[cfg(target_pointer_width = "64")]
        lens.push((1usize << 34) + 7);

        for len in lens {
            let (hbuf, hlen) = encode_headers_frame_prefix(len);
            let mut h_expected = Vec::new();
            write_header(&mut h_expected, kind::HEADERS, len);
            assert_eq!(&hbuf[..hlen], h_expected.as_slice(), "HEADERS len={len}");
            let (ty, a) = read_varint(&hbuf[..hlen]).unwrap();
            let (decoded_len, b) = read_varint(&hbuf[a..hlen]).unwrap();
            assert_eq!((ty, decoded_len, a + b), (kind::HEADERS, len as u64, hlen));

            let (dbuf, dlen) = encode_data_frame_prefix(len);
            let mut d_expected = Vec::new();
            write_header(&mut d_expected, kind::DATA, len);
            assert_eq!(&dbuf[..dlen], d_expected.as_slice(), "DATA len={len}");
            let (ty, a) = read_varint(&dbuf[..dlen]).unwrap();
            let (decoded_len, b) = read_varint(&dbuf[a..dlen]).unwrap();
            assert_eq!((ty, decoded_len, a + b), (kind::DATA, len as u64, dlen));
        }

        // Verify a complete HEADERS + DATA sequence built with stack prefixes
        // parses cleanly through FrameReader.
        let (hbuf, hlen) = encode_headers_frame_prefix(2);
        let (dbuf, dlen) = encode_data_frame_prefix(5);
        let mut wire = Vec::new();
        wire.extend_from_slice(&hbuf[..hlen]);
        wire.extend_from_slice(&[0x00, 0x00]);
        wire.extend_from_slice(&dbuf[..dlen]);
        wire.extend_from_slice(b"hello");
        let mut reader = FrameReader::default();
        reader.push(&wire);
        assert_eq!(
            items(&mut reader),
            [
                Item::Frame {
                    ty: kind::HEADERS,
                    payload: vec![0x00, 0x00],
                },
                Item::Data(b"hello".to_vec()),
            ]
        );
        assert!(reader.at_boundary());
    }

    #[test]
    fn write_stateless_response_round_trips_get_head_204_and_large_headers_without_alloc() {
        use crate::{hpack::FieldList, qpack};

        let mut out = Vec::with_capacity(512);
        let cap = out.capacity();
        let body = br#"{"sum":55}"#;
        let size = write_stateless_response(
            &mut out,
            200,
            Some(b"application/json"),
            body,
            false,
            [(&b"x-handler"[..], &b"add"[..]), (b"connection", b"close")],
        );
        assert_eq!(out.capacity(), cap);

        let mut reader = FrameReader::default();
        reader.push(&out);
        let got = items(&mut reader);
        assert!(reader.at_boundary());
        assert_eq!(got.len(), 2);
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &got[0]
        else {
            panic!("expected HEADERS frame");
        };
        let mut list = FieldList::default();
        qpack::decode(payload, size, &mut list).expect("exact decoded size matches");
        assert_eq!(
            qpack::decode(payload, size - 1, &mut FieldList::default()),
            Err(qpack::QpackError::TooLarge)
        );
        let fields: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(
            fields[..4],
            [
                (&b":status"[..], &b"200"[..]),
                (b"content-type", b"application/json"),
                (b"content-length", b"10"),
                (b"x-handler", b"add"),
            ]
        );
        assert_eq!(fields[4].0, b"date");
        assert_eq!(got[1], Item::Data(body.to_vec()));

        // HEAD keeps Content-Length=10 and suppresses the DATA frame.
        out.clear();
        write_stateless_response(
            &mut out,
            200,
            Some(b"application/json"),
            body,
            true,
            std::iter::empty(),
        );
        assert_eq!(out.capacity(), cap);
        let mut head_reader = FrameReader::default();
        head_reader.push(&out);
        let head_items = items(&mut head_reader);
        assert_eq!(head_items.len(), 1, "HEAD must emit zero DATA frames");
        assert!(head_reader.at_boundary());
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &head_items[0]
        else {
            panic!("expected HEADERS frame");
        };
        qpack::decode(payload, 64 * 1024, &mut list).unwrap();
        let head_fields: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(head_fields[2], (&b"content-length"[..], &b"10"[..]));

        // Large header section (>= 64 bytes -> 3-byte frame prefix shift in place).
        out.clear();
        let big_val = vec![b'z'; 100];
        write_stateless_response(
            &mut out,
            200,
            Some(b"text/plain"),
            b"ok",
            false,
            [(&b"x-big-header"[..], big_val.as_slice())],
        );
        assert_eq!(out.capacity(), cap);
        let mut big_reader = FrameReader::default();
        big_reader.push(&out);
        let big_items = items(&mut big_reader);
        assert_eq!(big_items.len(), 2);
        assert!(big_reader.at_boundary());
        assert_eq!(big_items[1], Item::Data(b"ok".to_vec()));
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &big_items[0]
        else {
            panic!("expected HEADERS");
        };
        assert!(payload.len() >= 64);
        qpack::decode(payload, 64 * 1024, &mut list).unwrap();
        assert!(
            list.iter()
                .any(|(n, v)| n == b"x-big-header" && v == big_val.as_slice())
        );

        // 204 suppresses both Content-Length and DATA even if non-empty body slice is passed.
        out.clear();
        write_stateless_response(&mut out, 204, None, b"ignored", false, std::iter::empty());
        let mut r204 = FrameReader::default();
        r204.push(&out);
        let i204 = items(&mut r204);
        assert_eq!(i204.len(), 1);
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &i204[0]
        else {
            panic!("expected HEADERS");
        };
        qpack::decode(payload, 64 * 1024, &mut list).unwrap();
        assert!(!list.iter().any(|(n, _)| n == b"content-length"));

        // 304 suppresses both Content-Length and DATA (RFC 9110 section 8.6).
        out.clear();
        write_stateless_response(&mut out, 304, None, b"ignored", false, std::iter::empty());
        let mut r304 = FrameReader::default();
        r304.push(&out);
        let i304 = items(&mut r304);
        assert_eq!(i304.len(), 1, "304 must emit zero DATA frames");
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &i304[0]
        else {
            panic!("expected HEADERS");
        };
        qpack::decode(payload, 64 * 1024, &mut list).unwrap();
        assert!(!list.iter().any(|(n, _)| n == b"content-length"));

        // 205 emits Content-Length: 0 and suppresses DATA even if body is passed (RFC 9110 section 15.3.6).
        out.clear();
        write_stateless_response(
            &mut out,
            205,
            None,
            b"must-be-suppressed",
            false,
            std::iter::empty(),
        );
        let mut r205 = FrameReader::default();
        r205.push(&out);
        let i205 = items(&mut r205);
        assert_eq!(i205.len(), 1, "205 must emit zero DATA frames");
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &i205[0]
        else {
            panic!("expected HEADERS");
        };
        qpack::decode(payload, 64 * 1024, &mut list).unwrap();
        assert!(
            list.iter()
                .any(|(n, v)| n == b"content-length" && v == b"0"),
            "205 must report content-length: 0"
        );
    }

    #[test]
    fn write_stateless_headers_emits_only_headers_frame_matching_response_prefix() {
        use crate::{hpack::FieldList, qpack};

        let mut hdr_only = Vec::with_capacity(256);
        let cap = hdr_only.capacity();
        let body = vec![b'x'; 512 * 1024];
        let size = write_stateless_headers(
            &mut hdr_only,
            200,
            Some(b"application/octet-stream"),
            body.len(),
            [(&b"x-test"[..], &b"headers-first"[..])],
        );
        assert_eq!(hdr_only.capacity(), cap, "headers-only must not allocate");
        assert!(
            hdr_only.len() < 256,
            "headers-only must never copy the body"
        );

        let mut reader = FrameReader::default();
        reader.push(&hdr_only);
        let got = items(&mut reader);
        assert!(reader.at_boundary());
        assert_eq!(got.len(), 1);
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = &got[0]
        else {
            panic!("expected single HEADERS frame");
        };
        let mut list = FieldList::default();
        qpack::decode(payload, size, &mut list).expect("exact decoded size matches");
        assert!(
            list.iter()
                .any(|(n, v)| n == b"content-length" && v == b"524288")
        );
        assert!(
            list.iter()
                .any(|(n, v)| n == b"x-test" && v == b"headers-first")
        );
    }

    #[test]
    fn frame_reader_cursor_parses_many_one_byte_data_frames_in_linear_time() {
        const FRAMES: usize = 20_000;
        let mut wire = Vec::with_capacity(FRAMES * 3);
        for i in 0..FRAMES {
            wire.extend_from_slice(&[kind::DATA as u8, 1, (i & 0xff) as u8]);
        }
        let mut reader = FrameReader::default();
        reader.push(&wire);
        let mut count = 0usize;
        let mut out = Vec::with_capacity(FRAMES);
        while let Some(item) = reader.next_ref(1024, LIMIT).unwrap() {
            match item {
                ItemRef::Data {
                    payload,
                    frame_len,
                    at_boundary,
                } => {
                    assert_eq!(frame_len, Some(1));
                    assert_eq!(payload.len(), 1);
                    out.push(payload[0]);
                    count += 1;
                    assert_eq!(at_boundary, count == FRAMES);
                }
                other => panic!("unexpected item: {other:?}"),
            }
        }
        assert_eq!(count, FRAMES);
        assert_eq!(out.len(), FRAMES);
        assert!(reader.at_boundary());
        assert!(reader.buf.is_empty());
        assert_eq!(reader.pos, 0);
    }
}
