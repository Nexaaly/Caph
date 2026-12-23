//! QUIC frames (RFC 9000 section 19): parsing a packet payload into
//! [`Frame`]s that borrow from it, and writers for the frames we send.
//!
//! Parsing is strict: a frame type must use its shortest encoding (section
//! 12.4), every length must fit the payload, ACK ranges may not go below
//! zero (section 19.3.1), and unknown types are FRAME_ENCODING_ERROR.
//! Which packet types may carry which frames (Table 3) is checked by
//! [`Frame::allowed_in`].

use std::ops::RangeInclusive;

use crate::{
    buf::WriteBuf,
    error::{TransportError, code},
    packet::{ConnectionId, Kind},
    ranges::RangeSet,
    varint::{self, Reader},
};

pub mod kind {
    pub const PADDING: u64 = 0x00;
    pub const PING: u64 = 0x01;
    pub const ACK: u64 = 0x02;
    pub const ACK_ECN: u64 = 0x03;
    pub const RESET_STREAM: u64 = 0x04;
    pub const STOP_SENDING: u64 = 0x05;
    pub const CRYPTO: u64 = 0x06;
    pub const NEW_TOKEN: u64 = 0x07;
    pub const STREAM: u64 = 0x08;
    pub const MAX_DATA: u64 = 0x10;
    pub const MAX_STREAM_DATA: u64 = 0x11;
    pub const MAX_STREAMS_BIDI: u64 = 0x12;
    pub const MAX_STREAMS_UNI: u64 = 0x13;
    pub const DATA_BLOCKED: u64 = 0x14;
    pub const STREAM_DATA_BLOCKED: u64 = 0x15;
    pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
    pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
    pub const NEW_CONNECTION_ID: u64 = 0x18;
    pub const RETIRE_CONNECTION_ID: u64 = 0x19;
    pub const PATH_CHALLENGE: u64 = 0x1a;
    pub const PATH_RESPONSE: u64 = 0x1b;
    pub const CONNECTION_CLOSE: u64 = 0x1c;
    pub const CONNECTION_CLOSE_APP: u64 = 0x1d;
    pub const HANDSHAKE_DONE: u64 = 0x1e;
}

/// Section 19.11: stream counts cannot exceed 2^60.
const MAX_STREAMS: u64 = 1 << 60;

#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// One or more PADDING bytes.
    Padding,
    Ping,
    Ack(Ack<'a>),
    ResetStream {
        id: u64,
        error: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        error: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken {
        token: &'a [u8],
    },
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        bidi: bool,
        max: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        max: u64,
    },
    StreamsBlocked {
        bidi: bool,
        max: u64,
    },
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
        reset_token: [u8; 16],
    },
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    ConnectionClose {
        application: bool,
        error: u64,
        frame_type: u64,
        reason: &'a [u8],
    },
    HandshakeDone,
}

/// An ACK frame; the ranges are validated at parse time and decoded again
/// by [`Ack::ranges`].
#[derive(Debug, PartialEq, Eq)]
pub struct Ack<'a> {
    pub largest: u64,
    /// In units of 2^ack_delay_exponent microseconds.
    pub delay: u64,
    first_range: u64,
    count: u64,
    /// The encoded (Gap, ACK Range Length) pairs.
    raw_ranges: &'a [u8],
    pub ecn: Option<[u64; 3]>,
}

impl Ack<'_> {
    /// Acknowledged packet numbers, highest range first.
    pub fn ranges(&self) -> impl Iterator<Item = RangeInclusive<u64>> + '_ {
        let mut r = Reader::new(self.raw_ranges);
        let mut smallest = self.largest - self.first_range;
        let first = std::iter::once(smallest..=self.largest);
        let rest = (0..self.count).map(move |_| {
            // Validated when parsed: these reads and subtractions succeed.
            let gap = r.varint().unwrap_or(0);
            let len = r.varint().unwrap_or(0);
            let largest = smallest - gap - 2;
            smallest = largest - len;
            smallest..=largest
        });
        first.chain(rest)
    }
}

impl Frame<'_> {
    /// Section 12.4 Table 3 ("Pkts") and section 12.5.
    pub fn allowed_in(&self, packet: Kind) -> bool {
        match self {
            Frame::Padding | Frame::Ping => true,
            Frame::Ack(_) | Frame::Crypto { .. } => packet != Kind::ZeroRtt,
            Frame::ConnectionClose { application, .. } => {
                !application || matches!(packet, Kind::ZeroRtt | Kind::OneRtt)
            }
            Frame::NewToken { .. } | Frame::PathResponse(_) | Frame::HandshakeDone => {
                packet == Kind::OneRtt
            }
            Frame::RetireConnectionId { .. } => packet == Kind::OneRtt,
            _ => matches!(packet, Kind::ZeroRtt | Kind::OneRtt),
        }
    }

    /// Section 13.2: everything but ACK, PADDING and CONNECTION_CLOSE asks
    /// for an acknowledgment.
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Ack(_) | Frame::Padding | Frame::ConnectionClose { .. }
        )
    }
}

/// Parses the next frame of a payload.
pub fn parse<'a>(r: &mut Reader<'a>) -> Result<Frame<'a>, TransportError> {
    let start = r.position();
    let ty = r
        .varint()
        .ok_or(TransportError::frame_encoding("truncated frame type"))?;
    if r.position() - start != varint::size(ty) {
        return Err(TransportError::protocol("frame type not minimally encoded"));
    }
    parse_body(ty, r).map_err(|e| e.with_frame(ty))
}

fn parse_body<'a>(ty: u64, r: &mut Reader<'a>) -> Result<Frame<'a>, TransportError> {
    let bad = || TransportError::frame_encoding("truncated or invalid frame");
    let v = |r: &mut Reader<'a>| r.varint().ok_or_else(bad);
    Ok(match ty {
        kind::PADDING => {
            // A run of padding is one frame.
            while r.remaining().first() == Some(&0) {
                r.u8();
            }
            Frame::Padding
        }
        kind::PING => Frame::Ping,
        kind::ACK | kind::ACK_ECN => {
            let largest = v(r)?;
            let delay = v(r)?;
            let count = v(r)?;
            let first_range = v(r)?;
            let mut smallest = largest.checked_sub(first_range).ok_or_else(bad)?;
            let ranges_start = r.remaining();
            for _ in 0..count {
                let gap = v(r)?;
                let len = v(r)?;
                let next_largest = smallest
                    .checked_sub(gap)
                    .and_then(|s| s.checked_sub(2))
                    .ok_or_else(bad)?;
                smallest = next_largest.checked_sub(len).ok_or_else(bad)?;
            }
            let used = ranges_start.len() - r.remaining().len();
            let ecn = if ty == kind::ACK_ECN {
                Some([v(r)?, v(r)?, v(r)?])
            } else {
                None
            };
            Frame::Ack(Ack {
                largest,
                delay,
                first_range,
                count,
                raw_ranges: &ranges_start[..used],
                ecn,
            })
        }
        kind::RESET_STREAM => Frame::ResetStream {
            id: v(r)?,
            error: v(r)?,
            final_size: v(r)?,
        },
        kind::STOP_SENDING => Frame::StopSending {
            id: v(r)?,
            error: v(r)?,
        },
        kind::CRYPTO => {
            let offset = v(r)?;
            let data = r.prefixed().ok_or_else(bad)?;
            if offset + data.len() as u64 > varint::MAX {
                return Err(TransportError::new(
                    code::CRYPTO_BUFFER_EXCEEDED,
                    "crypto offset too large",
                ));
            }
            Frame::Crypto { offset, data }
        }
        kind::NEW_TOKEN => {
            let token = r.prefixed().ok_or_else(bad)?;
            if token.is_empty() {
                return Err(bad());
            }
            Frame::NewToken { token }
        }
        0x08..=0x0f => {
            let id = v(r)?;
            let offset = if ty & 0x04 != 0 { v(r)? } else { 0 };
            let data = if ty & 0x02 != 0 {
                r.prefixed().ok_or_else(bad)?
            } else {
                let rest = r.remaining();
                r.bytes(rest.len());
                rest
            };
            // Section 19.8: no offset beyond 2^62 - 1.
            if offset + data.len() as u64 > varint::MAX {
                return Err(bad());
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin: ty & 0x01 != 0,
            }
        }
        kind::MAX_DATA => Frame::MaxData(v(r)?),
        kind::MAX_STREAM_DATA => Frame::MaxStreamData {
            id: v(r)?,
            max: v(r)?,
        },
        kind::MAX_STREAMS_BIDI | kind::MAX_STREAMS_UNI => {
            let max = v(r)?;
            if max > MAX_STREAMS {
                return Err(bad());
            }
            Frame::MaxStreams {
                bidi: ty == kind::MAX_STREAMS_BIDI,
                max,
            }
        }
        kind::DATA_BLOCKED => Frame::DataBlocked(v(r)?),
        kind::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
            id: v(r)?,
            max: v(r)?,
        },
        kind::STREAMS_BLOCKED_BIDI | kind::STREAMS_BLOCKED_UNI => {
            let max = v(r)?;
            if max > MAX_STREAMS {
                return Err(bad());
            }
            Frame::StreamsBlocked {
                bidi: ty == kind::STREAMS_BLOCKED_BIDI,
                max,
            }
        }
        kind::NEW_CONNECTION_ID => {
            let sequence = v(r)?;
            let retire_prior_to = v(r)?;
            let len = usize::from(r.u8().ok_or_else(bad)?);
            if !(1..=20).contains(&len) || retire_prior_to > sequence {
                return Err(bad());
            }
            let id = ConnectionId::new(r.bytes(len).ok_or_else(bad)?).ok_or_else(bad)?;
            let reset_token = r.bytes(16).ok_or_else(bad)?.try_into().expect("16 bytes");
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                id,
                reset_token,
            }
        }
        kind::RETIRE_CONNECTION_ID => Frame::RetireConnectionId { sequence: v(r)? },
        kind::PATH_CHALLENGE => {
            Frame::PathChallenge(r.bytes(8).ok_or_else(bad)?.try_into().expect("8 bytes"))
        }
        kind::PATH_RESPONSE => {
            Frame::PathResponse(r.bytes(8).ok_or_else(bad)?.try_into().expect("8 bytes"))
        }
        kind::CONNECTION_CLOSE | kind::CONNECTION_CLOSE_APP => {
            let application = ty == kind::CONNECTION_CLOSE_APP;
            let error = v(r)?;
            let frame_type = if application { 0 } else { v(r)? };
            let reason = r.prefixed().ok_or_else(bad)?;
            Frame::ConnectionClose {
                application,
                error,
                frame_type,
                reason,
            }
        }
        kind::HANDSHAKE_DONE => Frame::HandshakeDone,
        _ => return Err(TransportError::frame_encoding("unknown frame type")),
    })
}

// ---- Writers ----

pub fn write_padding(out: &mut Vec<u8>, n: usize) {
    out.resize(out.len() + n, 0);
}

pub fn write_ping(out: &mut Vec<u8>) {
    write_ping_to(out);
}

#[inline]
pub(crate) fn write_ping_to(out: &mut impl WriteBuf) {
    out.push(kind::PING as u8);
}

/// An ACK frame for `received` (highest ranges first), with `delay` already
/// scaled by the ack_delay_exponent.
pub fn write_ack(out: &mut Vec<u8>, received: &RangeSet, delay: u64) {
    write_ack_to(out, received, delay);
}

pub(crate) fn write_ack_to(out: &mut impl WriteBuf, received: &RangeSet, delay: u64) {
    let _ = write_ack_capped_to(out, received, delay, usize::MAX);
}

/// Writes an ACK frame for the highest ACK ranges in `received` that fit
/// within `max_bytes`, returning `Some(largest)` if at least the newest range
/// fit or `None` without writing any bytes if even a single-range ACK exceeds
/// `max_bytes`.
#[allow(dead_code)]
pub(crate) fn write_ack_capped_to(
    out: &mut impl WriteBuf,
    received: &RangeSet,
    delay: u64,
    max_bytes: usize,
) -> Option<u64> {
    write_ack_capped_from_to(out, received, delay, max_bytes, 0)
}

/// Like [`write_ack_capped_to`], stopping before ranges strictly below
/// `ack_floor` (RFC 9000 section 13.2.4).
pub(crate) fn write_ack_capped_from_to(
    out: &mut impl WriteBuf,
    received: &RangeSet,
    delay: u64,
    max_bytes: usize,
    ack_floor: u64,
) -> Option<u64> {
    let mut ranges = received.iter_rev();
    let raw_first = ranges.next()?;
    let largest = raw_first.end - 1;
    let first_start = raw_first.start.max(ack_floor.min(largest));
    let first_range = largest - first_start;
    let fixed_without_count =
        1 + varint::size(largest) + varint::size(delay) + varint::size(first_range);
    if fixed_without_count + 1 > max_bytes {
        return None;
    }

    // Count how many additional older ranges fit alongside the exact varint
    // size of `ack_range_count`.
    let mut extra_count = 0usize;
    let mut extra_bytes = 0usize;
    let mut smallest = first_start;
    for range in ranges {
        if range.end <= ack_floor {
            break;
        }
        let range_start = range.start.max(ack_floor);
        let range_largest = range.end - 1;
        let gap = smallest - range_largest - 2;
        let range_len = range_largest - range_start;
        let next_count = extra_count + 1;
        let next_extra_bytes = extra_bytes + varint::size(gap) + varint::size(range_len);
        let total = fixed_without_count + varint::size(next_count as u64) + next_extra_bytes;
        if total > max_bytes {
            break;
        }
        extra_count = next_count;
        extra_bytes = next_extra_bytes;
        smallest = range_start;
    }

    let before = out.len();
    out.push(kind::ACK as u8);
    varint::write_to(out, largest);
    varint::write_to(out, delay);
    varint::write_to(out, extra_count as u64);
    varint::write_to(out, first_range);
    let mut smallest = first_start;
    for range in received.iter_rev().skip(1).take(extra_count) {
        let range_start = range.start.max(ack_floor);
        let range_largest = range.end - 1;
        varint::write_to(out, smallest - range_largest - 2);
        varint::write_to(out, range_largest - range_start);
        smallest = range_start;
    }
    debug_assert!(out.len() - before <= max_bytes);
    Some(largest)
}

/// Bytes a CRYPTO frame header takes for this offset and length.
pub fn crypto_overhead(offset: u64, len: usize) -> usize {
    1 + varint::size(offset) + varint::size(len as u64)
}

pub fn write_crypto(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    out.push(kind::CRYPTO as u8);
    varint::write(out, offset);
    varint::write(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// A CRYPTO frame header for `len` bytes the caller appends.
pub fn write_crypto_header(out: &mut Vec<u8>, offset: u64, len: usize) {
    write_crypto_header_to(out, offset, len);
}

pub(crate) fn write_crypto_header_to(out: &mut impl WriteBuf, offset: u64, len: usize) {
    out.push(kind::CRYPTO as u8);
    varint::write_to(out, offset);
    varint::write_to(out, len as u64);
}

/// Bytes a STREAM frame header takes (with an explicit length).
pub fn stream_overhead(id: u64, offset: u64, len: usize) -> usize {
    1 + varint::size(id)
        + if offset > 0 { varint::size(offset) } else { 0 }
        + varint::size(len as u64)
}

/// A STREAM frame; `length` false omits the Length field (the frame runs to
/// the end of the packet).
pub fn write_stream(out: &mut Vec<u8>, id: u64, offset: u64, data: &[u8], fin: bool, length: bool) {
    let mut ty = kind::STREAM as u8;
    if offset > 0 {
        ty |= 0x04;
    }
    if length {
        ty |= 0x02;
    }
    if fin {
        ty |= 0x01;
    }
    out.push(ty);
    varint::write(out, id);
    if offset > 0 {
        varint::write(out, offset);
    }
    if length {
        varint::write(out, data.len() as u64);
    }
    out.extend_from_slice(data);
}

/// A STREAM frame header with an explicit length, for `len` bytes the
/// caller appends.
pub fn write_stream_header(out: &mut Vec<u8>, id: u64, offset: u64, len: usize, fin: bool) {
    write_stream_header_to(out, id, offset, len, fin);
}

#[inline]
pub(crate) fn write_stream_header_to(
    out: &mut impl WriteBuf,
    id: u64,
    offset: u64,
    len: usize,
    fin: bool,
) {
    let mut ty = kind::STREAM as u8 | 0x02;
    if offset > 0 {
        ty |= 0x04;
    }
    if fin {
        ty |= 0x01;
    }
    out.push(ty);
    varint::write_to(out, id);
    if offset > 0 {
        varint::write_to(out, offset);
    }
    varint::write_to(out, len as u64);
}

pub fn write_reset_stream(out: &mut Vec<u8>, id: u64, error: u64, final_size: u64) {
    write_reset_stream_to(out, id, error, final_size);
}

pub(crate) fn write_reset_stream_to(out: &mut impl WriteBuf, id: u64, error: u64, final_size: u64) {
    out.push(kind::RESET_STREAM as u8);
    varint::write_to(out, id);
    varint::write_to(out, error);
    varint::write_to(out, final_size);
}

pub fn write_stop_sending(out: &mut Vec<u8>, id: u64, error: u64) {
    write_stop_sending_to(out, id, error);
}

pub(crate) fn write_stop_sending_to(out: &mut impl WriteBuf, id: u64, error: u64) {
    out.push(kind::STOP_SENDING as u8);
    varint::write_to(out, id);
    varint::write_to(out, error);
}

pub fn write_max_data(out: &mut Vec<u8>, max: u64) {
    write_max_data_to(out, max);
}

pub(crate) fn write_max_data_to(out: &mut impl WriteBuf, max: u64) {
    out.push(kind::MAX_DATA as u8);
    varint::write_to(out, max);
}

pub fn write_max_stream_data(out: &mut Vec<u8>, id: u64, max: u64) {
    write_max_stream_data_to(out, id, max);
}

pub(crate) fn write_max_stream_data_to(out: &mut impl WriteBuf, id: u64, max: u64) {
    out.push(kind::MAX_STREAM_DATA as u8);
    varint::write_to(out, id);
    varint::write_to(out, max);
}

pub fn write_max_streams(out: &mut Vec<u8>, bidi: bool, max: u64) {
    write_max_streams_to(out, bidi, max);
}

pub(crate) fn write_max_streams_to(out: &mut impl WriteBuf, bidi: bool, max: u64) {
    out.push(if bidi {
        kind::MAX_STREAMS_BIDI
    } else {
        kind::MAX_STREAMS_UNI
    } as u8);
    varint::write_to(out, max);
}

pub fn write_data_blocked(out: &mut Vec<u8>, max: u64) {
    write_data_blocked_to(out, max);
}

pub(crate) fn write_data_blocked_to(out: &mut impl WriteBuf, max: u64) {
    out.push(kind::DATA_BLOCKED as u8);
    varint::write_to(out, max);
}

pub fn write_stream_data_blocked(out: &mut Vec<u8>, id: u64, max: u64) {
    write_stream_data_blocked_to(out, id, max);
}

pub(crate) fn write_stream_data_blocked_to(out: &mut impl WriteBuf, id: u64, max: u64) {
    out.push(kind::STREAM_DATA_BLOCKED as u8);
    varint::write_to(out, id);
    varint::write_to(out, max);
}

pub fn write_new_connection_id(
    out: &mut Vec<u8>,
    sequence: u64,
    retire_prior_to: u64,
    id: &ConnectionId,
    reset_token: &[u8; 16],
) {
    write_new_connection_id_to(out, sequence, retire_prior_to, id, reset_token);
}

pub(crate) fn write_new_connection_id_to(
    out: &mut impl WriteBuf,
    sequence: u64,
    retire_prior_to: u64,
    id: &ConnectionId,
    reset_token: &[u8; 16],
) {
    out.push(kind::NEW_CONNECTION_ID as u8);
    varint::write_to(out, sequence);
    varint::write_to(out, retire_prior_to);
    out.push(id.len() as u8);
    out.extend_from_slice(id.as_slice());
    out.extend_from_slice(reset_token);
}

pub fn write_retire_connection_id(out: &mut Vec<u8>, sequence: u64) {
    write_retire_connection_id_to(out, sequence);
}

pub(crate) fn write_retire_connection_id_to(out: &mut impl WriteBuf, sequence: u64) {
    out.push(kind::RETIRE_CONNECTION_ID as u8);
    varint::write_to(out, sequence);
}

pub fn write_path_challenge(out: &mut Vec<u8>, data: &[u8; 8]) {
    write_path_challenge_to(out, data);
}

pub(crate) fn write_path_challenge_to(out: &mut impl WriteBuf, data: &[u8; 8]) {
    out.push(kind::PATH_CHALLENGE as u8);
    out.extend_from_slice(data);
}

pub fn write_path_response(out: &mut Vec<u8>, data: &[u8; 8]) {
    write_path_response_to(out, data);
}

pub(crate) fn write_path_response_to(out: &mut impl WriteBuf, data: &[u8; 8]) {
    out.push(kind::PATH_RESPONSE as u8);
    out.extend_from_slice(data);
}

pub fn write_connection_close(
    out: &mut Vec<u8>,
    application: bool,
    error: u64,
    frame_type: u64,
    reason: &[u8],
) {
    write_connection_close_to(out, application, error, frame_type, reason);
}

pub(crate) fn write_connection_close_to(
    out: &mut impl WriteBuf,
    application: bool,
    error: u64,
    frame_type: u64,
    reason: &[u8],
) {
    out.push(if application {
        kind::CONNECTION_CLOSE_APP
    } else {
        kind::CONNECTION_CLOSE
    } as u8);
    varint::write_to(out, error);
    if !application {
        varint::write_to(out, frame_type);
    }
    varint::write_to(out, reason.len() as u64);
    out.extend_from_slice(reason);
}

pub fn write_handshake_done(out: &mut Vec<u8>) {
    write_handshake_done_to(out);
}

pub(crate) fn write_handshake_done_to(out: &mut impl WriteBuf) {
    out.push(kind::HANDSHAKE_DONE as u8);
}

pub fn write_new_token(out: &mut Vec<u8>, token: &[u8]) {
    out.push(kind::NEW_TOKEN as u8);
    varint::write(out, token.len() as u64);
    out.extend_from_slice(token);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(payload: &[u8]) -> Result<Vec<Frame<'_>>, TransportError> {
        let mut r = Reader::new(payload);
        let mut frames = Vec::new();
        while !r.is_empty() {
            frames.push(parse(&mut r)?);
        }
        Ok(frames)
    }

    #[test]
    fn acks_round_trip_with_gaps() {
        let mut received = RangeSet::new();
        for range in [0..3, 5..6, 10..20] {
            received.insert(range);
        }
        let mut out = Vec::new();
        write_ack(&mut out, &received, 7);
        let frames = parse_all(&out).unwrap();
        let Frame::Ack(ack) = &frames[0] else {
            panic!()
        };
        assert_eq!((ack.largest, ack.delay), (19, 7));
        assert_eq!(ack.ranges().collect::<Vec<_>>(), [10..=19, 5..=5, 0..=2]);
    }

    #[test]
    fn negative_ack_ranges_are_encoding_errors() {
        // Largest 2, first range 5: below zero.
        let err = parse_all(&[0x02, 2, 0, 0, 5]).unwrap_err();
        assert_eq!(
            (err.code, err.frame_type),
            (code::FRAME_ENCODING_ERROR, 0x02)
        );
        // A gap that goes below zero.
        assert!(parse_all(&[0x02, 5, 0, 1, 0, 9, 0]).is_err());
    }

    #[test]
    fn stream_frames_decode_their_flag_bits() {
        let mut out = Vec::new();
        write_stream(&mut out, 4, 0, b"head", false, true);
        write_stream(&mut out, 4, 4, b"tail", true, false);
        let frames = parse_all(&out).unwrap();
        assert_eq!(
            frames[0],
            Frame::Stream {
                id: 4,
                offset: 0,
                data: b"head",
                fin: false
            }
        );
        assert_eq!(
            frames[1],
            Frame::Stream {
                id: 4,
                offset: 4,
                data: b"tail",
                fin: true
            }
        );
        assert_eq!(stream_overhead(4, 0, 4), 3);
    }

    #[test]
    fn every_writer_round_trips() {
        let cid = ConnectionId::new(&[3; 8]).unwrap();
        let mut out = Vec::new();
        write_ping(&mut out);
        write_crypto(&mut out, 100, b"hello");
        write_reset_stream(&mut out, 1, 2, 3);
        write_stop_sending(&mut out, 5, 6);
        write_max_data(&mut out, 1 << 20);
        write_max_stream_data(&mut out, 8, 99);
        write_max_streams(&mut out, true, 100);
        write_max_streams(&mut out, false, 3);
        write_data_blocked(&mut out, 7);
        write_stream_data_blocked(&mut out, 8, 9);
        write_new_connection_id(&mut out, 1, 0, &cid, &[9; 16]);
        write_path_challenge(&mut out, b"abcdefgh");
        write_path_response(&mut out, b"abcdefgh");
        write_new_token(&mut out, b"tok");
        write_handshake_done(&mut out);
        write_connection_close(&mut out, false, code::PROTOCOL_VIOLATION, 0x08, b"bad");
        write_connection_close(&mut out, true, 0x0100, 0, b"");
        write_padding(&mut out, 5);
        let frames = parse_all(&out).unwrap();
        assert_eq!(frames.len(), 18);
        assert_eq!(
            frames[1],
            Frame::Crypto {
                offset: 100,
                data: b"hello"
            }
        );
        assert_eq!(
            frames[10],
            Frame::NewConnectionId {
                sequence: 1,
                retire_prior_to: 0,
                id: cid,
                reset_token: [9; 16]
            }
        );
        assert_eq!(
            frames[15],
            Frame::ConnectionClose {
                application: false,
                error: code::PROTOCOL_VIOLATION,
                frame_type: 0x08,
                reason: b"bad"
            }
        );
        assert_eq!(frames[17], Frame::Padding);
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert!(
            parse_all(&[0x40, 0x01]).is_err(),
            "PING not minimally encoded"
        );
        assert!(parse_all(&[0x3f]).is_err(), "unknown type");
        assert!(parse_all(&[0x07, 0]).is_err(), "empty NEW_TOKEN");
        assert!(
            parse_all(&[0x18, 1, 2, 8]).is_err(),
            "retire_prior_to > sequence"
        );
        assert!(
            parse_all(&[0x06, 0, 10, 1, 2]).is_err(),
            "CRYPTO past the payload"
        );
        let mut too_many = vec![0x12];
        varint::write(&mut too_many, (1 << 60) + 1);
        assert!(parse_all(&too_many).is_err(), "MAX_STREAMS above 2^60");
    }

    #[test]
    fn packet_type_rules() {
        assert!(Frame::HandshakeDone.allowed_in(Kind::OneRtt));
        assert!(!Frame::HandshakeDone.allowed_in(Kind::Handshake));
        let app_close = Frame::ConnectionClose {
            application: true,
            error: 0,
            frame_type: 0,
            reason: b"",
        };
        assert!(!app_close.allowed_in(Kind::Initial));
        assert!(!Frame::MaxData(1).allowed_in(Kind::Initial));
        assert!(Frame::Ping.allowed_in(Kind::Initial));
    }
}
