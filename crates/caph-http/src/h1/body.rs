//! Body framing: decode what a peer sent, so we can re-encode what we forward.
//!
//! The chunked decoder is a byte-level state machine, so it behaves the same no
//! matter how the input is split across reads. It never forwards the peer's
//! framing bytes: callers get payload slices and write fresh framing with
//! [`super::write`]. Limits bound chunk extensions and trailers; malformed
//! framing is an error, never guessed at (RFC 9112 section 7.1).

use super::head::{Framing, all_field_vchar, all_tchar, is_field_vchar};

/// Longest chunk extension accepted on one chunk-size line, including leading
/// BWS and `;` (RFC 9112 section 7.1.1: servers ignore unknown extensions, so
/// capping them limits zero-payload header drips while still fitting real
/// extensions such as AWS SigV4 chunk signatures).
const MAX_CHUNK_EXT: usize = 256;
/// Initial and maximum chunk-extension byte credit across a chunked message.
/// Each extension byte spends 1 unit; every [`EXT_CREDIT_DIVISOR`] decoded
/// payload bytes refills 1 unit up to this cap, blocking tiny-chunk extension
/// amplification while allowing streaming chunk signatures indefinitely.
const MAX_CHUNK_EXT_CREDIT: usize = 1024;
const EXT_CREDIT_DIVISOR: usize = 16;
/// Initial and maximum budget for consecutive tiny chunks (`< TINY_CHUNK_MIN_BYTES`).
/// Each tiny chunk spends 1 unit; every chunk of at least `TINY_CHUNK_MIN_BYTES`
/// refills `value / TINY_CHUNK_MIN_BYTES` units up to this cap, stopping
/// tiny chunk CPU floods while letting normal and interactive streams run indefinitely.
const MAX_TINY_CHUNK_CREDIT: u32 = 1024;
const TINY_CHUNK_MIN_BYTES: u64 = 64;
/// Largest trailer section accepted (including line endings).
const MAX_TRAILERS: usize = 16 * 1024;
/// Maximum number of trailer fields accepted per chunked message.
const MAX_TRAILER_FIELDS: usize = 64;
/// Maximum retained capacity of internal `trailers` / `line` buffers across
/// [`Decoder::reset`] calls so adversarial trailer sections cannot pin memory.
const MAX_RETAINED_BUF_CAP: usize = 4096;

/// Trailer fields that must never be forwarded: framing, routing, and
/// authentication fields whose meaning a trailer could forge
/// (RFC 9110 section 6.5.1).
pub(crate) const TRAILER_FORBIDDEN: &[&[u8]] = &[
    b"authorization",
    b"cache-control",
    b"connection",
    b"content-encoding",
    b"content-length",
    b"content-range",
    b"content-type",
    b"cookie",
    b"expect",
    b"host",
    b"keep-alive",
    b"max-forwards",
    b"proxy-authorization",
    b"range",
    b"set-cookie",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    Malformed(&'static str),
    /// The peer closed the connection before the body was complete.
    Truncated,
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyError::Malformed(reason) => write!(f, "malformed body: {reason}"),
            BodyError::Truncated => f.write_str("body truncated"),
        }
    }
}

impl std::error::Error for BodyError {}

/// One decoding step.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Payload bytes to forward.
    Data(&'a [u8]),
    /// All input consumed; read more.
    NeedMore,
    /// The body is complete; any bytes after `consumed` belong to the next message.
    End,
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Length(u64),
    UntilClose,
    Size {
        value: u64,
        digits: u8,
    },
    /// Whitespace after the size; an extension (`;`) must follow.
    /// Counts toward `MAX_CHUNK_EXT` (RFC 9112 section 7.1.1: `chunk-ext = *( BWS ";" ... )`).
    ExtBws {
        value: u64,
        len: usize,
    },
    /// Inside a chunk extension, which we validate and skip.
    Ext {
        value: u64,
        len: usize,
    },
    SizeLf {
        value: u64,
    },
    Data(u64),
    DataCr,
    DataLf,
    TrailerStart,
    TrailerLine,
    TrailerLf,
    EndLf,
    Done,
}

#[derive(Debug)]
pub struct Decoder {
    state: State,
    /// Validated, forwardable trailer lines, each `name: value\r\n`.
    trailers: Vec<u8>,
    /// Raw bytes of the trailer line being read.
    line: Vec<u8>,
    trailer_bytes: usize,
    trailer_fields: usize,
    /// Remaining cumulative chunk-extension byte budget for this body.
    ext_credit: usize,
    /// Decoded payload bytes modulo [`EXT_CREDIT_DIVISOR`] toward the next
    /// chunk-extension credit unit.
    ext_payload_rem: u8,
    /// Remaining budget for consecutive tiny chunks (`< TINY_CHUNK_MIN_BYTES`).
    tiny_chunk_credit: u32,
}

#[inline]
fn initial_state(framing: Framing) -> State {
    match framing {
        Framing::None | Framing::Length(0) => State::Done,
        Framing::Length(n) => State::Length(n),
        Framing::Chunked => State::Size {
            value: 0,
            digits: 0,
        },
        Framing::UntilClose => State::UntilClose,
    }
}

/// Fast-path recognition for a complete, single-chunk HTTP/1.1 chunked body
/// with no chunk extensions and no trailers (`<hex>\r\n<payload>\r\n0\r\n\r\n`
/// or empty `0\r\n\r\n`).
///
/// Returns `Some((payload, consumed))` where `payload` borrows directly from
/// `input` and `consumed` is the exact wire byte length up to the next message
/// boundary. Returns `None` on partial, multi-chunk, extended, trailer-bearing,
/// overflowing, or malformed input so the caller falls back cleanly to
/// [`Decoder`]'s full RFC 9112 byte state machine.
#[inline]
pub fn decode_complete_buffered_chunked(input: &[u8]) -> Option<(&[u8], usize)> {
    let first = *input.first()?;
    let mut size = u64::from(hex_value(first)?);
    let mut i = 1usize;
    while i < input.len() {
        let b = input[i];
        if let Some(d) = hex_value(b) {
            if i == 16 {
                return None;
            }
            size = (size << 4) | u64::from(d);
            i += 1;
        } else {
            break;
        }
    }
    if input.get(i..i + 2) != Some(b"\r\n") {
        return None;
    }
    let payload_start = i + 2;
    if size == 0 {
        if input.get(payload_start..payload_start + 2) == Some(b"\r\n") {
            return Some((&input[..0], payload_start + 2));
        }
        return None;
    }
    let payload_len = usize::try_from(size).ok()?;
    let payload_end = payload_start.checked_add(payload_len)?;
    let total_end = payload_end.checked_add(7)?;
    if input.len() < total_end || &input[payload_end..total_end] != b"\r\n0\r\n\r\n" {
        return None;
    }
    Some((&input[payload_start..payload_end], total_end))
}

impl Decoder {
    pub fn new(framing: Framing) -> Decoder {
        Decoder {
            state: initial_state(framing),
            trailers: Vec::new(),
            line: Vec::new(),
            trailer_bytes: 0,
            trailer_fields: 0,
            ext_credit: MAX_CHUNK_EXT_CREDIT,
            ext_payload_rem: 0,
            tiny_chunk_credit: MAX_TINY_CHUNK_CREDIT,
        }
    }

    /// Resets the decoder for a new message with `framing`, matching
    /// [`Decoder::new`] identically while reusing existing `trailers` and
    /// `line` allocations when their capacity is at most 4096 bytes.
    /// Oversized buffers from adversarial trailers are dropped so idle or
    /// keep alive connections never pin large heap allocations.
    #[inline]
    pub fn reset(&mut self, framing: Framing) {
        self.state = initial_state(framing);
        self.trailers.clear();
        self.line.clear();
        if self.trailers.capacity() > MAX_RETAINED_BUF_CAP
            || self.line.capacity() > MAX_RETAINED_BUF_CAP
        {
            self.release_oversized_buffers();
        }
        self.trailer_bytes = 0;
        self.trailer_fields = 0;
        self.ext_credit = MAX_CHUNK_EXT_CREDIT;
        self.ext_payload_rem = 0;
        self.tiny_chunk_credit = MAX_TINY_CHUNK_CREDIT;
    }

    #[cold]
    #[inline(never)]
    fn release_oversized_buffers(&mut self) {
        if self.trailers.capacity() > MAX_RETAINED_BUF_CAP {
            self.trailers = Vec::new();
        }
        if self.line.capacity() > MAX_RETAINED_BUF_CAP {
            self.line = Vec::new();
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Decodes from the front of `input`. Returns how many bytes were consumed
    /// and what they produced; at most one payload slice per call.
    pub fn decode<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Step<'a>), BodyError> {
        match self.state {
            State::Done => return Ok((0, Step::End)),
            State::Length(remaining) => {
                if input.is_empty() {
                    return Ok((0, Step::NeedMore));
                }
                let n = remaining.min(input.len() as u64) as usize;
                self.state = if remaining == n as u64 {
                    State::Done
                } else {
                    State::Length(remaining - n as u64)
                };
                return Ok((n, Step::Data(&input[..n])));
            }
            State::UntilClose => {
                return Ok(if input.is_empty() {
                    (0, Step::NeedMore)
                } else {
                    (input.len(), Step::Data(input))
                });
            }
            State::Size {
                value: 0,
                digits: 0,
            } => {
                if let Some((payload, consumed)) = decode_complete_buffered_chunked(input) {
                    if payload.is_empty() {
                        self.state = State::Done;
                        return Ok((consumed, Step::End));
                    }
                    if payload.len() as u64 >= TINY_CHUNK_MIN_BYTES || self.tiny_chunk_credit > 0 {
                        if (payload.len() as u64) < TINY_CHUNK_MIN_BYTES {
                            self.tiny_chunk_credit -= 1;
                        }
                        self.state = State::Done;
                        return Ok((consumed, Step::Data(payload)));
                    }
                }
            }
            _ => {}
        }
        let mut i = 0;
        while i < input.len() {
            let byte = input[i];
            match self.state {
                State::Size { value, digits } => match hex_value(byte) {
                    Some(d) => {
                        if digits == 16 {
                            return Err(BodyError::Malformed("chunk size too large"));
                        }
                        self.state = State::Size {
                            value: value << 4 | u64::from(d),
                            digits: digits + 1,
                        };
                    }
                    None if digits == 0 => return Err(BodyError::Malformed("missing chunk size")),
                    None => {
                        self.state = match byte {
                            b';' => {
                                let len = self.spend_ext(0)?;
                                State::Ext { value, len }
                            }
                            b' ' | b'\t' => {
                                let len = self.spend_ext(0)?;
                                State::ExtBws { value, len }
                            }
                            b'\r' => State::SizeLf { value },
                            _ => return Err(BodyError::Malformed("invalid chunk size")),
                        };
                    }
                },
                State::ExtBws { value, len } => match byte {
                    b' ' | b'\t' => {
                        let len = self.spend_ext(len)?;
                        self.state = State::ExtBws { value, len };
                    }
                    b';' => {
                        let len = self.spend_ext(len)?;
                        self.state = State::Ext { value, len };
                    }
                    // "5 \r\n" is whitespace with no extension: peers disagree on it.
                    _ => return Err(BodyError::Malformed("whitespace after chunk size")),
                },
                State::Ext { value, len } => match byte {
                    b'\r' => self.state = State::SizeLf { value },
                    b if is_field_vchar(b) => {
                        let len = self.spend_ext(len)?;
                        self.state = State::Ext { value, len };
                    }
                    _ => return Err(BodyError::Malformed("invalid chunk extension")),
                },
                State::SizeLf { value } => {
                    if byte != b'\n' {
                        return Err(BodyError::Malformed("bare CR in chunk size line"));
                    }
                    self.state = if value == 0 {
                        State::TrailerStart
                    } else {
                        if value < TINY_CHUNK_MIN_BYTES {
                            let Some(left) = self.tiny_chunk_credit.checked_sub(1) else {
                                return Err(BodyError::Malformed("excessive tiny chunks"));
                            };
                            self.tiny_chunk_credit = left;
                        } else {
                            let refill = (value / TINY_CHUNK_MIN_BYTES)
                                .min(u64::from(MAX_TINY_CHUNK_CREDIT))
                                as u32;
                            self.tiny_chunk_credit = self
                                .tiny_chunk_credit
                                .saturating_add(refill)
                                .min(MAX_TINY_CHUNK_CREDIT);
                        }
                        State::Data(value)
                    };
                }
                State::Data(remaining) => {
                    let n = remaining.min((input.len() - i) as u64) as usize;
                    self.credit_ext_for_payload(n);
                    self.state = if remaining == n as u64 {
                        State::DataCr
                    } else {
                        State::Data(remaining - n as u64)
                    };
                    return Ok((i + n, Step::Data(&input[i..i + n])));
                }
                State::DataCr => {
                    if byte != b'\r' {
                        return Err(BodyError::Malformed("chunk data longer than its size"));
                    }
                    self.state = State::DataLf;
                }
                State::DataLf => {
                    if byte != b'\n' {
                        return Err(BodyError::Malformed("bare CR after chunk data"));
                    }
                    self.state = State::Size {
                        value: 0,
                        digits: 0,
                    };
                }
                State::TrailerStart => match byte {
                    b'\r' => self.state = State::EndLf,
                    b' ' | b'\t' => {
                        return Err(BodyError::Malformed("obsolete line folding in trailers"));
                    }
                    _ => {
                        self.line.clear();
                        self.push_trailer_byte(byte)?;
                        self.state = State::TrailerLine;
                    }
                },
                State::TrailerLine => match byte {
                    b'\r' => self.state = State::TrailerLf,
                    b'\n' => return Err(BodyError::Malformed("bare LF in trailers")),
                    _ => self.push_trailer_byte(byte)?,
                },
                State::TrailerLf => {
                    if byte != b'\n' {
                        return Err(BodyError::Malformed("bare CR in trailers"));
                    }
                    self.finish_trailer_line()?;
                    self.state = State::TrailerStart;
                }
                State::EndLf => {
                    if byte != b'\n' {
                        return Err(BodyError::Malformed("bare CR ending trailers"));
                    }
                    self.state = State::Done;
                    return Ok((i + 1, Step::End));
                }
                State::Length(_) | State::UntilClose | State::Done => unreachable!("handled above"),
            }
            i += 1;
        }
        Ok((input.len(), Step::NeedMore))
    }

    /// Called when the peer closed the connection. Only read-until-close bodies
    /// may end this way.
    pub fn finish_at_eof(&mut self) -> Result<(), BodyError> {
        match self.state {
            State::UntilClose | State::Done => {
                self.state = State::Done;
                Ok(())
            }
            _ => Err(BodyError::Truncated),
        }
    }

    /// Forwardable trailer lines (`name: value\r\n` each), filtered and validated.
    pub fn trailers(&self) -> &[u8] {
        &self.trailers
    }

    fn spend_ext(&mut self, len: usize) -> Result<usize, BodyError> {
        if len >= MAX_CHUNK_EXT {
            return Err(BodyError::Malformed("chunk extension too long"));
        }
        if self.ext_credit == 0 {
            return Err(BodyError::Malformed("excessive chunk extensions"));
        }
        self.ext_credit -= 1;
        Ok(len + 1)
    }

    fn credit_ext_for_payload(&mut self, payload: usize) {
        if self.ext_credit >= MAX_CHUNK_EXT_CREDIT {
            return;
        }
        let total = usize::from(self.ext_payload_rem).saturating_add(payload);
        let gain = total / EXT_CREDIT_DIVISOR;
        self.ext_payload_rem = (total % EXT_CREDIT_DIVISOR) as u8;
        self.ext_credit = self
            .ext_credit
            .saturating_add(gain)
            .min(MAX_CHUNK_EXT_CREDIT);
    }

    fn push_trailer_byte(&mut self, byte: u8) -> Result<(), BodyError> {
        self.trailer_bytes += 1;
        if self.trailer_bytes > MAX_TRAILERS {
            return Err(BodyError::Malformed("trailer section too large"));
        }
        self.line.push(byte);
        Ok(())
    }

    fn finish_trailer_line(&mut self) -> Result<(), BodyError> {
        // Account for the line's trailing CRLF and bound total trailer count.
        self.trailer_bytes = self.trailer_bytes.saturating_add(2);
        if self.trailer_bytes > MAX_TRAILERS {
            return Err(BodyError::Malformed("trailer section too large"));
        }
        self.trailer_fields += 1;
        if self.trailer_fields > MAX_TRAILER_FIELDS {
            return Err(BodyError::Malformed("too many trailer fields"));
        }
        let line = &self.line;
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(BodyError::Malformed("trailer without colon"))?;
        let name = &line[..colon];
        if name.is_empty() || !all_tchar(name) {
            return Err(BodyError::Malformed("invalid trailer name"));
        }
        let value = super::head::trim_ows(&line[colon + 1..]);
        if !all_field_vchar(value) {
            return Err(BodyError::Malformed("invalid trailer value"));
        }
        if !TRAILER_FORBIDDEN
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
        {
            self.trailers.extend_from_slice(name);
            self.trailers.extend_from_slice(b": ");
            self.trailers.extend_from_slice(value);
            self.trailers.extend_from_slice(b"\r\n");
        }
        Ok(())
    }
}

const HEX_TABLE: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0usize;
    while i < 10 {
        t[(b'0' as usize) + i] = i as u8;
        i += 1;
    }
    let mut j = 0usize;
    while j < 6 {
        t[(b'a' as usize) + j] = (10 + j) as u8;
        t[(b'A' as usize) + j] = (10 + j) as u8;
        j += 1;
    }
    t
};

#[inline(always)]
fn hex_value(byte: u8) -> Option<u8> {
    let v = HEX_TABLE[byte as usize];
    if v <= 15 { Some(v) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds `input` in pieces of `step` bytes and collects the payload.
    fn decode_all(
        framing: Framing,
        input: &[u8],
        step: usize,
    ) -> Result<(Vec<u8>, usize, Decoder), BodyError> {
        let mut decoder = Decoder::new(framing);
        let mut out = Vec::new();
        let mut buf = Vec::new();
        let mut fed = 0;
        let mut total_consumed = 0;
        loop {
            let (consumed, step_result) = decoder.decode(&buf)?;
            let result = match step_result {
                Step::Data(data) => {
                    out.extend_from_slice(data);
                    None
                }
                Step::NeedMore => Some(false),
                Step::End => Some(true),
            };
            buf.drain(..consumed);
            total_consumed += consumed;
            match result {
                Some(true) => return Ok((out, total_consumed, decoder)),
                Some(false) => {
                    if fed == input.len() {
                        decoder.finish_at_eof()?;
                        return Ok((out, total_consumed, decoder));
                    }
                    let end = (fed + step).min(input.len());
                    buf.extend_from_slice(&input[fed..end]);
                    fed = end;
                }
                None => {}
            }
        }
    }

    const CHUNKED: &[u8] = b"4\r\nWiki\r\n5;ext=\"x\"\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: abc\r\nContent-Length: 9\r\n\r\nNEXT";

    #[test]
    fn decodes_chunked_regardless_of_split_points() {
        for step in [1, 2, 3, 7, 64, 1000] {
            let (out, consumed, decoder) = decode_all(Framing::Chunked, CHUNKED, step).unwrap();
            assert_eq!(out, b"Wikipedia in\r\n\r\nchunks.", "step {step}");
            assert_eq!(
                &CHUNKED[consumed..],
                b"NEXT",
                "stops at the message boundary (step {step})"
            );
            assert_eq!(
                decoder.trailers(),
                b"X-Checksum: abc\r\n",
                "forbidden trailers dropped"
            );
        }
    }

    #[test]
    fn decodes_length_and_until_close() {
        let (out, consumed, _) = decode_all(Framing::Length(5), b"helloEXTRA", 3).unwrap();
        assert_eq!((out.as_slice(), consumed), (&b"hello"[..], 5));
        let (out, _, _) = decode_all(Framing::UntilClose, b"all of it", 4).unwrap();
        assert_eq!(out, b"all of it");
    }

    #[test]
    fn truncated_bodies_are_errors() {
        assert_eq!(
            decode_all(Framing::Length(10), b"short", 5).unwrap_err(),
            BodyError::Truncated
        );
        assert_eq!(
            decode_all(Framing::Chunked, b"5\r\nabc", 5).unwrap_err(),
            BodyError::Truncated
        );
    }

    #[test]
    fn malformed_chunked_framing() {
        for bad in [
            &b"\r\n"[..],                // missing size
            b"g\r\n",                    // not hex
            b"5 \r\nhello\r\n0\r\n\r\n", // whitespace without an extension
            b"5\nhello\r\n0\r\n\r\n",    // bare LF
            b"5\r\nhelloX\r\n",          // data longer than size
            b"5\r\nhello\n",             // bare LF after data
            b"11111111111111111\r\n",    // 17 hex digits
            b"0\r\n folded: x\r\n\r\n",  // obs-fold in trailers
            b"0\r\nno-colon\r\n\r\n",
            b"0\r\nbad name: x\r\n\r\n",
        ] {
            assert!(
                matches!(
                    decode_all(Framing::Chunked, bad, 64),
                    Err(BodyError::Malformed(_))
                ),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn caps_extensions_and_trailers() {
        // Exact MAX_CHUNK_EXT (including `;`) is accepted.
        let mut exact_ext = b"1;".to_vec();
        exact_ext.extend(std::iter::repeat_n(b'a', MAX_CHUNK_EXT - 1));
        exact_ext.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &exact_ext, 64).unwrap().0,
            b"x"
        );

        // One byte over MAX_CHUNK_EXT (counting `;`) is rejected.
        let mut long_ext = b"1;".to_vec();
        long_ext.extend(std::iter::repeat_n(b'a', MAX_CHUNK_EXT));
        long_ext.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &long_ext, 64).unwrap_err(),
            BodyError::Malformed("chunk extension too long")
        );

        // Leading BWS + `;` together also count toward MAX_CHUNK_EXT.
        let mut long_bws = b"1".to_vec();
        long_bws.extend(std::iter::repeat_n(b' ', MAX_CHUNK_EXT));
        long_bws.extend_from_slice(b";a=1\r\nx\r\n0\r\n\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &long_bws, 64).unwrap_err(),
            BodyError::Malformed("chunk extension too long")
        );

        let mut long_trailer = b"0\r\nX: ".to_vec();
        long_trailer.extend(std::iter::repeat_n(b'a', MAX_TRAILERS));
        long_trailer.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &long_trailer, 64).unwrap_err(),
            BodyError::Malformed("trailer section too large")
        );

        // Excessive trailer count is rejected even when each line is short.
        let mut many_trailers = b"0\r\n".to_vec();
        for _ in 0..=MAX_TRAILER_FIELDS {
            many_trailers.extend_from_slice(b"X-T: 1\r\n");
        }
        many_trailers.extend_from_slice(b"\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &many_trailers, 64).unwrap_err(),
            BodyError::Malformed("too many trailer fields")
        );
    }

    #[test]
    fn caps_cumulative_chunk_extension_overhead_without_blocking_streaming_signatures() {
        // Repeated 1-byte chunks with 256-byte extensions exhaust MAX_CHUNK_EXT_CREDIT.
        let mut attack = Vec::new();
        for _ in 0..6 {
            attack.extend_from_slice(b"1;");
            attack.extend(std::iter::repeat_n(b'a', MAX_CHUNK_EXT - 1));
            attack.extend_from_slice(b"\r\nx\r\n");
        }
        attack.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &attack, 64).unwrap_err(),
            BodyError::Malformed("excessive chunk extensions")
        );

        // Legitimate streaming signatures (~81 B extension per 4 KiB chunk) stay
        // refilled across dozens of chunks (> MAX_CHUNK_EXT_CREDIT total ext bytes).
        let sig = format!(";chunk-signature={}", "a".repeat(64));
        assert!(sig.len() < MAX_CHUNK_EXT);
        let payload = vec![b'p'; 4096];
        let mut stream = Vec::new();
        for _ in 0..24 {
            stream.extend_from_slice(format!("{:x}{sig}\r\n", payload.len()).as_bytes());
            stream.extend_from_slice(&payload);
            stream.extend_from_slice(b"\r\n");
        }
        stream.extend_from_slice(b"0\r\n\r\n");
        let (out, _, _) = decode_all(Framing::Chunked, &stream, 256).unwrap();
        assert_eq!(out.len(), 24 * 4096);
    }

    #[test]
    fn caps_tiny_chunk_flood_without_blocking_normal_chunked_streams() {
        // Exact budget of 1-byte chunks succeeds.
        let mut allowed = Vec::new();
        for _ in 0..MAX_TINY_CHUNK_CREDIT {
            allowed.extend_from_slice(b"1\r\nA\r\n");
        }
        allowed.extend_from_slice(b"0\r\n\r\n");
        let (out, _, _) = decode_all(Framing::Chunked, &allowed, 128).unwrap();
        assert_eq!(out.len(), MAX_TINY_CHUNK_CREDIT as usize);

        // One more 1-byte chunk exceeds the budget and fails closed immediately.
        let mut flood = Vec::new();
        for _ in 0..=MAX_TINY_CHUNK_CREDIT {
            flood.extend_from_slice(b"1\r\nA\r\n");
        }
        flood.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(
            decode_all(Framing::Chunked, &flood, 128).unwrap_err(),
            BodyError::Malformed("excessive tiny chunks")
        );

        // Normal >= 64-byte chunks refill credit and stream well past the cap.
        let payload = [b'x'; TINY_CHUNK_MIN_BYTES as usize];
        let mut normal = Vec::new();
        for _ in 0..(MAX_TINY_CHUNK_CREDIT + 512) {
            normal.extend_from_slice(format!("{:x}\r\n", payload.len()).as_bytes());
            normal.extend_from_slice(&payload);
            normal.extend_from_slice(b"\r\n");
        }
        normal.extend_from_slice(b"0\r\n\r\n");
        let (out, _, _) = decode_all(Framing::Chunked, &normal, 256).unwrap();
        assert_eq!(
            out.len(),
            (MAX_TINY_CHUNK_CREDIT as usize + 512) * payload.len()
        );
    }

    #[test]
    fn zero_length_and_no_body_end_immediately() {
        for framing in [Framing::None, Framing::Length(0)] {
            let mut decoder = Decoder::new(framing);
            assert_eq!(decoder.decode(b"GET").unwrap(), (0, Step::End));
        }
    }

    fn assert_matches_fresh(decoder: &Decoder, framing: Framing) {
        let fresh = Decoder::new(framing);
        assert_eq!(decoder.state, fresh.state);
        assert_eq!(decoder.trailers, fresh.trailers);
        assert_eq!(decoder.line, fresh.line);
        assert_eq!(decoder.trailer_bytes, fresh.trailer_bytes);
        assert_eq!(decoder.trailer_fields, fresh.trailer_fields);
        assert_eq!(decoder.ext_credit, fresh.ext_credit);
        assert_eq!(decoder.ext_payload_rem, fresh.ext_payload_rem);
        assert_eq!(decoder.tiny_chunk_credit, fresh.tiny_chunk_credit);
    }

    #[test]
    fn decoder_reset_matches_new_and_reuses_bounded_buffers() {
        let mut decoder = Decoder::new(Framing::Chunked);
        // Dirty every internal counter and populate small trailer/line buffers.
        let mut pos = 0;
        let sample = b"4;ext=1234\r\nWiki\r\n0\r\nX-Checksum: abcdef\r\n\r\n";
        while !decoder.is_done() {
            let (n, step) = decoder.decode(&sample[pos..]).unwrap();
            pos += n;
            if matches!(step, Step::End) {
                break;
            }
        }
        assert_eq!(decoder.trailers(), b"X-Checksum: abcdef\r\n");
        assert!(
            decoder.trailers.capacity() > 0 && decoder.trailers.capacity() <= MAX_RETAINED_BUF_CAP
        );
        assert!(decoder.line.capacity() > 0 && decoder.line.capacity() <= MAX_RETAINED_BUF_CAP);
        assert!(decoder.ext_credit < MAX_CHUNK_EXT_CREDIT);
        assert!(decoder.tiny_chunk_credit < MAX_TINY_CHUNK_CREDIT);
        let trailers_ptr = decoder.trailers.as_ptr();
        let line_ptr = decoder.line.as_ptr();

        for framing in [
            Framing::None,
            Framing::Length(0),
            Framing::Length(128),
            Framing::Chunked,
            Framing::UntilClose,
        ] {
            decoder.reset(framing);
            assert_matches_fresh(&decoder, framing);
            assert_eq!(decoder.trailers.as_ptr(), trailers_ptr);
            assert_eq!(decoder.line.as_ptr(), line_ptr);
        }

        // Oversized adversarial trailer buffers (> 4096 B) are released on reset.
        decoder.reset(Framing::Chunked);
        let mut big = b"0\r\nX-Big: ".to_vec();
        big.extend(std::iter::repeat_n(b'z', MAX_RETAINED_BUF_CAP + 512));
        big.extend_from_slice(b"\r\n\r\n");
        let (_, step) = decoder.decode(&big).unwrap();
        assert_eq!(step, Step::End);
        assert!(decoder.trailers.capacity() > MAX_RETAINED_BUF_CAP);
        assert!(decoder.line.capacity() > MAX_RETAINED_BUF_CAP);

        decoder.reset(Framing::Chunked);
        assert_matches_fresh(&decoder, Framing::Chunked);
        assert_eq!(decoder.trailers.capacity(), 0);
        assert_eq!(decoder.line.capacity(), 0);
    }

    #[test]
    fn fast_single_chunk_matches_general_decoder_across_valid_and_adversarial_inputs() {
        // Direct fast-path matches on single chunks, empty chunked bodies,
        // uppercase/lowercase hex, leading zeros, embedded CRLF0CRLFCRLF in
        // payload, and pipelined trailing bytes.
        let fast_cases: &[(&[u8], &[u8], usize)] = &[
            (b"0\r\n\r\n", b"", 5),
            (b"0\r\n\r\nNEXT", b"", 5),
            (b"00\r\n\r\n", b"", 6),
            (b"0000000000000000\r\n\r\n", b"", 20),
            (b"1\r\nA\r\n0\r\n\r\n", b"A", 11),
            (b"5\r\nhello\r\n0\r\n\r\nNEXT", b"hello", 15),
            (b"05\r\nhello\r\n0\r\n\r\n", b"hello", 16),
            (b"a\r\n0123456789\r\n0\r\n\r\n", b"0123456789", 20),
            (b"A\r\n0123456789\r\n0\r\n\r\n", b"0123456789", 20),
            (
                b"14\r\n0123456789abcdefghij\r\n0\r\n\r\n",
                b"0123456789abcdefghij",
                31,
            ),
            (
                b"c\r\nab\r\n0\r\n\r\ncde\r\n0\r\n\r\n",
                b"ab\r\n0\r\n\r\ncde",
                22,
            ),
            (b"0000000000000005\r\nhello\r\n0\r\n\r\n", b"hello", 30),
        ];

        for &(wire, expected_payload, expected_consumed) in fast_cases {
            assert_eq!(
                decode_complete_buffered_chunked(wire),
                Some((expected_payload, expected_consumed)),
                "fast helper mismatch for {wire:?}"
            );
            // Byte-by-byte (step=1, bypasses fast path) must match full-buffer decode.
            let (out_byte, consumed_byte, dec_byte) =
                decode_all(Framing::Chunked, wire, 1).unwrap();
            let (out_full, consumed_full, dec_full) =
                decode_all(Framing::Chunked, wire, wire.len().max(1)).unwrap();
            assert_eq!(out_full, expected_payload);
            assert_eq!(consumed_full, expected_consumed);
            assert_eq!(out_full, out_byte);
            assert_eq!(consumed_full, consumed_byte);
            assert_eq!(dec_full.trailers(), dec_byte.trailers());
            assert!(dec_full.is_done());
        }

        // Inputs that MUST return None from decode_complete_buffered_chunked
        // and fall back cleanly to the general decoder (yielding identical
        // results between full-buffer and byte-by-byte decoding).
        let fallback_cases: &[&[u8]] = &[
            b"",
            b"5\r\nhel",                                // partial payload
            b"5\r\nhello\r\n0\r\n\r",                   // partial terminator
            b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n",   // multi-chunk
            b"5;ext=1\r\nhello\r\n0\r\n\r\n",           // chunk extension
            b"5 ;ext=1\r\nhello\r\n0\r\n\r\n",          // BWS + extension
            b"5\r\nhello\r\n0;ext=1\r\n\r\n",           // terminator extension
            b"5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n",       // trailers
            b"0\r\nX-T: 1\r\n\r\n",                     // empty body + trailers
            b"5\r\nhello\r\n00\r\n\r\n",                // double-zero terminator
            b"+5\r\nhello\r\n0\r\n\r\n",                // leading +
            b"-5\r\nhello\r\n0\r\n\r\n",                // leading -
            b" 5\r\nhello\r\n0\r\n\r\n",                // leading space
            b"5 \r\nhello\r\n0\r\n\r\n",                // trailing space w/o ext
            b"5\nhello\r\n0\r\n\r\n",                   // bare LF after size
            b"5\rhello\r\n0\r\n\r\n",                   // bare CR after size
            b"5\r\nhello\n0\r\n\r\n",                   // bare LF after data
            b"5\r\nhelloX\r\n0\r\n\r\n",                // data longer than size
            b"5\r\nhello\r\n0\r\n\n",                   // bare LF ending
            b"00000000000000005\r\nhello\r\n0\r\n\r\n", // 17 hex digits
            b"00000000000000000\r\n\r\n",               // 17 zeros
            b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n",  // u64::MAX overflow
            b"7fffffffffffffff\r\nhello\r\n0\r\n\r\n",  // huge size overflow
            b"g\r\n\r\n",                               // non-hex
            b"\r\n",                                    // missing size
        ];

        for &wire in fallback_cases {
            assert_eq!(
                decode_complete_buffered_chunked(wire),
                None,
                "fast helper should decline {wire:?}"
            );
            let res_byte = decode_all(Framing::Chunked, wire, 1)
                .map(|(o, c, d)| (o, c, d.trailers().to_vec()));
            let res_full = decode_all(Framing::Chunked, wire, wire.len().max(1))
                .map(|(o, c, d)| (o, c, d.trailers().to_vec()));
            assert_eq!(res_full, res_byte, "parity mismatch on {wire:?}");
        }
    }
}
