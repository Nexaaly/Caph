//! QPACK field compression for HTTP/3 (RFC 9204), with a dynamic table of
//! capacity zero in both directions.
//!
//! We advertise SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0 (the default), so a
//! conforming client encodes only static-table references and literals, its
//! Required Insert Count is always 0, and nothing can block (section
//! 2.1.2). Our encoder never inserts either. That removes the encoder and
//! decoder streams from our side entirely (section 4.2 allows omitting
//! both), and makes every field section decodable on its own, in any order,
//! with no connection state: the HPACK desynchronization class of bugs
//! cannot happen.
//!
//! What remains: decoding field sections (anything that references the
//! dynamic table is QPACK_DECOMPRESSION_FAILED), encoding them with the
//! static table and Huffman-coded literals (the HPACK primitives, section
//! 4.1), and checking that the instructions a client sends on its own
//! encoder and decoder streams fit a zero-capacity table.

#[rustfmt::skip]
mod tables;

use std::{collections::HashMap, sync::OnceLock};

pub use tables::STATIC;

use crate::hpack::{FieldList, HpackError, decode_int, decode_str, encode_int, encode_str};

/// RFC 9204 section 6 error codes.
pub mod code {
    pub const DECOMPRESSION_FAILED: u64 = 0x200;
    pub const ENCODER_STREAM_ERROR: u64 = 0x201;
    pub const DECODER_STREAM_ERROR: u64 = 0x202;
}

/// RFC 9114 section 4.2.2: a field costs its name and value plus 32.
const FIELD_OVERHEAD: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QpackError {
    /// A connection error with this code.
    Connection(u64, &'static str),
    /// The decoded field section is larger than allowed: answer 431.
    TooLarge,
}

impl From<HpackError> for QpackError {
    fn from(e: HpackError) -> QpackError {
        let reason = match e {
            HpackError::Malformed(m) | HpackError::Huffman(m) => m,
            HpackError::TooLarge => "field section too large",
        };
        QpackError::Connection(code::DECOMPRESSION_FAILED, reason)
    }
}

fn failed(reason: &'static str) -> QpackError {
    QpackError::Connection(code::DECOMPRESSION_FAILED, reason)
}

/// Decodes one encoded field section (section 4.5) into `out`, cleared
/// first. `max_list` bounds the decoded size.
pub fn decode(block: &[u8], max_list: usize, out: &mut FieldList) -> Result<(), QpackError> {
    out.clear();
    // Section 4.5.1: with no dynamic table, the Required Insert Count must
    // be 0 (MaxEntries is 0, so any other encoding is invalid), and a Base
    // below it (sign bit set) would be negative.
    let (required, used) = decode_int(block, 8)?;
    if required != 0 {
        return Err(failed("dynamic table reference with zero capacity"));
    }
    let rest = &block[used..];
    let sign = *rest
        .first()
        .ok_or(failed("truncated field section prefix"))?
        & 0x80
        != 0;
    if sign {
        return Err(failed("negative Base"));
    }
    let (_delta_base, used) = decode_int(rest, 7)?;
    let mut pos = used + (block.len() - rest.len());
    let mut size = 0usize;
    let mut name = Vec::new();
    let mut value = Vec::new();
    while pos < block.len() {
        let input = &block[pos..];
        let first = input[0];
        name.clear();
        value.clear();
        if first & 0x80 != 0 {
            // Section 4.5.2: indexed field line; T (0x40) marks the static table.
            if first & 0x40 == 0 {
                return Err(failed("dynamic table reference with zero capacity"));
            }
            let (index, used) = decode_int(input, 6)?;
            let (n, v) = static_entry(index)?;
            name.extend_from_slice(n);
            value.extend_from_slice(v);
            pos += used;
        } else if first & 0x40 != 0 {
            // Section 4.5.4: literal with name reference (N is 0x20, T 0x10).
            if first & 0x10 == 0 {
                return Err(failed("dynamic table reference with zero capacity"));
            }
            let (index, used) = decode_int(input, 4)?;
            name.extend_from_slice(static_entry(index)?.0);
            pos += used;
            pos += decode_str(&block[pos..], 7, &mut value)?;
        } else if first & 0x20 != 0 {
            // Section 4.5.6: literal with literal name (N 0x10, H 0x08).
            pos += decode_str(input, 3, &mut name)?;
            pos += decode_str(&block[pos..], 7, &mut value)?;
        } else {
            // Sections 4.5.3 and 4.5.5: post-Base references are dynamic.
            return Err(failed("dynamic table reference with zero capacity"));
        }
        size = size.saturating_add(name.len() + value.len() + FIELD_OVERHEAD);
        if size > max_list {
            return Err(QpackError::TooLarge);
        }
        out.push(&name, &value);
    }
    Ok(())
}

fn static_entry(index: u64) -> Result<(&'static [u8], &'static [u8]), QpackError> {
    let (name, value) = STATIC
        .get(index as usize)
        .ok_or(failed("static table index out of range"))?;
    Ok((name.as_bytes(), value.as_bytes()))
}

type StaticIndex = HashMap<&'static [u8], (usize, Vec<(&'static [u8], usize)>)>;

fn static_index() -> &'static StaticIndex {
    static INDEX: OnceLock<StaticIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut map = StaticIndex::new();
        for (i, (name, value)) in STATIC.iter().enumerate() {
            let entry = map.entry(name.as_bytes()).or_insert((i, Vec::new()));
            entry.1.push((value.as_bytes(), i));
        }
        map
    })
}

/// Encodes a field section (section 4.5) with static references and
/// literals only. Names must already be lowercase.
pub fn encode<'f>(fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>, out: &mut Vec<u8>) {
    // Required Insert Count 0, Base 0.
    out.extend_from_slice(&[0, 0]);
    for (name, value) in fields {
        match static_index().get(name) {
            Some((first, values)) => match values.iter().find(|(v, _)| *v == value) {
                // Section 4.5.2 with T=1.
                Some(&(_, index)) => encode_int(out, 0xc0, 6, index as u64),
                // Section 4.5.4 with N=0, T=1.
                None => {
                    encode_int(out, 0x50, 4, *first as u64);
                    encode_str(out, 0, 7, value);
                }
            },
            // Section 4.5.6 with N=0.
            None => {
                encode_str(out, 0x20, 3, name);
                encode_str(out, 0, 7, value);
            }
        }
    }
}

/// Checks a client's encoder stream (section 4.3) against our capacity of
/// zero: only "Set Dynamic Table Capacity" to 0 is valid. Returns the bytes
/// consumed; a partial instruction stays for the next call.
pub fn check_encoder_stream(input: &[u8]) -> Result<usize, QpackError> {
    let error = |reason| QpackError::Connection(code::ENCODER_STREAM_ERROR, reason);
    let mut pos = 0;
    while pos < input.len() {
        let first = input[pos];
        if first & 0xe0 != 0x20 {
            // Any insertion needs capacity we never granted (section 3.2.2).
            return Err(error("insertion into a zero-capacity table"));
        }
        match decode_int(&input[pos..], 5) {
            Ok((0, used)) => pos += used,
            Ok(_) => return Err(error("capacity above SETTINGS_QPACK_MAX_TABLE_CAPACITY")),
            Err(HpackError::Malformed("truncated integer")) => break,
            Err(_) => return Err(error("bad instruction")),
        }
    }
    Ok(pos)
}

/// Checks a client's decoder stream (section 4.4): with no dynamic table
/// there is nothing to acknowledge, so only Stream Cancellation is valid.
pub fn check_decoder_stream(input: &[u8]) -> Result<usize, QpackError> {
    let error = |reason| QpackError::Connection(code::DECODER_STREAM_ERROR, reason);
    let mut pos = 0;
    while pos < input.len() {
        let first = input[pos];
        if first & 0xc0 != 0x40 {
            // Section Acknowledgment (1xxxxxxx) or Insert Count Increment
            // (00xxxxxx) about sections and inserts we never made.
            return Err(error("acknowledgment of state we never created"));
        }
        match decode_int(&input[pos..], 6) {
            Ok((_, used)) => pos += used,
            Err(HpackError::Malformed("truncated integer")) => break,
            Err(_) => return Err(error("bad instruction")),
        }
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlong_static_index_is_a_decompression_error() {
        // QPACK uses the same integer primitive as HPACK. The two zeroes
        // are the Required Insert Count and Base of a zero-capacity block.
        let block = [
            0, 0, 255, 132, 129, 129, 130, 131, 128, 128, 128, 128, 128, 128,
        ];
        assert!(matches!(
            decode(&block, 64 * 1024, &mut FieldList::default()),
            Err(QpackError::Connection(code::DECOMPRESSION_FAILED, _))
        ));
    }

    fn fields(list: &FieldList) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| {
                (
                    String::from_utf8_lossy(n).into(),
                    String::from_utf8_lossy(v).into(),
                )
            })
            .collect()
    }

    #[test]
    fn decodes_rfc_9204_appendix_b1() {
        // Literal Field Line with Name Reference, static index 1.
        let block = [
            0x00, 0x00, 0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d,
            0x6c,
        ];
        let mut out = FieldList::default();
        decode(&block, 1 << 16, &mut out).unwrap();
        assert_eq!(fields(&out), [(":path".into(), "/index.html".into())]);
    }

    #[test]
    fn round_trips_every_representation() {
        let input: &[(&[u8], &[u8])] = &[
            (b":status", b"200"),                  // indexed
            (b"content-type", b"text/html"),       // name reference
            (b"x-served-by", b"caph"),             // literal name
            (b"cache-control", b"max-age=604800"), // indexed (index 38)
            (b"set-cookie", b"a=b; Secure"),
        ];
        let mut block = Vec::new();
        encode(input.iter().copied(), &mut block);
        assert_eq!(block[2], 0xc0 | 25, ":status 200 is static index 25");
        let mut out = FieldList::default();
        decode(&block, 1 << 16, &mut out).unwrap();
        let decoded: Vec<(&[u8], &[u8])> = out.iter().collect();
        assert_eq!(decoded, input);
    }

    #[test]
    fn dynamic_references_fail_with_zero_capacity() {
        let mut out = FieldList::default();
        let cases: &[&[u8]] = &[
            &[0x02, 0x00, 0xd1],       // Required Insert Count 1
            &[0x00, 0x80, 0xd1],       // negative Base
            &[0x00, 0x00, 0x80],       // indexed, dynamic
            &[0x00, 0x00, 0x10],       // post-Base indexed
            &[0x00, 0x00, 0x40, 0x00], // name reference, dynamic
            &[0x00, 0x00, 0x00, 0x00], // post-Base name reference
            &[0x00, 0x00, 0xff, 0x24], // static index 99: out of range
            &[0x00],                   // truncated prefix
        ];
        for block in cases {
            assert!(
                matches!(
                    decode(block, 1 << 16, &mut out),
                    Err(QpackError::Connection(code::DECOMPRESSION_FAILED, _))
                ),
                "{block:02x?}"
            );
        }
    }

    #[test]
    fn oversized_sections_are_too_large_not_fatal() {
        let long = [b'a'; 100];
        let mut block = Vec::new();
        encode([(&b"x-long"[..], &long[..])], &mut block);
        let mut out = FieldList::default();
        assert_eq!(decode(&block, 100, &mut out), Err(QpackError::TooLarge));
        assert!(decode(&block, 200, &mut out).is_ok());
    }

    #[test]
    fn encoder_and_decoder_stream_instructions() {
        assert_eq!(
            check_encoder_stream(&[0x20, 0x20]),
            Ok(2),
            "capacity 0 twice"
        );
        assert!(check_encoder_stream(&[0x21]).is_err(), "capacity 1");
        assert!(
            check_encoder_stream(&[0xc1, 0x01, b'x']).is_err(),
            "insert with name reference"
        );
        assert_eq!(
            check_encoder_stream(&[0x3f]),
            Ok(0),
            "partial integer waits"
        );
        assert_eq!(
            check_decoder_stream(&[0x44, 0x7f, 0x01]),
            Ok(3),
            "stream cancellations"
        );
        assert!(
            check_decoder_stream(&[0x84]).is_err(),
            "section acknowledgment"
        );
        assert!(
            check_decoder_stream(&[0x01]).is_err(),
            "insert count increment"
        );
    }

    #[test]
    fn static_table_has_no_wrapping_artifacts() {
        // tools/protocol_tables.py once joined "application/dns-" and
        // "message" with a space.
        assert_eq!(STATIC[30], ("accept", "application/dns-message"));
        assert_eq!(STATIC[41], ("cache-control", "public, max-age=31536000"));
        assert_eq!(
            STATIC[47],
            ("content-type", "application/x-www-form-urlencoded")
        );
        for (name, value) in STATIC {
            assert!(
                !name.contains(' ') && !value.contains("- ") && !value.contains("/ "),
                "{name}: {value}"
            );
        }
    }
}
