//! DER (ITU-T X.690): just enough to build X.509 certificates, PKCS #10
//! requests and ACME challenge certificates, and to read certificates back.
//!
//! Every encoding function returns one complete TLV (tag, length, value), so
//! structures are built bottom-up by concatenating children:
//! `sequence(&[&integer(&[2]), &oid(&[2, 5, 4, 3])])`.
//!
//! [`Reader`] walks TLVs strictly: definite, minimal lengths only, single-byte
//! tags, nothing past the end. Certificates come from CAs and disk, but a
//! parser that accepts sloppy DER is how two readers end up disagreeing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::time::{Civil, civil_from_unix, unix_from_civil};

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8_STRING: u8 = 0x0c;
pub const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

/// One TLV with a definite length in the shortest form.
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &concat(parts))
}

/// A SET whose members the caller already sorted (DER requires sorted SET OF);
/// our sets hold a single member.
pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(TAG_SET, &concat(parts))
}

/// A non-negative INTEGER from big-endian magnitude bytes: leading zeros are
/// stripped and a 0x00 is prepended when the top bit is set, as DER requires.
pub fn unsigned_integer(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(magnitude.len().saturating_sub(1));
    let trimmed = if magnitude.is_empty() {
        &[0u8][..]
    } else {
        &magnitude[start..]
    };
    if trimmed[0] & 0x80 != 0 {
        let mut value = Vec::with_capacity(trimmed.len() + 1);
        value.push(0);
        value.extend_from_slice(trimmed);
        tlv(TAG_INTEGER, &value)
    } else {
        tlv(TAG_INTEGER, trimmed)
    }
}

pub fn small_integer(value: u64) -> Vec<u8> {
    unsigned_integer(&value.to_be_bytes())
}

/// An OBJECT IDENTIFIER from its arcs, e.g. `&[1, 2, 840, 10045, 2, 1]`.
pub fn oid(arcs: &[u64]) -> Vec<u8> {
    assert!(
        arcs.len() >= 2 && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] < 40),
        "invalid OID"
    );
    let mut value = Vec::new();
    push_base128(&mut value, arcs[0] * 40 + arcs[1]);
    for &arc in &arcs[2..] {
        push_base128(&mut value, arc);
    }
    tlv(TAG_OID, &value)
}

fn push_base128(out: &mut Vec<u8>, mut value: u64) {
    let mut bytes = [0u8; 10];
    let mut i = bytes.len();
    loop {
        i -= 1;
        bytes[i] = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    let last = bytes.len() - 1;
    for (j, byte) in bytes.iter().enumerate().skip(i) {
        out.push(if j == last { *byte } else { *byte | 0x80 });
    }
}

/// A BIT STRING with no unused bits (keys and signatures are whole bytes).
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(bytes.len() + 1);
    value.push(0);
    value.extend_from_slice(bytes);
    tlv(TAG_BIT_STRING, &value)
}

pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTET_STRING, bytes)
}

pub fn null() -> Vec<u8> {
    tlv(TAG_NULL, &[])
}

pub fn utf8_string(text: &str) -> Vec<u8> {
    tlv(TAG_UTF8_STRING, text.as_bytes())
}

pub fn ia5_string(text: &str) -> Vec<u8> {
    debug_assert!(text.is_ascii());
    tlv(TAG_IA5_STRING, text.as_bytes())
}

/// `[n] EXPLICIT`: a constructed context tag wrapping one complete TLV.
pub fn explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xa0 | n, inner)
}

/// `[n] IMPLICIT` for primitive types: the value bytes under a context tag.
pub fn implicit_primitive(n: u8, value: &[u8]) -> Vec<u8> {
    tlv(0x80 | n, value)
}

/// X.509 `Time`: UTCTime before 2050, GeneralizedTime from 2050 (RFC 5280
/// section 4.1.2.5). Always whole seconds in UTC.
pub fn time(at: SystemTime) -> Vec<u8> {
    let seconds = match at.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(before) => -(before.duration().as_secs() as i64),
    };
    let c = civil_from_unix(seconds);
    if (1950..2050).contains(&c.year) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            c.year % 100,
            c.month,
            c.day,
            c.hour,
            c.minute,
            c.second
        );
        tlv(TAG_UTC_TIME, text.as_bytes())
    } else {
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        );
        tlv(TAG_GENERALIZED_TIME, text.as_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError(pub &'static str);

impl std::fmt::Display for DerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid DER: {}", self.0)
    }
}

impl std::error::Error for DerError {}

/// Reads consecutive TLVs from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Reader<'a> {
        Reader { input }
    }

    pub fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    /// The next TLV as `(tag, value)`.
    pub fn read(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let (&tag, rest) = self.input.split_first().ok_or(DerError("truncated tag"))?;
        if tag & 0x1f == 0x1f {
            return Err(DerError("multi-byte tags are not used here"));
        }
        let (&first, mut rest) = rest.split_first().ok_or(DerError("truncated length"))?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err(DerError("indefinite or oversized length"));
            }
            if rest.len() < count {
                return Err(DerError("truncated length"));
            }
            let (bytes, after) = rest.split_at(count);
            rest = after;
            if bytes[0] == 0 {
                return Err(DerError("non-minimal length"));
            }
            let len = bytes.iter().fold(0usize, |n, &b| n << 8 | usize::from(b));
            if len < 0x80 {
                return Err(DerError("non-minimal length"));
            }
            len
        };
        if rest.len() < len {
            return Err(DerError("value runs past the end"));
        }
        let (value, after) = rest.split_at(len);
        self.input = after;
        Ok((tag, value))
    }

    /// The next TLV's value, which must carry `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], DerError> {
        match self.read()? {
            (t, value) if t == tag => Ok(value),
            _ => Err(DerError("unexpected tag")),
        }
    }

    /// The next TLV's value if it carries `tag`, otherwise nothing is consumed.
    pub fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, DerError> {
        if self.peek_tag() == Some(tag) {
            self.expect(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reader over the contents of the next TLV, which must carry `tag`.
    pub fn nested(&mut self, tag: u8) -> Result<Reader<'a>, DerError> {
        self.expect(tag).map(Reader::new)
    }
}

/// Decodes an OBJECT IDENTIFIER's value bytes back into arcs.
pub fn parse_oid(value: &[u8]) -> Result<Vec<u64>, DerError> {
    let mut arcs = Vec::new();
    let mut current: u64 = 0;
    let mut started = false;
    for &byte in value {
        if !started && byte == 0x80 {
            return Err(DerError("non-minimal OID arc"));
        }
        started = byte & 0x80 != 0;
        current = current
            .checked_mul(128)
            .ok_or(DerError("OID arc overflow"))?
            | u64::from(byte & 0x7f);
        if !started {
            if arcs.is_empty() {
                let first = (current / 40).min(2);
                arcs.push(first);
                arcs.push(current - first * 40);
            } else {
                arcs.push(current);
            }
            current = 0;
        }
    }
    if started || arcs.is_empty() {
        return Err(DerError("truncated OID"));
    }
    Ok(arcs)
}

/// Reads an X.509 `Time` (RFC 5280 section 4.1.2.5): exactly `YYMMDDHHMMSSZ`
/// as UTCTime (years 1950 to 2049) or `YYYYMMDDHHMMSSZ` as GeneralizedTime.
pub fn parse_time(tag: u8, value: &[u8]) -> Result<SystemTime, DerError> {
    let digits = |range: std::ops::Range<usize>| -> Result<u32, DerError> {
        value[range].iter().try_fold(0u32, |n, &b| {
            b.is_ascii_digit()
                .then(|| n * 10 + u32::from(b - b'0'))
                .ok_or(DerError("non-digit in time"))
        })
    };
    let (year, rest) = match (tag, value.len()) {
        (TAG_UTC_TIME, 13) => {
            let yy = i64::from(digits(0..2)?);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        (TAG_GENERALIZED_TIME, 15) => (i64::from(digits(0..4)?), 4),
        _ => return Err(DerError("unsupported time form")),
    };
    if value[value.len() - 1] != b'Z' {
        return Err(DerError("time must be UTC"));
    }
    let civil = Civil {
        year,
        month: digits(rest..rest + 2)?,
        day: digits(rest + 2..rest + 4)?,
        hour: digits(rest + 4..rest + 6)?,
        minute: digits(rest + 6..rest + 8)?,
        second: digits(rest + 8..rest + 10)?,
    };
    let seconds = unix_from_civil(&civil);
    // A round trip rejects February 30th and 25 o'clock.
    if civil_from_unix(seconds) != civil {
        return Err(DerError("time out of range"));
    }
    Ok(if seconds >= 0 {
        UNIX_EPOCH + Duration::from_secs(seconds as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_use_the_shortest_form() {
        assert_eq!(tlv(0x04, &[1, 2]), [0x04, 2, 1, 2]);
        let long = tlv(0x04, &[0; 200]);
        assert_eq!(&long[..3], &[0x04, 0x81, 200]);
        let longer = tlv(0x04, &vec![0; 300]);
        assert_eq!(&longer[..4], &[0x04, 0x82, 0x01, 0x2c]);
    }

    #[test]
    fn integers_are_minimal_and_positive() {
        assert_eq!(unsigned_integer(&[0, 0, 5]), [0x02, 1, 5]);
        assert_eq!(unsigned_integer(&[0x80]), [0x02, 2, 0, 0x80]);
        assert_eq!(unsigned_integer(&[0, 0]), [0x02, 1, 0]);
        assert_eq!(small_integer(2), [0x02, 1, 2]);
    }

    #[test]
    fn oids_match_known_encodings() {
        // id-ecPublicKey 1.2.840.10045.2.1
        assert_eq!(
            oid(&[1, 2, 840, 10045, 2, 1]),
            [0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
        );
        // commonName 2.5.4.3
        assert_eq!(oid(&[2, 5, 4, 3]), [0x06, 3, 0x55, 0x04, 0x03]);
        // id-pe-acmeIdentifier 1.3.6.1.5.5.7.1.31
        assert_eq!(
            oid(&[1, 3, 6, 1, 5, 5, 7, 1, 31]),
            [0x06, 8, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f]
        );
    }

    #[test]
    fn times_switch_to_generalized_in_2050() {
        let t = UNIX_EPOCH + Duration::from_secs(1_790_000_000); // 2026-09-21T14:13:20Z
        assert_eq!(time(t), tlv(TAG_UTC_TIME, b"260921141320Z"));
        let later = UNIX_EPOCH + Duration::from_secs(2_556_144_000); // 2051-01-01
        assert_eq!(time(later), tlv(TAG_GENERALIZED_TIME, b"20510101000000Z"));
    }

    #[test]
    fn composes_structures() {
        let name = sequence(&[&set(&[&sequence(&[
            &oid(&[2, 5, 4, 3]),
            &utf8_string("a"),
        ])])]);
        assert_eq!(
            name,
            [
                0x30, 12, 0x31, 10, 0x30, 8, 0x06, 3, 0x55, 4, 3, 0x0c, 1, b'a'
            ]
        );
        assert_eq!(explicit(0, &small_integer(2)), [0xa0, 3, 0x02, 1, 2]);
        assert_eq!(
            implicit_primitive(2, b"x.io"),
            [0x82, 4, b'x', b'.', b'i', b'o']
        );
        assert_eq!(bit_string(&[0xff]), [0x03, 2, 0, 0xff]);
    }

    #[test]
    fn reader_round_trips_what_we_encode() {
        let encoded = sequence(&[
            &small_integer(300),
            &oid(&[1, 2, 840, 10045, 2, 1]),
            &octet_string(&[7; 200]),
        ]);
        let mut outer = Reader::new(&encoded);
        let mut inner = outer.nested(TAG_SEQUENCE).unwrap();
        assert!(outer.is_empty());
        assert_eq!(inner.expect(TAG_INTEGER).unwrap(), [0x01, 0x2c]);
        assert_eq!(
            parse_oid(inner.expect(TAG_OID).unwrap()).unwrap(),
            [1, 2, 840, 10045, 2, 1]
        );
        assert_eq!(inner.optional(TAG_NULL).unwrap(), None);
        assert_eq!(inner.expect(TAG_OCTET_STRING).unwrap().len(), 200);
        assert!(inner.is_empty() && inner.read().is_err());
    }

    #[test]
    fn reader_rejects_sloppy_der() {
        for bad in [
            &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5][..], // long form for a short length
            &[0x04, 0x82, 0x00, 0x90],              // leading zero length byte
            &[0x04, 0x80],                          // indefinite length
            &[0x04, 0x03, 1, 2],                    // runs past the end
            &[0x1f, 0x01, 0x00],                    // multi-byte tag
            &[0x04],                                // truncated
        ] {
            assert!(Reader::new(bad).read().is_err(), "{bad:02x?}");
        }
        assert!(parse_oid(&[0x2a, 0x86]).is_err(), "truncated arc");
        assert!(parse_oid(&[0x2a, 0x80, 0x01]).is_err(), "padded arc");
    }

    #[test]
    fn times_parse_back() {
        let t = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let later = UNIX_EPOCH + Duration::from_secs(2_556_144_000);
        for at in [t, later] {
            let encoded = time(at);
            let (tag, value) = Reader::new(&encoded).read().unwrap();
            assert_eq!(parse_time(tag, value).unwrap(), at);
        }
        assert_eq!(
            parse_time(TAG_UTC_TIME, b"500101000000Z").unwrap(),
            UNIX_EPOCH - Duration::from_secs(631_152_000),
            "YY >= 50 is the 1900s"
        );
        for bad in [
            &b"260230120000Z"[..],
            b"261301000000Z",
            b"2609211413Z",
            b"260921141320+",
        ] {
            assert!(parse_time(TAG_UTC_TIME, bad).is_err(), "{bad:?}");
        }
    }
}
