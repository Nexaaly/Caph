//! Base64 (RFC 4648): the standard alphabet with padding (PEM) and the URL
//! alphabet without padding (JWS, ACME). Decoding is strict: wrong alphabet,
//! bad padding or stray bits are errors, so one input has one meaning.

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_with(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        let symbols = chunk.len() + 1;
        for i in 0..4 {
            if i < symbols {
                out.push(alphabet[(n >> (18 - 6 * i) & 0x3f) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

pub fn encode(input: &[u8]) -> String {
    encode_with(input, STANDARD, true)
}

/// Unpadded URL-safe base64, as JWS and ACME require (RFC 7515 section 2).
pub fn encode_url(input: &[u8]) -> String {
    encode_with(input, URL_SAFE, false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError;

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid base64")
    }
}

impl std::error::Error for DecodeError {}

fn decode_with(input: &str, alphabet: &[u8; 64], padded: bool) -> Result<Vec<u8>, DecodeError> {
    let bytes = input.as_bytes();
    let body = if padded {
        if !bytes.len().is_multiple_of(4) {
            return Err(DecodeError);
        }
        let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 {
            return Err(DecodeError);
        }
        &bytes[..bytes.len() - pad]
    } else {
        if bytes.len() % 4 == 1 {
            return Err(DecodeError);
        }
        bytes
    };
    let mut values = [0u8; 256];
    for (i, &symbol) in alphabet.iter().enumerate() {
        values[symbol as usize] = i as u8 + 1; // 0 marks "not in alphabet"
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.chunks(4) {
        let mut n = 0u32;
        for (i, &symbol) in chunk.iter().enumerate() {
            let value = values[symbol as usize];
            if value == 0 {
                return Err(DecodeError);
            }
            n |= u32::from(value - 1) << (18 - 6 * i);
        }
        let produced = chunk.len() * 6 / 8;
        let unused_bits = 24 - chunk.len() * 6;
        // Bits past the last byte must be zero, or two inputs decode alike.
        if chunk.len() < 4 && n & ((1 << (24 - produced * 8)) - 1) & !((1 << unused_bits) - 1) != 0
        {
            return Err(DecodeError);
        }
        for i in 0..produced {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Ok(out)
}

pub fn decode(input: &str) -> Result<Vec<u8>, DecodeError> {
    decode_with(input, STANDARD, true)
}

pub fn decode_url(input: &str) -> Result<Vec<u8>, DecodeError> {
    decode_with(input, URL_SAFE, false)
}

/// PEM text for one DER object (RFC 7468): 64-column base64 between labels.
pub fn pem(label: &str, der: &[u8]) -> String {
    let body = encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_4648_test_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(encode(plain.as_bytes()), encoded);
            assert_eq!(decode(encoded).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn url_safe_is_unpadded() {
        let data = [0xfb, 0xff, 0xbf];
        assert_eq!(encode_url(&data), "-_-_");
        assert_eq!(encode_url(b"fo"), "Zm8");
        assert_eq!(decode_url("Zm8").unwrap(), b"fo");
        assert_eq!(decode_url("-_-_").unwrap(), data);
    }

    #[test]
    fn strict_decoding() {
        for bad in ["Zm9", "Zm9v=", "Zm===", "Zm9v!", "Zh=="] {
            assert!(decode(bad).is_err(), "accepted {bad:?}");
        }
        assert!(decode_url("Zm8=").is_err(), "no padding in the URL form");
        assert!(decode_url("Zm+v").is_err(), "wrong alphabet");
        assert!(decode_url("Z").is_err());
    }

    #[test]
    fn pem_wraps_at_64_columns() {
        let text = pem("TEST", &[0u8; 60]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "-----BEGIN TEST-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines.last(), Some(&"-----END TEST-----"));
    }
}
