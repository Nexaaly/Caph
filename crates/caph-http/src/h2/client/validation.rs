//! Validation of inbound response heads and trailers before they become
//! application events (RFC 9113 sections 8.2 and 8.3).

use crate::hpack::FieldList;

/// RFC 9113 sections 8.2.1, 8.2.2 and 8.3.2: responses have exactly one
/// :status before regular fields and no request pseudo-header field.
pub(super) fn validate_response(fields: &FieldList) -> Result<(u16, Option<u64>), &'static str> {
    let mut status = None;
    let mut regular = false;
    let mut content_length = None;
    for (name, value) in fields.iter() {
        if name.starts_with(b":") {
            if regular || name != b":status" || status.is_some() {
                return Err("invalid response pseudo-header");
            }
            if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
                return Err("invalid :status");
            }
            let n = u16::from(value[0] - b'0') * 100
                + u16::from(value[1] - b'0') * 10
                + u16::from(value[2] - b'0');
            if !(100..=599).contains(&n) || n == 101 {
                return Err("invalid :status");
            }
            status = Some(n);
        } else {
            regular = true;
            validate_field(name, value)?;
            if name == b"content-length" {
                let n = crate::h1::head::parse_decimal(value).ok_or("invalid content-length")?;
                if content_length.replace(n).is_some_and(|old| old != n) {
                    return Err("conflicting content-length");
                }
            }
        }
    }
    Ok((status.ok_or("missing :status")?, content_length))
}

pub(super) fn validate_trailers(fields: &FieldList) -> Result<(), &'static str> {
    for (name, value) in fields.iter() {
        validate_field(name, value)?;
        if name == b"content-length" {
            return Err("content-length in trailers");
        }
    }
    Ok(())
}

fn validate_field(name: &[u8], value: &[u8]) -> Result<(), &'static str> {
    // RFC 9110 section 5.5 + RFC 9113 section 8.2.1: reject all ASCII control
    // bytes (not just NUL/CR/LF) as well as leading/trailing SP/HTAB.
    if name.is_empty()
        || !name
            .iter()
            .all(|&b| crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase())
        || !value.iter().all(|&b| crate::h1::head::is_field_vchar(b))
        || value.first().is_some_and(|&b| b == b' ' || b == b'\t')
        || value.last().is_some_and(|&b| b == b' ' || b == b'\t')
        || [
            b"connection".as_slice(),
            b"proxy-connection",
            b"keep-alive",
            b"transfer-encoding",
            b"upgrade",
        ]
        .contains(&name)
        // RFC 9113 section 8.2.2: TE is allowed only in requests.
        || name == b"te"
    {
        return Err("invalid response field");
    }
    Ok(())
}
