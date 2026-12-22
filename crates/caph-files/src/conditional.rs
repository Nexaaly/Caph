//! Conditional and range requests for static files (RFC 9110 sections 13
//! and 14): validators, the precondition order of section 13.2.2, and single
//! byte ranges.
//!
//! - Strong entity tags built from full [`FileIdentity`] values use a
//!   deterministic 128 bit SipHash 2 4 fingerprint over `(dev, ino, len,
//!   mtime_sec, mtime_nsec, ctime_sec, ctime_nsec)` so same length, same
//!   second, or timestamp preserved replacements never reuse a strong ETag.
//!   Legacy `(len, modified)` constructors keep the `"<mtime hex>-<size hex>"`
//!   form, and `Last-Modified` stays in whole seconds.
//! - Only one byte range is served. A request for several gets the whole file
//!   with 200, which section 14.2 allows and which avoids multipart bodies and
//!   the many small ranges amplification of section 17.15.
//! - `If-None-Match` in legacy [`evaluate`] also accepts the ETag `encode`
//!   gives compressed variants (`"...-gzip"`, `-zstd`, `-br`, `-deflate`),
//!   while [`evaluate_representation`] matches strictly against the selected
//!   representation.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use caph_codec::time::{http_date, parse_http_date};

use crate::resolve::FileIdentity;

/// Suffixes `encode` appends inside the ETag quotes for a compressed variant.
pub const ENCODED_ETAG_SUFFIXES: &[&str] = &["-zstd", "-br", "-gzip", "-deflate"];

/// Fixed 128 bit keys for the two independent SipHash 2 4 passes forming a
/// 128 bit representation fingerprint (fractional hex digits of pi).
const FINGERPRINT_KEY_HI: (u64, u64) = (0x243f_6a88_85a3_08d3, 0x1319_8a2e_0370_7344);
const FINGERPRINT_KEY_LO: (u64, u64) = (0xa409_3822_299f_31d0, 0x082e_fa98_ec4e_6c89);

/// Domain separation tags for identity vs sidecar fingerprints.
const DOMAIN_IDENTITY: u8 = 0x01;
const DOMAIN_SIDECAR: u8 = 0x02;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validators {
    /// The ETag without quotes.
    opaque: String,
    /// Modification time in whole seconds since the epoch.
    modified_secs: u64,
}

fn system_time_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Lossless POSIX `(tv_sec, tv_nsec)` decomposition of `time` where
/// `0 <= tv_nsec < 1_000_000_000` and `t = tv_sec + tv_nsec * 1e-9`.
fn system_time_parts(time: SystemTime) -> (i64, i64) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => (
            i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            i64::from(d.subsec_nanos()),
        ),
        Err(before) => {
            let d = before.duration();
            let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            let subsec = d.subsec_nanos();
            if subsec == 0 {
                (secs.saturating_neg(), 0)
            } else {
                (
                    secs.saturating_neg().saturating_sub(1),
                    i64::from(1_000_000_000 - subsec),
                )
            }
        }
    }
}

#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Pure Rust deterministic SipHash 2 4 (Aumasson and Bernstein, 2012).
fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (chunks, rem) = data.as_chunks::<8>();
    for &chunk in chunks {
        let m = u64::from_le_bytes(chunk);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b = ((data.len() as u64) & 0xff) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

fn siphash24_128(data: &[u8]) -> (u64, u64) {
    (
        siphash24(FINGERPRINT_KEY_HI.0, FINGERPRINT_KEY_HI.1, data),
        siphash24(FINGERPRINT_KEY_LO.0, FINGERPRINT_KEY_LO.1, data),
    )
}

fn encode_identity(id: &FileIdentity, out: &mut [u8; 56]) {
    let (mtime_sec, mtime_nsec) = system_time_parts(id.modified);
    out[0..8].copy_from_slice(&id.dev.to_le_bytes());
    out[8..16].copy_from_slice(&id.ino.to_le_bytes());
    out[16..24].copy_from_slice(&id.len.to_le_bytes());
    out[24..32].copy_from_slice(&mtime_sec.to_le_bytes());
    out[32..40].copy_from_slice(&mtime_nsec.to_le_bytes());
    out[40..48].copy_from_slice(&id.ctime_sec.to_le_bytes());
    out[48..56].copy_from_slice(&id.ctime_nsec.to_le_bytes());
}

fn fingerprint_identity(id: &FileIdentity) -> (u64, u64) {
    let mut buf = [0u8; 57];
    buf[0] = DOMAIN_IDENTITY;
    let mut body = [0u8; 56];
    encode_identity(id, &mut body);
    buf[1..57].copy_from_slice(&body);
    siphash24_128(&buf)
}

fn fingerprint_sidecar(base: &FileIdentity, sidecar: &FileIdentity) -> (u64, u64) {
    let mut buf = [0u8; 113];
    buf[0] = DOMAIN_SIDECAR;
    let mut base_bytes = [0u8; 56];
    let mut sc_bytes = [0u8; 56];
    encode_identity(base, &mut base_bytes);
    encode_identity(sidecar, &mut sc_bytes);
    buf[1..57].copy_from_slice(&base_bytes);
    buf[57..113].copy_from_slice(&sc_bytes);
    siphash24_128(&buf)
}

impl Validators {
    pub fn new(len: u64, modified: SystemTime) -> Validators {
        let modified_secs = system_time_secs(modified);
        Validators {
            opaque: format!("{modified_secs:x}-{len:x}"),
            modified_secs,
        }
    }

    /// Validators for an uncompressed representation built from its full
    /// [`FileIdentity`] `(dev, ino, len, mtime_sec, mtime_nsec, ctime_sec,
    /// ctime_nsec)`.
    pub fn from_identity(id: &FileIdentity) -> Validators {
        let (fp_hi, fp_lo) = fingerprint_identity(id);
        Validators {
            opaque: format!("{fp_hi:016x}{fp_lo:016x}"),
            modified_secs: system_time_secs(id.modified),
        }
    }

    /// Validators for a dynamically encoded representation of a file
    /// (RFC 9110 section 8.8.3.3: distinct content codings carry distinct
    /// strong entity tags).
    pub fn for_encoded(len: u64, modified: SystemTime, coding: &str) -> Validators {
        let modified_secs = system_time_secs(modified);
        Validators {
            opaque: format!("{modified_secs:x}-{len:x}-{coding}"),
            modified_secs,
        }
    }

    /// Validators for a dynamically encoded representation built from the
    /// base file's full [`FileIdentity`].
    pub fn for_identity_encoded(id: &FileIdentity, coding: &str) -> Validators {
        let (fp_hi, fp_lo) = fingerprint_identity(id);
        Validators {
            opaque: format!("{fp_hi:016x}{fp_lo:016x}-{coding}"),
            modified_secs: system_time_secs(id.modified),
        }
    }

    /// Validators for a precompressed sidecar representation, bound to both
    /// the base file and the sidecar (`mtime` + `len`) and strictly distinct
    /// from dynamically compressed output (`-p-<coding>`).
    ///
    /// Per RFC 9110 section 8.8.3.3, distinct byte representations must carry
    /// distinct strong entity tags; `Last-Modified` uses the newer of the two
    /// timestamps so rebuilding a sidecar advances `If-Modified-Since`.
    pub fn for_sidecar(
        base_len: u64,
        base_modified: SystemTime,
        sidecar_len: u64,
        sidecar_modified: SystemTime,
        coding: &str,
    ) -> Validators {
        let base_secs = system_time_secs(base_modified);
        let sc_secs = system_time_secs(sidecar_modified);
        Validators {
            opaque: format!("{base_secs:x}-{base_len:x}-{sc_secs:x}-{sidecar_len:x}-p-{coding}"),
            modified_secs: base_secs.max(sc_secs),
        }
    }

    /// Validators for a precompressed sidecar representation built from the
    /// full [`FileIdentity`] of both `base` and `sidecar` (domain separated),
    /// keeping `Last-Modified` at the whole second maximum of both files.
    pub fn for_sidecar_identity(
        base: &FileIdentity,
        sidecar: &FileIdentity,
        coding: &str,
    ) -> Validators {
        let (fp_hi, fp_lo) = fingerprint_sidecar(base, sidecar);
        let base_secs = system_time_secs(base.modified);
        let sc_secs = system_time_secs(sidecar.modified);
        Validators {
            opaque: format!("{fp_hi:016x}{fp_lo:016x}-p-{coding}"),
            modified_secs: base_secs.max(sc_secs),
        }
    }

    pub fn etag(&self) -> String {
        format!("\"{}\"", self.opaque)
    }

    pub fn last_modified(&self) -> String {
        let time = UNIX_EPOCH
            .checked_add(Duration::from_secs(self.modified_secs))
            .unwrap_or(UNIX_EPOCH);
        http_date(time)
    }
}

/// The request fields that can make a file request conditional.
#[derive(Clone, Copy, Debug, Default)]
pub struct Conditions<'a> {
    pub method: &'a [u8],
    pub if_match: Option<&'a str>,
    pub if_none_match: Option<&'a str>,
    pub if_modified_since: Option<&'a str>,
    pub if_unmodified_since: Option<&'a str>,
    pub range: Option<&'a str>,
    pub if_range: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Full,
    /// Bytes `start..=end`.
    Partial {
        start: u64,
        end: u64,
    },
    NotModified,
    PreconditionFailed,
    RangeNotSatisfiable,
}

/// Decides the response for a GET or HEAD of a file of `len` bytes.
pub fn evaluate(c: &Conditions<'_>, v: &Validators, len: u64) -> Outcome {
    evaluate_inner(c, v, len, true)
}

/// Evaluates RFC 9110 section 13.2.2 preconditions strictly against the
/// selected representation's validators (`v.opaque` and `v.modified_secs`).
///
/// Unlike [`evaluate`], `If-None-Match` does not strip [`ENCODED_ETAG_SUFFIXES`],
/// so a cached `-gzip` entity tag never produces `304 Not Modified` for a
/// `-p-br` sidecar or identity response (RFC 9110 section 8.8.3.3), and
/// `If-Match` matches the selected representation's exact strong entity tag.
pub fn evaluate_representation(c: &Conditions<'_>, v: &Validators, len: u64) -> Outcome {
    evaluate_inner(c, v, len, false)
}

/// Returns `true` when `c` selects a byte-range response (`206` or `416`)
/// against the uncompressed base representation (`base_v`, `base_len`).
///
/// Per RFC 9110 sections 13.1.5 and 14.2, `HEAD` with `Range`, malformed or
/// unsupported `Range` values, multi-range requests declined with `200`, and
/// failed `If-Range` checks all fall back to a full response and return
/// `false` so precompressed sidecars remain eligible.
pub fn selects_range(c: &Conditions<'_>, base_v: &Validators, base_len: u64) -> bool {
    if c.method != b"GET" {
        return false;
    }
    let Some(range) = c.range else {
        return false;
    };
    if let Some(if_range) = c.if_range
        && !if_range_holds(if_range, base_v)
    {
        return false;
    }
    matches!(
        single_range(range, base_len),
        Outcome::Partial { .. } | Outcome::RangeNotSatisfiable
    )
}

fn evaluate_inner(
    c: &Conditions<'_>,
    v: &Validators,
    len: u64,
    match_encoded_suffixes: bool,
) -> Outcome {
    let safe = matches!(c.method, b"GET" | b"HEAD");
    // RFC 9110 section 13.2.2 steps 1 and 2: lost-update preconditions.
    if let Some(field) = c.if_match {
        if !matches_any(field, |tag| !tag.weak && tag.opaque == v.opaque) {
            return Outcome::PreconditionFailed;
        }
    } else if let Some(since) = c.if_unmodified_since.and_then(parse_http_date_secs)
        && v.modified_secs > since
    {
        return Outcome::PreconditionFailed;
    }
    // RFC 9110 section 13.2.2 steps 3 and 4: cache validation.
    if let Some(field) = c.if_none_match {
        let matched = matches_any(field, |tag| {
            tag.opaque == v.opaque
                || (match_encoded_suffixes
                    && ENCODED_ETAG_SUFFIXES
                        .iter()
                        .any(|suffix| tag.opaque.strip_suffix(suffix) == Some(v.opaque.as_str())))
        });
        if matched {
            return if safe {
                Outcome::NotModified
            } else {
                Outcome::PreconditionFailed
            };
        }
    } else if safe
        && let Some(since) = c.if_modified_since.and_then(parse_http_date_secs)
        && v.modified_secs <= since
    {
        return Outcome::NotModified;
    }
    // RFC 9110 section 13.2.2 step 5 and section 14.2: ranges, GET only.
    if c.method != b"GET" {
        return Outcome::Full;
    }
    let Some(range) = c.range else {
        return Outcome::Full;
    };
    if let Some(if_range) = c.if_range
        && !if_range_holds(if_range, v)
    {
        return Outcome::Full;
    }
    single_range(range, len)
}

/// Section 13.1.5: an entity tag must match strongly; a date must equal
/// `Last-Modified` exactly.
fn if_range_holds(field: &str, v: &Validators) -> bool {
    let field = field.trim();
    if field.starts_with('"') || field.starts_with("W/") {
        return matches_any(field, |tag| !tag.weak && tag.opaque == v.opaque)
            && !field.contains(',');
    }
    parse_http_date_secs(field) == Some(v.modified_secs)
}

fn single_range(field: &str, len: u64) -> Outcome {
    let Some((unit, set)) = field.split_once('=') else {
        return Outcome::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") || set.contains(',') || len == 0 {
        return Outcome::Full; // unknown unit, several ranges, or nothing to slice
    }
    let Some((first, last)) = set.trim().split_once('-') else {
        return Outcome::Full;
    };
    let (first, last) = (first.trim(), last.trim());
    match (digits(first), digits(last)) {
        // `-n`: the final n bytes.
        (None, Some(n)) if first.is_empty() => {
            if n == 0 {
                Outcome::RangeNotSatisfiable
            } else {
                Outcome::Partial {
                    start: len - n.min(len),
                    end: len - 1,
                }
            }
        }
        // `a-`: from a to the end.
        (Some(start), None) if last.is_empty() => {
            if start >= len {
                Outcome::RangeNotSatisfiable
            } else {
                Outcome::Partial {
                    start,
                    end: len - 1,
                }
            }
        }
        (Some(start), Some(end)) if start <= end => {
            if start >= len {
                Outcome::RangeNotSatisfiable
            } else {
                Outcome::Partial {
                    start,
                    end: end.min(len - 1),
                }
            }
        }
        _ => Outcome::Full, // invalid ranges-specifier: ignore it
    }
}

fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.bytes().try_fold(0u64, |n, b| {
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

fn parse_http_date_secs(text: &str) -> Option<u64> {
    parse_http_date(text.trim())?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

struct EntityTag<'a> {
    weak: bool,
    opaque: &'a str,
}

/// Whether `*` or any entity tag in a list satisfies `accept`. A malformed
/// list matches nothing (section 8.8.3 grammar).
fn matches_any(field: &str, accept: impl Fn(&EntityTag<'_>) -> bool) -> bool {
    let field = field.trim();
    if field == "*" {
        return true;
    }
    let mut rest = field;
    let mut any = false;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return any;
        }
        let (weak, after) = match rest.strip_prefix("W/") {
            Some(after) => (true, after),
            None => (false, rest),
        };
        let Some(quoted) = after.strip_prefix('"') else {
            return false;
        };
        let Some(end) = quoted.find('"') else {
            return false;
        };
        let tag = EntityTag {
            weak,
            opaque: &quoted[..end],
        };
        any |= accept(&tag);
        rest = &quoted[end + 1..];
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn validators() -> Validators {
        Validators::new(1000, UNIX_EPOCH + Duration::from_secs(1_790_000_000))
    }

    fn get<'a>() -> Conditions<'a> {
        Conditions {
            method: b"GET",
            ..Conditions::default()
        }
    }

    #[test]
    fn validators_look_like_nginx() {
        let v = validators();
        assert_eq!(v.etag(), "\"6ab13b80-3e8\"");
        assert_eq!(v.last_modified(), "Mon, 21 Sep 2026 14:13:20 GMT");
    }

    #[test]
    fn if_none_match_wins_over_if_modified_since() {
        let v = validators();
        let c = Conditions {
            if_none_match: Some("\"other\", W/\"6ab13b80-3e8\""),
            ..get()
        };
        assert_eq!(
            evaluate(&c, &v, 1000),
            Outcome::NotModified,
            "weak comparison"
        );
        let c = Conditions {
            if_none_match: Some("\"other\""),
            if_modified_since: Some("Mon, 21 Sep 2026 14:13:20 GMT"),
            ..get()
        };
        assert_eq!(
            evaluate(&c, &v, 1000),
            Outcome::Full,
            "IMS ignored when INM present"
        );
        let c = Conditions {
            if_none_match: Some("\"6ab13b80-3e8-gzip\""),
            ..get()
        };
        assert_eq!(
            evaluate(&c, &v, 1000),
            Outcome::NotModified,
            "compressed variant"
        );
        let c = Conditions {
            if_none_match: Some("*"),
            method: b"POST",
            ..get()
        };
        assert_eq!(evaluate(&c, &v, 1000), Outcome::PreconditionFailed);
    }

    #[test]
    fn if_modified_since_compares_whole_seconds() {
        let v = validators();
        let at = |date| Conditions {
            if_modified_since: Some(date),
            ..get()
        };
        assert_eq!(
            evaluate(&at("Mon, 21 Sep 2026 14:13:20 GMT"), &v, 1),
            Outcome::NotModified
        );
        assert_eq!(
            evaluate(&at("Mon, 21 Sep 2026 14:13:19 GMT"), &v, 1),
            Outcome::Full
        );
        assert_eq!(
            evaluate(&at("yesterday"), &v, 1),
            Outcome::Full,
            "invalid dates are ignored"
        );
    }

    #[test]
    fn lost_update_preconditions() {
        let v = validators();
        let c = Conditions {
            if_match: Some("W/\"6ab13b80-3e8\""),
            ..get()
        };
        assert_eq!(
            evaluate(&c, &v, 1),
            Outcome::PreconditionFailed,
            "If-Match is strong"
        );
        let c = Conditions {
            if_match: Some("\"6ab13b80-3e8\""),
            ..get()
        };
        assert_eq!(evaluate(&c, &v, 1), Outcome::Full);
        let c = Conditions {
            if_unmodified_since: Some("Mon, 21 Sep 2026 14:13:19 GMT"),
            ..get()
        };
        assert_eq!(evaluate(&c, &v, 1), Outcome::PreconditionFailed);
        let c = Conditions {
            if_match: Some("\"broken"),
            ..get()
        };
        assert_eq!(
            evaluate(&c, &v, 1),
            Outcome::PreconditionFailed,
            "malformed matches nothing"
        );
    }

    #[test]
    fn single_byte_ranges() {
        let v = validators();
        let range = |r| Conditions {
            range: Some(r),
            ..get()
        };
        let partial = |start, end| Outcome::Partial { start, end };
        assert_eq!(evaluate(&range("bytes=0-99"), &v, 1000), partial(0, 99));
        assert_eq!(evaluate(&range("bytes=900-"), &v, 1000), partial(900, 999));
        assert_eq!(evaluate(&range("bytes=-100"), &v, 1000), partial(900, 999));
        assert_eq!(evaluate(&range("bytes=-5000"), &v, 1000), partial(0, 999));
        assert_eq!(
            evaluate(&range("bytes=990-2000"), &v, 1000),
            partial(990, 999)
        );
        assert_eq!(evaluate(&range("BYTES = 5-5"), &v, 1000), partial(5, 5));
        assert_eq!(
            evaluate(&range("bytes=1000-"), &v, 1000),
            Outcome::RangeNotSatisfiable
        );
        assert_eq!(
            evaluate(&range("bytes=-0"), &v, 1000),
            Outcome::RangeNotSatisfiable
        );
        for ignored in [
            "bytes=5-1",
            "bytes=0-1,5-9",
            "items=0-1",
            "bytes=x-1",
            "bytes",
        ] {
            assert_eq!(
                evaluate(&range(ignored), &v, 1000),
                Outcome::Full,
                "{ignored}"
            );
        }
        assert_eq!(
            evaluate(&range("bytes=0-1"), &v, 0),
            Outcome::Full,
            "empty file"
        );
        let head = Conditions {
            method: b"HEAD",
            ..range("bytes=0-1")
        };
        assert_eq!(
            evaluate(&head, &v, 1000),
            Outcome::Full,
            "ranges are GET only"
        );
    }

    #[test]
    fn if_range_gates_the_range() {
        let v = validators();
        let with = |if_range| Conditions {
            range: Some("bytes=0-9"),
            if_range: Some(if_range),
            ..get()
        };
        let partial = Outcome::Partial { start: 0, end: 9 };
        assert_eq!(evaluate(&with("\"6ab13b80-3e8\""), &v, 1000), partial);
        assert_eq!(
            evaluate(&with("W/\"6ab13b80-3e8\""), &v, 1000),
            Outcome::Full
        );
        assert_eq!(evaluate(&with("\"stale\""), &v, 1000), Outcome::Full);
        assert_eq!(
            evaluate(&with("Mon, 21 Sep 2026 14:13:20 GMT"), &v, 1000),
            partial
        );
        assert_eq!(
            evaluate(&with("Mon, 21 Sep 2026 14:13:21 GMT"), &v, 1000),
            Outcome::Full
        );
    }

    #[test]
    fn not_modified_beats_ranges() {
        let v = validators();
        let c = Conditions {
            if_none_match: Some("\"6ab13b80-3e8\""),
            range: Some("bytes=0-9"),
            ..get()
        };
        assert_eq!(evaluate(&c, &v, 1000), Outcome::NotModified);
    }

    #[test]
    fn encoded_and_sidecar_validators_format_and_uniqueness() {
        let t_base = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let t_sidecar = UNIX_EPOCH + Duration::from_secs(1_790_000_010);

        let identity = Validators::new(1000, t_base);
        let dyn_gzip = Validators::for_encoded(1000, t_base, "gzip");
        let dyn_br = Validators::for_encoded(1000, t_base, "br");
        let pack_br = Validators::for_sidecar(1000, t_base, 400, t_sidecar, "br");
        let pack_gz = Validators::for_sidecar(1000, t_base, 450, t_sidecar, "gzip");

        assert_eq!(identity.etag(), "\"6ab13b80-3e8\"");
        assert_eq!(dyn_gzip.etag(), "\"6ab13b80-3e8-gzip\"");
        assert_eq!(dyn_br.etag(), "\"6ab13b80-3e8-br\"");
        assert_eq!(pack_br.etag(), "\"6ab13b80-3e8-6ab13b8a-190-p-br\"");
        assert_eq!(pack_gz.etag(), "\"6ab13b80-3e8-6ab13b8a-1c2-p-gzip\"");
        assert_eq!(dyn_gzip.last_modified(), "Mon, 21 Sep 2026 14:13:20 GMT");
        assert_eq!(
            pack_br.last_modified(),
            "Mon, 21 Sep 2026 14:13:30 GMT",
            "sidecar Last-Modified tracks max(base, sidecar)"
        );

        // If base is newer than sidecar, Last-Modified still takes the max.
        let base_newer = Validators::for_sidecar(1000, t_sidecar, 400, t_base, "br");
        assert_eq!(base_newer.last_modified(), "Mon, 21 Sep 2026 14:13:30 GMT");

        // Changing any base or sidecar component changes the sidecar ETag.
        assert_ne!(
            pack_br.etag(),
            Validators::for_sidecar(1001, t_base, 400, t_sidecar, "br").etag()
        );
        assert_ne!(
            pack_br.etag(),
            Validators::for_sidecar(1000, t_base + Duration::from_secs(1), 400, t_sidecar, "br")
                .etag()
        );
        assert_ne!(
            pack_br.etag(),
            Validators::for_sidecar(1000, t_base, 401, t_sidecar, "br").etag()
        );
        assert_ne!(
            pack_br.etag(),
            Validators::for_sidecar(1000, t_base, 400, t_sidecar + Duration::from_secs(1), "br")
                .etag()
        );
    }

    #[test]
    fn evaluate_representation_strict_etag_matrix_and_sidecar_ims() {
        let t_base = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let t_sidecar = UNIX_EPOCH + Duration::from_secs(1_790_000_010);

        let variants = [
            ("identity", Validators::new(1000, t_base), 1000u64),
            (
                "dyn-gzip",
                Validators::for_encoded(1000, t_base, "gzip"),
                1000,
            ),
            ("dyn-br", Validators::for_encoded(1000, t_base, "br"), 1000),
            (
                "pack-br",
                Validators::for_sidecar(1000, t_base, 400, t_sidecar, "br"),
                400,
            ),
            (
                "pack-gzip",
                Validators::for_sidecar(1000, t_base, 450, t_sidecar, "gzip"),
                450,
            ),
        ];

        // Exhaustive cross-representation matrix: identity vs dynamic vs packed.
        for (i, (name_i, v_i, len_i)) in variants.iter().enumerate() {
            let exact_etag = v_i.etag();
            let weak_etag = format!("W/{exact_etag}");

            // Weak If-Match always fails strong comparison on the selected representation.
            let weak_im = Conditions {
                if_match: Some(&weak_etag),
                ..get()
            };
            assert_eq!(
                evaluate_representation(&weak_im, v_i, *len_i),
                Outcome::PreconditionFailed,
                "weak If-Match must fail for {name_i}"
            );

            for (j, (name_j, v_j, _)) in variants.iter().enumerate() {
                let candidate = v_j.etag();
                let weak_candidate = format!("W/{candidate}");

                // If-None-Match matches only the exact selected representation.
                let inm = Conditions {
                    if_none_match: Some(&candidate),
                    ..get()
                };
                assert_eq!(
                    evaluate_representation(&inm, v_i, *len_i),
                    if i == j {
                        Outcome::NotModified
                    } else {
                        Outcome::Full
                    },
                    "If-None-Match {name_j} against {name_i}"
                );

                // Weak comparison still applies to matching representation in If-None-Match.
                let weak_inm = Conditions {
                    if_none_match: Some(&weak_candidate),
                    ..get()
                };
                assert_eq!(
                    evaluate_representation(&weak_inm, v_i, *len_i),
                    if i == j {
                        Outcome::NotModified
                    } else {
                        Outcome::Full
                    },
                    "weak If-None-Match {name_j} against {name_i}"
                );

                // If-Match succeeds only for the exact selected representation's strong ETag.
                let im = Conditions {
                    if_match: Some(&candidate),
                    ..get()
                };
                assert_eq!(
                    evaluate_representation(&im, v_i, *len_i),
                    if i == j {
                        Outcome::Full
                    } else {
                        Outcome::PreconditionFailed
                    },
                    "If-Match {name_j} against {name_i}"
                );
            }
        }

        // If-Modified-Since against an updated sidecar must invalidate caches
        // holding the older base timestamp and revalidate once at sidecar mtime.
        let pack_br = &variants[3].1;
        let ims_base = Conditions {
            if_modified_since: Some("Mon, 21 Sep 2026 14:13:20 GMT"),
            ..get()
        };
        assert_eq!(
            evaluate_representation(&ims_base, pack_br, 400),
            Outcome::Full,
            "updated sidecar is newer than base mtime"
        );
        let ims_sidecar = Conditions {
            if_modified_since: Some("Mon, 21 Sep 2026 14:13:30 GMT"),
            ..get()
        };
        assert_eq!(
            evaluate_representation(&ims_sidecar, pack_br, 400),
            Outcome::NotModified
        );
        let ius_base = Conditions {
            if_unmodified_since: Some("Mon, 21 Sep 2026 14:13:20 GMT"),
            ..get()
        };
        assert_eq!(
            evaluate_representation(&ius_base, pack_br, 400),
            Outcome::PreconditionFailed
        );
    }

    #[test]
    fn selects_range_matches_only_active_single_get_ranges() {
        let v = validators();

        // No Range header -> false.
        assert!(!selects_range(&get(), &v, 1000));

        // HEAD with Range does not activate a range response.
        let head_range = Conditions {
            method: b"HEAD",
            range: Some("bytes=0-9"),
            ..get()
        };
        assert!(!selects_range(&head_range, &v, 1000));

        // Malformed, unsupported, multi-range, and empty-file ranges fall back to 200.
        for ignored in [
            "bytes=5-1",
            "bytes=0-1,4-5",
            "items=0-1",
            "bytes=x-1",
            "bytes",
        ] {
            let c = Conditions {
                range: Some(ignored),
                ..get()
            };
            assert!(!selects_range(&c, &v, 1000), "ignored range: {ignored}");
        }
        assert!(!selects_range(
            &Conditions {
                range: Some("bytes=0-1"),
                ..get()
            },
            &v,
            0
        ));

        // Valid partial and unsatisfiable ranges both select a range response.
        for active in [
            "bytes=0-9",
            "bytes=900-",
            "bytes=-100",
            "bytes=1000-",
            "bytes=-0",
        ] {
            let c = Conditions {
                range: Some(active),
                ..get()
            };
            assert!(selects_range(&c, &v, 1000), "active range: {active}");
        }

        // Failed If-Range falls back to 200 (false); matching strong ETag or date holds (true).
        let with_if_range = |if_range, range| Conditions {
            range: Some(range),
            if_range: Some(if_range),
            ..get()
        };
        assert!(selects_range(
            &with_if_range("\"6ab13b80-3e8\"", "bytes=0-9"),
            &v,
            1000
        ));
        assert!(selects_range(
            &with_if_range("Mon, 21 Sep 2026 14:13:20 GMT", "bytes=0-9"),
            &v,
            1000
        ));
        assert!(selects_range(
            &with_if_range("\"6ab13b80-3e8\"", "bytes=2000-"),
            &v,
            1000
        ));
        assert!(!selects_range(
            &with_if_range("W/\"6ab13b80-3e8\"", "bytes=0-9"),
            &v,
            1000
        ));
        assert!(!selects_range(
            &with_if_range("\"stale\"", "bytes=0-9"),
            &v,
            1000
        ));
        assert!(!selects_range(
            &with_if_range("Mon, 21 Sep 2026 14:13:21 GMT", "bytes=0-9"),
            &v,
            1000
        ));
        assert!(!selects_range(
            &with_if_range("\"stale\"", "bytes=2000-"),
            &v,
            1000
        ));
    }

    fn sample_identity(
        dev: u64,
        ino: u64,
        len: u64,
        mtime: SystemTime,
        ctime_sec: i64,
        ctime_nsec: i64,
    ) -> FileIdentity {
        FileIdentity {
            dev,
            ino,
            len,
            modified: mtime,
            ctime_sec,
            ctime_nsec,
        }
    }

    #[test]
    fn siphash24_matches_reference_vectors() {
        // Official SipHash 2 4 test vectors (Aumasson and Bernstein, 2012, Appendix A)
        // for key 00 01 02 ... 0f and messages 00 01 ... (len - 1).
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(k0, k1, &[0x00]), 0x74f8_39c5_93dc_67fd);
        let msg15: [u8; 15] = core::array::from_fn(|i| i as u8);
        assert_eq!(siphash24(k0, k1, &msg15), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn identity_validators_distinguish_same_length_same_second_replacements() {
        let t_sec = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let base = sample_identity(
            7,
            1001,
            4096,
            t_sec + Duration::from_nanos(123_456_789),
            1_790_000_000,
            123_456_789,
        );

        let v_base = Validators::from_identity(&base);
        // Exact format: 32 lowercase hex chars inside strong quotes.
        let etag = v_base.etag();
        assert_eq!(etag.len(), 34, "expected quoted 128 bit hex ETag: {etag}");
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        assert!(
            etag[1..33]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "expected lowercase hex digits: {etag}"
        );
        assert_eq!(v_base.last_modified(), "Mon, 21 Sep 2026 14:13:20 GMT");
        // Deterministic across repeated calls.
        assert_eq!(v_base, Validators::from_identity(&base));

        // 1. Same length, same second replacement with changed mtime_nsec.
        let diff_mtime_nsec = FileIdentity {
            modified: t_sec + Duration::from_nanos(123_456_790),
            ..base
        };
        let v_mtime_nsec = Validators::from_identity(&diff_mtime_nsec);
        assert_ne!(v_base.etag(), v_mtime_nsec.etag());
        assert_eq!(
            v_base.last_modified(),
            v_mtime_nsec.last_modified(),
            "Last-Modified stays whole seconds"
        );
        assert_ne!(
            Validators::for_identity_encoded(&base, "gzip").etag(),
            Validators::for_identity_encoded(&diff_mtime_nsec, "gzip").etag()
        );

        // 2. Same length, same second, preserved mtime with changed inode (atomic rename).
        let diff_ino = FileIdentity {
            ino: base.ino + 1,
            ..base
        };
        assert_ne!(v_base.etag(), Validators::from_identity(&diff_ino).etag());
        assert_ne!(
            Validators::for_identity_encoded(&base, "br").etag(),
            Validators::for_identity_encoded(&diff_ino, "br").etag()
        );

        // 3. Same length, same second, preserved mtime and inode with changed ctime_nsec.
        let diff_ctime_nsec = FileIdentity {
            ctime_nsec: base.ctime_nsec + 1,
            ..base
        };
        assert_ne!(
            v_base.etag(),
            Validators::from_identity(&diff_ctime_nsec).etag()
        );

        // 4. Changing dev, len, or ctime_sec also changes the ETag.
        assert_ne!(
            v_base.etag(),
            Validators::from_identity(&FileIdentity {
                dev: base.dev + 1,
                ..base
            })
            .etag()
        );
        assert_ne!(
            v_base.etag(),
            Validators::from_identity(&FileIdentity {
                len: base.len + 1,
                ..base
            })
            .etag()
        );
        assert_ne!(
            v_base.etag(),
            Validators::from_identity(&FileIdentity {
                ctime_sec: base.ctime_sec + 1,
                ..base
            })
            .etag()
        );

        // 5. Negative (pre epoch) timestamps clamp Last-Modified to UNIX_EPOCH
        // without panicking while keeping nanosecond distinct ETags.
        let pre_a = sample_identity(7, 1001, 128, UNIX_EPOCH - Duration::new(10, 500), -10, 500);
        let pre_b = sample_identity(7, 1001, 128, UNIX_EPOCH - Duration::new(10, 501), -10, 500);
        let v_pre_a = Validators::from_identity(&pre_a);
        let v_pre_b = Validators::from_identity(&pre_b);
        assert_eq!(v_pre_a.last_modified(), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(v_pre_b.last_modified(), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_ne!(v_pre_a.etag(), v_pre_b.etag());
    }

    #[test]
    fn sidecar_identity_validators_distinguish_same_length_same_second_replacements() {
        let t_base = UNIX_EPOCH + Duration::from_secs(1_790_000_000) + Duration::from_nanos(100);
        let t_sc = UNIX_EPOCH + Duration::from_secs(1_790_000_010) + Duration::from_nanos(200);
        let base = sample_identity(7, 1001, 4096, t_base, 1_790_000_000, 100);
        let sc = sample_identity(7, 2002, 1200, t_sc, 1_790_000_010, 200);

        let v_sc = Validators::for_sidecar_identity(&base, &sc, "br");
        assert!(
            v_sc.etag().ends_with("-p-br\""),
            "unexpected sidecar ETag format: {}",
            v_sc.etag()
        );
        assert_eq!(v_sc.etag().len(), 34 + "-p-br".len());
        assert_eq!(
            v_sc.last_modified(),
            "Mon, 21 Sep 2026 14:13:30 GMT",
            "sidecar Last-Modified tracks max(base, sidecar)"
        );

        // Base newer than sidecar still takes max whole seconds.
        let base_newer = FileIdentity {
            modified: UNIX_EPOCH + Duration::from_secs(1_790_000_020),
            ..base
        };
        assert_eq!(
            Validators::for_sidecar_identity(&base_newer, &sc, "br").last_modified(),
            "Mon, 21 Sep 2026 14:13:40 GMT"
        );

        // Same length, same second sidecar replacements (mtime_nsec, ino, ctime_nsec).
        let sc_diff_nsec = FileIdentity {
            modified: t_sc + Duration::from_nanos(1),
            ..sc
        };
        let sc_diff_ino = FileIdentity {
            ino: sc.ino + 1,
            ..sc
        };
        let sc_diff_ctime = FileIdentity {
            ctime_nsec: sc.ctime_nsec + 1,
            ..sc
        };
        assert_ne!(
            v_sc.etag(),
            Validators::for_sidecar_identity(&base, &sc_diff_nsec, "br").etag()
        );
        assert_ne!(
            v_sc.etag(),
            Validators::for_sidecar_identity(&base, &sc_diff_ino, "br").etag()
        );
        assert_ne!(
            v_sc.etag(),
            Validators::for_sidecar_identity(&base, &sc_diff_ctime, "br").etag()
        );

        // Same length, same second base change also invalidates the sidecar ETag.
        let base_diff_ctime = FileIdentity {
            ctime_nsec: base.ctime_nsec + 1,
            ..base
        };
        assert_ne!(
            v_sc.etag(),
            Validators::for_sidecar_identity(&base_diff_ctime, &sc, "br").etag()
        );

        // Order matters: swapping base and sidecar yields a different digest.
        assert_ne!(
            v_sc.etag(),
            Validators::for_sidecar_identity(&sc, &base, "br").etag()
        );
    }

    #[test]
    fn identity_dynamic_and_sidecar_validators_are_pairwise_distinct_and_strict() {
        let t = UNIX_EPOCH + Duration::from_secs(1_790_000_000) + Duration::from_nanos(42);
        let id = sample_identity(7, 500, 1024, t, 1_790_000_000, 42);

        // Use identical FileIdentity for base and sidecar to verify domain separation.
        let variants = [
            ("identity", Validators::from_identity(&id)),
            ("dyn-gzip", Validators::for_identity_encoded(&id, "gzip")),
            ("dyn-br", Validators::for_identity_encoded(&id, "br")),
            (
                "pack-gzip",
                Validators::for_sidecar_identity(&id, &id, "gzip"),
            ),
            ("pack-br", Validators::for_sidecar_identity(&id, &id, "br")),
        ];

        for (i, (name_i, v_i)) in variants.iter().enumerate() {
            for (j, (name_j, v_j)) in variants.iter().enumerate() {
                if i != j {
                    assert_ne!(
                        v_i.etag(),
                        v_j.etag(),
                        "{name_i} and {name_j} must have distinct strong ETags"
                    );
                }

                let candidate = v_j.etag();
                let inm = Conditions {
                    if_none_match: Some(&candidate),
                    ..get()
                };
                assert_eq!(
                    evaluate_representation(&inm, v_i, 1024),
                    if i == j {
                        Outcome::NotModified
                    } else {
                        Outcome::Full
                    },
                    "If-None-Match {name_j} against {name_i}"
                );

                let im = Conditions {
                    if_match: Some(&candidate),
                    ..get()
                };
                assert_eq!(
                    evaluate_representation(&im, v_i, 1024),
                    if i == j {
                        Outcome::Full
                    } else {
                        Outcome::PreconditionFailed
                    },
                    "If-Match {name_j} against {name_i}"
                );
            }
        }
    }
}
