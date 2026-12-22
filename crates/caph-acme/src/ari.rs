//! ACME Renewal Information (RFC 9773): the CA tells us when to renew.
//!
//! - [`cert_id`] names a certificate: base64url of the Authority Key
//!   Identifier's keyIdentifier, `.`, base64url of the serial's DER content,
//!   both unpadded (section 4.1). The same string is a renewal order's
//!   `replaces` field (section 5).
//! - [`fetch`] is the unauthenticated GET of `<renewalInfo>/<id>`. Failures
//!   are temporary (transport, 5xx) or long-term (anything else, section
//!   4.3.3), which decides how soon the caller asks again.
//! - [`choose`] turns a suggested window into one renewal time, uniformly
//!   random inside it (section 4.2), so a fleet renewing the same day spreads
//!   out. The manager keeps a chosen time while the window stays the same.
//!
//! A window only moves renewal inside the CA's suggestion; it never lets a
//! certificate expire: one ending after the certificate does is ignored.

use std::time::{Duration, SystemTime};

use caph_codec::{
    base64,
    json::{self, Value},
    time::parse_rfc3339,
};
use caph_tls::x509::CertInfo;

use crate::{
    client::{HttpClient, Url},
    protocol::retry_after,
};

/// Next check after a long-term failure, or when the server sent no usable
/// `Retry-After` (section 4.3.3).
pub const LONG_TERM_RETRY: Duration = Duration::from_secs(6 * 60 * 60);
/// Bounds on the server's `Retry-After` (section 4.3.2: under a minute counts
/// as a minute, over a day as a day).
const MIN_RECHECK: Duration = Duration::from_secs(60);
const MAX_RECHECK: Duration = Duration::from_secs(24 * 60 * 60);
/// An explanation URL longer than this is not worth logging.
const MAX_EXPLANATION: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub start: SystemTime,
    pub end: SystemTime,
}

/// One successful answer from the renewalInfo resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewalInfo {
    pub window: Window,
    /// Why the window is what it is; shown to the operator (section 4.2).
    pub explanation: Option<String>,
    /// When to ask again.
    pub recheck: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AriError {
    /// Retry with exponential backoff (a capped number of times).
    Temporary(String),
    /// Retry after [`LONG_TERM_RETRY`].
    LongTerm(String),
}

impl std::fmt::Display for AriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AriError::Temporary(m) | AriError::LongTerm(m) => f.write_str(m),
        }
    }
}

/// The certificate's unique identifier, or `None` without an AKI
/// keyIdentifier (a CA that offers ARI always includes one).
pub fn cert_id(info: &CertInfo) -> Option<String> {
    let key_id = info.authority_key_id.as_deref()?;
    if key_id.is_empty() || info.serial.is_empty() {
        return None;
    }
    Some(format!(
        "{}.{}",
        base64::encode_url(key_id),
        base64::encode_url(&info.serial)
    ))
}

/// Builds and validates `<renewalInfo>/<id>` (RFC 9773 section 4.1), ensuring
/// the certificate id stays strictly within the base URL's origin and path.
fn build_url(renewal_info: &str, id: &str) -> Result<String, AriError> {
    if id.is_empty()
        || id.starts_with('.')
        || id.ends_with('.')
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AriError::LongTerm(format!(
            "invalid ARI certificate id `{id}`"
        )));
    }
    let base = Url::parse(renewal_info).map_err(AriError::LongTerm)?;
    // Intentional single-slash compatibility normalization relative to RFC 9773
    // section 4.1 (`renewalInfo || '/' || id`): Pebble and some CAs advertise a
    // trailing slash on `renewalInfo`, so collapsing trailing slashes keeps
    // both forms working without emitting `//`.
    let url = format!("{}/{id}", renewal_info.trim_end_matches('/'));
    let full = Url::parse(&url).map_err(AriError::LongTerm)?;
    if !base.same_origin(&full) {
        return Err(AriError::LongTerm(format!(
            "ARI URL `{url}` leaves renewalInfo origin"
        )));
    }
    Ok(url)
}

/// Fetches renewal information for the certificate `id` from the CA's
/// `renewalInfo` URL.
pub async fn fetch(
    http: &HttpClient,
    renewal_info: &str,
    id: &str,
) -> Result<RenewalInfo, AriError> {
    let url = build_url(renewal_info, id)?;
    let response = http
        .request("GET", &url, None, "application/json", b"")
        .await
        .map_err(AriError::Temporary)?;
    match response.status {
        200 => {}
        500..=599 => {
            return Err(AriError::Temporary(format!(
                "{url}: HTTP {}",
                response.status
            )));
        }
        status => return Err(AriError::LongTerm(format!("{url}: HTTP {status}"))),
    }
    let (window, explanation) =
        parse(&response.body).map_err(|e| AriError::LongTerm(format!("{url}: {e}")))?;
    Ok(RenewalInfo {
        window,
        explanation,
        recheck: recheck_after(retry_after(&response)),
    })
}

/// Reads a RenewalInfo object (section 4.2). A window whose end does not
/// follow its start is invalid and treated as no answer.
pub fn parse(body: &[u8]) -> Result<(Window, Option<String>), &'static str> {
    let text = std::str::from_utf8(body).map_err(|_| "renewal information is not UTF-8")?;
    let object = json::parse(text).map_err(|_| "renewal information is not JSON")?;
    let window = object
        .get("suggestedWindow")
        .ok_or("renewal information has no suggestedWindow")?;
    let time = |name: &str| {
        window
            .get(name)
            .and_then(Value::as_str)
            .and_then(parse_rfc3339)
            .ok_or("suggestedWindow needs RFC 3339 start and end times")
    };
    let window = Window {
        start: time("start")?,
        end: time("end")?,
    };
    if window.end <= window.start {
        return Err("suggestedWindow ends before it starts");
    }
    // Printable ASCII only: this goes into logs verbatim.
    let explanation = object
        .get("explanationURL")
        .and_then(Value::as_str)
        .filter(|url| {
            url.len() <= MAX_EXPLANATION
                && (url.starts_with("https://") || url.starts_with("http://"))
                && url.bytes().all(|b| b.is_ascii_graphic())
        })
        .map(str::to_owned);
    Ok((window, explanation))
}

/// The server's `Retry-After`, clamped; [`LONG_TERM_RETRY`] without one.
pub fn recheck_after(retry_after: Option<Duration>) -> Duration {
    retry_after.map_or(LONG_TERM_RETRY, |d| d.clamp(MIN_RECHECK, MAX_RECHECK))
}

/// The time `fraction` (in `0.0..1.0`) of the way through `window`.
pub fn choose(window: &Window, fraction: f64) -> SystemTime {
    let length = window.end.duration_since(window.start).unwrap_or_default();
    window.start + length.mul_f64(fraction.clamp(0.0, 1.0))
}

/// Uniform in `0.0..1.0` from the system CSPRNG.
pub fn random_fraction() -> f64 {
    let mut bytes = [0u8; 8];
    if aws_lc_rs::rand::fill(&mut bytes).is_err() {
        return 0.5; // the middle of the window is still inside it
    }
    // The top 53 bits fill an f64 mantissa exactly.
    (u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SystemTime {
        parse_rfc3339(text).unwrap()
    }

    #[test]
    fn names_the_rfc_9773_example_certificate() {
        // Section 4.1: AKI 69:88:5B:...:D4 and serial 00:87:65:43:21.
        let info = CertInfo {
            serial: vec![0x00, 0x87, 0x65, 0x43, 0x21],
            authority_key_id: Some(vec![
                0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0,
                0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4,
            ]),
            not_before: SystemTime::UNIX_EPOCH,
            not_after: SystemTime::UNIX_EPOCH,
            dns_names: Vec::new(),
            ip_addrs: Vec::new(),
        };
        assert_eq!(
            cert_id(&info).as_deref(),
            Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
        );
        let no_aki = CertInfo {
            authority_key_id: None,
            ..info
        };
        assert_eq!(cert_id(&no_aki), None);
    }

    #[test]
    fn parses_the_rfc_9773_example_object() {
        let body = br#"{
            "suggestedWindow": {"start": "2025-01-02T04:00:00Z", "end": "2025-01-03T04:00:00Z"},
            "explanationURL": "https://acme.example.com/docs/ari"
        }"#;
        let (window, explanation) = parse(body).unwrap();
        assert_eq!(
            window,
            Window {
                start: at("2025-01-02T04:00:00Z"),
                end: at("2025-01-03T04:00:00Z")
            }
        );
        assert_eq!(
            explanation.as_deref(),
            Some("https://acme.example.com/docs/ari")
        );
    }

    #[test]
    fn rejects_invalid_renewal_information() {
        for bad in [
            &b"not json"[..],
            br#"{}"#,
            br#"{"suggestedWindow": {"start": "2025-01-02T04:00:00Z"}}"#,
            br#"{"suggestedWindow": {"start": "yesterday", "end": "2025-01-03T04:00:00Z"}}"#,
            // Section 4.2: an end at or before the start is invalid.
            br#"{"suggestedWindow": {"start": "2025-01-03T04:00:00Z", "end": "2025-01-03T04:00:00Z"}}"#,
            br#"{"suggestedWindow": {"start": "2025-01-04T04:00:00Z", "end": "2025-01-03T04:00:00Z"}}"#,
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn explanations_that_are_not_plain_urls_are_dropped() {
        let window = r#""suggestedWindow": {"start": "2025-01-02T04:00:00Z", "end": "2025-01-03T04:00:00Z"}"#;
        for url in [
            r#""javascript:alert(1)""#,
            r#""https://a.test/\nFAKE LOG LINE""#,
            "42",
        ] {
            let body = format!(r#"{{{window}, "explanationURL": {url}}}"#);
            assert_eq!(parse(body.as_bytes()).unwrap().1, None, "{url}");
        }
    }

    #[test]
    fn retry_after_is_clamped_to_a_minute_and_a_day() {
        assert_eq!(recheck_after(None), LONG_TERM_RETRY);
        assert_eq!(recheck_after(Some(Duration::ZERO)), MIN_RECHECK);
        assert_eq!(
            recheck_after(Some(Duration::from_secs(19_960))),
            Duration::from_secs(19_960)
        );
        assert_eq!(
            recheck_after(Some(Duration::from_secs(7 * 86_400))),
            MAX_RECHECK
        );
    }

    #[test]
    fn chosen_times_stay_inside_the_window() {
        let window = Window {
            start: at("2026-10-02T17:32:49Z"),
            end: at("2026-10-02T20:43:38Z"),
        };
        assert_eq!(choose(&window, 0.0), window.start);
        assert_eq!(choose(&window, 0.5), at("2026-10-02T19:08:13.500Z"));
        for _ in 0..1000 {
            let fraction = random_fraction();
            assert!((0.0..1.0).contains(&fraction), "{fraction}");
            let t = choose(&window, fraction);
            assert!(window.start <= t && t < window.end);
        }
    }

    #[test]
    fn build_url_rejects_malformed_ids_and_non_https_bases() {
        assert_eq!(
            build_url(
                "https://acme.example.com/ari/",
                "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
            )
            .unwrap(),
            "https://acme.example.com/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
        );
        for (base, id) in [
            ("http://acme.example.com/ari", "abc.def"),
            ("https://acme.example.com/ari", ""),
            ("https://acme.example.com/ari", "../secret"),
            ("https://acme.example.com/ari", "a/b"),
            ("https://acme.example.com/ari", "a?x=1"),
            ("https://acme.example.com", "@evil.example/x"),
        ] {
            assert!(
                build_url(base, id).is_err(),
                "accepted bad ARI URL ({base}, {id})"
            );
        }
    }
}
