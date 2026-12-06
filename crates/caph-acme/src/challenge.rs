//! Answers published for validation: key authorizations for HTTP-01 (RFC
//! 8555 section 8.3) and TXT values for DNS-01 (section 8.4).
//!
//! The ACME client publishes `token -> key authorization` while a challenge
//! is being validated, and the plain-HTTP listener answers
//! `GET /.well-known/acme-challenge/<token>` from this table before any site
//! routing, so a redirect-to-HTTPS site cannot swallow the validation request.
//! Only tokens we published are answered: the response is never built from
//! the request, which RFC 8555 section 8.3 warns would be an XSS vector.
//!
//! DNS-01 values are kept per base domain: the CA asks for
//! `_acme-challenge.<base>`, which the operator pointed (CNAME) at
//! `<base>.<zone>`, answered by our DNS server from here. One name can hold
//! several values at once (`example.com` and `*.example.com` in one order
//! both validate there), each withdrawn when its guard drops.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

pub const HTTP01_PREFIX: &str = "/.well-known/acme-challenge/";

#[derive(Debug, Default)]
pub struct Challenges {
    http01: RwLock<HashMap<String, String>>,
    /// Base domain (lower case) -> TXT values, one per live guard.
    dns01: RwLock<HashMap<String, Vec<String>>>,
}

impl Challenges {
    /// The key authorization to serve at `path`, if `path` is a challenge URL
    /// for a token we published.
    pub fn http01_response(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix(HTTP01_PREFIX)?;
        self.http01
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(token)
            .cloned()
    }

    /// Serves `key_authorization` for `token` until the guard drops, which
    /// also covers every error path (RFC 8555 section 8.3: de-provision once
    /// the challenge is done).
    pub fn publish(self: &Arc<Self>, token: &str, key_authorization: String) -> Published {
        self.http01
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(token.to_owned(), key_authorization);
        Published {
            challenges: Arc::clone(self),
            token: token.to_owned(),
        }
    }
}

impl Challenges {
    /// The TXT values published for `base` (lower case), in publish order.
    pub fn dns01_txt(&self, base: &str) -> Vec<String> {
        self.dns01
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(base)
            .cloned()
            .unwrap_or_default()
    }

    /// Serves `value` as a TXT record of `base` until the guard drops.
    pub fn publish_txt(self: &Arc<Self>, base: &str, value: String) -> PublishedTxt {
        let base = base.to_ascii_lowercase();
        self.dns01
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(base.clone())
            .or_default()
            .push(value.clone());
        PublishedTxt {
            challenges: Arc::clone(self),
            base,
            value,
        }
    }
}

/// The DNS-01 record value for a key authorization: base64url of its SHA-256
/// digest, no padding (RFC 8555 section 8.4).
pub fn dns01_value(key_authorization: &str) -> String {
    let digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key_authorization.as_bytes());
    caph_codec::base64::encode_url(digest.as_ref())
}

pub struct PublishedTxt {
    challenges: Arc<Challenges>,
    base: String,
    value: String,
}

impl Drop for PublishedTxt {
    fn drop(&mut self) {
        let mut map = self
            .challenges
            .dns01
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(values) = map.get_mut(&self.base) {
            // One copy only: an identical value published twice stays once.
            if let Some(i) = values.iter().position(|v| *v == self.value) {
                values.remove(i);
            }
            if values.is_empty() {
                map.remove(&self.base);
            }
        }
    }
}

pub struct Published {
    challenges: Arc<Challenges>,
    token: String,
}

impl Drop for Published {
    fn drop(&mut self) {
        self.challenges
            .http01
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_published_tokens_only_while_published() {
        let challenges = Arc::new(Challenges::default());
        let path = "/.well-known/acme-challenge/abc_-1";
        assert_eq!(challenges.http01_response(path), None);
        let guard = challenges.publish("abc_-1", "abc_-1.thumb".into());
        assert_eq!(
            challenges.http01_response(path).as_deref(),
            Some("abc_-1.thumb")
        );
        assert_eq!(
            challenges.http01_response("/.well-known/acme-challenge/other"),
            None
        );
        assert_eq!(challenges.http01_response("/abc_-1"), None);
        drop(guard);
        assert_eq!(challenges.http01_response(path), None);
    }

    #[test]
    fn txt_values_stack_per_base_and_leave_with_their_guards() {
        let challenges = Arc::new(Challenges::default());
        let apex = challenges.publish_txt("Example.com", "one".into());
        let wildcard = challenges.publish_txt("example.com", "two".into());
        assert_eq!(challenges.dns01_txt("example.com"), ["one", "two"]);
        drop(apex);
        assert_eq!(challenges.dns01_txt("example.com"), ["two"]);
        drop(wildcard);
        assert!(challenges.dns01_txt("example.com").is_empty());
    }

    #[test]
    fn dns01_value_matches_rfc_8555_section_8_4() {
        // base64url(SHA-256("token.thumbprint")), 43 characters, no padding.
        // The expected value was computed independently (Python hashlib).
        let value = dns01_value(
            "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI",
        );
        assert_eq!(value, "lCM7cZyQXcVHK2nnW3jjAhNT3Fvm18UN-kWZZknKoYM");
    }
}
