//! Authorizations (RFC 8555 section 7.5): proving control of each identifier
//! of an order, over HTTP-01 (section 8.3) or DNS-01 (section 8.4).
//!
//! Two phases: every pending authorization's answer is published first, then
//! every challenge is triggered, then each is polled. For DNS-01 this is
//! required, not an optimisation: `example.com` and `*.example.com` in one
//! order both validate at `_acme-challenge.example.com`, and the CA may look
//! up the name while validating either, so both values must already be there.
//! The answers stay published until every authorization is settled.

use std::sync::Arc;

use caph_codec::json::Value;

use super::{AcmeError, Result, Session, field};
use crate::challenge::{Challenges, Published, PublishedTxt, dns01_value};

/// How the CA validates a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Http01,
    Dns01,
}

impl Method {
    /// The challenge type, as the CA names it.
    pub fn name(self) -> &'static str {
        match self {
            Method::Http01 => "http-01",
            Method::Dns01 => "dns-01",
        }
    }
}

/// An answer being served while its challenge is validated.
enum Answer {
    Http(#[allow(dead_code)] Published),
    Dns(#[allow(dead_code)] PublishedTxt),
}

struct Pending {
    url: String,
    identifier: String,
    challenge: String,
    _answer: Answer,
}

impl Session<'_> {
    /// Completes the authorizations at `urls` for an order of `names`.
    pub(super) async fn authorize_all(
        &mut self,
        urls: &[String],
        names: &[&str],
        method: Method,
        challenges: &Arc<Challenges>,
    ) -> Result<()> {
        let max_authz = super::max_authorizations(names.len());
        if urls.len() > max_authz {
            return Err(AcmeError::Other(format!(
                "the CA returned {} authorizations for {} identifier(s) (limit {max_authz})",
                urls.len(),
                names.len()
            )));
        }
        for url in urls {
            self.check_url(url, "authorization")?;
        }
        let mut pending = Vec::new();
        for url in urls {
            let (_, authz) = self.post_signed(url, None).await?;
            let identifier = identifier(&authz)?;
            // RFC 8555 section 7.1.4: a wildcard is authorized as its base
            // name with `wildcard: true`; either way it must be one we asked
            // for, or the order would certify a name we never chose.
            if !names.contains(&identifier.as_str()) {
                return Err(AcmeError::Other(format!(
                    "the CA sent an authorization for {identifier}, which the order did not ask for"
                )));
            }
            match field(&authz, "status")? {
                "valid" => continue,
                "pending" => {}
                other => {
                    return Err(AcmeError::Other(format!(
                        "authorization for {identifier} is {other}"
                    )));
                }
            }
            let challenge = authz
                .get("challenges")
                .and_then(Value::as_array)
                .unwrap_or_default()
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some(method.name()))
                .ok_or_else(|| {
                    format!(
                        "the CA offered no {} challenge for {identifier}",
                        method.name()
                    )
                })?;
            let token = field(challenge, "token")?;
            if token.is_empty()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                // Sections 8.3 and 8.4: tokens are base64url; anything else
                // could escape the challenge path or the record.
                return Err(AcmeError::Other(format!(
                    "invalid challenge token for {identifier}"
                )));
            }
            let key_authorization = self.key.key_authorization(token);
            let answer = match method {
                Method::Http01 => Answer::Http(challenges.publish(token, key_authorization)),
                Method::Dns01 => {
                    let base = identifier.trim_start_matches("*.");
                    Answer::Dns(challenges.publish_txt(base, dns01_value(&key_authorization)))
                }
            };
            let challenge_url = field(challenge, "url")?;
            self.check_url(challenge_url, "challenge")?;
            pending.push(Pending {
                url: url.clone(),
                identifier,
                challenge: challenge_url.to_owned(),
                _answer: answer,
            });
        }
        for p in &pending {
            // An empty object tells the CA to validate now (section 7.5.1).
            self.post_signed(&p.challenge, Some(&Value::Object(Vec::new())))
                .await?;
        }
        for p in &pending {
            let polled = self
                .poll(&p.url, "authorization", &["pending"], |s| s == "valid")
                .await;
            if let Err(error) = polled {
                return Err(match error {
                    AcmeError::Problem(mut problem) => {
                        problem.detail = format!("validating {}: {}", p.identifier, problem.detail);
                        AcmeError::Problem(problem)
                    }
                    AcmeError::Other(e) => {
                        AcmeError::Other(format!("validating {}: {e}", p.identifier))
                    }
                });
            }
        }
        Ok(())
    }
}

/// The identifier an authorization is for, `*.x` for a wildcard one.
fn identifier(authz: &Value) -> Result<String> {
    let value = authz
        .get("identifier")
        .and_then(|i| i.get("value"))
        .and_then(Value::as_str)
        .ok_or("authorization without an identifier")?
        .to_ascii_lowercase();
    let wildcard = authz.get("wildcard").and_then(Value::as_bool) == Some(true);
    Ok(if wildcard {
        format!("*.{value}")
    } else {
        value
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_authorizations_name_their_base_with_a_flag() {
        let authz = caph_codec::json::parse(
            r#"{"identifier":{"type":"dns","value":"Example.com"},"wildcard":true,"status":"pending"}"#,
        )
        .unwrap();
        assert_eq!(identifier(&authz).unwrap(), "*.example.com");
        let plain =
            caph_codec::json::parse(r#"{"identifier":{"type":"dns","value":"example.com"}}"#)
                .unwrap();
        assert_eq!(identifier(&plain).unwrap(), "example.com");
    }

    #[test]
    fn authorize_all_rejects_excessive_and_off_origin_urls_before_network() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let http = crate::client::HttpClient::new(rustls::RootCertStore::empty()).unwrap();
            let key = crate::jws::AccountKey::generate().unwrap();
            let origin = crate::client::Url::parse("https://acme.example.com/directory").unwrap();
            let directory = super::super::Directory {
                origin,
                new_nonce: "https://acme.example.com/nonce".into(),
                new_account: "https://acme.example.com/acct".into(),
                new_order: "https://acme.example.com/order".into(),
                profiles: Vec::new(),
                renewal_info: None,
                external_account_required: false,
                caa_identities: Vec::new(),
            };
            let mut session = Session {
                http: &http,
                key: &key,
                directory,
                kid: Some("https://acme.example.com/acct/1".into()),
                nonce: None,
            };
            let challenges = Arc::new(Challenges::default());

            // More than names.len().max(1) * 2 authorization URLs fails immediately.
            let too_many = vec![
                "https://acme.example.com/a/1".into(),
                "https://acme.example.com/a/2".into(),
                "https://acme.example.com/a/3".into(),
            ];
            let err = session
                .authorize_all(&too_many, &["a.example"], Method::Http01, &challenges)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("too many") || err.to_string().contains("limit 2"),
                "{err}"
            );

            // Off-origin authorization URL fails before any network call.
            let off_origin = vec!["https://169.254.169.254/latest/meta-data".into()];
            let err = session
                .authorize_all(&off_origin, &["a.example"], Method::Http01, &challenges)
                .await
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("leaves the configured ACME directory origin"),
                "{err}"
            );
        });
    }
}
