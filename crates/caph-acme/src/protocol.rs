//! The ACME protocol (RFC 8555): one [`Session`] per issuance attempt.
//!
//! Flow for one certificate: fetch the directory (section 7.1.1), register or
//! look up the account by its key (7.3; an existing key returns 200 with the
//! same account URL, so no account URL needs storing), create an order (7.4),
//! answer its authorizations over HTTP-01 or DNS-01 (7.5, `authz`), poll
//! until the order is `ready`, finalize with a CSR, poll until `valid`, then
//! download the chain (7.4.2) and check it before anyone serves it.
//!
//! A renewal names the certificate it replaces (RFC 9773 section 5) when the
//! CA offers renewal information; that field is only a hint, so a CA refusing
//! it gets the same order again without it.
//!
//! Every POST carries a fresh nonce from the previous response's
//! `Replay-Nonce`; a `badNonce` error is retried with the nonce it carries
//! (section 6.5). Errors are RFC 7807 problem documents (section 6.7).

use std::{
    fmt,
    sync::Arc,
    time::{Duration, SystemTime},
};

use caph_codec::{
    base64,
    json::{self, Value},
    time::parse_http_date,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    sign::CertifiedKey,
};

use crate::{
    challenge::Challenges,
    client::{HttpClient, Response, Url},
    csr,
    jws::{AccountKey, Signer},
};

mod authz;

pub use authz::Method;

const JOSE: &str = "application/jose+json";
const ACCEPT_JSON: &str = "application/json, application/problem+json";
const ACCEPT_PEM: &str = "application/pem-certificate-chain";
/// A `badNonce` retry is free (the error carries a fresh nonce, RFC 8555
/// section 6.5), so a CA having a bad minute should not fail an order: at a
/// 30% rejection rate ten in a row happen once in 170,000 requests.
const BAD_NONCE_RETRIES: usize = 10;
/// Longest time to wait for an authorization or order to leave a
/// transitional state before giving up this attempt.
const POLL_LIMIT: Duration = Duration::from_secs(180);
/// Bounds on a single ACME poll sleep (RFC 8555 section 7.5.1, RFC 9110
/// section 10.2.3): prevents tight loops on `Retry-After: 0` or skewed past
/// dates while bounding maximum wait per poll.
const MIN_POLL_WAIT: Duration = Duration::from_millis(500);
const MAX_POLL_WAIT: Duration = Duration::from_secs(30);
/// Upper bound on any parsed `Retry-After` duration (365 days): preserves
/// long CA rate limits (docs/caphfile.md) while preventing `Instant` /
/// `SystemTime` overflow panics on absurd headers like `u64::MAX`.
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(365 * 24 * 60 * 60);

#[derive(Debug)]
pub enum AcmeError {
    /// The server answered with an RFC 7807 problem document.
    Problem(Problem),
    Other(String),
}

#[derive(Debug)]
pub struct Problem {
    pub status: u16,
    /// Full type URN, for example `urn:ietf:params:acme:error:rateLimited`.
    pub kind: String,
    pub detail: String,
    pub retry_after: Option<Duration>,
}

impl Problem {
    pub fn is(&self, short: &str) -> bool {
        self.kind
            .strip_prefix("urn:ietf:params:acme:error:")
            .is_some_and(|k| k == short)
    }
}

impl AcmeError {
    /// How long the server asked us to wait, for rate limits.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            AcmeError::Problem(p) => p.retry_after,
            AcmeError::Other(_) => None,
        }
    }
}

impl fmt::Display for AcmeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcmeError::Problem(p) => write!(f, "{} ({}): {}", p.kind, p.status, p.detail),
            AcmeError::Other(message) => f.write_str(message),
        }
    }
}

impl From<String> for AcmeError {
    fn from(message: String) -> AcmeError {
        AcmeError::Other(message)
    }
}

impl From<&str> for AcmeError {
    fn from(message: &str) -> AcmeError {
        AcmeError::Other(message.to_owned())
    }
}

type Result<T> = std::result::Result<T, AcmeError>;

/// The directory resource (RFC 8555 section 7.1.1).
#[derive(Debug)]
pub struct Directory {
    /// Origin of the configured directory URL; every CA-returned resource URL
    /// in this session must stay on the same `(https, host, port)` origin.
    pub(crate) origin: Url,
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
    /// Profiles the CA offers (draft-ietf-acme-profiles), such as `shortlived`.
    pub profiles: Vec<String>,
    /// Renewal information (RFC 9773 section 3), when the CA offers it.
    pub renewal_info: Option<String>,
    pub external_account_required: bool,
    /// Domains the CA recognizes in CAA records (RFC 8555 section 7.1.1),
    /// such as `letsencrypt.org`.
    pub caa_identities: Vec<String>,
}

/// A certificate the CA issued, already checked against its key and names.
pub struct Issued {
    pub chain_pem: String,
    pub key_pkcs8: Vec<u8>,
    pub certified: Arc<CertifiedKey>,
}

pub struct Session<'a> {
    http: &'a HttpClient,
    key: &'a AccountKey,
    pub directory: Directory,
    kid: Option<String>,
    nonce: Option<String>,
}

impl Directory {
    pub async fn fetch(http: &HttpClient, url: &str) -> Result<Directory> {
        let origin = Url::parse(url)?;
        let response = http.request("GET", url, None, ACCEPT_JSON, b"").await?;
        let body = json_body(&response)?;
        if response.status != 200 {
            return Err(problem(&response, &body));
        }
        parse_directory(origin, &body)
    }
}

fn parse_directory(origin: Url, body: &Value) -> Result<Directory> {
    let url = |name: &str| body.get(name).and_then(Value::as_str).map(str::to_owned);
    let required = |name: &str| -> Result<String> {
        let value =
            url(name).ok_or_else(|| AcmeError::Other(format!("ACME directory has no `{name}`")))?;
        check_same_origin(&origin, &value, name)?;
        Ok(value)
    };
    let meta = body.get("meta");
    Ok(Directory {
        new_nonce: required("newNonce")?,
        new_account: required("newAccount")?,
        new_order: required("newOrder")?,
        profiles: meta
            .and_then(|m| m.get("profiles"))
            .and_then(Value::as_object)
            .map(|p| p.iter().map(|(name, _)| name.clone()).collect())
            .unwrap_or_default(),
        renewal_info: url("renewalInfo")
            .filter(|u| check_same_origin(&origin, u, "renewalInfo").is_ok()),
        external_account_required: meta
            .and_then(|m| m.get("externalAccountRequired"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        caa_identities: meta
            .and_then(|m| m.get("caaIdentities"))
            .and_then(Value::as_array)
            .map(|ids| {
                ids.iter()
                    .filter_map(Value::as_str)
                    .filter(|id| is_caa_identity(id))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        origin,
    })
}

/// Ensures a CA-supplied resource URL uses `https://` and stays on the same
/// origin `(host, port)` as the configured ACME directory (RFC 6454 section 4),
/// preventing a compromised or malicious CA from redirecting requests to
/// internal services or third-party hosts.
pub(super) fn check_same_origin(origin: &Url, candidate: &str, what: &str) -> Result<()> {
    let parsed = Url::parse(candidate)
        .map_err(|e| AcmeError::Other(format!("{what} URL is invalid: {e}")))?;
    if !origin.same_origin(&parsed) {
        return Err(AcmeError::Other(format!(
            "{what} URL `{candidate}` leaves the configured ACME directory origin `{}:{}`",
            origin.host, origin.port
        )));
    }
    Ok(())
}

/// Upper bound on authorization URLs an order for `names` identifiers may
/// carry (2 per identifier, minimum 2) so a hostile CA cannot force unbounded
/// authorization fetches.
pub(super) fn max_authorizations(names: usize) -> usize {
    names.max(1).saturating_mul(2)
}

/// A CAA issuer domain (RFC 8659 section 4.2) we can quote safely in a
/// record: host-name characters only, so a CA's directory cannot inject
/// quotes or parameters into the hint we print.
fn is_caa_identity(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 253
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

impl<'a> Session<'a> {
    /// The account URL, once [`Self::account`] has run.
    pub fn account_url(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    pub async fn open(
        http: &'a HttpClient,
        key: &'a AccountKey,
        directory_url: &str,
    ) -> Result<Session<'a>> {
        let directory = Directory::fetch(http, directory_url).await?;
        Ok(Session {
            http,
            key,
            directory,
            kid: None,
            nonce: None,
        })
    }

    /// Verifies `candidate` stays on this session's configured directory origin.
    pub(super) fn check_url(&self, candidate: &str, what: &str) -> Result<()> {
        check_same_origin(&self.directory.origin, candidate, what)
    }

    /// Registers the account key, or finds the account it already belongs to,
    /// and remembers the account URL for signing (RFC 8555 section 7.3).
    pub async fn account(&mut self, email: Option<&str>) -> Result<()> {
        if self.directory.external_account_required {
            return Err(
                "this CA requires external account binding, which Caph does not support yet".into(),
            );
        }
        let mut payload = vec![("termsOfServiceAgreed".to_owned(), Value::Bool(true))];
        if let Some(email) = email {
            payload.push((
                "contact".to_owned(),
                Value::Array(vec![Value::string(format!("mailto:{email}"))]),
            ));
        }
        let url = self.directory.new_account.clone();
        let (response, _) = self
            .post(&url, Some(&Value::Object(payload)), Signer::Jwk)
            .await?;
        let kid = response
            .header("location")
            .ok_or("newAccount response has no Location")?;
        self.check_url(kid, "newAccount Location")?;
        self.kid = Some(kid.to_owned());
        Ok(())
    }

    /// Runs one order for `names` to completion. `replaces` is the
    /// renewal-information id of the certificate this one succeeds.
    pub async fn obtain(
        &mut self,
        names: &[&str],
        method: Method,
        challenges: &Arc<Challenges>,
        profile: Option<&str>,
        replaces: Option<&str>,
    ) -> Result<Issued> {
        let mut order = vec![(
            "identifiers".to_owned(),
            Value::Array(
                names
                    .iter()
                    .map(|name| {
                        Value::Object(vec![
                            ("type".into(), Value::string("dns")),
                            ("value".into(), Value::string(*name)),
                        ])
                    })
                    .collect(),
            ),
        )];
        if let Some(profile) = profile {
            if !self.directory.profiles.iter().any(|p| p == profile) {
                return Err(AcmeError::Other(format!(
                    "the CA does not offer the `{profile}` profile (it offers: {})",
                    self.directory.profiles.join(", ")
                )));
            }
            order.push(("profile".into(), Value::string(profile)));
        }
        let new_order = self.directory.new_order.clone();
        // RFC 9773 section 5: only to a CA that advertises renewal information.
        let replaces = replaces.filter(|_| self.directory.renewal_info.is_some());
        let mut replacing = order.clone();
        if let Some(id) = replaces {
            replacing.push(("replaces".into(), Value::string(id)));
        }
        let (response, body) = match self
            .post_signed(&new_order, Some(&Value::Object(replacing)))
            .await
        {
            // `alreadyReplaced` (a stale order from a crashed attempt), an
            // account the CA does not tie to the old certificate, or a CA that
            // lost track of it: the order itself is still wanted. A rate limit
            // would refuse the retry too.
            Err(AcmeError::Problem(p)) if replaces.is_some() && !p.is("rateLimited") => {
                caph_obs::info!(
                    "acme: the CA refused an order replacing {} ({}: {}); ordering without `replaces`",
                    replaces.unwrap_or_default(),
                    p.kind,
                    p.detail
                );
                self.post_signed(&new_order, Some(&Value::Object(order)))
                    .await?
            }
            result => result?,
        };
        let order_url = response
            .header("location")
            .ok_or("newOrder response has no Location")?
            .to_owned();
        self.check_url(&order_url, "newOrder Location")?;

        let authorizations = string_list(&body, "authorizations")?;
        let max_authz = max_authorizations(names.len());
        if authorizations.len() > max_authz {
            return Err(AcmeError::Other(format!(
                "the CA returned {} authorizations for {} identifier(s) (limit {max_authz})",
                authorizations.len(),
                names.len()
            )));
        }
        for url in &authorizations {
            self.check_url(url, "authorization")?;
        }
        self.authorize_all(&authorizations, names, method, challenges)
            .await?;

        let order = self
            .poll(&order_url, "order", &["pending"], |status| {
                status == "ready"
            })
            .await?;
        let finalize = field(&order, "finalize")?.to_owned();
        self.check_url(&finalize, "order finalize")?;
        let csr_names: Vec<String> = names.iter().map(|&n| n.to_owned()).collect();
        let request = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = csr_names.iter().map(String::as_str).collect();
            csr::generate(&refs)
        })
        .await
        .map_err(|e| format!("CSR generation task failed: {e}"))??;
        let payload = Value::Object(vec![(
            "csr".into(),
            Value::string(base64::encode_url(&request.der)),
        )]);
        self.post_signed(&finalize, Some(&payload)).await?;
        let order = self
            .poll(&order_url, "order", &["ready", "processing"], |status| {
                status == "valid"
            })
            .await?;
        let certificate_url = field(&order, "certificate")?.to_owned();
        self.check_url(&certificate_url, "order certificate")?;

        let kid = self.kid()?;
        let response = self
            .post_raw(&certificate_url, None, Signer::Kid(&kid), ACCEPT_PEM)
            .await?;
        let chain_pem =
            String::from_utf8(response.body).map_err(|_| "certificate chain is not UTF-8 PEM")?;
        let certified = check_issued(&chain_pem, &request.key_pkcs8, names)?;
        Ok(Issued {
            chain_pem,
            key_pkcs8: request.key_pkcs8,
            certified,
        })
    }

    /// POST-as-GETs `url` until its status leaves `waiting`. Returns the
    /// object when `done` accepts the new status, an error otherwise.
    async fn poll(
        &mut self,
        url: &str,
        what: &str,
        waiting: &[&str],
        done: impl Fn(&str) -> bool,
    ) -> Result<Value> {
        let started = std::time::Instant::now();
        let mut delay = Duration::from_millis(500);
        loop {
            let (response, body) = self.post_signed(url, None).await?;
            let status = field(&body, "status")?;
            if done(status) {
                return Ok(body);
            }
            if !waiting.contains(&status) {
                let detail = format!("{what} is {status}{}", describe_error(&body));
                // The CA's problem type says why (section 6.7), which callers
                // act on: a DNS-01 `dns` or `incorrectResponse` failure means
                // the operator's record is missing, not a bad attempt.
                return Err(match error_kind(&body) {
                    Some(kind) => AcmeError::Problem(Problem {
                        status: response.status,
                        kind,
                        detail,
                        retry_after: None,
                    }),
                    None => AcmeError::Other(detail),
                });
            }
            if started.elapsed() > POLL_LIMIT {
                return Err(AcmeError::Other(format!(
                    "{what} still {status} after {POLL_LIMIT:?}"
                )));
            }
            let wait = poll_wait(retry_after(&response), delay);
            tokio::time::sleep(wait).await;
            delay = (delay * 2).min(Duration::from_secs(5));
        }
    }

    fn kid(&self) -> Result<String> {
        self.kid.clone().ok_or_else(|| "no ACME account yet".into())
    }

    async fn post_signed(
        &mut self,
        url: &str,
        payload: Option<&Value>,
    ) -> Result<(Response, Value)> {
        let kid = self.kid()?;
        self.post(url, payload, Signer::Kid(&kid)).await
    }

    async fn post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        signer: Signer<'_>,
    ) -> Result<(Response, Value)> {
        let response = self.post_raw(url, payload, signer, ACCEPT_JSON).await?;
        let body = if response.body.is_empty() {
            Value::Null
        } else {
            json_body(&response).map_err(|e| AcmeError::Other(format!("{url}: {e}")))?
        };
        Ok((response, body))
    }

    /// Signs and sends one POST, retrying `badNonce` with the nonce it carries.
    async fn post_raw(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        signer: Signer<'_>,
        accept: &str,
    ) -> Result<Response> {
        self.check_url(url, "ACME request")?;
        for _ in 0..BAD_NONCE_RETRIES {
            let nonce = self.take_nonce().await?;
            let body = self.key.sign(url, &nonce, signer, payload)?;
            let response = self
                .http
                .request("POST", url, Some(JOSE), accept, body.as_bytes())
                .await?;
            self.remember_nonce(&response);
            if response.status < 400 {
                return Ok(response);
            }
            let error = problem(&response, &json_body(&response).unwrap_or(Value::Null));
            match &error {
                AcmeError::Problem(p) if p.is("badNonce") => {
                    caph_obs::debug!("acme: {url}: nonce rejected, retrying with a fresh one");
                    continue;
                }
                _ => return Err(error),
            }
        }
        Err(AcmeError::Other(format!(
            "{url}: the CA kept rejecting our nonces"
        )))
    }

    async fn take_nonce(&mut self) -> Result<String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        self.check_url(&self.directory.new_nonce, "newNonce")?;
        let response = self
            .http
            .request("HEAD", &self.directory.new_nonce, None, ACCEPT_JSON, b"")
            .await?;
        self.remember_nonce(&response);
        self.nonce
            .take()
            .ok_or_else(|| "newNonce returned no Replay-Nonce".into())
    }

    fn remember_nonce(&mut self, response: &Response) {
        // RFC 8555 section 6.5.1: ignore values that are not base64url.
        if let Some(nonce) = response.header("replay-nonce")
            && !nonce.is_empty()
            && nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            self.nonce = Some(nonce.to_owned());
        }
    }
}

/// Checks an issued chain before it is stored or served: it parses, its leaf
/// names every requested identifier, and it matches the key we generated.
fn check_issued(chain_pem: &str, key_pkcs8: &[u8], names: &[&str]) -> Result<Arc<CertifiedKey>> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| format!("issued chain is not valid PEM: {e}"))?;
    let leaf = chain.first().ok_or("the CA returned an empty chain")?;
    let info = caph_tls::x509::parse(leaf).map_err(|e| format!("issued certificate: {e}"))?;
    if let Some(missing) = names.iter().find(|name| !info.covers(name)) {
        return Err(AcmeError::Other(format!(
            "issued certificate does not cover {missing}"
        )));
    }
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8.to_vec()));
    Ok(caph_tls::store::certified_key(chain, key)
        .map_err(|e| format!("issued certificate does not match its key: {e}"))?)
}

fn json_body(response: &Response) -> Result<Value> {
    let text = std::str::from_utf8(&response.body).map_err(|_| "response is not UTF-8")?;
    json::parse(text).map_err(|e| AcmeError::Other(format!("invalid JSON from the CA: {e}")))
}

fn problem(response: &Response, body: &Value) -> AcmeError {
    let text = |name: &str| body.get(name).and_then(Value::as_str).unwrap_or("");
    AcmeError::Problem(Problem {
        status: response.status,
        kind: match text("type") {
            "" => "about:blank".to_owned(),
            kind => kind.to_owned(),
        },
        detail: match text("detail") {
            "" => format!("HTTP {}", response.status),
            detail => detail.to_owned(),
        },
        retry_after: retry_after(response),
    })
}

/// `Retry-After` as delay-seconds or an HTTP date (RFC 9110 section 10.2.3),
/// bounded so arithmetic with `Instant::now()` cannot overflow.
pub(crate) fn retry_after(response: &Response) -> Option<Duration> {
    let value = response.header("retry-after")?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER));
    }
    parse_http_date(value).map(|at| {
        at.duration_since(SystemTime::now())
            .unwrap_or_default()
            .min(MAX_RETRY_AFTER)
    })
}

fn poll_wait(header: Option<Duration>, default: Duration) -> Duration {
    header
        .unwrap_or(default)
        .clamp(MIN_POLL_WAIT, MAX_POLL_WAIT)
}

fn field<'v>(value: &'v Value, name: &str) -> Result<&'v str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| AcmeError::Other(format!("ACME object has no `{name}`")))
}

fn string_list(value: &Value, name: &str) -> Result<Vec<String>> {
    value
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("ACME object has no `{name}` list"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| AcmeError::Other(format!("`{name}` holds a non-string")))
        })
        .collect()
}

/// The problem type of an object's `error` member (or of its failed
/// challenge's), if any.
fn error_kind(object: &Value) -> Option<String> {
    object_error(object)?
        .get("type")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn object_error(object: &Value) -> Option<&Value> {
    object.get("error").or_else(|| {
        // An invalid authorization carries the error on the failed challenge.
        object
            .get("challenges")?
            .as_array()?
            .iter()
            .find_map(|c| c.get("error"))
    })
}

/// `: <detail>` from an object's `error` member, or nothing.
fn describe_error(object: &Value) -> String {
    object_error(object)
        .and_then(|e| e.get("detail"))
        .and_then(Value::as_str)
        .map(|d| format!(": {d}"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
        Response {
            status,
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn problems_keep_type_detail_and_retry_after() {
        let r = response(
            429,
            &[("retry-after", "120")],
            r#"{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many certificates"}"#,
        );
        let AcmeError::Problem(p) = problem(&r, &json_body(&r).unwrap()) else {
            panic!("expected a problem");
        };
        assert!(p.is("rateLimited") && !p.is("badNonce"));
        assert_eq!(p.retry_after, Some(Duration::from_secs(120)));
        assert_eq!(p.detail, "too many certificates");
        let r = response(500, &[], "{}");
        let AcmeError::Problem(p) = problem(&r, &Value::Null) else {
            panic!("expected a problem");
        };
        assert_eq!(
            (p.kind.as_str(), p.detail.as_str()),
            ("about:blank", "HTTP 500")
        );
    }

    #[test]
    fn invalid_authorizations_explain_themselves() {
        let authz = json::parse(
            r#"{"status":"invalid","challenges":[{"type":"http-01","error":{"detail":"connection refused"}}]}"#,
        )
        .unwrap();
        assert_eq!(describe_error(&authz), ": connection refused");
        assert_eq!(describe_error(&Value::Null), "");
    }

    #[test]
    fn caa_identities_cannot_inject_into_the_record_we_print() {
        assert!(is_caa_identity("letsencrypt.org"));
        assert!(is_caa_identity("pebble.letsencrypt.org"));
        for bad in [
            "",
            "evil.test\"; accounturi=https://x",
            "a b",
            "ca.test;validationmethods=dns-01",
        ] {
            assert!(!is_caa_identity(bad), "{bad}");
        }
    }

    #[test]
    fn issued_chains_must_match_key_and_names() {
        let issued =
            caph_tls::selfsigned::generate(&["a.test"], Duration::from_secs(3600), &[]).unwrap();
        let pem = base64::pem("CERTIFICATE", &issued.cert_der);
        assert!(check_issued(&pem, &issued.key_pkcs8, &["a.test"]).is_ok());
        let err = check_issued(&pem, &issued.key_pkcs8, &["b.test"])
            .err()
            .unwrap();
        assert!(err.to_string().contains("does not cover b.test"), "{err}");
        let other = csr::generate(&["a.test"]).unwrap();
        let err = check_issued(&pem, &other.key_pkcs8, &["a.test"])
            .err()
            .unwrap();
        assert!(err.to_string().contains("does not match its key"), "{err}");
        assert!(check_issued("", &issued.key_pkcs8, &["a.test"]).is_err());
    }

    #[test]
    fn retry_after_and_poll_wait_clamp_zero_past_dates_and_huge_values() {
        let zero = response(200, &[("retry-after", "0")], "{}");
        assert_eq!(retry_after(&zero), Some(Duration::ZERO));
        assert_eq!(
            poll_wait(retry_after(&zero), Duration::from_secs(1)),
            MIN_POLL_WAIT
        );

        let past = response(
            200,
            &[("retry-after", "Thu, 01 Jan 1970 00:00:00 GMT")],
            "{}",
        );
        assert_eq!(retry_after(&past), Some(Duration::ZERO));
        assert_eq!(
            poll_wait(retry_after(&past), Duration::from_secs(1)),
            MIN_POLL_WAIT
        );

        // A 14-day CA rate limit is preserved intact while poll_wait still caps
        // individual order/authz poll sleeps at MAX_POLL_WAIT.
        let fourteen_days = Duration::from_secs(14 * 24 * 60 * 60);
        let rate_limit = response(
            429,
            &[("retry-after", &fourteen_days.as_secs().to_string())],
            "{}",
        );
        assert_eq!(retry_after(&rate_limit), Some(fourteen_days));
        assert_eq!(
            poll_wait(retry_after(&rate_limit), Duration::from_secs(1)),
            MAX_POLL_WAIT
        );

        let huge = response(200, &[("retry-after", "18446744073709551615")], "{}");
        let parsed = retry_after(&huge).unwrap();
        assert_eq!(parsed, MAX_RETRY_AFTER);
        assert!(std::time::Instant::now().checked_add(parsed).is_some());
        assert_eq!(
            poll_wait(Some(parsed), Duration::from_secs(1)),
            MAX_POLL_WAIT
        );
    }

    #[test]
    fn directory_and_resource_urls_are_pinned_to_configured_origin() {
        let origin = Url::parse("https://acme.example.com/directory").unwrap();
        let valid_body = json::parse(
            r#"{
                "newNonce": "https://acme.example.com/acme/new-nonce",
                "newAccount": "https://acme.example.com/acme/new-acct",
                "newOrder": "https://acme.example.com/acme/new-order",
                "renewalInfo": "https://acme.example.com/draft-ietf-acme-ari/renewalInfo"
            }"#,
        )
        .unwrap();
        let dir = parse_directory(origin.clone(), &valid_body).unwrap();
        assert_eq!(
            dir.renewal_info.as_deref(),
            Some("https://acme.example.com/draft-ietf-acme-ari/renewalInfo")
        );

        // Cross-origin renewalInfo is ignored rather than followed.
        let cross_ari = json::parse(
            r#"{
                "newNonce": "https://acme.example.com/acme/new-nonce",
                "newAccount": "https://acme.example.com/acme/new-acct",
                "newOrder": "https://acme.example.com/acme/new-order",
                "renewalInfo": "https://169.254.169.254/latest/meta-data"
            }"#,
        )
        .unwrap();
        assert_eq!(
            parse_directory(origin.clone(), &cross_ari)
                .unwrap()
                .renewal_info,
            None
        );

        // Cross-origin required directory URLs fail closed.
        for bad_body in [
            r#"{"newNonce":"https://169.254.169.254/n","newAccount":"https://acme.example.com/a","newOrder":"https://acme.example.com/o"}"#,
            r#"{"newNonce":"https://acme.example.com/n","newAccount":"https://acme.example.com:8443/a","newOrder":"https://acme.example.com/o"}"#,
            r#"{"newNonce":"https://acme.example.com/n","newAccount":"https://acme.example.com/a","newOrder":"https://evil.example/o"}"#,
            r#"{"newNonce":"http://acme.example.com/n","newAccount":"https://acme.example.com/a","newOrder":"https://acme.example.com/o"}"#,
        ] {
            let parsed = json::parse(bad_body).unwrap();
            assert!(
                parse_directory(origin.clone(), &parsed).is_err(),
                "accepted cross-origin directory: {bad_body}"
            );
        }

        // Individual CA-returned URLs must stay on origin.
        assert!(check_same_origin(&origin, "https://acme.example.com/order/1", "order").is_ok());
        for bad in [
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/admin",
            "https://acme.example.com:8443/order/1",
            "http://acme.example.com/order/1",
            "https://acme.example.com@evil.example/order/1",
        ] {
            assert!(
                check_same_origin(&origin, bad, "order").is_err(),
                "accepted off-origin URL {bad}"
            );
        }

        assert_eq!(max_authorizations(0), 2);
        assert_eq!(max_authorizations(1), 2);
        assert_eq!(max_authorizations(5), 10);
    }
}
