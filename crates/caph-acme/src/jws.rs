//! The ACME account key and the JWS requests it signs.
//!
//! - Keys are ECDSA P-256; signatures are ES256 in the fixed-width `R || S`
//!   form JWS requires (RFC 7518 section 3.4), not the ASN.1 form X.509 uses.
//! - Requests are flattened JSON JWS (RFC 8555 section 6.2) with `alg`,
//!   `nonce`, `url`, and either `jwk` (new accounts) or `kid` (everything else).
//! - The key's thumbprint (RFC 7638) hashes exactly
//!   `{"crv":"P-256","kty":"EC","x":"...","y":"..."}`: required members only,
//!   in lexicographic order, no whitespace. Challenges prove control of a name
//!   with `token || "." || thumbprint` (RFC 8555 section 8.1).

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use caph_codec::{base64, json::Value};

pub struct AccountKey {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    rng: SystemRandom,
}

/// How a request names its signing key.
#[derive(Clone, Copy)]
pub enum Signer<'a> {
    /// Embed the public key: only for newAccount.
    Jwk,
    /// The account URL returned by newAccount.
    Kid(&'a str),
}

impl AccountKey {
    pub fn generate() -> Result<AccountKey, String> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "account key generation failed")?;
        AccountKey::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<AccountKey, String> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
            .map_err(|_| "invalid ACME account key (expected ECDSA P-256 PKCS #8)")?;
        Ok(AccountKey {
            pair,
            pkcs8: pkcs8.to_vec(),
            rng: SystemRandom::new(),
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The public key as a JWK (RFC 7517), members in thumbprint order.
    pub fn jwk(&self) -> Value {
        // Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes).
        let point = self.pair.public_key().as_ref();
        Value::Object(vec![
            ("crv".into(), Value::string("P-256")),
            ("kty".into(), Value::string("EC")),
            ("x".into(), Value::string(base64::encode_url(&point[1..33]))),
            (
                "y".into(),
                Value::string(base64::encode_url(&point[33..65])),
            ),
        ])
    }

    pub fn thumbprint(&self) -> String {
        base64::encode_url(digest(&SHA256, self.jwk().to_string().as_bytes()).as_ref())
    }

    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    /// A complete request body. `payload: None` is POST-as-GET, whose payload
    /// is the empty string (RFC 8555 section 6.3).
    pub fn sign(
        &self,
        url: &str,
        nonce: &str,
        signer: Signer<'_>,
        payload: Option<&Value>,
    ) -> Result<String, String> {
        let key = match signer {
            Signer::Jwk => ("jwk".to_owned(), self.jwk()),
            Signer::Kid(kid) => ("kid".to_owned(), Value::string(kid)),
        };
        let protected = Value::Object(vec![
            ("alg".into(), Value::string("ES256")),
            key,
            ("nonce".into(), Value::string(nonce)),
            ("url".into(), Value::string(url)),
        ]);
        let protected = base64::encode_url(protected.to_string().as_bytes());
        let payload = payload
            .map(|p| base64::encode_url(p.to_string().as_bytes()))
            .unwrap_or_default();
        let signing_input = format!("{protected}.{payload}");
        let signature = self
            .pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|_| "signing failed")?;
        Ok(Value::Object(vec![
            ("protected".into(), Value::string(protected)),
            ("payload".into(), Value::string(payload)),
            (
                "signature".into(),
                Value::string(base64::encode_url(signature.as_ref())),
            ),
        ])
        .to_string())
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use caph_codec::json;

    use super::*;

    fn field<'a>(value: &'a Value, name: &str) -> &'a str {
        value.get(name).and_then(Value::as_str).unwrap()
    }

    #[test]
    fn signs_verifiable_flattened_jws() {
        let key = AccountKey::generate().unwrap();
        let payload = Value::Object(vec![("termsOfServiceAgreed".into(), Value::Bool(true))]);
        let body = key
            .sign(
                "https://ca.test/new-acct",
                "nonce1",
                Signer::Jwk,
                Some(&payload),
            )
            .unwrap();
        let jws = json::parse(&body).unwrap();
        let (protected, payload_b64, signature) = (
            field(&jws, "protected"),
            field(&jws, "payload"),
            field(&jws, "signature"),
        );
        let header =
            json::parse(std::str::from_utf8(&base64::decode_url(protected).unwrap()).unwrap())
                .unwrap();
        assert_eq!(field(&header, "alg"), "ES256");
        assert_eq!(field(&header, "nonce"), "nonce1");
        assert_eq!(field(&header, "url"), "https://ca.test/new-acct");
        assert_eq!(header.get("jwk"), Some(&key.jwk()));
        assert!(header.get("kid").is_none(), "jwk and kid are exclusive");
        assert_eq!(
            base64::decode_url(payload_b64).unwrap(),
            br#"{"termsOfServiceAgreed":true}"#
        );

        let signature = base64::decode_url(signature).unwrap();
        assert_eq!(signature.len(), 64, "ES256 is fixed-width R || S");
        let public =
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.pair.public_key().as_ref());
        public
            .verify(format!("{protected}.{payload_b64}").as_bytes(), &signature)
            .expect("signature verifies");
    }

    #[test]
    fn post_as_get_has_an_empty_payload_and_a_kid() {
        let key = AccountKey::generate().unwrap();
        let jws = json::parse(
            &key.sign(
                "https://ca.test/order/1",
                "n",
                Signer::Kid("https://ca.test/acct/7"),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(field(&jws, "payload"), "");
        let protected = base64::decode_url(field(&jws, "protected")).unwrap();
        let header = json::parse(std::str::from_utf8(&protected).unwrap()).unwrap();
        assert_eq!(field(&header, "kid"), "https://ca.test/acct/7");
        assert!(header.get("jwk").is_none());
    }

    #[test]
    fn thumbprint_hashes_the_canonical_jwk() {
        let key = AccountKey::generate().unwrap();
        let jwk = key.jwk().to_string();
        assert!(
            jwk.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#),
            "{jwk}"
        );
        assert!(!jwk.contains(' ') && !jwk.contains('='));
        let expected = base64::encode_url(digest(&SHA256, jwk.as_bytes()).as_ref());
        assert_eq!(key.thumbprint(), expected);
        assert_eq!(key.thumbprint().len(), 43, "32 bytes, unpadded base64url");
        assert_eq!(key.key_authorization("tok"), format!("tok.{expected}"));
        let reloaded = AccountKey::from_pkcs8(key.pkcs8()).unwrap();
        assert_eq!(reloaded.thumbprint(), key.thumbprint());
    }
}
