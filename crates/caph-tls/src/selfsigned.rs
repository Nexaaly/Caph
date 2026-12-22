//! Self-signed ECDSA P-256 certificates built with our own DER encoder.
//!
//! Used by tests to generate short-lived self-signed leaf certificates.
//! Structure per RFC 5280 section 4.1: a v3 TBSCertificate with a random
//! positive serial, `ecdsa-with-SHA256` (RFC 5758), the key as an EC
//! SubjectPublicKeyInfo (RFC 5480), and a subjectAltName with every DNS name.

use std::time::{Duration, SystemTime};

use aws_lc_rs::{
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use caph_codec::der;

pub const ECDSA_WITH_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
pub const ID_EC_PUBLIC_KEY: &[u64] = &[1, 2, 840, 10045, 2, 1];
pub const PRIME256V1: &[u64] = &[1, 2, 840, 10045, 3, 1, 7];
pub const COMMON_NAME: &[u64] = &[2, 5, 4, 3];
pub const SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];

pub struct SelfSigned {
    pub cert_der: Vec<u8>,
    /// PKCS #8 (RFC 5958) as produced by aws-lc-rs.
    pub key_pkcs8: Vec<u8>,
}

/// An X.509 extension: `SEQUENCE { extnID, [critical], extnValue OCTET STRING }`.
pub fn extension(oid: &[u64], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let critical_der = if critical {
        der::tlv(0x01, &[0xff])
    } else {
        Vec::new()
    };
    der::sequence(&[&der::oid(oid), &critical_der, &der::octet_string(value_der)])
}

/// A subjectAltName extension listing `names`: DNS names as dNSName [2] and
/// IP literals as iPAddress [7] (RFC 5280 section 4.2.1.6).
pub fn subject_alt_name(names: &[&str]) -> Vec<u8> {
    let alt_names: Vec<Vec<u8>> = names
        .iter()
        .map(|n| {
            match n
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
            {
                Ok(std::net::IpAddr::V4(v4)) => der::implicit_primitive(7, &v4.octets()),
                Ok(std::net::IpAddr::V6(v6)) => der::implicit_primitive(7, &v6.octets()),
                Err(_) => der::implicit_primitive(2, n.as_bytes()),
            }
        })
        .collect();
    let alt_refs: Vec<&[u8]> = alt_names.iter().map(Vec::as_slice).collect();
    extension(SUBJECT_ALT_NAME, false, &der::sequence(&alt_refs))
}

/// Issues a certificate for `names` (the first is also the subject CN), valid
/// from one hour ago (clock skew) for `valid_for`, with any extra extensions.
pub fn generate(
    names: &[&str],
    valid_for: Duration,
    extra_extensions: &[Vec<u8>],
) -> Result<SelfSigned, String> {
    assert!(!names.is_empty(), "a certificate needs at least one name");
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "key generation failed")?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .map_err(|_| "key parsing failed")?;

    let mut serial = [0u8; 16];
    rng.fill(&mut serial).map_err(|_| "random serial failed")?;
    serial[0] &= 0x7f; // positive, per RFC 5280 section 4.1.2.2
    serial[0] |= 0x01; // and never zero

    let algorithm = der::sequence(&[&der::oid(ECDSA_WITH_SHA256)]);
    let name = der::sequence(&[&der::set(&[&der::sequence(&[
        &der::oid(COMMON_NAME),
        &der::utf8_string(names[0]),
    ])])]);
    let now = SystemTime::now();
    let validity = der::sequence(&[
        &der::time(now - Duration::from_secs(3600)),
        &der::time(now + valid_for),
    ]);
    let spki = der::sequence(&[
        &der::sequence(&[&der::oid(ID_EC_PUBLIC_KEY), &der::oid(PRIME256V1)]),
        &der::bit_string(key.public_key().as_ref()),
    ]);
    let mut extensions = vec![subject_alt_name(names)];
    extensions.extend(extra_extensions.iter().cloned());
    let extension_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();

    let tbs = der::sequence(&[
        &der::explicit(0, &der::small_integer(2)), // v3
        &der::unsigned_integer(&serial),
        &algorithm,
        &name,
        &validity,
        &name,
        &spki,
        &der::explicit(3, &der::sequence(&extension_refs)),
    ]);
    let signature = key.sign(&rng, &tbs).map_err(|_| "signing failed")?;
    let cert_der = der::sequence(&[&tbs, &algorithm, &der::bit_string(signature.as_ref())]);
    Ok(SelfSigned {
        cert_der,
        key_pkcs8: pkcs8.as_ref().to_vec(),
    })
}
