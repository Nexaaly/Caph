//! Certificate signing requests (PKCS #10, RFC 2986 section 4) for ACME
//! finalization.
//!
//! Every certificate gets a fresh ECDSA P-256 key, never the account key. The
//! names go in a subjectAltName requested through the `extensionRequest`
//! attribute (RFC 2985 section 5.4.2), which is what RFC 8555 section 7.4
//! reads; the first name is also the subject CN when it fits the 64-character
//! X.509 bound.

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use caph_codec::der;
use caph_tls::selfsigned::{
    COMMON_NAME, ECDSA_WITH_SHA256, ID_EC_PUBLIC_KEY, PRIME256V1, subject_alt_name,
};

const EXTENSION_REQUEST: &[u64] = &[1, 2, 840, 113549, 1, 9, 14];
const MAX_COMMON_NAME: usize = 64; // ub-common-name, RFC 5280 appendix A.1

pub struct Csr {
    pub der: Vec<u8>,
    /// The new certificate's private key, PKCS #8.
    pub key_pkcs8: Vec<u8>,
}

pub fn generate(names: &[&str]) -> Result<Csr, String> {
    assert!(!names.is_empty(), "a CSR needs at least one name");
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "certificate key generation failed")?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .map_err(|_| "certificate key parsing failed")?;

    let subject = if names[0].len() <= MAX_COMMON_NAME {
        der::sequence(&[&der::set(&[&der::sequence(&[
            &der::oid(COMMON_NAME),
            &der::utf8_string(names[0]),
        ])])])
    } else {
        der::sequence(&[])
    };
    let spki = der::sequence(&[
        &der::sequence(&[&der::oid(ID_EC_PUBLIC_KEY), &der::oid(PRIME256V1)]),
        &der::bit_string(key.public_key().as_ref()),
    ]);
    let extensions = der::sequence(&[&subject_alt_name(names)]);
    let extension_request =
        der::sequence(&[&der::oid(EXTENSION_REQUEST), &der::set(&[&extensions])]);
    let info = der::sequence(&[
        &der::small_integer(0), // version v1
        &subject,
        &spki,
        &der::tlv(0xa0, &extension_request), // attributes [0] IMPLICIT SET OF
    ]);
    let signature = key.sign(&rng, &info).map_err(|_| "CSR signing failed")?;
    Ok(Csr {
        der: der::sequence(&[
            &info,
            &der::sequence(&[&der::oid(ECDSA_WITH_SHA256)]),
            &der::bit_string(signature.as_ref()),
        ]),
        key_pkcs8: pkcs8.as_ref().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use caph_codec::der::{
        Reader, TAG_BIT_STRING, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
        parse_oid,
    };

    use super::*;

    #[test]
    fn csr_is_self_signed_and_requests_every_name() {
        let csr = generate(&["a.test", "www.a.test"]).unwrap();
        let mut outer = Reader::new(&csr.der);
        let mut request = outer.nested(TAG_SEQUENCE).unwrap();
        assert!(outer.is_empty());
        let info_value = request.expect(TAG_SEQUENCE).unwrap();
        let mut request = Reader::new(&csr.der).nested(TAG_SEQUENCE).unwrap();
        let mut info = request.nested(TAG_SEQUENCE).unwrap();
        let algorithm = request.nested(TAG_SEQUENCE).unwrap();
        let signature = request.expect(TAG_BIT_STRING).unwrap();
        assert!(request.is_empty());
        assert_eq!(
            parse_oid(algorithm.clone().expect(TAG_OID).unwrap()).unwrap(),
            ECDSA_WITH_SHA256
        );

        assert_eq!(info.expect(TAG_INTEGER).unwrap(), [0]);
        info.expect(TAG_SEQUENCE).unwrap(); // subject
        let mut spki = info.nested(TAG_SEQUENCE).unwrap();
        spki.expect(TAG_SEQUENCE).unwrap();
        let public_key = &spki.expect(TAG_BIT_STRING).unwrap()[1..];
        let mut attribute = Reader::new(info.expect(0xa0).unwrap())
            .nested(TAG_SEQUENCE)
            .unwrap();
        assert_eq!(
            parse_oid(attribute.expect(TAG_OID).unwrap()).unwrap(),
            EXTENSION_REQUEST
        );
        let mut extension = attribute
            .nested(TAG_SET)
            .unwrap()
            .nested(TAG_SEQUENCE)
            .unwrap()
            .nested(TAG_SEQUENCE)
            .unwrap();
        assert_eq!(
            parse_oid(extension.expect(TAG_OID).unwrap()).unwrap(),
            [2, 5, 29, 17]
        );
        let mut names = Reader::new(extension.expect(TAG_OCTET_STRING).unwrap())
            .nested(TAG_SEQUENCE)
            .unwrap();
        assert_eq!(names.expect(0x82).unwrap(), b"a.test");
        assert_eq!(names.expect(0x82).unwrap(), b"www.a.test");

        // The signature covers the whole CertificationRequestInfo TLV, which
        // re-encodes to the same bytes because DER has one encoding per value.
        let signed = der::sequence(&[info_value]);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
            .verify(&signed, &signature[1..])
            .expect("CSR signature verifies with its own key");
    }

    #[test]
    fn long_first_names_leave_the_subject_empty() {
        let long = format!("{}.test", "a".repeat(70));
        let csr = generate(&[&long]).unwrap();
        let mut request = Reader::new(&csr.der).nested(TAG_SEQUENCE).unwrap();
        let mut info = request.nested(TAG_SEQUENCE).unwrap();
        info.expect(TAG_INTEGER).unwrap();
        assert_eq!(info.expect(TAG_SEQUENCE).unwrap(), b"", "empty subject");
    }
}
