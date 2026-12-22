//! Reads the few X.509 facts Caph acts on (RFC 5280 section 4.1): the
//! validity window, the DNS names, the serial number and the authority key
//! identifier (the last two name a certificate for ACME renewal information).
//!
//! This is not a verifier. rustls and the CA decide whether a certificate is
//! trustworthy; we only read a certificate we already hold to know when to
//! renew it and which names it covers.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::SystemTime,
};

use caph_codec::der::{
    self, DerError, Reader, TAG_BIT_STRING, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
};

const SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];
const AUTHORITY_KEY_ID: &[u64] = &[2, 5, 29, 35];
const TAG_BOOLEAN: u8 = 0x01;
const TAG_VERSION: u8 = 0xa0; // [0] EXPLICIT
const TAG_ISSUER_UID: u8 = 0x81; // [1] IMPLICIT
const TAG_SUBJECT_UID: u8 = 0x82; // [2] IMPLICIT
const TAG_EXTENSIONS: u8 = 0xa3; // [3] EXPLICIT
const TAG_DNS_NAME: u8 = 0x82; // GeneralName dNSName [2] IMPLICIT IA5String
const TAG_IP_ADDR: u8 = 0x87; // GeneralName iPAddress [7] IMPLICIT OCTET STRING
const TAG_KEY_ID: u8 = 0x80; // AuthorityKeyIdentifier keyIdentifier [0] IMPLICIT

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// The serial number's DER content octets (without tag and length).
    pub serial: Vec<u8>,
    /// The keyIdentifier of the Authority Key Identifier extension
    /// (RFC 5280 section 4.2.1.1), when the certificate has one.
    pub authority_key_id: Option<Vec<u8>>,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    /// subjectAltName DNS names, lowercase, as written (`*.example.com` included).
    pub dns_names: Vec<String>,
    /// subjectAltName IP addresses (RFC 5280 section 4.2.1.6: 4-byte IPv4 or
    /// 16-byte IPv6).
    pub ip_addrs: Vec<IpAddr>,
}

impl CertInfo {
    /// Whether the certificate names `host`: an exact IP SAN (for IP literals),
    /// an exact DNS SAN, or a wildcard DNS SAN covering exactly one extra label
    /// (RFC 9525 section 6.3).
    pub fn covers(&self, host: &str) -> bool {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return self.ip_addrs.contains(&ip);
        }
        let host = host.to_ascii_lowercase();
        self.dns_names
            .iter()
            .any(|name| match name.strip_prefix('*') {
                Some(suffix) => host
                    .find('.')
                    .is_some_and(|dot| dot > 0 && &host[dot..] == suffix),
                None => *name == host,
            })
    }

    /// The point `fraction` of the way through the validity window, used to
    /// schedule renewal (for example 2/3 through, per Let's Encrypt advice).
    pub fn lifetime_point(&self, fraction: f64) -> SystemTime {
        let lifetime = self
            .not_after
            .duration_since(self.not_before)
            .unwrap_or_default();
        self.not_before + lifetime.mul_f64(fraction.clamp(0.0, 1.0))
    }
}

/// Parses a DER certificate. Fails on anything that is not a well-formed
/// v1 to v3 TBSCertificate layout.
pub fn parse(certificate: &[u8]) -> Result<CertInfo, DerError> {
    let mut outer = Reader::new(certificate);
    let mut cert = outer.nested(TAG_SEQUENCE)?;
    if !outer.is_empty() {
        return Err(DerError("trailing bytes after the certificate"));
    }
    let mut tbs = cert.nested(TAG_SEQUENCE)?;
    cert.expect(TAG_SEQUENCE)?; // signatureAlgorithm
    cert.expect(TAG_BIT_STRING)?; // signatureValue
    if !cert.is_empty() {
        return Err(DerError("trailing fields in the certificate"));
    }

    tbs.optional(TAG_VERSION)?;
    let serial = tbs.expect(TAG_INTEGER)?.to_vec();
    tbs.expect(TAG_SEQUENCE)?; // signature
    tbs.expect(TAG_SEQUENCE)?; // issuer
    let mut validity = tbs.nested(TAG_SEQUENCE)?;
    let (tag, value) = validity.read()?;
    let not_before = der::parse_time(tag, value)?;
    let (tag, value) = validity.read()?;
    let not_after = der::parse_time(tag, value)?;
    tbs.expect(TAG_SEQUENCE)?; // subject
    tbs.expect(TAG_SEQUENCE)?; // subjectPublicKeyInfo
    tbs.optional(TAG_ISSUER_UID)?;
    tbs.optional(TAG_SUBJECT_UID)?;

    let mut dns_names = Vec::new();
    let mut ip_addrs = Vec::new();
    let mut authority_key_id = None;
    if let Some(extensions) = tbs.optional(TAG_EXTENSIONS)? {
        let mut list = Reader::new(extensions).nested(TAG_SEQUENCE)?;
        while !list.is_empty() {
            let mut extension = list.nested(TAG_SEQUENCE)?;
            let oid = der::parse_oid(extension.expect(TAG_OID)?)?;
            extension.optional(TAG_BOOLEAN)?;
            let value = extension.expect(TAG_OCTET_STRING)?;
            if oid == SUBJECT_ALT_NAME {
                let mut names = Reader::new(value).nested(TAG_SEQUENCE)?;
                while !names.is_empty() {
                    let (tag, name) = names.read()?;
                    if tag == TAG_DNS_NAME {
                        let name = std::str::from_utf8(name)
                            .ok()
                            .filter(|n| n.is_ascii())
                            .ok_or(DerError("dNSName is not ASCII"))?;
                        dns_names.push(name.to_ascii_lowercase());
                    } else if tag == TAG_IP_ADDR {
                        if let Ok(octets) = <[u8; 4]>::try_from(name) {
                            ip_addrs.push(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if let Ok(octets) = <[u8; 16]>::try_from(name) {
                            ip_addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
                        } else {
                            return Err(DerError("iPAddress SAN must be 4 or 16 bytes"));
                        }
                    }
                }
            } else if oid == AUTHORITY_KEY_ID {
                // SEQUENCE { keyIdentifier [0] OPTIONAL, authorityCertIssuer
                // [1] OPTIONAL, authorityCertSerialNumber [2] OPTIONAL }
                let mut aki = Reader::new(value).nested(TAG_SEQUENCE)?;
                authority_key_id = aki.optional(TAG_KEY_ID)?.map(<[u8]>::to_vec);
            }
        }
    }
    if !tbs.is_empty() {
        return Err(DerError("unexpected TBSCertificate fields"));
    }
    Ok(CertInfo {
        serial,
        authority_key_id,
        not_before,
        not_after,
        dns_names,
        ip_addrs,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::selfsigned;

    #[test]
    fn reads_what_we_issue() {
        let issued =
            selfsigned::generate(&["a.test", "*.b.test"], Duration::from_secs(86_400), &[])
                .unwrap();
        let info = parse(&issued.cert_der).unwrap();
        assert_eq!(info.dns_names, ["a.test", "*.b.test"]);
        assert_eq!(
            info.not_after.duration_since(info.not_before).unwrap(),
            Duration::from_secs(86_400 + 3600)
        );
        assert_eq!(info.serial.len(), 16);
        assert!(info.covers("A.test") && info.covers("x.b.test"));
        assert!(!info.covers("b.test") && !info.covers("x.y.b.test") && !info.covers("c.test"));
    }

    /// RFC 9773 appendix A: an end-entity certificate with an AKI.
    const RFC9773_EXAMPLE: &str = "\
        MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt\
        cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS\
        BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu\
        7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf\
        qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B\
        yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb\
        +FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK";

    #[test]
    fn reads_the_authority_key_identifier_and_serial() {
        let der = caph_codec::base64::decode(RFC9773_EXAMPLE).unwrap();
        let info = parse(&der).unwrap();
        assert_eq!(info.serial, [0x00, 0x87, 0x65, 0x43, 0x21]);
        assert_eq!(
            info.authority_key_id.as_deref(),
            Some(
                &[
                    0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B,
                    0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4
                ][..]
            )
        );
        let ours = selfsigned::generate(&["a.test"], Duration::from_secs(60), &[]).unwrap();
        assert_eq!(parse(&ours.cert_der).unwrap().authority_key_id, None);
    }

    #[test]
    fn schedules_by_lifetime_fraction() {
        let issued = selfsigned::generate(&["a.test"], Duration::from_secs(9000), &[]).unwrap();
        let info = parse(&issued.cert_der).unwrap();
        let two_thirds = info.lifetime_point(2.0 / 3.0);
        assert_eq!(
            two_thirds.duration_since(info.not_before).unwrap(),
            Duration::from_secs(8400), // (9000 + 3600 backdated) * 2/3
        );
    }

    #[test]
    fn reads_ip_sans_and_rejects_bad_ip_san_length() {
        let issued = selfsigned::generate(
            &["localhost", "127.0.0.1", "::1"],
            Duration::from_secs(3600),
            &[],
        )
        .unwrap();
        let info = parse(&issued.cert_der).unwrap();
        assert_eq!(info.dns_names, ["localhost"]);
        assert_eq!(
            info.ip_addrs,
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert!(info.covers("localhost"));
        assert!(info.covers("127.0.0.1"));
        assert!(info.covers("::1"));
        assert!(info.covers("[::1]"));
        assert!(!info.covers("127.0.0.2"));
        assert!(!info.covers("other.test"));

        // Bracketed IPv6 in selfsigned generator also encodes as an IP SAN.
        let bracketed = selfsigned::generate(&["[::1]"], Duration::from_secs(3600), &[]).unwrap();
        let binfo = parse(&bracketed.cert_der).unwrap();
        assert_eq!(binfo.ip_addrs, [IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        assert!(binfo.covers("::1") && binfo.covers("[::1]"));

        // Malformed 3-byte iPAddress SAN (neither 4-byte IPv4 nor 16-byte IPv6) is rejected.
        let bad_san = selfsigned::extension(
            SUBJECT_ALT_NAME,
            false,
            &caph_codec::der::sequence(&[&caph_codec::der::implicit_primitive(7, &[127, 0, 1])]),
        );
        let bad_cert =
            selfsigned::generate(&["bad-ip.test"], Duration::from_secs(3600), &[bad_san]).unwrap();
        assert!(parse(&bad_cert.cert_der).is_err());
    }

    #[test]
    fn rejects_garbage_and_trailing_bytes() {
        let issued = selfsigned::generate(&["a.test"], Duration::from_secs(60), &[]).unwrap();
        let mut trailing = issued.cert_der.clone();
        trailing.push(0);
        assert!(parse(&trailing).is_err());
        assert!(parse(&issued.cert_der[..issued.cert_der.len() - 1]).is_err());
        assert!(parse(b"not a certificate").is_err());
    }
}
