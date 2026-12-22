//! Checks for certificates from `tls` files, run on start, on reload and by
//! `caph check`, before anything is served. Matching the key alone let a
//! wrong or expired file go live silently (rpxy #223).
//!
//! Refused, so a reload fails and the running config keeps serving:
//! - unreadable PEM, or a key that does not match the certificate;
//! - a certificate that does not name every host of its site;
//! - an expired certificate.
//!
//! Warned about, since the file still loads:
//! - a certificate not valid yet, or expiring within [`EXPIRY_WARNING`];
//! - a chain public clients would not verify against the system's roots,
//!   usually a missing intermediate (`cert.pem` instead of `fullchain.pem`).
//!   A private CA fails this check on purpose, so it stays a warning.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use rustls::{
    CertificateError, Error,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::aws_lc_rs,
    pki_types::{ServerName, UnixTime},
    sign::CertifiedKey,
};

use crate::{config::system_roots, store::load_pem, x509};

/// A certificate expiring sooner than this is worth a warning.
pub const EXPIRY_WARNING: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// A certificate file that passed the checks, with what is worth a look.
pub struct Loaded {
    pub certified: Arc<CertifiedKey>,
    pub warnings: Vec<String>,
}

/// Verifies chains against the system's roots, built on first use and
/// shared by every file of one load.
#[derive(Default)]
pub struct Verifier(Option<Result<Arc<WebPkiServerVerifier>, String>>);

impl Verifier {
    fn get(&mut self) -> Result<&Arc<WebPkiServerVerifier>, &str> {
        self.0
            .get_or_insert_with(|| {
                let roots = system_roots()?;
                WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::new(aws_lc_rs::default_provider()),
                )
                .build()
                .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(String::as_str)
    }
}

/// Loads `cert` and `key` for a site serving `names`, as of `now`.
pub fn load(
    cert: &Path,
    key: &Path,
    names: &[String],
    now: SystemTime,
    verifier: &mut Verifier,
) -> Result<Loaded, String> {
    let certified = load_pem(cert, key)?;
    let file = cert.display();
    let leaf = &certified.cert[0];
    let info = x509::parse(leaf).map_err(|e| format!("{file}: {e}"))?;
    if let Some(name) = names.iter().find(|name| !covers(&info, name)) {
        let listed: Vec<String> = info
            .dns_names
            .iter()
            .cloned()
            .chain(info.ip_addrs.iter().map(ToString::to_string))
            .collect();
        return Err(format!(
            "{file} does not cover {name}; it names {}",
            if listed.is_empty() {
                "no host (no subjectAltName)".to_owned()
            } else {
                listed.join(", ")
            }
        ));
    }
    let date = |at| caph_codec::time::rfc3339_millis(at);
    if now >= info.not_after {
        return Err(format!("{file} expired on {}", date(info.not_after)));
    }
    let mut warnings = Vec::new();
    if now < info.not_before {
        warnings.push(format!(
            "{file} is not valid until {}; clients reject it until then",
            date(info.not_before)
        ));
    }
    let left = info.not_after.duration_since(now).unwrap_or_default();
    if left < EXPIRY_WARNING {
        warnings.push(format!(
            "{file} expires on {} ({} days left)",
            date(info.not_after),
            left.as_secs() / 86_400
        ));
    }
    if let Some(name) = names.first() {
        match verifier.get() {
            Ok(verifier) => {
                if let Err(e) = verify(verifier, &certified, name, now) {
                    warnings.push(format!("{file}: public clients will reject it: {e}"));
                }
            }
            Err(e) => warnings.push(format!("{file}: chain not checked: {e}")),
        }
    }
    Ok(Loaded {
        certified,
        warnings,
    })
}

/// A wildcard site name is checked as the wildcard itself.
fn covers(info: &x509::CertInfo, name: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(suffix) => {
            let wanted = format!("*.{suffix}");
            info.dns_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&wanted))
        }
        None => info.covers(name),
    }
}

/// The chain as a public client sees it: built to a trusted root through
/// the file's intermediates, valid now, for `name`.
fn verify(
    verifier: &WebPkiServerVerifier,
    certified: &CertifiedKey,
    name: &str,
    now: SystemTime,
) -> Result<(), String> {
    // A host under a wildcard, since the verifier wants a concrete name.
    let host = match name.strip_prefix('*') {
        Some(suffix) => format!("caph-check{suffix}"),
        None => name
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
    };
    let server_name = ServerName::try_from(host).map_err(|e| e.to_string())?;
    let since_epoch = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    verifier
        .verify_server_cert(
            &certified.cert[0],
            &certified.cert[1..],
            &server_name,
            &[],
            UnixTime::since_unix_epoch(since_epoch),
        )
        .map(|_| ())
        .map_err(|e| match e {
            Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
                "no chain to a trusted root: the file lacks the intermediate certificate \
                 (use the full chain, e.g. fullchain.pem), or it is from a private CA"
                    .to_owned()
            }
            other => other.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use caph_codec::base64::pem;

    use super::*;
    use crate::selfsigned;

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("caph-tls-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    /// Writes a self-signed certificate for `names` valid for `valid`.
    fn files(
        dir: &Dir,
        names: &[&str],
        valid: Duration,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let issued = selfsigned::generate(names, valid, &[]).unwrap();
        let (cert, key) = (dir.0.join("cert.pem"), dir.0.join("key.pem"));
        std::fs::write(&cert, pem("CERTIFICATE", &issued.cert_der)).unwrap();
        std::fs::write(&key, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
        (cert, key)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn a_certificate_must_name_every_host_of_its_site() {
        let dir = dir("names");
        let (cert, key) = files(
            &dir,
            &["a.test", "*.b.test"],
            Duration::from_secs(90 * 86_400),
        );
        let now = SystemTime::now();
        let mut verifier = Verifier::default();
        load(
            &cert,
            &key,
            &names(&["a.test", "x.b.test", "*.b.test"]),
            now,
            &mut verifier,
        )
        .unwrap();
        let e = load(
            &cert,
            &key,
            &names(&["a.test", "c.test"]),
            now,
            &mut verifier,
        )
        .err()
        .unwrap();
        assert!(
            e.contains("does not cover c.test; it names a.test, *.b.test"),
            "{e}"
        );
        let e = load(&cert, &key, &names(&["*.a.test"]), now, &mut verifier)
            .err()
            .unwrap();
        assert!(
            e.contains("does not cover *.a.test"),
            "a wildcard site needs the wildcard: {e}"
        );
    }

    #[test]
    fn an_expired_certificate_is_refused_and_an_expiring_one_warned_about() {
        let dir = dir("expiry");
        let (cert, key) = files(&dir, &["a.test"], Duration::from_secs(10 * 86_400));
        let mut verifier = Verifier::default();
        let now = SystemTime::now();
        let loaded = load(&cert, &key, &names(&["a.test"]), now, &mut verifier).unwrap();
        assert!(
            loaded.warnings.iter().any(|w| w.contains("(9 days left)")),
            "{:?}",
            loaded.warnings
        );
        let later = now + Duration::from_secs(11 * 86_400);
        let e = load(&cert, &key, &names(&["a.test"]), later, &mut verifier)
            .err()
            .unwrap();
        assert!(e.contains("expired on"), "{e}");
        let earlier = now - Duration::from_secs(2 * 3600);
        let loaded = load(&cert, &key, &names(&["a.test"]), earlier, &mut verifier).unwrap();
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.contains("not valid until"))
        );
    }

    #[test]
    fn a_chain_public_clients_cannot_verify_is_a_warning() {
        let dir = dir("chain");
        let (cert, key) = files(&dir, &["a.test"], Duration::from_secs(90 * 86_400));
        let loaded = load(
            &cert,
            &key,
            &names(&["a.test"]),
            SystemTime::now(),
            &mut Verifier::default(),
        )
        .unwrap();
        // Self-signed: no chain to a public root, as with a missing
        // intermediate. It loads, with the reason.
        assert_eq!(loaded.warnings.len(), 1, "{:?}", loaded.warnings);
        assert!(
            loaded.warnings[0].contains("no chain to a trusted root")
                || loaded.warnings[0].contains("chain not checked"),
            "{}",
            loaded.warnings[0]
        );
    }

    /// rpxy #388: keys in SEC1 (`EC PRIVATE KEY`) form, as `openssl ec` and
    /// many tools write them. Generated once with openssl, valid to 2126.
    const SEC1_KEY: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIF72gBYcIJXJyThnd8T9hxqisOk0yZYqCkUw/JU0TyOeoAoGCCqGSM49
AwEHoUQDQgAE+5OWLi6CiCHxXHWIadnjhy1Z3U6kZ/FE7BgRRayfG0iZC6mHm0z+
/vcS9h0U4ksHyVBWB8ae+tMf9lbOxH0sNQ==
-----END EC PRIVATE KEY-----
";
    const SEC1_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBlTCCATugAwIBAgIUICfnlFcry2Q1rSAsKDlx4FJkq2MwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJc2VjMS50ZXN0MCAXDTI2MDkyOTEzNTY1MVoYDzIxMjYwOTA1
MTM1NjUxWjAUMRIwEAYDVQQDDAlzZWMxLnRlc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAT7k5YuLoKIIfFcdYhp2eOHLVndTqRn8UTsGBFFrJ8bSJkLqYebTP7+
9xL2HRTiSwfJUFYHxp760x/2Vs7EfSw1o2kwZzAdBgNVHQ4EFgQUvAplk2xc0JCI
L6tnteR6spxdufIwHwYDVR0jBBgwFoAUvAplk2xc0JCIL6tnteR6spxdufIwDwYD
VR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglzZWMxLnRlc3QwCgYIKoZIzj0EAwID
SAAwRQIgc9I+WUJrCBkkPzTiH+0cX2BTQQ0yBnSj2xD8DOD/opECIQDzkJYGeQfs
/rS6vpShajdvesnAIjnUkIRUCHhclUAW8Q==
-----END CERTIFICATE-----
";

    #[test]
    fn sec1_keys_load() {
        let dir = dir("sec1");
        let (cert, key) = (dir.0.join("cert.pem"), dir.0.join("key.pem"));
        std::fs::write(&cert, SEC1_CERT).unwrap();
        std::fs::write(&key, SEC1_KEY).unwrap();
        let loaded = load(
            &cert,
            &key,
            &names(&["sec1.test"]),
            SystemTime::now(),
            &mut Verifier::default(),
        )
        .unwrap();
        assert_eq!(loaded.certified.cert.len(), 1);
        // The wrong key for the certificate is refused.
        let other_dir = self::dir("sec1-other");
        let other = files(&other_dir, &["sec1.test"], Duration::from_secs(3600)).1;
        assert!(
            load(
                &cert,
                &other,
                &names(&["sec1.test"]),
                SystemTime::now(),
                &mut Verifier::default()
            )
            .is_err()
        );
    }

    #[test]
    fn wildcard_cover_check_is_case_insensitive() {
        let info = x509::CertInfo {
            dns_names: vec!["*.example.test".into()],
            ip_addrs: Vec::new(),
            not_before: SystemTime::UNIX_EPOCH,
            not_after: SystemTime::UNIX_EPOCH,
            authority_key_id: None,
            serial: Vec::new(),
        };
        assert!(covers(&info, "*.EXAMPLE.test"));
    }
}
