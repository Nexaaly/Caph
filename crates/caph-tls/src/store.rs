//! Certificates by host name, chosen from the TLS ClientHello's SNI.
//!
//! One [`CertStore`] lives for the whole process and backs the shared
//! `ServerConfig`, so session tickets stay valid across reloads. It has two
//! layers: certificates from `tls` files, replaced on every reload, and
//! managed (ACME) certificates, replaced whenever one is issued. Either swap
//! publishes a new combined table atomically; handshakes in progress keep the
//! table they began with. A name in both layers uses its file certificate.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex, RwLock},
};

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

#[derive(Clone, Debug, Default)]
pub struct Certs {
    exact: HashMap<String, Arc<CertifiedKey>>,
    /// `*.example.com` stored under `.example.com`.
    wildcard: HashMap<String, Arc<CertifiedKey>>,
}

impl Certs {
    /// `name` is a host name or a `*.suffix` wildcard; stored lowercase.
    pub fn insert(&mut self, name: &str, key: Arc<CertifiedKey>) {
        let name = name.to_ascii_lowercase();
        match name.strip_prefix('*') {
            Some(suffix) => self.wildcard.insert(suffix.to_owned(), key),
            None => self.exact.insert(name, key),
        };
    }

    /// Exact name first, then a wildcard covering exactly one extra label.
    pub fn get(&self, name: &str) -> Option<&Arc<CertifiedKey>> {
        let name = name.to_ascii_lowercase();
        self.exact.get(&name).or_else(|| {
            let dot = name.find('.')?;
            self.wildcard.get(&name[dot..])
        })
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty()
    }

    /// Every entry as `(name, certificate)`, wildcards as `*.suffix`.
    pub fn entries(&self) -> impl Iterator<Item = (String, &Arc<CertifiedKey>)> {
        self.exact
            .iter()
            .map(|(name, key)| (name.clone(), key))
            .chain(
                self.wildcard
                    .iter()
                    .map(|(suffix, key)| (format!("*{suffix}"), key)),
            )
    }

    /// Adds every entry of `other`, replacing names both hold.
    pub fn overlay(&mut self, other: &Certs) {
        self.exact
            .extend(other.exact.iter().map(|(k, v)| (k.clone(), Arc::clone(v))));
        self.wildcard.extend(
            other
                .wildcard
                .iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v))),
        );
    }
}

#[derive(Debug, Default)]
pub struct CertStore {
    /// What handshakes read: `managed` overlaid with `files`.
    certs: RwLock<Arc<Certs>>,
    /// The two layers, locked only by writers.
    layers: Mutex<(Certs, Certs)>,
}

impl CertStore {
    pub fn new() -> CertStore {
        CertStore::default()
    }

    /// Replaces the certificates loaded from `tls` files.
    pub fn replace_files(&self, files: Certs) {
        let mut layers = self.layers.lock().unwrap_or_else(|p| p.into_inner());
        layers.0 = files;
        self.publish(&layers);
    }

    /// Replaces the managed (ACME) certificates.
    pub fn replace_managed(&self, managed: Certs) {
        let mut layers = self.layers.lock().unwrap_or_else(|p| p.into_inner());
        layers.1 = managed;
        self.publish(&layers);
    }

    fn publish(&self, (files, managed): &(Certs, Certs)) {
        let mut combined = managed.clone();
        combined.overlay(files);
        *self.certs.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(combined);
    }

    /// The table handshakes currently read.
    pub fn served(&self) -> Arc<Certs> {
        Arc::clone(&self.certs.read().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn lookup(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        self.certs
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(name)
            .cloned()
    }
}

impl ResolvesServerCert for CertStore {
    /// No SNI, or a name we hold no certificate for, aborts the handshake:
    /// serving some other site's certificate would only produce a warning page.
    /// So does a downgraded retry ([`is_fallback`]).
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if is_fallback(client_hello.cipher_suites()) {
            return None;
        }
        self.lookup(client_hello.server_name()?)
    }
}

/// RFC 7507: a client retrying a failed handshake at a lower version than it
/// supports marks the retry with `TLS_FALLBACK_SCSV` (0x5600), and a server
/// supporting a higher version must refuse it: someone may be forcing the
/// failures to downgrade the connection. We always offer TLS 1.3, and every
/// TLS 1.3 ClientHello offers a TLS 1.3 cipher suite (RFC 8446 section B.4),
/// so the SCSV without one is such a retry. TLS 1.3's own downgrade signal in
/// the server random (section 4.1.3, which rustls sets) protects clients that
/// check it; this also stops the rest, and is what scanners test.
pub fn is_fallback(suites: &[rustls::CipherSuite]) -> bool {
    let codes = || suites.iter().map(|&s| u16::from(s));
    codes().any(|c| c == 0x5600) && !codes().any(|c| (0x1301..=0x1305).contains(&c))
}

/// Loads a PEM certificate chain and its private key, checking they match.
pub fn load_pem(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>, String> {
    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| format!("cannot read {}: {e}", cert_path.display()))?;
    let key_pem =
        std::fs::read(key_path).map_err(|e| format!("cannot read {}: {e}", key_path.display()))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: invalid certificate PEM: {e}", cert_path.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate found", cert_path.display()));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| format!("{}: invalid private key PEM: {e}", key_path.display()))?;
    certified_key(chain, key)
        .map_err(|e| format!("{} and {}: {e}", cert_path.display(), key_path.display()))
}

/// Builds a `CertifiedKey` with our crypto provider, verifying the key matches.
pub fn certified_key(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, String> {
    CertifiedKey::from_der(chain, key, &rustls::crypto::aws_lc_rs::default_provider())
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use rustls::CipherSuite;

    #[test]
    fn a_downgraded_retry_is_refused_but_an_ordinary_hello_is_not() {
        let scsv = CipherSuite::from(0x5600);
        let tls12 = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        let tls13 = CipherSuite::TLS13_AES_128_GCM_SHA256;
        assert!(super::is_fallback(&[tls12, scsv]), "a TLS 1.2-only retry");
        assert!(
            !super::is_fallback(&[tls13, tls12, scsv]),
            "offers TLS 1.3: not a fallback"
        );
        assert!(!super::is_fallback(&[tls12]), "an ordinary TLS 1.2 client");
        assert!(!super::is_fallback(&[tls13, tls12]));
    }
}
