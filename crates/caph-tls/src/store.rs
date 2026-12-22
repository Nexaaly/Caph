//! Certificates by host name, chosen from the TLS ClientHello's SNI.
//!
//! One [`CertStore`] lives for the whole process and backs the shared
//! `ServerConfig`, so session tickets stay valid across reloads. It has two
//! layers: certificates from `tls` files, replaced on every reload, and
//! managed (ACME) certificates, replaced whenever one is issued. Either swap
//! publishes a new combined table atomically; handshakes in progress keep the
//! table they began with. A name in both layers uses its file certificate.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, OnceLock, RwLock},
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
    /// Optional fallback certificate served to TLS clients that omit SNI.
    default: Option<Arc<CertifiedKey>>,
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

    /// Sets the certificate served to TLS clients that omit SNI.
    pub fn set_default(&mut self, key: Arc<CertifiedKey>) {
        self.default = Some(key);
    }

    /// The certificate served when a TLS client omits SNI, if configured.
    pub fn default_cert(&self) -> Option<&Arc<CertifiedKey>> {
        self.default.as_ref()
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
        self.exact.is_empty() && self.wildcard.is_empty() && self.default.is_none()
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
        if let Some(d) = &other.default {
            self.default = Some(Arc::clone(d));
        }
    }

    /// Returns a filtered copy keeping only exact or `*.suffix` entries whose
    /// lowercase pattern appears in `allowed`. Never propagates `default`.
    pub fn retain_names(&self, allowed: &HashSet<String>) -> Certs {
        if allowed.is_empty() {
            return Certs::default();
        }
        let mut out = Certs::default();
        for (name, key) in &self.exact {
            if allowed.contains(name) {
                out.exact.insert(name.clone(), Arc::clone(key));
            }
        }
        for (suffix, key) in &self.wildcard {
            let pattern = format!("*{suffix}");
            if allowed.contains(&pattern) {
                out.wildcard.insert(suffix.clone(), Arc::clone(key));
            }
        }
        out
    }
}

type ManagedObserver = Arc<dyn Fn() + Send + Sync>;

pub struct CertStore {
    /// What handshakes read: `managed` overlaid with `files`.
    certs: RwLock<Arc<Certs>>,
    /// The two layers, locked only by writers.
    layers: Mutex<(Certs, Certs)>,
    /// Optional callback invoked (outside `layers`) whenever `replace_managed`
    /// publishes updated ACME certificates so per-port stores can sync.
    managed_observer: OnceLock<ManagedObserver>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("certs", &self.certs)
            .finish()
    }
}

impl Default for CertStore {
    fn default() -> Self {
        Self {
            certs: RwLock::default(),
            layers: Mutex::default(),
            managed_observer: OnceLock::new(),
        }
    }
}

impl CertStore {
    pub fn new() -> CertStore {
        CertStore::default()
    }

    /// Registers a single observer called after each [`Self::replace_managed`]
    /// publication (outside the internal layer lock).
    pub fn set_managed_observer(&self, observer: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.managed_observer.set(observer);
    }

    /// Replaces the certificates loaded from `tls` files.
    pub fn replace_files(&self, files: Certs) {
        let mut layers = self.layers.lock().unwrap_or_else(|p| p.into_inner());
        layers.0 = files;
        self.publish(&layers);
    }

    /// Replaces the managed (ACME) certificates.
    pub fn replace_managed(&self, managed: Certs) {
        {
            let mut layers = self.layers.lock().unwrap_or_else(|p| p.into_inner());
            layers.1 = managed;
            self.publish(&layers);
        }
        if let Some(observer) = self.managed_observer.get() {
            observer();
        }
    }

    /// Clones the current managed (ACME) certificate layer.
    pub fn managed_snapshot(&self) -> Certs {
        self.layers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .1
            .clone()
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

    /// Returns the end-entity (leaf) DER bytes of the certificate that serves
    /// `sni` (`Some(name)`) or the no-SNI fallback (`None`), if any.
    pub fn leaf_der(&self, sni: Option<&str>) -> Option<Arc<[u8]>> {
        let served = self.served();
        let key = match sni {
            Some(name) => served.get(name),
            None => served.default_cert(),
        }?;
        key.cert.first().map(|c| Arc::<[u8]>::from(c.as_ref()))
    }
}

impl ResolvesServerCert for CertStore {
    /// A downgraded retry ([`is_fallback`]) is always refused. When SNI is
    /// present, an exact or wildcard match is required; an unknown name aborts
    /// the handshake rather than serving another site's certificate. When SNI
    /// is omitted, the optional fallback certificate is served if configured,
    /// otherwise the handshake aborts.
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if is_fallback(client_hello.cipher_suites()) {
            return None;
        }
        match client_hello.server_name() {
            Some(name) => self.lookup(name),
            None => self.served().default_cert().cloned(),
        }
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
    use std::{io::Cursor, sync::Arc, time::Duration};

    use rustls::{
        CipherSuite, ClientConfig, ClientConnection, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        server::{Acceptor, ResolvesServerCert},
        sign::CertifiedKey,
    };

    use super::{CertStore, Certs, certified_key};
    use crate::selfsigned;

    fn make_cert(names: &[&str]) -> Arc<CertifiedKey> {
        let issued = selfsigned::generate(names, Duration::from_secs(3600), &[]).unwrap();
        certified_key(
            vec![CertificateDer::from(issued.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap()
    }

    /// Captures the ClientHello wire bytes emitted by rustls for an optional SNI.
    fn rustls_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        cfg.enable_sni = sni.is_some();
        let server_name = ServerName::try_from(sni.unwrap_or("ignored.test").to_owned()).unwrap();
        let mut conn = ClientConnection::new(Arc::new(cfg), server_name).unwrap();
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).unwrap();
        wire
    }

    /// Builds a TLS 1.2 ClientHello carrying the given cipher suites and optional SNI.
    fn tls12_client_hello(suites: &[u16], sni: Option<&str>) -> Vec<u8> {
        let mut extensions = Vec::new();
        // signature_algorithms (0x000d): ecdsa_secp256r1_sha256 (0x0403)
        extensions.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03]);
        if let Some(name) = sni {
            let name_bytes = name.as_bytes();
            let list_len = (3 + name_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            extensions.extend_from_slice(&0x0000u16.to_be_bytes());
            extensions.extend_from_slice(&ext_len.to_be_bytes());
            extensions.extend_from_slice(&list_len.to_be_bytes());
            extensions.push(0x00);
            extensions.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            extensions.extend_from_slice(name_bytes);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for &suite in suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let body_len = body.len();
        let mut handshake = Vec::with_capacity(4 + body_len);
        handshake.push(0x01); // ClientHello
        handshake.extend_from_slice(&[
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::with_capacity(5 + handshake.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn resolve_wire(store: &CertStore, wire: &[u8]) -> Option<Arc<CertifiedKey>> {
        let mut acceptor = Acceptor::default();
        acceptor.read_tls(&mut Cursor::new(wire)).unwrap();
        let accepted = acceptor.accept().unwrap().expect("complete ClientHello");
        store.resolve(accepted.client_hello())
    }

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

    #[test]
    fn resolve_handles_no_sni_default_priority_and_fallback_scsv() {
        let exact_cert = make_cert(&["exact.test"]);
        let wild_cert = make_cert(&["*.wild.test"]);
        let default_cert = make_cert(&["fallback.test"]);

        // Without a default certificate, a ClientHello without SNI resolves to None.
        let store = CertStore::new();
        let mut certs = Certs::default();
        certs.insert("exact.test", Arc::clone(&exact_cert));
        certs.insert("*.wild.test", Arc::clone(&wild_cert));
        assert!(certs.default_cert().is_none());
        store.replace_files(certs);

        let no_sni = rustls_client_hello(None);
        assert!(
            resolve_wire(&store, &no_sni).is_none(),
            "no SNI must fail closed when no default is set"
        );

        // With a default certificate set, no SNI returns the default certificate.
        let mut certs_with_default = Certs::default();
        certs_with_default.insert("exact.test", Arc::clone(&exact_cert));
        certs_with_default.insert("*.wild.test", Arc::clone(&wild_cert));
        certs_with_default.set_default(Arc::clone(&default_cert));
        assert!(Arc::ptr_eq(
            certs_with_default.default_cert().unwrap(),
            &default_cert
        ));
        store.replace_files(certs_with_default);

        let resolved_no_sni = resolve_wire(&store, &no_sni).expect("default cert for no SNI");
        assert!(Arc::ptr_eq(&resolved_no_sni, &default_cert));

        // Exact and wildcard SNI still take priority over the default certificate.
        let exact_hello = rustls_client_hello(Some("exact.test"));
        let resolved_exact = resolve_wire(&store, &exact_hello).expect("exact SNI match");
        assert!(Arc::ptr_eq(&resolved_exact, &exact_cert));

        let wild_hello = rustls_client_hello(Some("sub.wild.test"));
        let resolved_wild = resolve_wire(&store, &wild_hello).expect("wildcard SNI match");
        assert!(Arc::ptr_eq(&resolved_wild, &wild_cert));

        // Unknown SNI still returns None even when a default certificate is set.
        let unknown_hello = rustls_client_hello(Some("unknown.test"));
        assert!(
            resolve_wire(&store, &unknown_hello).is_none(),
            "unknown SNI must not fall back to the default certificate"
        );

        // TLS_FALLBACK_SCSV downgrade retries are still refused even when default is set.
        let tls12_suite = u16::from(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        let fallback_no_sni = tls12_client_hello(&[tls12_suite, 0x5600], None);
        assert!(
            resolve_wire(&store, &fallback_no_sni).is_none(),
            "TLS_FALLBACK_SCSV without SNI must be refused even with default set"
        );
        let fallback_with_sni = tls12_client_hello(&[tls12_suite, 0x5600], Some("exact.test"));
        assert!(
            resolve_wire(&store, &fallback_with_sni).is_none(),
            "TLS_FALLBACK_SCSV with valid SNI must be refused"
        );
        // Sanity check: an ordinary TLS 1.2 ClientHello without SCSV resolves the default.
        let ordinary_tls12_no_sni = tls12_client_hello(&[tls12_suite], None);
        let resolved_tls12 =
            resolve_wire(&store, &ordinary_tls12_no_sni).expect("ordinary TLS 1.2");
        assert!(Arc::ptr_eq(&resolved_tls12, &default_cert));
    }

    #[test]
    fn certs_overlay_propagates_default_and_is_empty_accounts_for_default() {
        let managed_default = make_cert(&["managed.test"]);
        let file_default = make_cert(&["file.test"]);

        let mut base = Certs::default();
        assert!(base.is_empty());
        base.set_default(Arc::clone(&managed_default));
        assert!(!base.is_empty());

        // Overlaying a table without a default preserves the existing default.
        let empty = Certs::default();
        base.overlay(&empty);
        assert!(Arc::ptr_eq(base.default_cert().unwrap(), &managed_default));

        // Overlaying a table with a default replaces it.
        let mut files = Certs::default();
        files.set_default(Arc::clone(&file_default));
        base.overlay(&files);
        assert!(Arc::ptr_eq(base.default_cert().unwrap(), &file_default));

        // CertStore publishes the overlaid default from the files layer over managed.
        let store = CertStore::new();
        let mut managed = Certs::default();
        managed.set_default(Arc::clone(&managed_default));
        store.replace_managed(managed);
        assert!(Arc::ptr_eq(
            store.served().default_cert().unwrap(),
            &managed_default
        ));
        store.replace_files(files);
        assert!(Arc::ptr_eq(
            store.served().default_cert().unwrap(),
            &file_default
        ));
    }

    #[test]
    fn retain_names_leaf_der_and_managed_observer_work_cleanly() {
        use std::{
            collections::HashSet,
            sync::atomic::{AtomicUsize, Ordering},
        };

        let a = make_cert(&["a.test"]);
        let b = make_cert(&["b.test"]);
        let wild = make_cert(&["*.wild.test"]);

        let mut all = Certs::default();
        all.insert("a.test", Arc::clone(&a));
        all.insert("b.test", Arc::clone(&b));
        all.insert("*.wild.test", Arc::clone(&wild));
        all.set_default(Arc::clone(&a));

        let allowed: HashSet<String> = ["a.test".to_owned(), "*.wild.test".to_owned()].into();
        let filtered = all.retain_names(&allowed);
        assert!(filtered.get("a.test").is_some());
        assert!(filtered.get("sub.wild.test").is_some());
        assert!(filtered.get("b.test").is_none());
        assert!(
            filtered.default_cert().is_none(),
            "retain_names must never propagate default"
        );

        let store = CertStore::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        store.set_managed_observer(Arc::new(move || {
            calls_ref.fetch_add(1, Ordering::SeqCst);
        }));
        store.replace_managed(filtered);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.leaf_der(Some("a.test")).as_deref(),
            Some(a.cert[0].as_ref())
        );
        assert_eq!(store.leaf_der(None), None);
        assert!(store.managed_snapshot().get("a.test").is_some());
        assert!(store.managed_snapshot().get("b.test").is_none());

        let mut files = Certs::default();
        files.set_default(Arc::clone(&b));
        store.replace_files(files);
        assert_eq!(store.leaf_der(None).as_deref(), Some(b.cert[0].as_ref()));
    }
}
