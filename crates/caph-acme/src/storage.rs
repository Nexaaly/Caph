//! Durable ACME state under one directory (default `$STATE_DIRECTORY`, which
//! systemd sets for `StateDirectory=caph`, else `/var/lib/caph`):
//!
//! ```text
//! acme/<ca>/account.key           account key, PKCS #8 PEM
//! acme/<ca>/account.url           the account's URL at the CA, for status and CAA hints
//! certificates/<ca>/<name>.pem    private key + certificate chain, one file
//! certificates/<ca>/<name>.lock   held while issuing, so two instances never race
//! ```
//!
//! `<ca>` is a slug of the directory URL, so switching from a staging CA to
//! production never serves a staging certificate. Writes are atomic: a temp
//! file is written and fsynced, renamed over the target, and the directory is
//! fsynced, so a crash leaves the old file or the new one, never half of one.
//! Everything is created 0600 inside 0700 directories.

use std::{
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use caph_codec::base64::pem;
use caph_tls::x509::{self, CertInfo};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};

use crate::jws::AccountKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Storage {
    root: PathBuf,
}

/// A certificate loaded from disk, ready to serve.
#[derive(Clone, Debug)]
pub struct Stored {
    pub certified: Arc<CertifiedKey>,
    pub info: CertInfo,
}

/// Held while issuing a certificate; released on drop.
pub struct IssueLock {
    _file: File,
}

impl Storage {
    pub fn new(root: impl Into<PathBuf>) -> Storage {
        Storage { root: root.into() }
    }

    /// `$STATE_DIRECTORY` (its first entry) when systemd provides one.
    pub fn default_root() -> PathBuf {
        std::env::var("STATE_DIRECTORY")
            .ok()
            .and_then(|dirs| dirs.split(':').next().map(PathBuf::from))
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from("/var/lib/caph"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load_account_key(&self, ca: &str) -> Result<Option<AccountKey>, String> {
        let path = self.root.join("acme").join(slug(ca)).join("account.key");
        let Some(bytes) = read_optional(&path)? else {
            return Ok(None);
        };
        let key = PrivateKeyDer::from_pem_slice(&bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        AccountKey::from_pkcs8(key.secret_der())
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn save_account_key(&self, ca: &str, key: &AccountKey) -> Result<(), String> {
        let dir = self.root.join("acme").join(slug(ca));
        write_atomic(
            &dir,
            "account.key",
            pem("PRIVATE KEY", key.pkcs8()).as_bytes(),
        )
    }

    /// Returns the stored account key for `ca`, or generates and stores one
    /// under an exclusive per-CA lock so two processes starting together never
    /// race and overwrite each other's account key.
    pub fn load_or_create_account_key(&self, ca: &str) -> Result<AccountKey, String> {
        if let Some(key) = self.load_account_key(ca)? {
            return Ok(key);
        }
        let dir = self.root.join("acme").join(slug(ca));
        create_dir(&dir)?;
        let lock_path = dir.join("account.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("{}: {e}", lock_path.display()))?;
        lock_file
            .lock()
            .map_err(|e| format!("{}: {e}", lock_path.display()))?;
        if let Some(key) = self.load_account_key(ca)? {
            return Ok(key);
        }
        let key = AccountKey::generate()?;
        self.save_account_key(ca, &key)?;
        Ok(key)
    }

    /// The account URL learned from the CA, if one was stored.
    pub fn load_account_url(&self, ca: &str) -> Result<Option<String>, String> {
        let path = self.root.join("acme").join(slug(ca)).join("account.url");
        Ok(read_optional(&path)?
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned())
            .filter(|url| url.starts_with("https://")))
    }

    pub fn save_account_url(&self, ca: &str, url: &str) -> Result<(), String> {
        let dir = self.root.join("acme").join(slug(ca));
        write_atomic(&dir, "account.url", format!("{url}\n").as_bytes())
    }

    /// The stored certificate for `name`, if one exists and names it.
    pub fn load_certificate(&self, ca: &str, name: &str) -> Result<Option<Stored>, String> {
        let path = self.certificate_dir(ca).join(format!("{name}.pem"));
        let Some(bytes) = read_optional(&path)? else {
            return Ok(None);
        };
        let context = |e: String| format!("{}: {e}", path.display());
        let key = PrivateKeyDer::from_pem_slice(&bytes).map_err(|e| context(e.to_string()))?;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
            .collect::<Result<_, _>>()
            .map_err(|e| context(e.to_string()))?;
        let info = x509::parse(
            chain
                .first()
                .ok_or_else(|| context("no certificate".into()))?,
        )
        .map_err(|e| context(e.to_string()))?;
        if !info.covers(name) {
            return Err(context(format!("certificate does not cover {name}")));
        }
        let certified = caph_tls::store::certified_key(chain, key).map_err(context)?;
        Ok(Some(Stored { certified, info }))
    }

    pub fn save_certificate(
        &self,
        ca: &str,
        name: &str,
        key_pkcs8: &[u8],
        chain_pem: &str,
    ) -> Result<(), String> {
        let mut contents = pem("PRIVATE KEY", key_pkcs8);
        contents.push_str(chain_pem.trim_start());
        if !contents.ends_with('\n') {
            contents.push('\n');
        }
        write_atomic(
            &self.certificate_dir(ca),
            &format!("{name}.pem"),
            contents.as_bytes(),
        )
    }

    /// Takes the issuing lock for `name`, or returns `None` when another
    /// process holds it.
    pub fn lock(&self, ca: &str, name: &str) -> Result<Option<IssueLock>, String> {
        let dir = self.certificate_dir(ca);
        create_dir(&dir)?;
        let path = dir.join(format!("{name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(IssueLock { _file: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn certificate_dir(&self, ca: &str) -> PathBuf {
        self.root.join("certificates").join(slug(ca))
    }
}

/// `https://acme-v02.api.letsencrypt.org/directory` becomes
/// `acme-v02.api.letsencrypt.org-directory`.
fn slug(directory_url: &str) -> String {
    let rest = directory_url
        .strip_prefix("https://")
        .unwrap_or(directory_url);
    let mut slug: String = rest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn create_dir(dir: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))
}

fn write_atomic(dir: &Path, name: &str, contents: &[u8]) -> Result<(), String> {
    create_dir(dir)?;
    let target = dir.join(name);
    let temp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let context = |e: std::io::Error| format!("writing {}: {e}", target.display());
    let result = (|| {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temp, &target)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(context)
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, time::Duration};

    use super::*;

    const CA: &str = "https://ca.test:14000/dir";

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("caph-storage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn slugs_separate_certificate_authorities() {
        assert_eq!(
            slug("https://acme-v02.api.letsencrypt.org/directory"),
            "acme-v02.api.letsencrypt.org-directory"
        );
        assert_eq!(slug("https://ca.test:14000/dir/"), "ca.test-14000-dir");
    }

    #[test]
    fn round_trips_accounts_and_certificates_privately() {
        let storage = Storage::new(temp_root("roundtrip"));
        assert!(storage.load_account_key(CA).unwrap().is_none());
        let key = AccountKey::generate().unwrap();
        storage.save_account_key(CA, &key).unwrap();
        let loaded = storage.load_account_key(CA).unwrap().unwrap();
        assert_eq!(loaded.thumbprint(), key.thumbprint());

        assert!(storage.load_certificate(CA, "a.test").unwrap().is_none());
        let issued =
            caph_tls::selfsigned::generate(&["a.test"], Duration::from_secs(3600), &[]).unwrap();
        let chain = pem("CERTIFICATE", &issued.cert_der);
        storage
            .save_certificate(CA, "a.test", &issued.key_pkcs8, &chain)
            .unwrap();
        let stored = storage.load_certificate(CA, "a.test").unwrap().unwrap();
        assert_eq!(stored.info.dns_names, ["a.test"]);

        let file = storage.certificate_dir(CA).join("a.test.pem");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(storage.certificate_dir(CA))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(
            storage
                .load_certificate("https://other.test/dir", "a.test")
                .unwrap()
                .is_none(),
            "another CA never sees this certificate"
        );
        fs::remove_dir_all(storage.root()).unwrap();
    }

    #[test]
    fn a_certificate_for_another_name_is_rejected() {
        let storage = Storage::new(temp_root("wrongname"));
        let issued =
            caph_tls::selfsigned::generate(&["b.test"], Duration::from_secs(3600), &[]).unwrap();
        storage
            .save_certificate(
                CA,
                "a.test",
                &issued.key_pkcs8,
                &pem("CERTIFICATE", &issued.cert_der),
            )
            .unwrap();
        let err = storage.load_certificate(CA, "a.test").unwrap_err();
        assert!(err.contains("does not cover a.test"), "{err}");
        fs::remove_dir_all(storage.root()).unwrap();
    }

    #[test]
    fn the_issue_lock_is_exclusive() {
        let storage = Storage::new(temp_root("lock"));
        let held = storage.lock(CA, "a.test").unwrap();
        assert!(held.is_some());
        assert!(
            storage.lock(CA, "a.test").unwrap().is_none(),
            "second holder refused"
        );
        assert!(storage.lock(CA, "b.test").unwrap().is_some(), "per name");
        drop(held);
        assert!(
            storage.lock(CA, "a.test").unwrap().is_some(),
            "released on drop"
        );
        fs::remove_dir_all(storage.root()).unwrap();
    }

    #[test]
    fn concurrent_account_key_creation_returns_one_key() {
        let storage = Arc::new(Storage::new(temp_root("acct-race")));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (storage, barrier) = (Arc::clone(&storage), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    storage
                        .load_or_create_account_key(CA)
                        .unwrap()
                        .pkcs8()
                        .to_vec()
                })
            })
            .collect();
        let keys: Vec<Vec<u8>> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        for key in &keys[1..] {
            assert_eq!(
                key, &keys[0],
                "all callers must observe the same account key"
            );
        }
        fs::remove_dir_all(storage.root()).unwrap();
    }
}
