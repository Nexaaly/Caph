//! Certificates from `tls` files are checked before they go live (rpxy
//! #223): a certificate that does not cover the site fails the reload and
//! the running certificate keeps serving; one near expiry loads with a
//! warning in status. (Refusing an expired file is tested in
//! `caph_tls::files` with an injected clock.) Failed handshakes are counted by kind, so
//! clients rejecting our certificate show up without debug logging.

mod common;

use std::{net::TcpListener as StdListener, sync::Arc, time::Duration};

use caph_codec::base64::pem;
use caph_proxy::{Listeners, Shared};
use common::block_on;
use rustls::{RootCertStore, pki_types::ServerName};
use tokio::net::TcpStream;

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes `<name>.pem` and `<name>.key`: a certificate for `names` valid for
/// `valid` from one hour ago.
fn issue(dir: &Dir, file: &str, names: &[&str], valid: Duration) {
    let issued = caph_tls::selfsigned::generate(names, valid, &[]).unwrap();
    std::fs::write(
        dir.0.join(format!("{file}.pem")),
        pem("CERTIFICATE", &issued.cert_der),
    )
    .unwrap();
    std::fs::write(
        dir.0.join(format!("{file}.key")),
        pem("PRIVATE KEY", &issued.key_pkcs8),
    )
    .unwrap();
}

fn caphfile(dir: &Dir, port: u16, file: &str) -> caph_config::Config {
    let d = dir.0.display();
    let text = format!(
        "{{\n  http_port {}\n}}\nhttps://localhost:{port} {{\n  tls {d}/{file}.pem {d}/{file}.key\n  respond \"ok\"\n}}\n",
        free_port()
    );
    caph_config::load_str("Caphfile", &text, &|_| None).unwrap()
}

fn serial(shared: &Shared) -> Vec<u8> {
    let leaf = shared.certs.lookup("localhost").unwrap();
    caph_tls::x509::parse(&leaf.cert[0]).unwrap().serial
}

fn anomaly(signature: &str) -> u64 {
    caph_obs::trace::anomalies()
        .into_iter()
        .find(|a| a.signature == signature)
        .map_or(0, |a| a.count)
}

#[test]
fn certificate_files_are_checked_before_they_go_live() {
    let dir = Dir(std::env::temp_dir().join(format!("caph-tls-files-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    issue(
        &dir,
        "good",
        &["localhost"],
        Duration::from_secs(90 * 86_400),
    );
    issue(
        &dir,
        "other",
        &["example.test"],
        Duration::from_secs(90 * 86_400),
    );
    issue(
        &dir,
        "soon",
        &["localhost"],
        Duration::from_secs(5 * 86_400),
    );
    let port = free_port();
    block_on(async {
        let shared = Shared::new(caphfile(&dir, port, "good")).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let good = serial(&shared);
        // A self-signed file has no chain to a public root: a warning only.
        assert!(
            shared
                .current()
                .warnings
                .iter()
                .any(|w| w.contains("public clients will reject it")),
            "{:?}",
            shared.current().warnings
        );

        let e = listeners
            .reload(&shared, caphfile(&dir, port, "other"))
            .await
            .unwrap_err();
        assert!(
            e.contains("does not cover localhost; it names example.test"),
            "{e}"
        );
        assert_eq!(
            serial(&shared),
            good,
            "the running certificate still serves"
        );

        listeners
            .reload(&shared, caphfile(&dir, port, "soon"))
            .await
            .unwrap();
        assert_ne!(serial(&shared), good);
        assert!(
            shared
                .current()
                .warnings
                .iter()
                .any(|w| w.contains("days left")),
            "{:?}",
            shared.current().warnings
        );

        // A client that does not trust our certificate aborts with an alert,
        // and the refusal is counted under it.
        let before = anomaly("tls handshake: client sent alert UnknownCA")
            + anomaly("tls handshake: client sent alert BadCertificate");
        let client =
            caph_tls::config::client_config(RootCertStore::empty(), &[b"http/1.1"]).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let result = caph_tls::connect(
            tcp,
            Arc::clone(&client),
            ServerName::try_from("localhost").unwrap(),
        )
        .await;
        assert!(result.is_err(), "no trusted root");
        // A name we hold no certificate for.
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let unknown_before = anomaly("tls handshake: no certificate for the requested name");
        let _ = caph_tls::connect(tcp, client, ServerName::try_from("unknown.test").unwrap()).await;
        for _ in 0..50 {
            let after = anomaly("tls handshake: client sent alert UnknownCA")
                + anomaly("tls handshake: client sent alert BadCertificate");
            let unknown = anomaly("tls handshake: no certificate for the requested name");
            if after > before && unknown > unknown_before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "handshake failures not counted: {:?}",
            caph_obs::trace::anomalies()
        );
    });
}
