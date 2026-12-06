//! HTTPS through the real proxy: certificates from PEM files, SNI routing, the
//! 421 rule, automatic HTTP to HTTPS redirects, and reload safety.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use caph_codec::base64::pem;
use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
use caph_tls::selfsigned;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Writes self-signed PEM files for each name into a fresh temp directory.
fn certificates(names: &[&str]) -> (PathBuf, RootCertStore) {
    let dir = std::env::temp_dir().join(format!(
        "caph-tls-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut roots = RootCertStore::empty();
    for name in names {
        let issued = selfsigned::generate(&[name], Duration::from_secs(3600), &[]).unwrap();
        std::fs::write(
            dir.join(format!("{name}.pem")),
            pem("CERTIFICATE", &issued.cert_der),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("{name}.key")),
            pem("PRIVATE KEY", &issued.key_pkcs8),
        )
        .unwrap();
        roots.add(CertificateDer::from(issued.cert_der)).unwrap();
    }
    (dir, roots)
}

fn caphfile(dir: &std::path::Path) -> String {
    let d = dir.display();
    format!(
        "{{\n  http_port 8080\n  https_port 8443\n}}\n\
         a.test {{\n  tls {d}/a.test.pem {d}/a.test.key\n  respond \"secure a\"\n}}\n\
         b.test {{\n  tls {d}/b.test.pem {d}/b.test.key\n  respond \"secure b\"\n}}\n"
    )
}

struct Proxy {
    https: SocketAddr,
    http: SocketAddr,
    shared: Arc<Shared>,
}

async fn start(source: &str) -> Proxy {
    let config = caph_config::load_str("Caphfile", source, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let mut addrs = Vec::new();
    for (port, tls) in [(8443, true), (8080, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        let (stop, stopped) = watch::channel(false);
        std::mem::forget(stop);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            listener,
            port,
            tls,
            stopped,
        ));
    }
    Proxy {
        https: addrs[0],
        http: addrs[1],
        shared,
    }
}

async fn read_until_quiet<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> String {
    let mut out = Vec::new();
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(400), read_buf(stream, &mut out)).await
    {
        if n == 0 {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn https(
    proxy: &Proxy,
    roots: &RootCertStore,
    sni: &'static str,
    requests: &[&str],
) -> Vec<String> {
    let client = caph_tls::config::client_config(roots.clone(), &[b"http/1.1"]).unwrap();
    let tcp = TcpStream::connect(proxy.https).await.unwrap();
    let mut tls = caph_tls::connect(tcp, client, ServerName::try_from(sni).unwrap())
        .await
        .unwrap();
    let mut replies = Vec::new();
    for request in requests {
        write_all(&mut tls, request.as_bytes()).await.unwrap();
        replies.push(read_until_quiet(&mut tls).await);
    }
    replies
}

#[test]
fn serves_https_with_keep_alive() {
    block_on(async {
        let (dir, roots) = certificates(&["a.test", "b.test"]);
        let proxy = start(&caphfile(&dir)).await;
        let replies = https(
            &proxy,
            &roots,
            "a.test",
            &[
                "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
                "GET /again HTTP/1.1\r\nHost: a.test\r\n\r\n",
            ],
        )
        .await;
        for reply in &replies {
            assert!(
                reply.starts_with("HTTP/1.1 200") && reply.ends_with("secure a"),
                "{reply}"
            );
        }
        let replies = https(
            &proxy,
            &roots,
            "b.test",
            &["GET / HTTP/1.1\r\nHost: b.test:8443\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(replies[0].ends_with("secure b"), "{}", replies[0]);
    });
}

#[test]
fn host_needing_another_certificate_gets_421() {
    block_on(async {
        let (dir, roots) = certificates(&["a.test", "b.test"]);
        let proxy = start(&caphfile(&dir)).await;
        let replies = https(
            &proxy,
            &roots,
            "a.test",
            &["GET / HTTP/1.1\r\nHost: b.test\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(replies[0].starts_with("HTTP/1.1 421"), "{}", replies[0]);
    });
}

#[test]
fn plain_http_redirects_to_https() {
    block_on(async {
        let (dir, _) = certificates(&["a.test", "b.test"]);
        let proxy = start(&caphfile(&dir)).await;
        let mut tcp = TcpStream::connect(proxy.http).await.unwrap();
        write_all(
            &mut tcp,
            b"GET /docs?page=2 HTTP/1.1\r\nHost: a.test:8080\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let reply = read_until_quiet(&mut tcp).await;
        assert!(reply.starts_with("HTTP/1.1 308"), "{reply}");
        assert!(
            reply.contains("Location: https://a.test:8443/docs?page=2\r\n"),
            "{reply}"
        );
    });
}

#[test]
fn reload_with_a_missing_certificate_keeps_the_old_config() {
    block_on(async {
        let (dir, roots) = certificates(&["a.test", "b.test"]);
        let proxy = start(&caphfile(&dir)).await;
        let broken = caphfile(&dir).replace("a.test.pem", "missing.pem");
        let error = proxy
            .shared
            .reload(caph_config::load_str("Caphfile", &broken, &|_| None).unwrap())
            .unwrap_err();
        assert!(error.contains("missing.pem"), "{error}");
        let replies = https(
            &proxy,
            &roots,
            "a.test",
            &["GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(replies[0].ends_with("secure a"), "{}", replies[0]);
    });
}
