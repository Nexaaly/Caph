//! HTTPS to upstreams: the upstream's certificate is verified (against a
//! route's `tls_ca` here, the system roots by default) for its host or
//! `tls_server_name`, a failure answers 502 with the RFC 9209 error, and a
//! pooled TLS connection survives TLS records that are not data, such as a
//! KeyUpdate arriving while it sits idle (a plain "anything to read means
//! dead" check would discard it).

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_codec::base64::pem;
use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
use caph_tls::{CertStore, Certs, store::certified_key};
use rustls::pki_types::PrivateKeyDer;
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

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A TLS origin for `origin.test` answering `hello over tls` on keep-alive
/// connections; returns its address, its certificate's PEM and how many
/// TLS connections it accepted.
async fn tls_origin() -> (SocketAddr, String, Arc<AtomicUsize>) {
    let issued =
        caph_tls::selfsigned::generate(&["origin.test"], Duration::from_secs(3600), &[]).unwrap();
    let key = certified_key(
        vec![issued.cert_der.clone().into()],
        PrivateKeyDer::Pkcs8(issued.key_pkcs8.clone().into()),
    )
    .unwrap();
    let mut certs = Certs::default();
    certs.insert("origin.test", Arc::clone(&key));
    // Asked for other.test it still serves the origin.test certificate, as a
    // misconfigured server would: the client must refuse the name mismatch.
    certs.insert("other.test", key);
    let store = Arc::new(CertStore::new());
    store.replace_files(certs);
    let config = caph_tls::config::server_config(store, &[b"http/1.1"]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let Ok(mut tls) = caph_tls::accept(tcp, config).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match read_buf(&mut tls, &mut buf).await {
                            Ok(n) if n > 0 => {}
                            _ => return,
                        }
                    }
                    buf.clear();
                    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello over tls";
                    if write_all(&mut tls, reply).await.is_err() {
                        return;
                    }
                    // A post-handshake message (not data) that reaches the
                    // proxy while the connection sits idle in its pool.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if tls.refresh_traffic_keys().is_err() || flush(&mut tls).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, pem("CERTIFICATE", &issued.cert_der), accepted)
}

async fn proxy(caphfile: &str) -> Result<SocketAddr, String> {
    let config =
        caph_config::load_str("Caphfile", caphfile, &|_| None).map_err(|e| e.to_string())?;
    let shared = Shared::new(config)?;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));
    Ok(addr)
}

async fn flush<W: tokio::io::AsyncWrite + Unpin>(w: &mut W) -> std::io::Result<()> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *w).poll_flush(cx)).await
}

/// One GET and its whole response (head plus a Content-Length body).
async fn get(stream: &mut TcpStream) -> String {
    write_all(stream, b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    loop {
        if let Some(end) = reply.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&reply[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            if reply.len() >= end + 4 + length {
                return String::from_utf8_lossy(&reply).into_owned();
            }
        }
        let n = tokio::time::timeout(Duration::from_secs(5), read_buf(stream, &mut reply))
            .await
            .expect("a reply")
            .unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&reply));
    }
}

#[test]
fn https_upstreams_are_verified_and_their_connections_pooled() {
    let dir = Dir(std::env::temp_dir().join(format!("caph-upstream-tls-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    block_on(async {
        let (origin, ca, accepted) = tls_origin().await;
        let ca_file = dir.0.join("ca.pem");
        std::fs::write(&ca_file, &ca).unwrap();
        let site = |options: &str| {
            format!("http://app.test:8080 {{\n  proxy https://{origin} {{\n{options}  }}\n}}\n")
        };

        // Trusted CA, the certificate's name: works, and one TLS connection
        // carries every request although the origin sends a KeyUpdate after
        // each response.
        let addr = proxy(&site(&format!(
            "    tls_server_name origin.test\n    tls_ca {}\n",
            ca_file.display()
        )))
        .await
        .unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        for _ in 0..3 {
            let reply = get(&mut client).await;
            tokio::time::sleep(Duration::from_millis(60)).await; // the KeyUpdate lands
            assert!(
                reply.starts_with("HTTP/1.1 200") && reply.ends_with("hello over tls"),
                "{reply}"
            );
        }
        let mut other = TcpStream::connect(addr).await.unwrap();
        assert!(get(&mut other).await.ends_with("hello over tls"));
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "one pooled TLS connection"
        );

        // The certificate does not name what we asked for.
        let addr = proxy(&site(&format!(
            "    tls_server_name other.test\n    tls_ca {}\n",
            ca_file.display()
        )))
        .await
        .unwrap();
        let reply = get(&mut TcpStream::connect(addr).await.unwrap()).await;
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
        assert!(reply.contains("error=tls_certificate_error"), "{reply}");

        // No tls_ca: the system roots do not trust a private certificate.
        let addr = proxy(&site("    tls_server_name origin.test\n"))
            .await
            .unwrap();
        let reply = get(&mut TcpStream::connect(addr).await.unwrap()).await;
        assert!(reply.contains("error=tls_certificate_error"), "{reply}");

        // An unreadable CA file fails the config, not each request.
        let error = proxy(&site("    tls_ca /nonexistent/ca.pem\n"))
            .await
            .unwrap_err();
        assert!(error.contains("cannot read /nonexistent/ca.pem"), "{error}");
    });
}
