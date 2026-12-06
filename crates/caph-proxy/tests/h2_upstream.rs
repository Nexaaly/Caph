//! Plain HTTP through an HTTP/2 upstream (`transport http2`): an HTTP/1.1
//! client's requests cross one multiplexed TLS connection to a second
//! Caph. Covers a `header_up Host` rule becoming `:authority`, a 3 MB
//! download and a 3 MB upload (flow control and backpressure both ways, the
//! upload half-duplex as HTTP/1 requires), HEAD keeping the representation's
//! Content-Length, and concurrent requests sharing the connection.

mod common;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
use common::{big, block_on, counting_upstream, site, start};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

/// The front proxy: plain HTTP/1.1 in, HTTP/2 over TLS to `upstream`.
async fn front(upstream: SocketAddr, cert: &std::path::Path, extra: &str) -> SocketAddr {
    let caphfile = format!(
        "http://front.test:8080 {{\n{extra}\n  proxy https://{upstream} {{\n    transport http2\n    tls_server_name localhost\n    tls_ca {}\n    header_up Host localhost\n  }}\n}}\n",
        cert.display()
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8080,
        false,
        stopped,
    ));
    addr
}

/// One request on a new connection; returns the head (lowercased) and body.
async fn exchange(addr: SocketAddr, request: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_all(&mut stream, request).await.unwrap();
    let mut reply = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), read_buf(&mut stream, &mut reply))
            .await
            .expect("a reply")
            .unwrap();
        if n == 0 {
            break;
        }
    }
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a head");
    let head = String::from_utf8_lossy(&reply[..end]).to_ascii_lowercase();
    (head, reply[end + 4..].to_vec())
}

fn get(path: &str, method: &str) -> Vec<u8> {
    format!("{method} {path} HTTP/1.1\r\nHost: front.test\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

#[test]
fn http1_clients_through_an_http2_upstream() {
    let site = site("h2-upstream");
    block_on(async {
        let counting = counting_upstream().await;
        let upstream = start(&site, counting).await;
        let addr = front(upstream, &site.0.join("cert.pem"), "").await;

        let (head, body) = exchange(addr, &get("/hello", "GET")).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert_eq!(body, b"hello");

        // 3 MB down: both windows refill many times.
        let (head, body) = exchange(addr, &get("/big.bin", "GET")).await;
        assert!(head.contains("content-length: 3000000"), "{head}");
        assert!(body == big(), "the download arrived intact");

        // HEAD keeps the representation's length and sends no body.
        let (head, body) = exchange(addr, &get("/big.bin", "HEAD")).await;
        assert!(head.contains("content-length: 3000000"), "{head}");
        assert!(body.is_empty());

        // 3 MB up, to the upstream's own upstream.
        let upload = big();
        let mut request = format!(
            "POST /upload/x HTTP/1.1\r\nHost: front.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            upload.len()
        )
        .into_bytes();
        request.extend_from_slice(&upload);
        let (head, body) = exchange(addr, &request).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert_eq!(body, b"received 3000000");

        // Concurrent requests share the multiplexed connection.
        let tasks: Vec<_> = (0..40)
            .map(|_| tokio::spawn(async move { exchange(addr, &get("/hello", "GET")).await }))
            .collect();
        for task in tasks {
            let (head, body) = task.await.unwrap();
            assert!(head.starts_with("http/1.1 200"), "{head}");
            assert_eq!(body, b"hello");
        }
    });
}

#[test]
fn a_cached_route_stores_what_an_http2_upstream_sends() {
    let site = site("h2-upstream-cache");
    block_on(async {
        // The origin: HTTP/2 over TLS, answering with a cacheable response.
        let d = site.0.display();
        let origin = format!(
            "{{\n  https_port 8443\n}}\nlocalhost {{\n  tls {d}/cert.pem {d}/key.pem\n  header Cache-Control \"public, max-age=60\"\n  respond \"from the h2 origin\"\n}}\n"
        );
        let config = caph_config::load_str("Caphfile", &origin, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        std::mem::forget(stop);
        tokio::spawn(accept_loop(shared, listener, 8443, true, stopped));
        let addr = front(upstream, &site.0.join("cert.pem"), "  cache").await;

        let (head, body) = exchange(addr, &get("/", "GET")).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(head.contains("cache-status: caph; fwd=uri-miss"), "{head}");
        assert_eq!(body, b"from the h2 origin");
        let (head, again) = exchange(addr, &get("/", "GET")).await;
        assert!(head.contains("cache-status: caph; hit"), "{head}");
        assert_eq!(again, body);
    });
}
