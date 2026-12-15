//! HTTP/3 end to end over our own QUIC, using an independent client: curl
//! (ngtcp2 and nghttp3) against every handler, large bodies both ways,
//! compression, and multiplexing. Passes with a notice when curl lacks
//! HTTP/3.

mod common;

use std::{net::SocketAddr, path::Path, sync::Arc};

use caph_proxy::{Shared, accept_loop};
use common::{big, block_on, counting_upstream, run, shared, site, url};
use tokio::{net::TcpListener, sync::watch};

/// Serves the site over QUIC and, on the same live state, over TCP.
async fn start(shared: &Arc<Shared>) -> (SocketAddr, SocketAddr) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let quic = socket.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(caph_proxy::h3::endpoint(
        Arc::clone(shared),
        socket,
        8443,
        stopped.clone(),
    ));
    tokio::spawn(accept_loop(
        Arc::clone(shared),
        listener,
        8443,
        true,
        stopped,
    ));
    (quic, tcp)
}

async fn curl(addr: SocketAddr, cert: &Path, args: &[&str]) -> Vec<u8> {
    common::curl("--http3-only", addr, cert, args).await
}

fn curl_has_http3() -> bool {
    std::process::Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"))
}

#[test]
fn curl_speaks_http3_to_every_handler() {
    if !curl_has_http3() {
        common::skip("no curl with HTTP/3");
        return;
    }
    block_on(async {
        let site = site("h3-curl");
        let upstream = counting_upstream().await;
        let shared = shared(&site, upstream);
        let (addr, tcp) = start(&shared).await;
        let cert = site.0.join("cert.pem");

        let out = curl(
            addr,
            &cert,
            &["-w", "\n%{http_version}", &url(addr, "/hello")],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "hello\n3");

        // 3 MB that does not compress: QUIC flow control and congestion
        // control must carry all of it.
        let out = curl(addr, &cert, &[&url(addr, "/big.bin")]).await;
        assert!(out == big(), "big file: {} bytes", out.len());

        // Request bodies through the proxy, with and without a length.
        let data = format!("@{}", site.0.join("www/big.bin").display());
        let out = curl(
            addr,
            &cert,
            &["--data-binary", &data, &url(addr, "/upload/known")],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "received 3000000");
        let out = curl(
            addr,
            &cert,
            &[
                "-H",
                "Content-Length:",
                "--data-binary",
                &data,
                &url(addr, "/upload/streamed"),
            ],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "received 3000000");

        let out = curl(
            addr,
            &cert,
            &["--compressed", "-D", "-", &url(addr, "/page.html")],
        )
        .await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("content-encoding: zstd"), "{text}");
        assert!(text.ends_with(&"<p>h2 page</p>\n".repeat(500)));

        // Many requests multiplexed on one connection.
        let urls: Vec<String> = (0..40).map(|i| url(addr, &format!("/hello?{i}"))).collect();
        let mut args = vec!["--parallel", "--parallel-max", "40", "--parallel-immediate"];
        args.extend(urls.iter().map(String::as_str));
        let out = curl(addr, &cert, &args).await;
        assert_eq!(String::from_utf8_lossy(&out), "hello".repeat(40));

        let out = curl(
            addr,
            &cert,
            &[
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                &url(addr, "/missing"),
            ],
        )
        .await;
        assert_eq!(out, b"404");

        // TCP responses advertise HTTP/3 once the listener sets it.
        shared.set_alt_svc(8443, Some(caph_proxy::h3::alt_svc(8443)));
        let out = common::curl(
            "--http2",
            tcp,
            &cert,
            &["-D", "-", "-o", "/dev/null", &url(tcp, "/hello")],
        )
        .await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("alt-svc: h3=\":8443\"; ma=86400"), "{text}");
        let _ = run;
    });
}

#[test]
fn curl_http3_get_does_not_send_chunked_transfer_encoding_upstream() {
    if !curl_has_http3() {
        common::skip("no curl with HTTP/3");
        return;
    }
    block_on(async {
        let site = site("h3-get-no-te");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let received_head = Arc::new(std::sync::Mutex::new(String::new()));
        let head_srv = Arc::clone(&received_head);
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if caph_http::io::read_buf(&mut stream, &mut buf)
                        .await
                        .unwrap_or(0)
                        == 0
                    {
                        break;
                    }
                }
                *head_srv.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
                let _ = caph_http::io::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
            }
        });

        let shared = shared(&site, upstream);
        let (addr, _tcp) = start(&shared).await;
        let cert = site.0.join("cert.pem");

        let out = curl(addr, &cert, &[&url(addr, "/upload/get-check")]).await;
        assert_eq!(out, b"ok");
        let head = received_head.lock().unwrap().to_ascii_lowercase();
        assert!(
            head.starts_with("get /upload/get-check http/1.1\r\n"),
            "{head}"
        );
        assert!(
            !head.contains("transfer-encoding"),
            "H3 GET must not inject Transfer-Encoding: chunked: {head}"
        );
    });
}
