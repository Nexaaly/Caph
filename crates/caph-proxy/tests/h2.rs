//! HTTP/2 end to end over TLS with ALPN `h2`, using independent clients:
//! curl (nghttp2) for real exchanges and h2spec for conformance. Each test
//! prints a notice and passes when its tool is not installed.

mod common;

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use common::{big, block_on, counting_upstream, have, run, site, start, url};

async fn curl(addr: std::net::SocketAddr, cert: &Path, args: &[&str]) -> Vec<u8> {
    common::curl("--http2", addr, cert, args).await
}

#[test]
fn curl_speaks_http2_to_every_handler() {
    if !have("curl", "--version") {
        common::skip("no curl");
        return;
    }
    block_on(async {
        let site = site("h2-curl");
        let upstream = counting_upstream().await;
        let addr = start(&site, upstream).await;
        let cert = site.0.join("cert.pem");

        let out = curl(
            addr,
            &cert,
            &["-w", "\n%{http_version}", &url(addr, "/hello")],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "hello\n2");

        // A 3 MB file needs many WINDOW_UPDATEs from curl.
        let out = curl(addr, &cert, &[&url(addr, "/big.bin")]).await;
        assert!(out == big(), "big file: {} bytes", out.len());

        // Request bodies through the proxy, with and without a length.
        let body = site.0.join("www/big.bin");
        let data = format!("@{}", body.display());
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
                "-H",
                "Transfer-Encoding:",
                "--data-binary",
                &data,
                &url(addr, "/upload/streamed"),
            ],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "received 3000000");

        // Compression negotiates over HTTP/2 too.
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
    });
}

#[test]
fn h2spec_passes_completely() {
    let h2spec = std::env::var("H2SPEC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_default();
            let local = Path::new(&home).join("go/bin/h2spec");
            if local.exists() {
                local
            } else {
                PathBuf::from("h2spec")
            }
        });
    if !have(h2spec.to_str().unwrap(), "--version") {
        common::skip("no h2spec (go install github.com/summerwind/h2spec/cmd/h2spec@latest)");
        return;
    }
    block_on(async {
        let site = site("h2-h2spec");
        let upstream = counting_upstream().await;
        let addr = start(&site, upstream).await;
        let mut command = Command::new(&h2spec);
        command
            .args([
                "-h",
                "localhost",
                "-p",
                &addr.port().to_string(),
                "-t",
                "-k",
                "-o",
                "3",
                "-j",
            ])
            .arg(site.0.join("report.xml"));
        let output = run(command).await;
        let text = String::from_utf8_lossy(&output.stdout);
        let summary = text
            .lines()
            .rev()
            .find(|l| l.contains("tests,"))
            .unwrap_or("no summary");
        assert!(
            output.status.success() && summary.contains(" 0 failed"),
            "{summary}\n{text}"
        );
    });
}
