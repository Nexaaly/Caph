//! `encode` end to end, in every coding (zstd, br, gzip, deflate): files,
//! `respond` bodies and proxied responses, negotiation, validators, and a
//! streamed SSE event that must be decodable before the upstream finishes.
//!
//! Bodies are decoded with Python's zlib, `compression.zstd` and `brotli`
//! modules, implementations independent of ours whose incremental decoders
//! also accept a stream that is still open. Without them the tests print a
//! notice and pass.

mod common;

use std::{
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

const CODINGS: [&str; 4] = ["zstd", "br", "gzip", "deflate"];

const DECODER: &str = r#"
import sys, zlib
coding, data = sys.argv[1], sys.stdin.buffer.read()
if coding == "gzip":
    out = zlib.decompressobj(31).decompress(data)
elif coding == "deflate":
    out = zlib.decompressobj().decompress(data)
elif coding == "zstd":
    from compression import zstd
    out = zstd.ZstdDecompressor().decompress(data)
else:
    import brotli
    out = brotli.Decompressor().process(data)
sys.stdout.buffer.write(out)
"#;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn have_decoders() -> bool {
    let probe = Command::new("python3")
        .args(["-c", "import zlib, brotli\nfrom compression import zstd"])
        .stderr(Stdio::null())
        .status();
    if !matches!(probe, Ok(s) if s.success()) {
        common::skip("needs python3 with brotli and compression.zstd");
        return false;
    }
    true
}

/// Decodes as much of `data` as is there (an unfinished stream is fine).
fn decode(coding: &str, data: &[u8]) -> Vec<u8> {
    let mut child = Command::new("python3")
        .args(["-c", DECODER, coding])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let data = data.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&data));
    let output = child.wait_with_output().unwrap();
    let _ = writer.join();
    assert!(output.status.success(), "{coding} decoder failed");
    output.stdout
}

/// Removes chunked framing.
fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = body.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        body = &body[end + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&body[..size.min(body.len())]);
        body = &body[(size + 2).min(body.len())..];
    }
    out
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

async fn proxy(caphfile: &str) -> SocketAddr {
    let config = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));
    addr
}

async fn exchange(addr: SocketAddr, request: &str, quiet: Duration) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_all(&mut stream, request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    while let Ok(Ok(n)) = tokio::time::timeout(quiet, read_buf(&mut stream, &mut raw)).await {
        if n == 0 {
            break;
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (
        String::from_utf8_lossy(&raw[..split]).into_owned(),
        raw[split..].to_vec(),
    )
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n{extra}Connection: close\r\n\r\n")
}

fn accept(coding: &str) -> String {
    format!("Accept-Encoding: {coding}\r\n")
}

/// An upstream answering every connection with `response`, then waiting
/// `pause` and sending `tail` (both raw bytes). Each request head it
/// receives goes to the returned channel.
async fn upstream(
    response: Vec<u8>,
    pause: Duration,
    tail: Vec<u8>,
) -> (SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (heads, received) = mpsc::channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (response, tail, heads) = (response.clone(), tail.clone(), heads.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    if read_buf(&mut stream, &mut head).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let _ = heads.send(String::from_utf8_lossy(&head).into_owned());
                let _ = write_all(&mut stream, &response).await;
                tokio::time::sleep(pause).await;
                let _ = write_all(&mut stream, &tail).await;
            });
        }
    });
    (addr, received)
}

struct Site(PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn site(name: &str) -> Site {
    let root = std::env::temp_dir().join(format!("caph-encode-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("page.html"),
        "<p>caph compresses this page</p>\n".repeat(200),
    )
    .unwrap();
    std::fs::write(root.join("tiny.txt"), "small").unwrap();
    std::fs::write(
        root.join("big.js"),
        "console.log('large file streams as chunks');\n".repeat(70_000),
    )
    .unwrap();
    std::fs::write(root.join("photo.png"), vec![0u8; 4096]).unwrap();
    Site(root)
}

#[test]
fn files_are_compressed_in_every_coding() {
    if !have_decoders() {
        return;
    }
    block_on(async {
        let site = site("files");
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  encode zstd br gzip deflate\n  files {}\n}}\n",
            site.0.display()
        ))
        .await;
        let original = std::fs::read(site.0.join("page.html")).unwrap();
        let big = std::fs::read(site.0.join("big.js")).unwrap();
        let quiet = Duration::from_millis(500);

        for coding in CODINGS {
            let (head, body) = exchange(addr, &get("/page.html", &accept(coding)), quiet).await;
            assert_eq!(
                header(&head, "content-encoding").as_deref(),
                Some(coding),
                "{head}"
            );
            assert_eq!(header(&head, "vary").as_deref(), Some("Accept-Encoding"));
            assert!(header(&head, "accept-ranges").is_none());
            assert_eq!(
                header(&head, "content-length"),
                Some(body.len().to_string()),
                "{coding}: buffered keeps a length"
            );
            assert!(body.len() < original.len() / 5, "{coding}: {}", body.len());
            assert_eq!(decode(coding, &body), original, "{coding}");
            let etag = header(&head, "etag").unwrap();
            assert!(etag.ends_with(&format!("-{coding}\"")), "{etag}");

            let revalidate = format!("{}If-None-Match: {etag}\r\n", accept(coding));
            let (head, _) = exchange(addr, &get("/page.html", &revalidate), quiet).await;
            assert!(head.starts_with("HTTP/1.1 304"), "{coding}: {head}");
            assert_eq!(header(&head, "etag"), Some(etag));

            let (head, body) = exchange(addr, &get("/big.js", &accept(coding)), quiet).await;
            assert_eq!(
                header(&head, "transfer-encoding").as_deref(),
                Some("chunked"),
                "{coding}: {head}"
            );
            assert_eq!(
                decode(coding, &dechunk(&body)),
                big,
                "{coding}: streamed file"
            );
        }

        let (head, body) = exchange(addr, &get("/page.html", ""), quiet).await;
        assert!(header(&head, "content-encoding").is_none());
        assert_eq!(
            header(&head, "vary").as_deref(),
            Some("Accept-Encoding"),
            "files always vary, like Caddy's file_server"
        );
        assert_eq!(body, original);

        let (head, _) = exchange(addr, &get("/tiny.txt", &accept("zstd")), quiet).await;
        assert!(
            header(&head, "content-encoding").is_none(),
            "below minimum_length"
        );
        let (head, _) = exchange(addr, &get("/photo.png", &accept("zstd")), quiet).await;
        assert!(header(&head, "content-encoding").is_none());
        let ranged = format!("{}Range: bytes=0-9\r\n", accept("zstd"));
        let (head, _) = exchange(addr, &get("/page.html", &ranged), quiet).await;
        assert!(
            head.starts_with("HTTP/1.1 206") && header(&head, "content-encoding").is_none(),
            "{head}"
        );
    });
}

#[test]
fn the_client_weights_decide_and_our_order_breaks_ties() {
    if !have_decoders() {
        return;
    }
    block_on(async {
        let site = site("negotiate");
        let listed = proxy(&format!(
            "http://app.test:8080 {{\n  encode br zstd gzip\n  files {}\n}}\n",
            site.0.display()
        ))
        .await;
        let default = proxy(&format!(
            "http://app.test:8080 {{\n  encode\n  files {}\n}}\n",
            site.0.display()
        ))
        .await;
        let quiet = Duration::from_millis(500);
        for (addr, field, expected) in [
            (listed, "gzip, deflate, br, zstd", Some("br")),
            (listed, "zstd;q=1.0, br;q=0.9", Some("zstd")),
            (listed, "br;q=0, *", Some("zstd")),
            (listed, "deflate", None),
            (default, "gzip, deflate, br, zstd", Some("zstd")),
            (default, "br, gzip", Some("gzip")),
        ] {
            let (head, _) = exchange(addr, &get("/page.html", &accept(field)), quiet).await;
            assert_eq!(
                header(&head, "content-encoding").as_deref(),
                expected,
                "{field}: {head}"
            );
        }
    });
}

#[test]
fn respond_bodies_and_proxied_responses_are_compressed() {
    if !have_decoders() {
        return;
    }
    block_on(async {
        let json = format!(
            "{{\"items\":[{}]}}",
            vec!["{\"name\":\"caph\",\"ok\":true}"; 300].join(",")
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nETag: \"v1\"\r\n\r\n{json}",
            json.len()
        );
        let (origin, heads) = upstream(response.into_bytes(), Duration::ZERO, Vec::new()).await;
        let (fixed, _) = upstream(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-transform\r\nContent-Length: {}\r\n\r\n{json}", json.len()).into_bytes(),
            Duration::ZERO,
            Vec::new(),
        )
        .await;
        let body_text = "x".repeat(2000);
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  encode zstd br gzip deflate\n  respond /big \"{body_text}\"\n  proxy /fixed {fixed}\n  proxy {origin}\n}}\n"
        ))
        .await;
        let quiet = Duration::from_millis(500);

        for coding in CODINGS {
            let (head, body) = exchange(addr, &get("/api", &accept(coding)), quiet).await;
            assert_eq!(
                header(&head, "content-encoding").as_deref(),
                Some(coding),
                "{head}"
            );
            assert_eq!(
                header(&head, "transfer-encoding").as_deref(),
                Some("chunked")
            );
            assert_eq!(header(&head, "etag"), Some(format!("\"v1-{coding}\"")));
            assert!(header(&head, "content-length").is_none());
            assert_eq!(decode(coding, &dechunk(&body)), json.as_bytes(), "{coding}");
            heads.recv().unwrap();

            // Our suffix comes off before the origin sees its validator.
            let revalidate = format!("{}If-None-Match: \"v1-{coding}\"\r\n", accept(coding));
            exchange(addr, &get("/api", &revalidate), quiet).await;
            let seen = heads.recv().unwrap();
            assert_eq!(
                header(&seen, "if-none-match").as_deref(),
                Some("\"v1\""),
                "{coding}"
            );

            let (head, body) = exchange(addr, &get("/big", &accept(coding)), quiet).await;
            assert_eq!(header(&head, "content-encoding").as_deref(), Some(coding));
            assert_eq!(decode(coding, &body), body_text.as_bytes(), "{coding}");
        }

        // A suffix for another coding is the client's own business.
        let other = format!("{}If-None-Match: \"v1-br\"\r\n", accept("gzip"));
        exchange(addr, &get("/api", &other), quiet).await;
        let seen = heads.recv().unwrap();
        assert_eq!(header(&seen, "if-none-match").as_deref(), Some("\"v1-br\""));

        let (head, body) = exchange(addr, &get("/fixed", &accept("zstd")), quiet).await;
        assert!(
            header(&head, "content-encoding").is_none(),
            "no-transform is honoured"
        );
        assert_eq!(body, json.as_bytes());

        let (head, body) = exchange(addr, "HEAD /api HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: zstd\r\nConnection: close\r\n\r\n", quiet).await;
        assert!(
            header(&head, "content-encoding").is_none() && body.is_empty(),
            "{head}"
        );
    });
}

#[test]
fn a_streamed_event_arrives_before_the_upstream_finishes() {
    if !have_decoders() {
        return;
    }
    block_on(async {
        let first = "data: hello\n\n";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n",
            first.len()
        );
        let (origin, _) = upstream(
            head.into_bytes(),
            Duration::from_secs(3),
            b"0\r\n\r\n".to_vec(),
        )
        .await;
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  encode zstd br gzip deflate\n  proxy {origin}\n}}\n"
        ))
        .await;
        for coding in CODINGS {
            // Read for well under the upstream's pause: the event must already be here.
            let (head, body) = exchange(
                addr,
                &get("/events", &accept(coding)),
                Duration::from_millis(700),
            )
            .await;
            assert_eq!(
                header(&head, "content-encoding").as_deref(),
                Some(coding),
                "{head}"
            );
            let decoded = decode(coding, &dechunk(&body));
            assert_eq!(
                decoded,
                first.as_bytes(),
                "{coding}: the flush delivered the event"
            );
        }
    });
}
