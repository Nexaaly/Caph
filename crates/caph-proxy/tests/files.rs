//! The `files` handler through the real listener: pretty URLs via `try`,
//! validators, conditional and range requests, redirects, and header rules.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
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

struct Site {
    root: PathBuf,
    addr: SocketAddr,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn site(name: &str, directives: &str) -> Site {
    let root = std::env::temp_dir().join(format!("caph-files-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(root.join("about.html"), "about us").unwrap();
    std::fs::write(root.join("docs/index.html"), "docs").unwrap();
    std::fs::write(root.join("app.js"), "console.log(1)").unwrap();
    let big: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("big.bin"), big).unwrap();
    let caphfile = format!(
        "http://app.test:8080 {{\n  header X-Frame-Options DENY\n{}\n}}\n",
        directives.replace("ROOT", &root.display().to_string())
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));
    Site { root, addr }
}

/// Sends one request on a fresh connection and returns (head, body).
async fn get(site: &Site, request: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    write_all(&mut stream, request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_secs(2), read_buf(&mut stream, &mut raw)).await
    {
        if n == 0 {
            break;
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a response head")
        + 4;
    (
        String::from_utf8_lossy(&raw[..split]).into_owned(),
        raw[split..].to_vec(),
    )
}

fn request(method: &str, path: &str, extra: &str) -> String {
    format!("{method} {path} HTTP/1.1\r\nHost: app.test\r\n{extra}Connection: close\r\n\r\n")
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

const PRETTY: &str = "  respond /api/* 404 \"Not found\"\n  files ROOT {\n    try {path} {path}.html {path}/index.html\n  }";

#[test]
fn serves_pretty_urls_with_validators_and_header_rules() {
    block_on(async {
        let site = site("pretty", PRETTY).await;
        let (head, body) = get(&site, &request("GET", "/", "")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, b"<h1>home</h1>");
        assert_eq!(
            header(&head, "content-type").as_deref(),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(header(&head, "accept-ranges").as_deref(), Some("bytes"));
        assert_eq!(
            header(&head, "x-frame-options").as_deref(),
            Some("DENY"),
            "site rules apply"
        );
        assert!(header(&head, "etag").is_some_and(|e| e.starts_with('"')));
        assert!(header(&head, "last-modified").is_some());

        assert_eq!(
            get(&site, &request("GET", "/about", "")).await.1,
            b"about us"
        );
        assert_eq!(get(&site, &request("GET", "/docs", "")).await.1, b"docs");
        let (head, _) = get(&site, &request("GET", "/app.js", "")).await;
        assert_eq!(
            header(&head, "content-type").as_deref(),
            Some("text/javascript; charset=utf-8")
        );

        let (head, body) = get(&site, &request("GET", "/api/x", "")).await;
        assert!(
            head.starts_with("HTTP/1.1 404") && body == b"Not found",
            "routes stay in file order"
        );
        let (head, _) = get(&site, &request("GET", "/nope", "")).await;
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");
    });
}

#[test]
fn head_and_conditional_requests() {
    block_on(async {
        let site = site("conditional", PRETTY).await;
        let (head, body) = get(&site, &request("HEAD", "/about", "")).await;
        assert!(
            head.starts_with("HTTP/1.1 200") && body.is_empty(),
            "{head}"
        );
        assert_eq!(header(&head, "content-length").as_deref(), Some("8"));
        let etag = header(&head, "etag").unwrap();
        let modified = header(&head, "last-modified").unwrap();

        let (head, body) = get(
            &site,
            &request("GET", "/about", &format!("If-None-Match: {etag}\r\n")),
        )
        .await;
        assert!(
            head.starts_with("HTTP/1.1 304") && body.is_empty(),
            "{head}"
        );
        assert_eq!(header(&head, "etag"), Some(etag.clone()));
        assert!(header(&head, "content-length").is_none());
        let (head, _) = get(
            &site,
            &request(
                "GET",
                "/about",
                &format!("If-Modified-Since: {modified}\r\n"),
            ),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 304"), "{head}");
        let (head, _) = get(&site, &request("GET", "/about", "If-Match: \"stale\"\r\n")).await;
        assert!(head.starts_with("HTTP/1.1 412"), "{head}");
        let (head, _) = get(&site, &request("POST", "/about", "Content-Length: 0\r\n")).await;
        assert!(head.starts_with("HTTP/1.1 405"), "{head}");
        assert_eq!(header(&head, "allow").as_deref(), Some("GET, HEAD"));
    });
}

#[test]
fn byte_ranges() {
    block_on(async {
        let site = site("ranges", PRETTY).await;
        let (head, body) = get(
            &site,
            &request("GET", "/about.html", "Range: bytes=0-4\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 206"), "{head}");
        assert_eq!(body, b"about");
        assert_eq!(
            header(&head, "content-range").as_deref(),
            Some("bytes 0-4/8")
        );
        let (_, body) = get(&site, &request("GET", "/about.html", "Range: bytes=-2\r\n")).await;
        assert_eq!(body, b"us");
        let (head, _) = get(
            &site,
            &request("GET", "/about.html", "Range: bytes=100-\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 416"), "{head}");
        assert_eq!(header(&head, "content-range").as_deref(), Some("bytes */8"));
        let (head, body) = get(
            &site,
            &request("GET", "/about.html", "Range: bytes=0-1,4-5\r\n"),
        )
        .await;
        assert!(
            head.starts_with("HTTP/1.1 200") && body == b"about us",
            "several ranges: whole file"
        );
    });
}

#[test]
fn large_files_stream_completely() {
    block_on(async {
        let site = site("large", PRETTY).await;
        let (head, body) = get(&site, &request("GET", "/big.bin", "")).await;
        assert_eq!(header(&head, "content-length").as_deref(), Some("1048576"));
        assert_eq!(body.len(), 1_048_576);
        assert!(body.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
        let (_, body) = get(
            &site,
            &request("GET", "/big.bin", "Range: bytes=524288-524297\r\n"),
        )
        .await;
        let expected: Vec<u8> = (524_288..524_298u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(body, expected);
    });
}

#[test]
fn directories_redirect_to_their_canonical_url_without_try() {
    block_on(async {
        let site = site("canonical", "  files ROOT").await;
        let (head, _) = get(&site, &request("GET", "/docs?x=1", "")).await;
        assert!(head.starts_with("HTTP/1.1 308"), "{head}");
        assert_eq!(header(&head, "location").as_deref(), Some("/docs/?x=1"));
        assert_eq!(get(&site, &request("GET", "/docs/", "")).await.1, b"docs");
        let (head, _) = get(&site, &request("GET", "/about.html/", "")).await;
        assert_eq!(header(&head, "location").as_deref(), Some("/about.html"));
        let (head, _) = get(&site, &request("GET", "/about", "")).await;
        assert!(
            head.starts_with("HTTP/1.1 404"),
            "no try, no guessing: {head}"
        );
    });
}

#[test]
fn serves_ready_packed_sidecars_over_real_listener() {
    block_on(async {
        let site = site("sidecars", "  files ROOT").await;
        std::fs::write(site.root.join("app.js.br"), b"BR_PACKED").unwrap();
        std::fs::write(site.root.join("app.js.gz"), b"GZ_PACKED_DATA").unwrap();

        // Preferred sidecar by client q-value (br > gzip).
        let (head, body) = get(
            &site,
            &request("GET", "/app.js", "Accept-Encoding: br;q=1, gzip;q=0.8\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, b"BR_PACKED");
        assert_eq!(header(&head, "content-encoding").as_deref(), Some("br"));
        assert_eq!(
            header(&head, "content-type").as_deref(),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(header(&head, "content-length").as_deref(), Some("9"));
        assert_eq!(header(&head, "vary").as_deref(), Some("Accept-Encoding"));
        assert!(header(&head, "accept-ranges").is_none());

        // Second request hits the per-worker cache cleanly.
        let (head2, body2) = get(
            &site,
            &request("GET", "/app.js", "Accept-Encoding: br;q=1, gzip;q=0.8\r\n"),
        )
        .await;
        assert!(head2.starts_with("HTTP/1.1 200"), "{head2}");
        assert_eq!(body2, b"BR_PACKED");

        // Fallback to gzip when client rejects br.
        let (head_gz, body_gz) = get(
            &site,
            &request("GET", "/app.js", "Accept-Encoding: br;q=0, gzip\r\n"),
        )
        .await;
        assert_eq!(body_gz, b"GZ_PACKED_DATA");
        assert_eq!(
            header(&head_gz, "content-encoding").as_deref(),
            Some("gzip")
        );

        // No Accept-Encoding returns the uncompressed file.
        let (head_raw, body_raw) = get(&site, &request("GET", "/app.js", "")).await;
        assert_eq!(body_raw, b"console.log(1)");
        assert!(header(&head_raw, "content-encoding").is_none());

        // Range request serves uncompressed bytes even when Accept-Encoding is sent.
        let (head_range, body_range) = get(
            &site,
            &request(
                "GET",
                "/app.js",
                "Accept-Encoding: br\r\nRange: bytes=0-6\r\n",
            ),
        )
        .await;
        assert!(head_range.starts_with("HTTP/1.1 206"), "{head_range}");
        assert_eq!(body_range, b"console");
        assert!(header(&head_range, "content-encoding").is_none());
    });
}
