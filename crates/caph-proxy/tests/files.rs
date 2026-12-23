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

/// Reads exactly one HTTP/1.1 response (status + headers + framed body) from
/// `buf` / `stream`, leaving any pipelined or subsequent bytes in `buf`.
async fn read_h1_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> (String, Vec<u8>) {
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
            .await
            .expect("timed out reading response head")
            .unwrap();
        assert!(n > 0, "unexpected EOF reading response head");
    };
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("HTTP status code");
    let body_len = if status == 304 || status == 204 {
        0usize
    } else {
        header(&head, "content-length")
            .expect("Content-Length on static file response")
            .parse::<usize>()
            .unwrap()
    };
    while buf.len() < split + body_len {
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
            .await
            .expect("timed out reading response body")
            .unwrap();
        assert!(
            n > 0,
            "unexpected EOF mid-body (have {}, need {})",
            buf.len() - split,
            body_len
        );
    }
    let body = buf[split..split + body_len].to_vec();
    buf.drain(..split + body_len);
    (head, body)
}

#[test]
fn keep_alive_sequential_requests_stay_framed_across_sidecar_replacement() {
    block_on(async {
        let site = site("keepalive-replace", "  files ROOT").await;

        let plain_v1 = b"export const version = 'v1';\n".repeat(40);
        let br_v1 = caph_codec::brotli::brotli(&plain_v1, caph_codec::zstd::Level::Fast);
        let gz_v1 = caph_codec::gzip::gzip(&plain_v1);
        std::fs::write(site.root.join("bundle.js"), &plain_v1).unwrap();
        std::fs::write(site.root.join("bundle.js.br"), &br_v1).unwrap();
        std::fs::write(site.root.join("bundle.js.gz"), &gz_v1).unwrap();

        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        let mut buf = Vec::new();

        // Request 1 on keep-alive connection: real brotli sidecar V1.
        write_all(
            &mut stream,
            b"GET /bundle.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br, gzip\r\n\r\n",
        )
        .await
        .unwrap();
        let (head1, body1) = read_h1_response(&mut stream, &mut buf).await;
        assert!(head1.starts_with("HTTP/1.1 200"), "{head1}");
        assert_eq!(header(&head1, "content-encoding").as_deref(), Some("br"));
        assert_eq!(
            header(&head1, "content-length").as_deref(),
            Some(br_v1.len().to_string().as_str())
        );
        assert_eq!(body1, br_v1);
        let etag1 = header(&head1, "etag").unwrap();
        assert!(etag1.ends_with("-p-br\""), "{etag1}");

        // Atomically replace base and both sidecars with different-length V2
        // payloads and wait past the 1s revalidation interval while the
        // keep-alive socket stays open.
        let plain_v2 =
            b"export const version = 'v2-longer-distinct-payload-0123456789';\n".repeat(90);
        let br_v2 = caph_codec::brotli::brotli(&plain_v2, caph_codec::zstd::Level::Fast);
        let gz_v2 = caph_codec::gzip::gzip(&plain_v2);
        assert_ne!(br_v1.len(), br_v2.len());
        assert_ne!(gz_v1.len(), gz_v2.len());

        let tmp_base = site.root.join("bundle.js.tmp");
        let tmp_br = site.root.join("bundle.js.br.tmp");
        let tmp_gz = site.root.join("bundle.js.gz.tmp");
        std::fs::write(&tmp_base, &plain_v2).unwrap();
        std::fs::write(&tmp_br, &br_v2).unwrap();
        std::fs::write(&tmp_gz, &gz_v2).unwrap();
        std::fs::rename(&tmp_base, site.root.join("bundle.js")).unwrap();
        std::fs::rename(&tmp_br, site.root.join("bundle.js.br")).unwrap();
        std::fs::rename(&tmp_gz, site.root.join("bundle.js.gz")).unwrap();

        tokio::time::sleep(Duration::from_millis(1100)).await;

        // Request 2 on the SAME keep-alive connection with old ETag: must
        // revalidate, return 200 (not 304) with exact V2 framing and bytes.
        let req2 = format!(
            "GET /bundle.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag1}\r\n\r\n"
        );
        write_all(&mut stream, req2.as_bytes()).await.unwrap();
        let (head2, body2) = read_h1_response(&mut stream, &mut buf).await;
        assert!(head2.starts_with("HTTP/1.1 200"), "{head2}");
        assert_eq!(header(&head2, "content-encoding").as_deref(), Some("br"));
        assert_eq!(
            header(&head2, "content-length").as_deref(),
            Some(br_v2.len().to_string().as_str())
        );
        assert_eq!(body2, br_v2);
        let etag2 = header(&head2, "etag").unwrap();
        assert_ne!(etag2, etag1);

        // Request 3 on the SAME keep-alive connection: real gzip V2 with
        // brotli ETag in If-None-Match must return 200 (cross-coding mismatch).
        let req3 = format!(
            "GET /bundle.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\nIf-None-Match: {etag2}\r\nConnection: close\r\n\r\n"
        );
        write_all(&mut stream, req3.as_bytes()).await.unwrap();
        let (head3, body3) = read_h1_response(&mut stream, &mut buf).await;
        assert!(head3.starts_with("HTTP/1.1 200"), "{head3}");
        assert_eq!(header(&head3, "content-encoding").as_deref(), Some("gzip"));
        assert_eq!(
            header(&head3, "content-length").as_deref(),
            Some(gz_v2.len().to_string().as_str())
        );
        assert_eq!(&body3[..2], &[0x1f, 0x8b], "valid gzip magic");
        assert_eq!(body3, gz_v2);
        assert!(buf.is_empty(), "no stray framing bytes left on wire");
    });
}

fn single_thread_block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

async fn read_h1_from<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    head_only: bool,
) -> (
    u16,
    std::collections::BTreeMap<String, Vec<String>>,
    Vec<u8>,
)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
            .await
            .expect("timed out reading response head")
            .unwrap();
        assert!(n > 0, "unexpected EOF reading response head");
    };
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("HTTP status");
    let mut headers: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((n, v)) = line.split_once(':') {
            headers
                .entry(n.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let body_len = if head_only || status == 304 || status == 204 {
        0usize
    } else {
        headers
            .get("content-length")
            .and_then(|vals| vals.first())
            .map(|s| s.parse::<usize>().unwrap())
            .unwrap_or(0)
    };
    while buf.len() < split + body_len {
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
            .await
            .expect("timed out reading response body")
            .unwrap();
        assert!(n > 0, "unexpected EOF mid-body");
    }
    let body = buf[split..split + body_len].to_vec();
    buf.drain(..split + body_len);
    (status, headers, body)
}

fn headers_without_date(
    headers: &std::collections::BTreeMap<String, Vec<String>>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    headers
        .iter()
        .filter(|(k, _)| k.as_str() != "date")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[test]
fn h1_fast_path_cold_warm_parity_multi_port_isolation_and_gate_bailouts() {
    use caph_codec::base64::pem;
    use caph_http::io::flush;
    use caph_tls::selfsigned;
    use rustls::{
        RootCertStore,
        pki_types::{CertificateDer, ServerName},
    };
    use std::sync::Arc;

    single_thread_block_on(async {
        let root = std::env::temp_dir().join(format!("caph-files-h1-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let www = root.join("www");
        std::fs::create_dir_all(&www).unwrap();

        let plain_js = b"export const greeting = 'hello from caph static fast path';\n".repeat(25);
        let br_js = caph_codec::brotli::brotli(&plain_js, caph_codec::zstd::Level::Fast);
        let gz_js = caph_codec::gzip::gzip(&plain_js);
        let zst_js = caph_codec::zstd::zstd(&plain_js, caph_codec::zstd::Level::Fast);
        let dyn_html = b"<p>dynamic compress test payload</p>\n".repeat(40);
        std::fs::write(www.join("app.js"), &plain_js).unwrap();
        std::fs::write(www.join("app.js.br"), &br_js).unwrap();
        std::fs::write(www.join("app.js.gz"), &gz_js).unwrap();
        std::fs::write(www.join("app.js.zst"), &zst_js).unwrap();
        std::fs::write(www.join("dyn.html"), &dyn_html).unwrap();
        std::fs::write(www.join("target.txt"), b"REWRITTEN_TARGET").unwrap();

        let issued =
            selfsigned::generate(&["app.test", "other.test"], Duration::from_secs(3600), &[])
                .unwrap();
        let cert_path = root.join("cert.pem");
        let key_path = root.join("key.pem");
        std::fs::write(&cert_path, pem("CERTIFICATE", &issued.cert_der)).unwrap();
        std::fs::write(&key_path, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(issued.cert_der)).unwrap();
        let tls_client_cfg = caph_tls::config::client_config(roots, &[b"http/1.1"]).unwrap();

        // 1. Multi-port TLS site (shared FileCacheKey across :8443 with Alt-Svc and
        // :8444 without Alt-Svc) + separate plain HTTP site (:8081, never HSTS or Alt-Svc).
        let make_caphfile = |extra_hdr: &str| {
            format!(
                "{{\n  access_log off\n}}\n\
                 https://app.test:8443, https://app.test:8444 {{\n  \
                   tls {cert} {key}\n  \
                   header X-Custom {extra_hdr}\n  \
                   encode zstd gzip\n  \
                   rewrite /alias /target.txt\n  \
                   files {www}\n\
                 }}\n\
                 http://app.test:8081 {{\n  \
                   header X-Custom {extra_hdr}\n  \
                   files {www}\n\
                 }}\n\
                 https://other.test:8443 {{\n  \
                   tls {cert} {key}\n  \
                   rateLimit 1/1m {{\n    burst 1\n  }}\n  \
                   files {www}\n\
                 }}\n",
                cert = cert_path.display(),
                key = key_path.display(),
                www = www.display(),
            )
        };
        let shared = Shared::new(
            caph_config::load_str("Caphfile", &make_caphfile("v1"), &|_| None).unwrap(),
        )
        .unwrap();
        // Advertise HTTP/3 ONLY on :8443, never on :8444 or :8081!
        shared.set_alt_svc(8443, Some(caph_proxy::h3::alt_svc(8443)));

        let l8443 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a8443 = l8443.local_addr().unwrap();
        let l8444 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a8444 = l8444.local_addr().unwrap();
        let l8081 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a8081 = l8081.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            l8443,
            8443,
            true,
            stopped.clone(),
        ));
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            l8444,
            8444,
            true,
            stopped.clone(),
        ));
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            l8081,
            8081,
            false,
            stopped.clone(),
        ));

        // Connect TLS H1 to :8443 (with Alt-Svc + default HSTS).
        let tcp8443 = TcpStream::connect(a8443).await.unwrap();
        let mut tls8443 = caph_tls::stream::connect(
            tcp8443,
            Arc::clone(&tls_client_cfg),
            ServerName::try_from("app.test").unwrap(),
        )
        .await
        .unwrap();
        let mut buf8443 = Vec::new();

        // Cold vs warm parity across .br, .gz, .zst, identity, GET & HEAD on HTTPS :8443.
        for &(ae, expected_ce, expected_body) in &[
            ("br;q=1, gzip;q=0.8", Some("br"), br_js.as_slice()),
            ("gzip", Some("gzip"), gz_js.as_slice()),
            ("zstd", Some("zstd"), zst_js.as_slice()),
            ("", None, plain_js.as_slice()),
        ] {
            let ae_hdr = if ae.is_empty() {
                String::new()
            } else {
                format!("Accept-Encoding: {ae}\r\n")
            };
            let req = format!("GET /app.js HTTP/1.1\r\nHost: app.test\r\n{ae_hdr}\r\n");
            write_all(&mut tls8443, req.as_bytes()).await.unwrap();
            flush(&mut tls8443).await.unwrap();
            let (st1, h1, b1) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
            assert_eq!(st1, 200);
            assert_eq!(b1, expected_body);
            assert_eq!(
                h1.get("content-encoding")
                    .and_then(|v| v.first())
                    .map(String::as_str),
                expected_ce
            );
            assert_eq!(
                h1.get("strict-transport-security")
                    .and_then(|v| v.first())
                    .map(String::as_str),
                Some("max-age=31536000")
            );
            assert_eq!(
                h1.get("alt-svc")
                    .and_then(|v| v.first())
                    .map(String::as_str),
                Some("h3=\":8443\"; ma=86400")
            );
            assert_eq!(
                h1.get("x-custom")
                    .and_then(|v| v.first())
                    .map(String::as_str),
                Some("v1")
            );

            // Second GET (warm fast path): exact header-for-header + body parity!
            write_all(&mut tls8443, req.as_bytes()).await.unwrap();
            flush(&mut tls8443).await.unwrap();
            let (st2, h2, b2) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
            assert_eq!(st2, 200);
            assert_eq!(b2, b1);
            assert_eq!(headers_without_date(&h2), headers_without_date(&h1));
            assert!(h2.contains_key("date"));

            // HEAD (warm fast path): exact header-for-header parity + empty body!
            let head_req = format!("HEAD /app.js HTTP/1.1\r\nHost: app.test\r\n{ae_hdr}\r\n");
            write_all(&mut tls8443, head_req.as_bytes()).await.unwrap();
            flush(&mut tls8443).await.unwrap();
            let (sth, hh, bh) = read_h1_from(&mut tls8443, &mut buf8443, true).await;
            assert_eq!(sth, 200);
            assert!(bh.is_empty());
            assert_eq!(headers_without_date(&hh), headers_without_date(&h1));
        }

        // Multi-port isolation: :8444 shares the SAME site & FileCacheKey as warmed :8443,
        // so it hits the cached PrebuiltHeads and MUST NOT leak :8443's Alt-Svc!
        let tcp8444 = TcpStream::connect(a8444).await.unwrap();
        let mut tls8444 = caph_tls::stream::connect(
            tcp8444,
            Arc::clone(&tls_client_cfg),
            ServerName::try_from("app.test").unwrap(),
        )
        .await
        .unwrap();
        let mut buf8444 = Vec::new();
        write_all(
            &mut tls8444,
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls8444).await.unwrap();
        let (st44, h44, b44) = read_h1_from(&mut tls8444, &mut buf8444, false).await;
        assert_eq!(st44, 200);
        assert_eq!(b44, br_js);
        assert!(
            !h44.contains_key("alt-svc"),
            ":8444 must NEVER inherit :8443 Alt-Svc: {h44:?}"
        );
        assert_eq!(
            h44.get("strict-transport-security")
                .and_then(|v| v.first())
                .map(String::as_str),
            Some("max-age=31536000")
        );

        // Plain HTTP :8081 must NEVER receive default HSTS or Alt-Svc (cold AND warm)!
        let mut plain8081 = TcpStream::connect(a8081).await.unwrap();
        let mut buf8081 = Vec::new();
        for _ in 0..2 {
            write_all(
                &mut plain8081,
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            )
            .await
            .unwrap();
            let (stp, hp, bp) = read_h1_from(&mut plain8081, &mut buf8081, false).await;
            assert_eq!(stp, 200);
            assert_eq!(bp, br_js);
            assert!(!hp.contains_key("strict-transport-security"));
            assert!(!hp.contains_key("alt-svc"));
        }

        // Gate bailouts on warmed :8443:
        // (a) If-None-Match -> 304
        write_all(
            &mut tls8443,
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls8443).await.unwrap();
        let (_, h_ref, _) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
        let etag = h_ref["etag"][0].clone();
        let inm_req = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag}\r\n\r\n"
        );
        write_all(&mut tls8443, inm_req.as_bytes()).await.unwrap();
        flush(&mut tls8443).await.unwrap();
        let (st304, _, b304) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
        assert_eq!(st304, 304);
        assert!(b304.is_empty());

        // (b) Range -> 206
        write_all(
            &mut tls8443,
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-5\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls8443).await.unwrap();
        let (st206, h206, b206) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
        assert_eq!(st206, 206);
        assert_eq!(b206, &plain_js[..6]);
        assert!(!h206.contains_key("content-encoding"));

        // (c) Dynamic compress without sidecar -> zstd dynamically compressed on cold AND warm!
        for _ in 0..2 {
            write_all(
                &mut tls8443,
                b"GET /dyn.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: zstd\r\n\r\n",
            )
            .await
            .unwrap();
            flush(&mut tls8443).await.unwrap();
            let (stdyn, hdyn, bdyn) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
            assert_eq!(stdyn, 200);
            assert_eq!(
                hdyn.get("content-encoding")
                    .and_then(|v| v.first())
                    .map(String::as_str),
                Some("zstd")
            );
            assert!(bdyn.len() < dyn_html.len());
        }

        // (d) Rewrite route (/alias -> /target.txt)
        write_all(
            &mut tls8443,
            b"GET /alias HTTP/1.1\r\nHost: app.test\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls8443).await.unwrap();
        let (strw, _, brw) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
        assert_eq!(strw, 200);
        assert_eq!(brw, b"REWRITTEN_TARGET");

        // (e) Non-canonical paths (.., %, ?)
        for raw_path in ["/x/../app.js", "/app%2Ejs", "/app.js?v=1"] {
            let req = format!("GET {raw_path} HTTP/1.1\r\nHost: app.test\r\n\r\n");
            write_all(&mut tls8443, req.as_bytes()).await.unwrap();
            flush(&mut tls8443).await.unwrap();
            let (st, _, b) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
            assert_eq!(st, 200, "path={raw_path}");
            assert_eq!(b, plain_js);
        }

        // (f) rateLimit site: 1st request 200, 2nd request 429 (never bypassed by fast path!).
        let tcp_rl = TcpStream::connect(a8443).await.unwrap();
        let mut tls_rl = caph_tls::stream::connect(
            tcp_rl,
            Arc::clone(&tls_client_cfg),
            ServerName::try_from("other.test").unwrap(),
        )
        .await
        .unwrap();
        let mut buf_rl = Vec::new();
        write_all(
            &mut tls_rl,
            b"GET /app.js HTTP/1.1\r\nHost: other.test\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls_rl).await.unwrap();
        let (st_ok, _, _) = read_h1_from(&mut tls_rl, &mut buf_rl, false).await;
        assert_eq!(st_ok, 200);
        write_all(
            &mut tls_rl,
            b"GET /app.js HTTP/1.1\r\nHost: other.test\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls_rl).await.unwrap();
        let (st_429, _, _) = read_h1_from(&mut tls_rl, &mut buf_rl, false).await;
        assert_eq!(st_429, 429, "rateLimit must never be bypassed by fast path");

        // (g) SNI mismatch with distinct host certificate check -> bails to slow path (421 when
        // Host does not match a listener host or distinct cert).
        let tcp_sni = TcpStream::connect(a8443).await.unwrap();
        let mut tls_sni = caph_tls::stream::connect(
            tcp_sni,
            Arc::clone(&tls_client_cfg),
            ServerName::try_from("app.test").unwrap(),
        )
        .await
        .unwrap();
        let mut buf_sni = Vec::new();
        write_all(
            &mut tls_sni,
            b"GET /app.js HTTP/1.1\r\nHost: unknown.test\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls_sni).await.unwrap();
        let (st_421, _, _) = read_h1_from(&mut tls_sni, &mut buf_sni, false).await;
        assert_eq!(st_421, 421);

        // (h) Stale entry (> 1s) triggers revalidation and serves updated disk bytes!
        let new_plain = b"UPDATED_AFTER_REVALIDATE_INTERVAL";
        let tmp = www.join("app.js.tmp");
        std::fs::write(&tmp, new_plain).unwrap();
        std::fs::rename(&tmp, www.join("app.js")).unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        write_all(
            &mut tls8443,
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls8443).await.unwrap();
        let (st_fresh, _, b_fresh) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
        assert_eq!(st_fresh, 200);
        assert_eq!(b_fresh, new_plain);

        // (i) Config reload immediately updates static headers on live keep-alive connection!
        shared
            .reload(caph_config::load_str("Caphfile", &make_caphfile("v2"), &|_| None).unwrap())
            .unwrap();
        write_all(
            &mut tls8443,
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls8443).await.unwrap();
        let (st_rel, h_rel, b_rel) = read_h1_from(&mut tls8443, &mut buf8443, false).await;
        assert_eq!(st_rel, 200);
        assert_eq!(b_rel, new_plain);
        assert_eq!(
            h_rel
                .get("x-custom")
                .and_then(|v| v.first())
                .map(String::as_str),
            Some("v2")
        );

        let _ = stop.send(true);
        let _ = std::fs::remove_dir_all(&root);
    });
}

#[test]
fn front_cache_accept_encoding_memo_disk_revalidation_reload_and_12k_head_keep_alive() {
    block_on(async {
        let root =
            std::env::temp_dir().join(format!("caph-files-front-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("asset.js"), b"RAW_ASSET_V1").unwrap();
        std::fs::write(root.join("asset.js.zst"), b"ZST_ASSET_V1").unwrap();
        std::fs::write(root.join("asset.js.br"), b"BR_ASSET_V1").unwrap();
        std::fs::write(root.join("asset.js.gz"), b"GZ_ASSET_V1").unwrap();

        let make_cfg = |access_log: &str, gen_tag: &str| {
            format!(
                "{{\n  access_log {access_log}\n}}\nhttp://front.test:8080 {{\n  header X-Gen {gen_tag}\n  files {}\n}}\n",
                root.display()
            )
        };
        let config =
            caph_config::load_str("Caphfile", &make_cfg("off", "gen1"), &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(accept_loop(
            std::sync::Arc::clone(&shared),
            listener,
            8080,
            false,
            stopped,
        ));

        let mut conn = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();

        // Helper for one persistent HTTP/1.1 keep-alive exchange.
        async fn send_ka(conn: &mut TcpStream, buf: &mut Vec<u8>, req: &str) -> (String, Vec<u8>) {
            write_all(conn, req.as_bytes()).await.unwrap();
            let split = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = tokio::time::timeout(Duration::from_secs(3), read_buf(conn, buf))
                    .await
                    .expect("head timeout")
                    .unwrap();
                assert!(n > 0, "unexpected EOF");
            };
            let head = String::from_utf8_lossy(&buf[..split]).into_owned();
            buf.drain(..split);
            let cl = header(&head, "content-length")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            while buf.len() < cl {
                let n = tokio::time::timeout(Duration::from_secs(3), read_buf(conn, buf))
                    .await
                    .expect("body timeout")
                    .unwrap();
                assert!(n > 0, "unexpected EOF");
            }
            let body: Vec<u8> = buf.drain(..cl).collect();
            (head, body)
        }

        // 1. Accept-Encoding memo precedence across repeated warm front-cache hits.
        let cases = [
            (
                "Accept-Encoding: gzip, deflate, br, zstd\r\n",
                Some("zstd"),
                &b"ZST_ASSET_V1"[..],
            ),
            (
                "Accept-Encoding: gzip, br\r\n",
                Some("br"),
                &b"BR_ASSET_V1"[..],
            ),
            (
                "Accept-Encoding: gzip\r\n",
                Some("gzip"),
                &b"GZ_ASSET_V1"[..],
            ),
            (
                "Accept-Encoding: zstd;q=0.2, br;q=0.7, gzip;q=0.9\r\n",
                Some("gzip"),
                &b"GZ_ASSET_V1"[..],
            ),
            (
                "Accept-Encoding: zstd;q=0, br;q=0.8, gzip;q=0.8\r\n",
                Some("br"),
                &b"BR_ASSET_V1"[..],
            ),
            ("", None, &b"RAW_ASSET_V1"[..]),
        ];
        for _round in 0..3 {
            for &(ae_hdr, expected_enc, expected_body) in &cases {
                let req = format!("GET /asset.js HTTP/1.1\r\nHost: front.test\r\n{ae_hdr}\r\n");
                let (head, body) = send_ka(&mut conn, &mut buf, &req).await;
                assert!(head.starts_with("HTTP/1.1 200"), "{head}");
                assert_eq!(header(&head, "content-encoding").as_deref(), expected_enc);
                assert_eq!(header(&head, "x-gen").as_deref(), Some("gen1"));
                assert_eq!(body.as_slice(), expected_body);
            }
        }

        // 2. 12 KiB header request followed by a normal keep-alive request works cleanly.
        let pad_12k = "p".repeat(12 * 1024);
        let big_req =
            format!("GET /asset.js HTTP/1.1\r\nHost: front.test\r\nX-Pad: {pad_12k}\r\n\r\n");
        let (h_big, b_big) = send_ka(&mut conn, &mut buf, &big_req).await;
        assert!(h_big.starts_with("HTTP/1.1 200"), "{h_big}");
        assert_eq!(b_big, b"RAW_ASSET_V1");
        let (h_small, b_small) = send_ka(
            &mut conn,
            &mut buf,
            "GET /asset.js HTTP/1.1\r\nHost: front.test\r\n\r\n",
        )
        .await;
        assert!(h_small.starts_with("HTTP/1.1 200"), "{h_small}");
        assert_eq!(b_small, b"RAW_ASSET_V1");

        // 3. Modifying file on disk appears within ~1s revalidation lease expiry.
        let tmp = root.join("asset.js.tmp");
        std::fs::write(&tmp, b"RAW_ASSET_V2_UPDATED").unwrap();
        std::fs::rename(&tmp, root.join("asset.js")).unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let (h_v2, b_v2) = send_ka(
            &mut conn,
            &mut buf,
            "GET /asset.js HTTP/1.1\r\nHost: front.test\r\n\r\n",
        )
        .await;
        assert!(h_v2.starts_with("HTTP/1.1 200"), "{h_v2}");
        assert_eq!(b_v2, b"RAW_ASSET_V2_UPDATED");

        // 4. Config reload immediately invalidates front cache on live keep-alive socket.
        shared
            .reload(caph_config::load_str("Caphfile", &make_cfg("off", "gen2"), &|_| None).unwrap())
            .unwrap();
        let (h_gen2, b_gen2) = send_ka(
            &mut conn,
            &mut buf,
            "GET /asset.js HTTP/1.1\r\nHost: front.test\r\n\r\n",
        )
        .await;
        assert!(h_gen2.starts_with("HTTP/1.1 200"), "{h_gen2}");
        assert_eq!(header(&h_gen2, "x-gen").as_deref(), Some("gen2"));
        assert_eq!(b_gen2, b"RAW_ASSET_V2_UPDATED");

        // 5. Enabling access_log bypasses static fast path cleanly while preserving responses.
        shared
            .reload(caph_config::load_str("Caphfile", &make_cfg("on", "gen3"), &|_| None).unwrap())
            .unwrap();
        let (h_gen3, b_gen3) = send_ka(
            &mut conn,
            &mut buf,
            "GET /asset.js HTTP/1.1\r\nHost: front.test\r\n\r\n",
        )
        .await;
        assert!(h_gen3.starts_with("HTTP/1.1 200"), "{h_gen3}");
        assert_eq!(header(&h_gen3, "x-gen").as_deref(), Some("gen3"));
        assert_eq!(b_gen3, b"RAW_ASSET_V2_UPDATED");

        let _ = stop.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&root);
    });
}
