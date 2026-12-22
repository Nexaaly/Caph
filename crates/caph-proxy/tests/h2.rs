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

#[test]
fn h2_static_fast_path_parity_mixed_streams_table_updates_multiport_gates_and_reload() {
    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    use caph_codec::base64::pem;
    use caph_http::{
        h2::{PREFACE, frame, setting},
        hpack::{Decoder, Encoder, FieldList},
        io::{flush, read_buf, write_all},
    };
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

    type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;
    type StreamResponses = BTreeMap<u32, (HeaderPairs, Vec<u8>, bool)>;

    struct H2Client {
        tls: caph_tls::TlsStream<TcpStream, rustls::ClientConnection>,
        enc: Encoder,
        dec: Decoder,
        rx: Vec<u8>,
        next_stream: u32,
        responses: StreamResponses,
    }

    impl H2Client {
        async fn connect(
            addr: std::net::SocketAddr,
            cfg: Arc<rustls::ClientConfig>,
            sni: &str,
        ) -> Self {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls =
                caph_tls::stream::connect(tcp, cfg, ServerName::try_from(sni.to_owned()).unwrap())
                    .await
                    .unwrap();
            assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            write_all(&mut tls, &init).await.unwrap();
            flush(&mut tls).await.unwrap();
            Self {
                tls,
                enc: Encoder::new(),
                dec: Decoder::new(4096),
                rx: Vec::new(),
                next_stream: 1,
                responses: BTreeMap::new(),
            }
        }

        fn next_id(&mut self) -> u32 {
            let id = self.next_stream;
            self.next_stream += 2;
            id
        }

        async fn send_request(
            &mut self,
            method: &str,
            authority: &str,
            path: &str,
            extra: &[(&[u8], &[u8])],
        ) -> u32 {
            let sid = self.next_id();
            let mut fields: Vec<(&[u8], &[u8])> = vec![
                (b":method", method.as_bytes()),
                (b":scheme", b"https"),
                (b":authority", authority.as_bytes()),
                (b":path", path.as_bytes()),
            ];
            fields.extend_from_slice(extra);
            let mut block = Vec::new();
            self.enc.encode(fields.into_iter(), &mut block);
            let mut wire = Vec::new();
            frame::headers(&mut wire, sid, &block, true, 16_384);
            write_all(&mut self.tls, &wire).await.unwrap();
            flush(&mut self.tls).await.unwrap();
            sid
        }

        async fn send_header_table_size(&mut self, size: u32) {
            let mut wire = Vec::new();
            frame::settings(&mut wire, &[(setting::HEADER_TABLE_SIZE, size)]);
            write_all(&mut self.tls, &wire).await.unwrap();
            flush(&mut self.tls).await.unwrap();
        }

        async fn recv_stream(&mut self, stream: u32) -> (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                while self.rx.len() >= frame::HEADER_LEN {
                    let hdr =
                        frame::FrameHeader::parse(self.rx[..frame::HEADER_LEN].try_into().unwrap());
                    let end = frame::HEADER_LEN + hdr.length as usize;
                    if end > self.rx.len() {
                        break;
                    }
                    let payload = self.rx[frame::HEADER_LEN..end].to_vec();
                    self.rx.drain(..end);
                    match hdr.kind {
                        frame::SETTINGS if !hdr.has(frame::ACK) => {
                            let mut ack = Vec::new();
                            frame::settings_ack(&mut ack);
                            write_all(&mut self.tls, &ack).await.unwrap();
                            flush(&mut self.tls).await.unwrap();
                        }
                        frame::HEADERS => {
                            let mut list = FieldList::default();
                            self.dec
                                .decode(&payload, 64 * 1024, &mut list)
                                .expect("HPACK decode must stay bit-exact");
                            let entry = self.responses.entry(hdr.stream).or_default();
                            entry.0 = list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                            if hdr.has(frame::END_STREAM) {
                                entry.2 = true;
                            }
                        }
                        frame::DATA => {
                            let entry = self.responses.entry(hdr.stream).or_default();
                            entry.1.extend_from_slice(&payload);
                            if hdr.has(frame::END_STREAM) {
                                entry.2 = true;
                            }
                        }
                        _ => {}
                    }
                }
                if self.responses.get(&stream).is_some_and(|r| r.2) {
                    let (h, b, _) = self.responses.remove(&stream).unwrap();
                    return (h, b);
                }
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(!left.is_zero(), "timed out waiting for H2 stream {stream}");
                let n = tokio::time::timeout(left, read_buf(&mut self.tls, &mut self.rx))
                    .await
                    .expect("H2 read timeout")
                    .unwrap();
                assert!(n > 0, "unexpected EOF waiting for H2 stream {stream}");
            }
        }
    }

    fn header_map(headers: &[(Vec<u8>, Vec<u8>)]) -> BTreeMap<String, String> {
        headers
            .iter()
            .filter(|(n, _)| n != b"date")
            .map(|(n, v)| {
                (
                    String::from_utf8_lossy(n).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect()
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!("caph-h2-fast-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let www = dir.join("www");
        std::fs::create_dir_all(&www).unwrap();

        let plain_js = b"console.log('h2 e2e static fast path');\n".repeat(30);
        let br_js = caph_codec::brotli::brotli(&plain_js, caph_codec::zstd::Level::Fast);
        let gz_js = caph_codec::gzip::gzip(&plain_js);
        let dyn_html = b"<article>dynamic zstd compress over h2</article>\n".repeat(40);
        std::fs::write(www.join("app.js"), &plain_js).unwrap();
        std::fs::write(www.join("app.js.br"), &br_js).unwrap();
        std::fs::write(www.join("app.js.gz"), &gz_js).unwrap();
        std::fs::write(www.join("dyn.html"), &dyn_html).unwrap();
        std::fs::write(www.join("rewritten.txt"), b"H2_REWRITTEN").unwrap();

        let issued_a =
            selfsigned::generate(&["site-a.test"], Duration::from_secs(3600), &[]).unwrap();
        let issued_b =
            selfsigned::generate(&["site-b.test"], Duration::from_secs(3600), &[]).unwrap();
        let cert_a = dir.join("a.pem");
        let key_a = dir.join("a.key");
        let cert_b = dir.join("b.pem");
        let key_b = dir.join("b.key");
        std::fs::write(&cert_a, pem("CERTIFICATE", &issued_a.cert_der)).unwrap();
        std::fs::write(&key_a, pem("PRIVATE KEY", &issued_a.key_pkcs8)).unwrap();
        std::fs::write(&cert_b, pem("CERTIFICATE", &issued_b.cert_der)).unwrap();
        std::fs::write(&key_b, pem("PRIVATE KEY", &issued_b.key_pkcs8)).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(issued_a.cert_der)).unwrap();
        roots.add(CertificateDer::from(issued_b.cert_der)).unwrap();
        let h2_cfg = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();

        let make_cfg = |rev: &str| {
            let caphfile = format!(
                "{{\n  access_log off\n}}\n\
                 https://site-a.test:8443, https://site-a.test:8444 {{\n  \
                   tls {ca} {ka}\n  \
                   header X-Rev {rev}\n  \
                   encode zstd gzip\n  \
                   rewrite /go /rewritten.txt\n  \
                   files {www}\n\
                 }}\n\
                 https://site-b.test:8443 {{\n  \
                   tls {cb} {kb}\n  \
                   rateLimit 1/1m {{\n    burst 1\n  }}\n  \
                   files {www}\n\
                 }}\n",
                ca = cert_a.display(),
                ka = key_a.display(),
                cb = cert_b.display(),
                kb = key_b.display(),
                www = www.display(),
            );
            caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap()
        };

        let shared = Shared::new(make_cfg("r1")).unwrap();
        // Enable Alt-Svc ONLY on :8443, NOT on :8444 (same site / FileCacheKey!).
        shared.set_alt_svc(8443, Some(caph_proxy::h3::alt_svc(8443)));

        let l8443 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a8443 = l8443.local_addr().unwrap();
        let l8444 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a8444 = l8444.local_addr().unwrap();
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

        let mut c8443 = H2Client::connect(a8443, Arc::clone(&h2_cfg), "site-a.test").await;

        // 1. Cold vs warm GET & HEAD parity across br, gzip, identity on :8443.
        let mut br_etag = String::new();
        for &(ae, expected_ce, expected_body) in &[
            ("br;q=1, gzip;q=0.8", Some("br"), br_js.as_slice()),
            ("gzip", Some("gzip"), gz_js.as_slice()),
            ("", None, plain_js.as_slice()),
        ] {
            let extra: Vec<(&[u8], &[u8])> = if ae.is_empty() {
                vec![]
            } else {
                vec![(b"accept-encoding", ae.as_bytes())]
            };
            let s1 = c8443
                .send_request("GET", "site-a.test", "/app.js", &extra)
                .await;
            let (h1, b1) = c8443.recv_stream(s1).await;
            let m1 = header_map(&h1);
            assert_eq!(m1.get(":status").map(String::as_str), Some("200"));
            assert_eq!(m1.get("content-encoding").map(String::as_str), expected_ce);
            assert_eq!(
                m1.get("strict-transport-security").map(String::as_str),
                Some("max-age=31536000")
            );
            assert_eq!(
                m1.get("alt-svc").map(String::as_str),
                Some("h3=\":8443\"; ma=86400")
            );
            assert_eq!(m1.get("x-rev").map(String::as_str), Some("r1"));
            assert_eq!(b1, expected_body);
            if expected_ce == Some("br") {
                br_etag = m1["etag"].clone();
            }

            // Warm GET: exact header-for-header + body parity.
            let s2 = c8443
                .send_request("GET", "site-a.test", "/app.js", &extra)
                .await;
            let (h2, b2) = c8443.recv_stream(s2).await;
            assert_eq!(header_map(&h2), m1);
            assert!(h2.iter().any(|(n, _)| n == b"date"));
            assert_eq!(b2, b1);

            // Warm HEAD: exact header-for-header parity + empty body.
            let sh = c8443
                .send_request("HEAD", "site-a.test", "/app.js", &extra)
                .await;
            let (hh, bh) = c8443.recv_stream(sh).await;
            assert_eq!(header_map(&hh), m1);
            assert!(bh.is_empty());
        }

        // 2. Interleaved fast + slow (404, 304, 206, dynamic compress, rewrite, non-canonical)
        // with SETTINGS_HEADER_TABLE_SIZE updates on the SAME H2 connection!
        c8443.send_header_table_size(1024).await;
        let s404 = c8443
            .send_request("GET", "site-a.test", "/missing", &[])
            .await;
        let s_fast1 = c8443
            .send_request(
                "GET",
                "site-a.test",
                "/app.js",
                &[(b"accept-encoding", b"br")],
            )
            .await;
        c8443.send_header_table_size(0).await;
        let s304 = c8443
            .send_request(
                "GET",
                "site-a.test",
                "/app.js",
                &[
                    (b"accept-encoding", b"br"),
                    (b"if-none-match", br_etag.as_bytes()),
                ],
            )
            .await;
        let s_fast2 = c8443
            .send_request(
                "GET",
                "site-a.test",
                "/app.js",
                &[(b"accept-encoding", b"br")],
            )
            .await;
        c8443.send_header_table_size(4096).await;
        let s206 = c8443
            .send_request(
                "GET",
                "site-a.test",
                "/app.js",
                &[(b"accept-encoding", b"br"), (b"range", b"bytes=0-6")],
            )
            .await;
        let s_dyn = c8443
            .send_request(
                "GET",
                "site-a.test",
                "/dyn.html",
                &[(b"accept-encoding", b"zstd")],
            )
            .await;
        let s_rw = c8443.send_request("GET", "site-a.test", "/go", &[]).await;
        let s_nc = c8443
            .send_request("GET", "site-a.test", "/sub/../app.js", &[])
            .await;

        assert_eq!(
            header_map(&c8443.recv_stream(s404).await.0)[":status"],
            "404"
        );
        assert_eq!(c8443.recv_stream(s_fast1).await.1, br_js);
        let (h304, b304) = c8443.recv_stream(s304).await;
        assert_eq!(header_map(&h304)[":status"], "304");
        assert!(b304.is_empty());
        assert_eq!(c8443.recv_stream(s_fast2).await.1, br_js);
        let (h206, b206) = c8443.recv_stream(s206).await;
        assert_eq!(header_map(&h206)[":status"], "206");
        assert_eq!(b206, &plain_js[..7]);
        let (hdyn, bdyn) = c8443.recv_stream(s_dyn).await;
        assert_eq!(
            header_map(&hdyn)
                .get("content-encoding")
                .map(String::as_str),
            Some("zstd")
        );
        assert!(bdyn.len() < dyn_html.len());
        assert_eq!(c8443.recv_stream(s_rw).await.1, b"H2_REWRITTEN");
        assert_eq!(c8443.recv_stream(s_nc).await.1, plain_js);

        // 3. Multi-port isolation: :8444 shares site-a's warmed cache and MUST NOT emit Alt-Svc!
        let mut c8444 = H2Client::connect(a8444, Arc::clone(&h2_cfg), "site-a.test").await;
        let s44 = c8444
            .send_request(
                "GET",
                "site-a.test",
                "/app.js",
                &[(b"accept-encoding", b"br")],
            )
            .await;
        let (h44, b44) = c8444.recv_stream(s44).await;
        let m44 = header_map(&h44);
        assert_eq!(m44[":status"], "200");
        assert_eq!(b44, br_js);
        assert!(
            !m44.contains_key("alt-svc"),
            ":8444 must never inherit :8443 Alt-Svc: {m44:?}"
        );
        assert_eq!(
            m44.get("strict-transport-security").map(String::as_str),
            Some("max-age=31536000")
        );

        // 4. SNI mismatch (site-a cert vs site-b authority -> distinct certs -> 421!).
        let s421 = c8443
            .send_request("GET", "site-b.test", "/app.js", &[])
            .await;
        let (h421, _) = c8443.recv_stream(s421).await;
        assert_eq!(header_map(&h421)[":status"], "421");

        // 5. rateLimit gate on site-b.test: 1st request 200, 2nd request 429!
        let mut cb = H2Client::connect(a8443, Arc::clone(&h2_cfg), "site-b.test").await;
        let sb1 = cb.send_request("GET", "site-b.test", "/app.js", &[]).await;
        assert_eq!(header_map(&cb.recv_stream(sb1).await.0)[":status"], "200");
        let sb2 = cb.send_request("GET", "site-b.test", "/app.js", &[]).await;
        assert_eq!(header_map(&cb.recv_stream(sb2).await.0)[":status"], "429");

        // 6. Stale entry (> 1s) revalidates against disk and serves updated bytes!
        let updated = b"UPDATED_H2_DISK_CONTENT";
        let tmp = www.join("app.js.tmp");
        std::fs::write(&tmp, updated).unwrap();
        std::fs::rename(&tmp, www.join("app.js")).unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let sfresh = c8444
            .send_request("GET", "site-a.test", "/app.js", &[])
            .await;
        let (hfresh, bfresh) = c8444.recv_stream(sfresh).await;
        assert_eq!(header_map(&hfresh)[":status"], "200");
        assert_eq!(bfresh, updated);

        // 7. Config reload refreshes Driver.runtime and serves updated `X-Rev: r2`!
        shared.reload(make_cfg("r2")).unwrap();
        let srel = c8444
            .send_request("GET", "site-a.test", "/app.js", &[])
            .await;
        let (hrel, brel) = c8444.recv_stream(srel).await;
        let mrel = header_map(&hrel);
        assert_eq!(mrel[":status"], "200");
        assert_eq!(mrel.get("x-rev").map(String::as_str), Some("r2"));
        assert_eq!(brel, updated);

        let _ = stop.send(true);
        let _ = std::fs::remove_dir_all(&dir);
    });
}
