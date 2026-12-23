//! Inline HTTP/3 static fast-path parity, sidecars, bailout gates, and
//! `RateWatch` slow-read metering tests.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::AtomicBool},
    task::Context,
    time::{Duration, Instant},
};

use caph_http::h3::code;
use tokio::sync::watch;

use super::{
    Harness, MockBatchSocket, TestClient, counting_waker, decode_h3_response, h3_control_settings,
    h3_control_settings_with_max, h3_headers, run_rt,
};
use crate::{
    h3::{PortGroup, RetryPolicy, reactor::Reactor},
    runtime::Shared as Server,
};

fn normalize_headers(mut h: BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    // `date` can tick across a 1-second boundary between slow and fast requests.
    if let Some(dates) = h.get_mut("date") {
        assert_eq!(dates.len(), 1);
        assert_eq!(dates[0].len(), 29);
        assert!(dates[0].ends_with(" GMT"));
        dates[0] = "<DATE>".into();
    }
    h
}

async fn request_stream(
    h: &mut Harness,
    stream_id: u64,
    fields: &[(&str, &str)],
) -> (BTreeMap<String, Vec<String>>, Vec<u8>) {
    let req = h3_headers(fields);
    h.client.send_stream(stream_id, &req, true);
    for _ in 0..80 {
        h.pump().await;
        if h.client
            .streams
            .get(&stream_id)
            .is_some_and(|(_, fin)| *fin)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (wire, fin) = h
        .client
        .streams
        .get(&stream_id)
        .unwrap_or_else(|| panic!("response missing for stream {stream_id}"));
    assert!(*fin, "stream {stream_id} must end with FIN");
    decode_h3_response(wire)
}

#[test]
fn h3_fast_path_exact_parity_sidecars_head_empty_and_bailout_gates() {
    run_rt(async {
        let dir = super::TempDir(
            std::env::temp_dir().join(format!("caph-h3-fast-parity-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&dir.0);
        let www = dir.0.join("www");
        std::fs::create_dir_all(&www).unwrap();

        let js_plain = b"console.log('hello h3 fast path');\n".repeat(40);
        let js_br = b"PRECOMPRESSED_BR_BYTES_1234567890".repeat(20);
        let js_gz = b"PRECOMPRESSED_GZ_BYTES_0987654321".repeat(20);
        let js_zst = b"PRECOMPRESSED_ZST_BYTES_ABCDEFGH".repeat(20);
        let dyn_txt = b"dynamic compression candidate body text ".repeat(30);

        std::fs::write(www.join("app.js"), &js_plain).unwrap();
        std::fs::write(www.join("app.js.br"), &js_br).unwrap();
        std::fs::write(www.join("app.js.gz"), &js_gz).unwrap();
        std::fs::write(www.join("app.js.zst"), &js_zst).unwrap();
        std::fs::write(www.join("empty.txt"), b"").unwrap();
        std::fs::write(www.join("dyn.txt"), &dyn_txt).unwrap();

        let issued =
            caph_tls::selfsigned::generate(&["h3.test"], Duration::from_secs(3600), &[]).unwrap();
        std::fs::write(
            dir.0.join("cert.pem"),
            caph_codec::base64::pem("CERTIFICATE", &issued.cert_der),
        )
        .unwrap();
        std::fs::write(
            dir.0.join("key.pem"),
            caph_codec::base64::pem("PRIVATE KEY", &issued.key_pkcs8),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(issued.cert_der))
            .unwrap();
        let client_tls = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();

        let d = dir.0.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n  accessLog off\n}}\n\
             h3.test {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               responseHeader X-Static \"ok\"\n\
               compress zstd br gzip\n\
               serveFiles {d}/www\n\
             }}\n"
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let server = Server::new(config).unwrap();

        let socket = MockBatchSocket::new(false);
        let mut client = Box::new(TestClient::with_window(client_tls, 8 << 20, 4 << 20));
        let remote = "127.0.0.1:51000".parse().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (port_shared, mut rxs) = PortGroup::create(1);
        let rx_slot = Arc::new(Mutex::new(rxs.pop()));
        let gso_flag = Arc::new(AtomicBool::new(true));
        let mut reactor = Box::new(Reactor::new(
            Arc::clone(&server),
            socket.clone(),
            8443,
            0,
            port_shared,
            Some(rx_slot),
            stop_rx,
            None,
            caph_obs::tasks::Heartbeat::detached(),
            RetryPolicy::Never,
            Some(Arc::clone(&gso_flag)),
        ));
        while let Some(d) = client.datagram() {
            socket.push_rx(remote, d);
        }
        let (_, waker) = counting_waker();
        let _ = reactor.poll(&mut Context::from_waker(&waker));

        let mut h = Box::new(Harness {
            dir,
            server,
            socket,
            client,
            reactor,
            _stop_tx: stop_tx,
            remote,
            gso_flag,
        });
        h.establish_h3().await;

        let mut next_stream = 0u64;
        let mut alloc_stream = || {
            let id = next_stream;
            next_stream += 4;
            id
        };

        // 1. Parity across plain identity, .br, .gz, .zst sidecars, HEAD, and empty.txt.
        // First request per variant warms FILE_CACHE (slow path -> traces "h3 request stream=").
        // Second request MUST answer inline on the fast path (NO "h3 request stream=" trace!)
        // with 100% identical headers and body bytes!
        let cases: &[(&str, &str, Option<&str>, &[u8])] = &[
            ("GET", "/app.js", None, &js_plain),
            ("GET", "/app.js", Some("br"), &js_br),
            ("GET", "/app.js", Some("gzip"), &js_gz),
            ("GET", "/app.js", Some("zstd"), &js_zst),
            ("HEAD", "/app.js", Some("br"), b""),
            ("HEAD", "/app.js", None, b""),
            ("GET", "/empty.txt", None, b""),
        ];

        let mut saved_etag = String::new();
        for &(method, path, ae, expected_body) in cases {
            let mut fields = vec![
                (":method", method),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", path),
            ];
            if let Some(ae) = ae {
                fields.push(("accept-encoding", ae));
            }
            let s1 = alloc_stream();
            let (h1, b1) = request_stream(&mut h, s1, &fields).await;
            assert_eq!(b1, expected_body, "warm {method} {path} ae={ae:?}");
            assert_eq!(
                h1.get(":status").map(Vec::as_slice),
                Some(&["200".into()][..])
            );
            assert_eq!(
                h1.get("x-static").map(Vec::as_slice),
                Some(&["ok".into()][..])
            );
            assert!(!h1.contains_key("alt-svc"), "H3 never sends Alt-Svc");
            if method == "GET" && path == "/app.js" && ae.is_none() {
                saved_etag = h1["etag"][0].clone();
            }

            let s2 = alloc_stream();
            let (h2, b2) = request_stream(&mut h, s2, &fields).await;
            assert_eq!(
                normalize_headers(h1),
                normalize_headers(h2),
                "fast vs slow header parity for {method} {path} ae={ae:?}"
            );
            assert_eq!(
                b2, expected_body,
                "fast vs slow body parity for {method} {path} ae={ae:?}"
            );
            let trace = h.conn().quic.trace().render();
            assert!(
                !trace.contains(&format!("h3 request stream={s2} ")),
                "second request on stream {s2} ({method} {path} ae={ae:?}) must take inline fast path, not spawn slow task!\n{trace}"
            );
        }

        // 2. Conditional If-None-Match -> bails out to slow path -> 304 Not Modified.
        let s_304 = alloc_stream();
        let (h_304, b_304) = request_stream(
            &mut h,
            s_304,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/app.js"),
                ("if-none-match", &saved_etag),
            ],
        )
        .await;
        assert_eq!(
            h_304.get(":status").map(Vec::as_slice),
            Some(&["304".into()][..])
        );
        assert!(b_304.is_empty());

        // 3. Range -> bails out to slow path -> 206 Partial Content.
        let s_206 = alloc_stream();
        let (h_206, b_206) = request_stream(
            &mut h,
            s_206,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/app.js"),
                ("range", "bytes=0-15"),
            ],
        )
        .await;
        assert_eq!(
            h_206.get(":status").map(Vec::as_slice),
            Some(&["206".into()][..])
        );
        assert_eq!(b_206, &js_plain[..16]);

        // 4. Dynamic compression candidate (no sidecar on disk + compress enabled) ->
        //    bails out to slow path and dynamically compresses.
        let s_dyn_warm = alloc_stream();
        let (h_dw, _) = request_stream(
            &mut h,
            s_dyn_warm,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/dyn.txt"),
                ("accept-encoding", "gzip"),
            ],
        )
        .await;
        assert_eq!(
            h_dw.get("content-encoding").map(Vec::as_slice),
            Some(&["gzip".into()][..])
        );
        let s_dyn_2 = alloc_stream();
        let (h_d2, b_d2) = request_stream(
            &mut h,
            s_dyn_2,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/dyn.txt"),
                ("accept-encoding", "gzip"),
            ],
        )
        .await;
        assert_eq!(
            h_d2.get("content-encoding").map(Vec::as_slice),
            Some(&["gzip".into()][..])
        );
        assert!(!b_d2.is_empty());
        assert!(
            h.conn()
                .quic
                .trace()
                .render()
                .contains(&format!("h3 request stream={s_dyn_2} ")),
            "dynamic compression must bail to slow path"
        );
    });
}

#[test]
fn h3_fast_path_bails_on_access_log_rate_limit_and_peer_max_field_section() {
    // (a) accessLog on alone forces slow path even on a warm cached file.
    run_rt(async {
        let mut h = Harness::with_config(
            "  accessLog on",
            "",
            MockBatchSocket::new(false),
            4 << 20,
            4 << 20,
        );
        let www = h.dir.0.join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("a.txt"), b"hello").unwrap();
        let d = h.dir.0.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n  accessLog on\n}}\n\
             h3.test {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               serveFiles {d}/www\n\
             }}\n"
        );
        h.server
            .reload(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
            .unwrap();
        h.establish_h3().await;

        let _ = request_stream(
            &mut h,
            0,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/a.txt"),
            ],
        )
        .await;
        let (h2, b2) = request_stream(
            &mut h,
            4,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/a.txt"),
            ],
        )
        .await;
        assert_eq!(
            h2.get(":status").map(Vec::as_slice),
            Some(&["200".into()][..])
        );
        assert_eq!(b2, b"hello");
        assert!(
            h.conn()
                .quic
                .trace()
                .render()
                .contains("h3 request stream=4 "),
            "accessLog on must bail to slow path on warm hit"
        );
    });

    // (b) rateLimit alone (with accessLog off) forces slow path and enforces 429.
    run_rt(async {
        let mut h = Harness::with_config(
            "  accessLog off",
            "",
            MockBatchSocket::new(false),
            4 << 20,
            4 << 20,
        );
        let www = h.dir.0.join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("a.txt"), b"hello").unwrap();
        let d = h.dir.0.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n  accessLog off\n}}\n\
             h3.test {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               rateLimit 1/1m {{\n\
                 burst 1\n\
               }}\n\
               serveFiles {d}/www\n\
             }}\n"
        );
        h.server
            .reload(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
            .unwrap();
        h.establish_h3().await;

        let (h1, b1) = request_stream(
            &mut h,
            0,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/a.txt"),
            ],
        )
        .await;
        assert_eq!(
            h1.get(":status").map(Vec::as_slice),
            Some(&["200".into()][..])
        );
        assert_eq!(b1, b"hello");

        // Second request must hit rateLimit -> 429 (cannot bypass via fast path!).
        let (h2, _) = request_stream(
            &mut h,
            4,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/a.txt"),
            ],
        )
        .await;
        assert_eq!(
            h2.get(":status").map(Vec::as_slice),
            Some(&["429".into()][..])
        );
    });

    // (c) Tiny peer SETTINGS_MAX_FIELD_SECTION_SIZE forces fast-path bailout.
    run_rt(async {
        let mut h = Harness::with_config(
            "  accessLog off",
            "",
            MockBatchSocket::new(false),
            4 << 20,
            4 << 20,
        );
        let www = h.dir.0.join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("a.txt"), b"hello").unwrap();
        let d = h.dir.0.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n  accessLog off\n}}\n\
             h3.test {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               serveFiles {d}/www\n\
             }}\n"
        );
        h.server
            .reload(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
            .unwrap();
        h.pump().await;
        assert!(h.conn().quic.is_established());
        // Advertise tiny MAX_FIELD_SECTION_SIZE = 100 B (smaller than static response headers).
        // Both inline fast path and slow path (`H3Conn::apply`) MUST refuse to
        // emit oversized HEADERS frames and reset the stream with INTERNAL_ERROR.
        h.client
            .send_stream(2, &h3_control_settings_with_max(100), false);
        h.pump().await;

        let req0 = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/a.txt"),
        ]);
        h.client.send_stream(0, &req0, true);
        let req4 = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/a.txt"),
        ]);
        h.client.send_stream(4, &req4, true);
        for _ in 0..80 {
            h.pump().await;
            if h.client.resets.iter().any(|&(s, _)| s == 0)
                && h.client.resets.iter().any(|&(s, _)| s == 4)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            h.client.resets.contains(&(0, code::INTERNAL_ERROR))
                && h.client.resets.contains(&(4, code::INTERNAL_ERROR)),
            "tiny peer_max_field_section must reset streams instead of sending oversized headers: {:?}",
            h.client.resets
        );
        assert!(
            !h.client.streams.contains_key(&0) && !h.client.streams.contains_key(&4),
            "no oversized HEADERS bytes may be transmitted"
        );
        assert!(
            h.conn()
                .quic
                .trace()
                .render()
                .contains("h3 request stream=4 "),
            "tiny peer_max_field_section must bail out of inline fast path"
        );
    });
}

#[test]
fn inline_fast_path_response_enforces_rate_watch_slow_read() {
    run_rt(async {
        let mut h = Harness::with_config(
            "  accessLog off\n  timeouts {\n    idle 10s\n    bodyIdle 400ms\n    minBodyRate 4KiB/s\n  }",
            "",
            MockBatchSocket::new(false),
            4 << 20,
            4 << 20,
        );
        let www = h.dir.0.join("www");
        let payload = vec![b'X'; 32 * 1024];
        std::fs::write(www.join("static.bin"), &payload).unwrap();
        let d = h.dir.0.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n  accessLog off\n  timeouts {{\n    idle 10s\n    bodyIdle 400ms\n    minBodyRate 4KiB/s\n  }}\n}}\n\
             h3.test {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               serveFiles {d}/www\n\
             }}\n"
        );
        h.server
            .reload(caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap())
            .unwrap();
        h.establish_h3().await;

        // Warm FILE_CACHE on stream 0.
        let (_, body) = request_stream(
            &mut h,
            0,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h3.test"),
                (":path", "/static.bin"),
            ],
        )
        .await;
        assert_eq!(body, payload);

        // Now connect a second zero-window slow-read client on the SAME reactor
        // (sharing thread-local FILE_CACHE!), so stream 0 hits the inline fast path!
        let mut roots = rustls::RootCertStore::empty();
        let cert_pem = std::fs::read_to_string(h.dir.0.join("cert.pem")).unwrap();
        let b64: String = cert_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = caph_codec::base64::decode(&b64).unwrap();
        roots
            .add(rustls::pki_types::CertificateDer::from(der))
            .unwrap();
        let client_tls = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();

        let mut slow = Box::new(TestClient::with_window(client_tls, 256 * 1024, 0));
        let slow_remote = "127.0.0.1:52000".parse().unwrap();
        let (_, waker) = counting_waker();

        for _ in 0..80 {
            while let Some(d) = slow.datagram() {
                h.socket.push_rx(slow_remote, d);
            }
            let _ = h.reactor.poll(&mut Context::from_waker(&waker));
            for (to, d) in h.socket.take_sent() {
                if to == slow_remote {
                    slow.receive(d);
                }
            }
            if !slow.tls.is_handshaking() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!slow.tls.is_handshaking());
        slow.send_stream(2, &h3_control_settings(), false);
        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/static.bin"),
        ]);
        slow.send_stream(0, &req, true);

        let started = Instant::now();
        while slow.closed.is_none() && started.elapsed() < Duration::from_secs(2) {
            slow.send_ping();
            while let Some(d) = slow.datagram() {
                h.socket.push_rx(slow_remote, d);
            }
            let _ = h.reactor.poll(&mut Context::from_waker(&waker));
            for (to, d) in h.socket.take_sent() {
                if to == slow_remote {
                    slow.receive(d);
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(
            slow.closed,
            Some(code::EXCESSIVE_LOAD),
            "inline fast-path response must still enforce RateWatch slow-read defense"
        );
    });
}

#[test]
fn baseline_h3_inline_module_uses_static_qpack_indices_inline_send_and_zero_pending_headers() {
    use caph_http::h3::frame::{FrameReader, Item, kind};
    use caph_quic::streams::{INLINE_SEND_CAP, SendStream};

    struct BaselineText;
    impl crate::module::Module for BaselineText {
        fn needs_headers(&self) -> bool {
            false
        }

        fn handle(
            &self,
            req: &crate::module::ModuleRequest<'_>,
            resp: &mut crate::module::ModuleResponse,
        ) {
            resp.set_status(200);
            resp.set_content_type(b"text/plain");
            if req.path != b"/empty" {
                resp.set_body(b"55");
            }
        }
    }

    struct BaselineJson;
    impl crate::module::Module for BaselineJson {
        fn needs_headers(&self) -> bool {
            false
        }

        fn handle(
            &self,
            _req: &crate::module::ModuleRequest<'_>,
            resp: &mut crate::module::ModuleResponse,
        ) {
            resp.set_status(200);
            resp.set_content_type(b"application/json");
            resp.set_body(br#"{"sum":55}"#);
        }
    }

    run_rt(async {
        let dir = super::TempDir(
            std::env::temp_dir().join(format!("caph-h3-baseline-mod-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();

        let issued =
            caph_tls::selfsigned::generate(&["h3.test"], Duration::from_secs(3600), &[]).unwrap();
        std::fs::write(
            dir.0.join("cert.pem"),
            caph_codec::base64::pem("CERTIFICATE", &issued.cert_der),
        )
        .unwrap();
        std::fs::write(
            dir.0.join("key.pem"),
            caph_codec::base64::pem("PRIVATE KEY", &issued.key_pkcs8),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(issued.cert_der))
            .unwrap();
        let client_tls = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();

        let d = dir.0.display();
        let caphfile = format!(
            "{{\n  https_port 8443\n  accessLog off\n}}\n\
             h3.test {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               module /baseline /empty baseline_text\n\
               module /json baseline_json\n\
             }}\n"
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let mut modules = crate::module::ModuleRegistry::new();
        modules.register("baseline_text", Arc::new(BaselineText));
        modules.register("baseline_json", Arc::new(BaselineJson));
        let server = Server::new_with_modules(config, modules).unwrap();

        let socket = MockBatchSocket::new(false);
        let mut client = Box::new(TestClient::with_window(client_tls, 8 << 20, 4 << 20));
        let remote = "127.0.0.1:51100".parse().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (port_shared, mut rxs) = PortGroup::create(1);
        let rx_slot = Arc::new(Mutex::new(rxs.pop()));
        let gso_flag = Arc::new(AtomicBool::new(true));
        let mut reactor = Box::new(Reactor::new(
            Arc::clone(&server),
            socket.clone(),
            8443,
            0,
            port_shared,
            Some(rx_slot),
            stop_rx,
            None,
            caph_obs::tasks::Heartbeat::detached(),
            RetryPolicy::Never,
            Some(Arc::clone(&gso_flag)),
        ));
        while let Some(d) = client.datagram() {
            socket.push_rx(remote, d);
        }
        let (_, waker) = counting_waker();
        let _ = reactor.poll(&mut Context::from_waker(&waker));

        let mut h = Box::new(Harness {
            dir,
            server,
            socket,
            client,
            reactor,
            _stop_tx: stop_tx,
            remote,
            gso_flag,
        });
        h.establish_h3().await;

        struct BaselineCase<'a> {
            stream_id: u64,
            path: &'a str,
            expected_ct_byte: u8,
            expected_cl_byte: Option<u8>,
            expected_body: &'a [u8],
            /// Exact non-date wire bytes (`HEADERS` prefix + QPACK prefix +
            /// `:status` + `content-type` + `content-length` + optional `DATA`).
            fixed_wire_bytes: usize,
        }
        let cases: &[BaselineCase<'_>] = &[
            BaselineCase {
                stream_id: 0,
                path: "/baseline",
                expected_ct_byte: 0xc0 | 53,
                expected_cl_byte: None,
                expected_body: b"55",
                // 2 (HEADERS hdr) + 2 (prefix) + 1 (:status) + 1 (ct) + 3 (cl:2) + 2 (DATA hdr) + 2 (body)
                fixed_wire_bytes: 13,
            },
            BaselineCase {
                stream_id: 4,
                path: "/empty",
                expected_ct_byte: 0xc0 | 53,
                expected_cl_byte: Some(0xc0 | 4),
                expected_body: b"",
                // 2 (HEADERS hdr) + 2 (prefix) + 1 (:status) + 1 (ct) + 1 (cl:0)
                fixed_wire_bytes: 7,
            },
            BaselineCase {
                stream_id: 8,
                path: "/json",
                expected_ct_byte: 0xc0 | 46,
                expected_cl_byte: None,
                expected_body: br#"{"sum":55}"#,
                // 2 (HEADERS hdr) + 2 (prefix) + 1 (:status) + 1 (ct) + 4 (cl:10) + 2 (DATA hdr) + 10 (body)
                fixed_wire_bytes: 22,
            },
        ];

        for case in cases {
            let BaselineCase {
                stream_id,
                path,
                expected_ct_byte,
                expected_cl_byte,
                expected_body,
                fixed_wire_bytes,
            } = *case;
            let (hdrs, body) = request_stream(
                &mut h,
                stream_id,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "h3.test"),
                    (":path", path),
                ],
            )
            .await;
            assert_eq!(body, expected_body, "body mismatch for {path}");
            assert_eq!(
                hdrs.get(":status").map(Vec::as_slice),
                Some(&["200".into()][..])
            );

            let (wire, fin) = h.client.streams.get(&stream_id).unwrap();
            assert!(*fin);
            let (_, date_len) = caph_http::qpack::http_date_qpack_field();
            // `date` Huffman length is 23..=25 B (1 B name ref + 1 B len + 21..=23 B Huffman),
            // tolerating a 1-second rollover between response encode and assertion.
            assert!(
                (fixed_wire_bytes + 23..=fixed_wire_bytes + 25).contains(&wire.len())
                    && wire.len() <= INLINE_SEND_CAP,
                "{path} wire len {} outside exact compact range {}..={} (date_len={date_len}, cap {INLINE_SEND_CAP})",
                wire.len(),
                fixed_wire_bytes + 23,
                fixed_wire_bytes + 25,
            );

            // Confirm SendStream keeps the full response wire bytes in SendBuf::Inline.
            let mut send = SendStream::new(1 << 16);
            send.write(wire);
            send.finish();
            assert!(
                send.is_inline(),
                "{path} wire ({} B) must stay SendBuf::Inline",
                wire.len()
            );

            // Confirm static QPACK 1-byte indices on the wire (no literal content-type!).
            let mut fr = FrameReader::default();
            fr.push(wire);
            let limit = caph_http::h3::H3Error::new(code::EXCESSIVE_LOAD, "");
            let Item::Frame {
                ty: kind::HEADERS,
                payload,
            } = fr.next(4096, limit).unwrap().unwrap()
            else {
                panic!("expected HEADERS frame for {path}");
            };
            assert_eq!(&payload[..3], &[0x00, 0x00, 0xc0 | 25]);
            assert_eq!(
                payload[3], expected_ct_byte,
                "{path} content-type must use 1-byte static index 0x{expected_ct_byte:02x}"
            );
            if let Some(cl_byte) = expected_cl_byte {
                assert_eq!(
                    payload[4], cl_byte,
                    "{path} content-length: 0 must use 1-byte static index 0x{cl_byte:02x}"
                );
            }
            assert!(!payload.windows(10).any(|w| w == b"text/plain"));
            assert!(!payload.windows(16).any(|w| w == b"application/json"));

            let trace = h.conn().quic.trace().render();
            assert!(
                !trace.contains(&format!("h3 request stream={stream_id} ")),
                "{path} stream {stream_id} must answer inline without spawning slow task"
            );
        }

        // Pump one extra ACK round-trip so all 3 bidi streams retire cleanly.
        h.pump().await;
        assert!(h.conn().outgoing.is_empty());
        assert!(h.conn().pending_headers.is_empty());
        assert!(!h.conn().quic.streams_ref().has_pending_bidi_send());
        assert!(!h.conn().quic.trace().batch_active());
    });
}

#[test]
fn reactor_rejects_draft_0xffa5_only_client_with_missing_extension_0x016d() {
    run_rt(async {
        let (_dir, server, client_tls) = super::test_server_with_global("  accessLog off", "");
        let socket = MockBatchSocket::new(false);
        let mut client = Box::new(TestClient::with_version(
            client_tls,
            rustls::quic::Version::V1Draft,
            4 << 20,
            4 << 20,
        ));
        let remote = "127.0.0.1:51200".parse().unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (port_shared, mut rxs) = PortGroup::create(1);
        let rx_slot = Arc::new(Mutex::new(rxs.pop()));
        let mut reactor = Box::new(Reactor::new(
            Arc::clone(&server),
            socket.clone(),
            8443,
            0,
            port_shared,
            Some(rx_slot),
            stop_rx,
            None,
            caph_obs::tasks::Heartbeat::detached(),
            RetryPolicy::Never,
            None,
        ));
        let (_, waker) = counting_waker();

        for _ in 0..16 {
            while let Some(d) = client.datagram() {
                socket.push_rx(remote, d);
            }
            let _ = reactor.poll(&mut Context::from_waker(&waker));
            for (_, d) in socket.take_sent() {
                client.receive(d);
            }
            if client.closed.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(
            client.closed,
            Some(0x016d),
            "draft-only 0xffa5 ClientHello must close with 0x016d (CRYPTO_ERROR + MissingExtension)"
        );
        assert!(
            client.tls.is_handshaking(),
            "handshake must never complete for draft-only 0xffa5 client"
        );
    });
}
