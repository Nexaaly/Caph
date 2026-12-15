//! HTTP/3 end to end over our own QUIC, using an independent client: curl
//! (ngtcp2 and nghttp3) against every handler, large bodies both ways,
//! compression, and multiplexing. Passes with a notice when curl lacks
//! HTTP/3.

mod common;

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use caph_proxy::{Shared, accept_loop, h3::RetryPolicy};
use common::{big, block_on, counting_upstream, run, shared, site, url};
use tokio::{net::TcpListener, sync::watch};

/// Serves the site over QUIC (with `retry`) and, on the same live state, over TCP.
async fn start_with_retry(shared: &Arc<Shared>, retry: RetryPolicy) -> (SocketAddr, SocketAddr) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let quic = socket.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(caph_proxy::h3::endpoint_with_retry(
        Arc::clone(shared),
        socket,
        8443,
        stopped.clone(),
        retry,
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

/// Serves the site over QUIC and, on the same live state, over TCP.
async fn start(shared: &Arc<Shared>) -> (SocketAddr, SocketAddr) {
    start_with_retry(shared, RetryPolicy::Auto).await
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

/// Builds a 1200-byte padded QUIC v1 Initial datagram carrying `dcid`, `scid`,
/// and `token` (for exercising stateless Retry and `INVALID_TOKEN` paths).
fn padded_initial(dcid: &[u8], scid: &[u8], token: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1200);
    out.push(0xc1); // Initial, 2-byte pn
    out.extend_from_slice(&caph_quic::packet::VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    caph_quic::varint::write(&mut out, token.len() as u64);
    out.extend_from_slice(token);
    let length_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let pn_at = out.len();
    out.extend_from_slice(&[0, 0]);
    out.resize(1200, 0);
    caph_quic::packet::patch_length(&mut out, length_at, 1200 - pn_at);
    out
}

#[test]
fn curl_http3_completes_requests_across_mandatory_retry() {
    if !curl_has_http3() {
        common::skip("no curl with HTTP/3");
        return;
    }
    block_on(async {
        let site = site("h3-curl-retry");
        let upstream = counting_upstream().await;
        let shared = shared(&site, upstream);
        let (addr, _tcp) = start_with_retry(&shared, RetryPolicy::Always).await;
        let cert = site.0.join("cert.pem");

        // Verify a raw Initial without a token receives a valid stateless Retry
        // packet without consuming an admission slot.
        let probe_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let odcid = caph_quic::packet::ConnectionId::new(&[0x42; 8]).unwrap();
        let scid = caph_quic::packet::ConnectionId::new(&[0x24; 8]).unwrap();
        probe_sock
            .send_to(
                &padded_initial(odcid.as_slice(), scid.as_slice(), &[]),
                addr,
            )
            .await
            .unwrap();
        let mut reply = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), probe_sock.recv_from(&mut reply))
            .await
            .expect("Retry packet received")
            .unwrap();
        let parsed = caph_quic::retry::parse_retry_packet(&reply[..n], &odcid)
            .expect("valid RFC 9001 Retry packet");
        assert_eq!(parsed.dcid, scid);
        assert_ne!(parsed.scid, odcid);
        assert_eq!(
            shared.admission.open(),
            0,
            "Retry must hold no connection state"
        );

        // Real curl --http3-only completes GET, 3 MB transfer, and multiplexed requests.
        let out = curl(
            addr,
            &cert,
            &["-w", "\n%{http_version}", &url(addr, "/hello")],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "hello\n3");

        let out = curl(addr, &cert, &[&url(addr, "/big.bin")]).await;
        assert!(out == big(), "big file over Retry: {} bytes", out.len());
    });
}

#[test]
fn spoofed_initial_flood_triggers_auto_retry_without_exhausting_max_connections() {
    if !curl_has_http3() {
        common::skip("no curl with HTTP/3");
        return;
    }
    block_on(async {
        let site = site("h3-retry-flood");
        let d = site.0.display();
        // Low max_connections (10) so Auto Retry activates at 5 unvalidated
        // handshakes while leaving 5 free slots for genuine validated clients.
        let caphfile = format!(
            "{{\n  https_port 8443\n  max_connections 10\n  max_connections_per_ip off\n  \
             timeouts {{\n    read_header 10s\n  }}\n}}\n\
             localhost {{\n  tls {d}/cert.pem {d}/key.pem\n  respond /hello \"hello\"\n}}\n"
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let (addr, _tcp) = start_with_retry(&shared, RetryPolicy::Auto).await;
        let cert = site.0.join("cert.pem");

        let flood_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut retries_seen = 0usize;
        let mut saved_retry: Option<(Vec<u8>, caph_quic::packet::ConnectionId)> = None;
        let mut reply = [0u8; 256];

        // Send 30 spoofed padded Initials with distinct DCIDs and no token.
        // The first 5 fill the unvalidated threshold (auto_handshake_threshold(10) == 5);
        // the remaining 25 must receive stateless Retry packets and take 0 slots.
        for i in 0u64..30 {
            let dcid_bytes = (0x1000_0000_0000_0000u64 + i).to_be_bytes();
            let scid_bytes = (0x2000_0000_0000_0000u64 + i).to_be_bytes();
            let odcid = caph_quic::packet::ConnectionId::new(&dcid_bytes).unwrap();
            flood_sock
                .send_to(&padded_initial(&dcid_bytes, &scid_bytes, &[]), addr)
                .await
                .unwrap();
            // Wait briefly for the endpoint to process each packet in order.
            if i < 5 {
                for _ in 0..50 {
                    if shared.admission.open() > i as usize {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } else {
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), flood_sock.recv_from(&mut reply))
                        .await
                        .expect("spoofed Initial past threshold gets stateless Retry")
                        .unwrap();
                let parsed = caph_quic::retry::parse_retry_packet(&reply[..n], &odcid)
                    .expect("reply must be a valid Retry packet");
                assert_ne!(parsed.scid, odcid);
                if saved_retry.is_none() {
                    saved_retry = Some((parsed.token.to_vec(), parsed.scid));
                }
                retries_seen += 1;
            }
        }
        assert_eq!(retries_seen, 25);
        assert_eq!(
            shared.admission.open(),
            5,
            "spoofed Initial flood must not consume slots past Auto Retry threshold"
        );
        assert_eq!(shared.admission.stats().refused_total, 0);

        // Sending Initials with invalid tokens must also consume 0 slots and
        // receive compact stateless INVALID_TOKEN closes.
        let mut invalid_closes = 0usize;
        for i in 0u64..5 {
            let dcid_bytes = (0x3000_0000_0000_0000u64 + i).to_be_bytes();
            let scid_bytes = (0x4000_0000_0000_0000u64 + i).to_be_bytes();
            flood_sock
                .send_to(
                    &padded_initial(&dcid_bytes, &scid_bytes, b"bogus-retry-token"),
                    addr,
                )
                .await
                .unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), flood_sock.recv_from(&mut reply))
                    .await
                    .expect("invalid token gets stateless INVALID_TOKEN close")
                    .unwrap();
            assert!(n < 120, "stateless close must not amplify: {n} bytes");
            invalid_closes += 1;
        }
        assert_eq!(invalid_closes, 5);
        assert_eq!(
            shared.admission.open(),
            5,
            "invalid tokens must not consume max_connections"
        );

        // Presenting a captured valid token from the same IP on a DIFFERENT
        // UDP source port must be rejected statelessly with INVALID_TOKEN
        // (RFC 9000 section 8.1.4) without consuming a slot or burning the token.
        let (captured_token, captured_scid) = saved_retry.expect("captured Retry token");
        let other_port_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let replay_pkt = padded_initial(captured_scid.as_slice(), &[0x77; 8], &captured_token);
        other_port_sock.send_to(&replay_pkt, addr).await.unwrap();
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            other_port_sock.recv_from(&mut reply),
        )
        .await
        .expect("wrong-port token gets stateless INVALID_TOKEN close")
        .unwrap();
        assert!(n < 120, "wrong-port close must be compact: {n} bytes");
        assert_eq!(
            shared.admission.open(),
            5,
            "wrong-port token must not consume a slot"
        );

        // Redeeming the same captured token from the original socket (same IP
        // and UDP source port) succeeds once; a second packet on the same
        // socket routes to that existing connection rather than taking slot 7.
        flood_sock.send_to(&replay_pkt, addr).await.unwrap();
        for _ in 0..50 {
            if shared.admission.open() >= 6 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(shared.admission.open(), 6, "first valid use admitted");
        flood_sock.send_to(&replay_pkt, addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            shared.admission.open(),
            6,
            "re-sending retried Initial must not consume another slot"
        );

        // Despite the active flood holding 6/10 slots and Auto Retry engaged,
        // a genuine curl --http3-only client completes Retry and succeeds!
        let out = curl(
            addr,
            &cert,
            &["-w", "\n%{http_version}", &url(addr, "/hello")],
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&out), "hello\n3");
        assert_eq!(shared.admission.stats().refused_total, 0);
    });
}
