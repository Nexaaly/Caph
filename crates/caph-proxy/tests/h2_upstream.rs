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

/// Plain HTTP/1.1 front proxy talking `h2c://` to `upstream`.
async fn front_h2c(upstream: SocketAddr, proxy_options: &str) -> (SocketAddr, watch::Sender<bool>) {
    let caphfile = format!(
        "{{\n  access_log off\n}}\nhttp://front.test:8080 {{\n  proxy h2c://{upstream} {{\n{proxy_options}\n  }}\n}}\n"
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));
    (addr, stop)
}

async fn read_exact_h2(stream: &mut TcpStream, buf: &mut Vec<u8>, need: usize) -> bool {
    while buf.len() < need {
        match read_buf(stream, buf).await {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
    }
    true
}

async fn read_h2_frame(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Option<(caph_http::h2::frame::FrameHeader, Vec<u8>)> {
    use caph_http::h2::frame::{FrameHeader, HEADER_LEN};
    if !read_exact_h2(stream, buf, HEADER_LEN).await {
        return None;
    }
    let header = FrameHeader::parse(buf[..HEADER_LEN].try_into().unwrap());
    let total = HEADER_LEN + header.length as usize;
    if !read_exact_h2(stream, buf, total).await {
        return None;
    }
    let payload = buf[HEADER_LEN..total].to_vec();
    buf.drain(..total);
    Some((header, payload))
}

fn h2_response_headers(stream: u32, status: &[u8], end_stream: bool) -> Vec<u8> {
    let mut enc = caph_http::hpack::Encoder::new();
    let mut block = Vec::new();
    enc.encode(
        [(&b":status"[..], status), (b"content-length", b"0")].into_iter(),
        &mut block,
    );
    let mut out = Vec::new();
    caph_http::h2::frame::headers(&mut out, stream, &block, end_stream, 16_384);
    out
}

#[test]
fn early_h2_rejection_closes_http1_keep_alive_without_smuggling() {
    use caph_http::h2::{ErrorCode, PREFACE, frame};
    use std::sync::atomic::{AtomicUsize, Ordering};

    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let streams_seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&streams_seen);

        // Mock h2c upstream: on the first DATA frame of stream 1, reply 413 +
        // RST_STREAM(NO_ERROR) without consuming the rest of the 256 KiB POST.
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            assert!(read_exact_h2(&mut sock, &mut buf, PREFACE.len()).await);
            assert_eq!(&buf[..PREFACE.len()], PREFACE);
            buf.drain(..PREFACE.len());

            let mut settings = Vec::new();
            frame::settings(&mut settings, &[]);
            write_all(&mut sock, &settings).await.unwrap();

            let mut rejected = false;
            while let Some((h, _payload)) = read_h2_frame(&mut sock, &mut buf).await {
                match h.kind {
                    frame::SETTINGS if !h.has(frame::ACK) => {
                        let mut ack = Vec::new();
                        frame::settings_ack(&mut ack);
                        let _ = write_all(&mut sock, &ack).await;
                    }
                    frame::HEADERS => {
                        seen_clone.fetch_add(1, Ordering::SeqCst);
                    }
                    frame::DATA if !rejected => {
                        rejected = true;
                        let mut out = h2_response_headers(h.stream, b"413", true);
                        frame::rst_stream(&mut out, h.stream, ErrorCode::NoError);
                        let _ = write_all(&mut sock, &out).await;
                    }
                    _ => {}
                }
            }
        });

        let (addr, stop) = front_h2c(up_addr, "").await;
        let mut client = TcpStream::connect(addr).await.unwrap();

        // Embed a complete HTTP/1.1 request in the unread tail of a 256 KiB
        // keep-alive POST body. If the proxy leaves keep-alive open after the
        // early H2 rejection, it would parse `/smuggled` as a second request.
        let total = 256 * 1024;
        let smuggled = b"GET /smuggled HTTP/1.1\r\nHost: front.test\r\n\r\n";
        let mut req = format!(
            "POST /upload HTTP/1.1\r\nHost: front.test\r\nContent-Length: {total}\r\nConnection: keep-alive\r\n\r\n"
        )
        .into_bytes();
        // First 64 KiB triggers the upstream's early 413 + RST_STREAM; the
        // remaining bytes carry the smuggled request right behind it.
        req.extend(std::iter::repeat_n(b'A', 64 * 1024));
        req.extend_from_slice(smuggled);
        req.resize(req.len() + (total - 64 * 1024 - smuggled.len()), b'B');
        let _ = write_all(&mut client, &req).await;

        let mut reply = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(5), read_buf(&mut client, &mut reply))
                .await
                .expect("proxy must respond and close")
            {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let text = String::from_utf8_lossy(&reply).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 413"), "{text}");
        assert!(
            text.contains("connection: close"),
            "incomplete H1 body must force Connection: close, got:\n{text}"
        );
        assert_eq!(
            text.matches("http/1.1 ").count(),
            1,
            "unread body bytes must never be parsed as a second response:\n{text}"
        );
        assert_eq!(
            streams_seen.load(Ordering::SeqCst),
            1,
            "smuggled request must never reach upstream"
        );
        let _ = stop.send(true);
    });
}

#[test]
fn slow_http1_upload_does_not_trip_response_header_timeout() {
    use caph_http::h2::{PREFACE, frame};

    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            assert!(read_exact_h2(&mut sock, &mut buf, PREFACE.len()).await);
            buf.drain(..PREFACE.len());
            let mut settings = Vec::new();
            frame::settings(&mut settings, &[]);
            write_all(&mut sock, &settings).await.unwrap();

            while let Some((h, _)) = read_h2_frame(&mut sock, &mut buf).await {
                match h.kind {
                    frame::SETTINGS if !h.has(frame::ACK) => {
                        let mut ack = Vec::new();
                        frame::settings_ack(&mut ack);
                        let _ = write_all(&mut sock, &ack).await;
                    }
                    frame::DATA if h.has(frame::END_STREAM) => {
                        let out = h2_response_headers(h.stream, b"200", true);
                        let _ = write_all(&mut sock, &out).await;
                    }
                    _ => {}
                }
            }
        });

        let (addr, stop) =
            front_h2c(up_addr, "    timeout {\n      response_header 250ms\n    }").await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let head = b"POST /slow HTTP/1.1\r\nHost: front.test\r\nContent-Length: 40\r\nConnection: close\r\n\r\n";
        write_all(&mut client, head).await.unwrap();
        // Drip 4 chunks over 360ms (> 250ms response_header timeout).
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(90)).await;
            write_all(&mut client, b"0123456789").await.unwrap();
        }
        let mut reply = Vec::new();
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), read_buf(&mut client, &mut reply))
                .await
                .expect("reply")
                .unwrap();
            if n == 0 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&reply).to_ascii_lowercase();
        assert!(
            text.starts_with("http/1.1 200"),
            "slow upload must not expire response_header before upload finishes:\n{text}"
        );
        let _ = stop.send(true);
    });
}

#[test]
fn shared_dial_failure_does_not_storm_and_small_max_streams_serves_all() {
    use caph_http::h2::{PREFACE, frame, setting};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Use a multi-thread runtime so concurrent requests share slot 0 across
    // threads (matching QUIC/HTTP/3 on the main runtime).
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // Part A: 5 concurrent callers share one failing dial instead of
            // causing 5 sequential connect attempts.
            let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fail_addr = fail_listener.local_addr().unwrap();
            let dial_attempts = Arc::new(AtomicUsize::new(0));
            let attempts_clone = Arc::clone(&dial_attempts);
            let fail_server = tokio::spawn(async move {
                while let Ok((sock, _)) = fail_listener.accept().await {
                    attempts_clone.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        drop(sock);
                    });
                }
            });
            let (proxy_fail, stop_fail) = front_h2c(fail_addr, "    retry 0").await;
            let mut clients = Vec::with_capacity(5);
            for _ in 0..5 {
                clients.push(TcpStream::connect(proxy_fail).await.unwrap());
            }
            let tasks: Vec<_> = clients
                .into_iter()
                .map(|mut stream| {
                    tokio::spawn(async move {
                        write_all(&mut stream, &get("/", "GET")).await.unwrap();
                        let mut reply = Vec::new();
                        loop {
                            let n = tokio::time::timeout(
                                Duration::from_secs(10),
                                read_buf(&mut stream, &mut reply),
                            )
                            .await
                            .expect("a reply")
                            .unwrap();
                            if n == 0 {
                                break;
                            }
                        }
                        String::from_utf8_lossy(&reply).to_ascii_lowercase()
                    })
                })
                .collect();
            for t in tasks {
                let head = t.await.unwrap();
                assert!(head.starts_with("http/1.1 502"), "{head}");
            }
            fail_server.abort();
            let _ = stop_fail.send(true);
            assert_eq!(
                dial_attempts.load(Ordering::SeqCst),
                1,
                "waiters on a failed shared dial must fail fast instead of redialing"
            );

            // Part B: MAX_CONCURRENT_STREAMS = 1 with 4 concurrent callers on
            // the multi-thread runtime must serve all 4 with 200 (no 502 race).
            let cap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cap_addr = cap_listener.local_addr().unwrap();
            let cap_server = tokio::spawn(async move {
                while let Ok((mut sock, _)) = cap_listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        if !read_exact_h2(&mut sock, &mut buf, PREFACE.len()).await {
                            return;
                        }
                        buf.drain(..PREFACE.len());
                        let mut settings = Vec::new();
                        frame::settings(&mut settings, &[(setting::MAX_CONCURRENT_STREAMS, 1)]);
                        if write_all(&mut sock, &settings).await.is_err() {
                            return;
                        }
                        while let Some((h, _)) = read_h2_frame(&mut sock, &mut buf).await {
                            match h.kind {
                                frame::SETTINGS if !h.has(frame::ACK) => {
                                    let mut ack = Vec::new();
                                    frame::settings_ack(&mut ack);
                                    let _ = write_all(&mut sock, &ack).await;
                                }
                                frame::HEADERS => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    let out = h2_response_headers(h.stream, b"200", true);
                                    if write_all(&mut sock, &out).await.is_err() {
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                    });
                }
            });
            let (proxy_cap, stop_cap) = front_h2c(cap_addr, "").await;
            let tasks: Vec<_> = (0..4)
                .map(|_| tokio::spawn(async move { exchange(proxy_cap, &get("/", "GET")).await }))
                .collect();
            for t in tasks {
                let (head, _) = t.await.unwrap();
                assert!(
                    head.starts_with("http/1.1 200"),
                    "dialer must reserve its stream before waking waiters: {head}"
                );
            }
            cap_server.abort();
            let _ = stop_cap.send(true);
        });
}

#[test]
fn h2_upstream_rejects_websocket_upgrade_with_502() {
    use caph_http::h2::{PREFACE, frame};
    use std::sync::atomic::{AtomicUsize, Ordering};

    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let streams_seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&streams_seen);

        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                if !read_exact_h2(&mut sock, &mut buf, PREFACE.len()).await {
                    return;
                }
                buf.drain(..PREFACE.len());
                let mut settings = Vec::new();
                frame::settings(&mut settings, &[]);
                let _ = write_all(&mut sock, &settings).await;
                while let Some((h, _)) = read_h2_frame(&mut sock, &mut buf).await {
                    if h.kind == frame::HEADERS {
                        seen_clone.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });

        let (addr, stop) = front_h2c(up_addr, "").await;
        let (head, _) = exchange(
            addr,
            b"GET /ws HTTP/1.1\r\nHost: front.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("http/1.1 502"), "{head}");
        assert!(
            head.contains("proxy-status: caph; error=http_upgrade_failed"),
            "expected http_upgrade_failed Proxy-Status: {head}"
        );
        assert_eq!(
            streams_seen.load(Ordering::SeqCst),
            0,
            "WebSocket upgrade must fail closed before reaching h2up"
        );
        server.abort();
        let _ = stop.send(true);
    });
}
