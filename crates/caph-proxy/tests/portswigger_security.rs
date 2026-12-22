//! Adversarial end-to-end PortSwigger / HTTP security test suite verifying
//! fail-closed enforcement of every audited attack class:
//!
//! - HTTP/1.1 smuggling regression matrix (CL+TE, obs-fold, whitespace before
//!   `:`, bare CR/LF, invalid/duplicate/non-chunked TE, HTTP/1.0 TE, signed or
//!   mismatched duplicate CL).
//! - Finding #1: Pause-based (`Expect: 100-continue`) and `0.CL` early-response
//!   upstream pool poisoning defense.
//! - Finding #2: Cache `Vary` on regenerated `X-Forwarded-For` + `trustedProxies`
//!   and `Connection:` nomination parity.
//! - Finding #3: Malformed upstream framing (`TE: gzip`, `TE + CL`, HTTP/1.0 `TE`)
//!   fails closed with `502 Bad Gateway` and is never pooled.
//! - Finding #4: `204 No Content` strips `Content-Length`, and duplicate comma
//!   `Content-Length: 42, 42` on `HEAD`/`304` canonicalizes to `42` on H1 & H2.
//! - Finding #5 & #12: `Connection:` cannot strip protected headers (`Origin`,
//!   `Authorization`, `Cookie`, `Host`, `Cache-Control`, `Content-Security-Policy`,
//!   `X-Real-IP`, `Forwarded`) across HTTP, WebSocket, and cache; expanded
//!   `CLIENT_CLAIMS` stripped from untrusted peers.
//! - Finding #6: Strict Host port (`421`) & syntax/multi-dot/abs-URI mismatch
//!   (`400`), plus Host canonical cache sharing.
//! - Finding #7 & #12: Dotfiles (`.git`, `.env`, `.htpasswd`, `%2eenv`) and
//!   `ENAMETOOLONG` segments return `404`, while `/.well-known/*` succeeds.
//! - Finding #8: `rewrite` re-checks `rateLimit` without double-charging.
//! - Finding #9: `%3B`/`%3F`/`%23` delimiter parity and fail-closed rejection.
//! - Finding #10 & #11: Template OWS trimming & upstream `TE` stripping over H2,
//!   config rejection of `requestHeader HTTP2-Settings`, H2 `CONTINUATION`
//!   timeout (`ENHANCE_YOUR_CALM`), and H1 upstream `1xx` interim loop cap (`502`).

mod common;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_codec::base64::pem;
use caph_http::{
    h2::{ErrorCode, PREFACE, frame as h2frame},
    hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder, FieldList},
    io::{flush, read_buf, write_all},
};
use caph_proxy::{Shared, accept_loop, serve_connection};
use caph_tls::selfsigned;
use common::{block_on, site};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn load(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

async fn start_plain(caphfile: &str) -> (Arc<Shared>, SocketAddr, watch::Sender<bool>) {
    let shared = Shared::new(load(caphfile)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8080,
        false,
        stopped,
    ));
    (shared, addr, stop)
}

fn split_h1(raw: &[u8]) -> (u16, String, Vec<u8>) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "expected HTTP/1.1 head, got {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head_str = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status: u16 = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("missing status line in: {head_str}"));
    (
        status,
        head_str.to_ascii_lowercase(),
        raw[end + 4..].to_vec(),
    )
}

/// Like [`split_h1`], skipping any leading `1xx` interim responses (such as
/// `100 Continue`) to return the final response status, headers, and body.
fn split_h1_final(mut raw: &[u8]) -> (u16, String, Vec<u8>) {
    loop {
        let (status, head, rest) = split_h1(raw);
        if (100..200).contains(&status) && status != 101 && !rest.is_empty() {
            let offset = raw.len() - rest.len();
            raw = &raw[offset..];
            continue;
        }
        return (status, head, rest);
    }
}

async fn exchange(addr: SocketAddr, req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    write_all(&mut sock, req).await.unwrap();
    let mut raw = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(&mut sock, &mut raw))
            .await
            .expect("response")
            .unwrap();
        if n == 0 {
            break;
        }
    }
    split_h1(&raw)
}

async fn exchange_as(shared: &Arc<Shared>, peer: SocketAddr, req: &[u8]) -> (u16, String, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let s = Arc::clone(shared);
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(s, stream, peer, 8080, false, None).await;
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    write_all(&mut client, req).await.unwrap();
    let mut raw = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(&mut client, &mut raw))
            .await
            .expect("response")
            .unwrap();
        if n == 0 {
            break;
        }
    }
    drop(client);
    let _ = srv.await;
    split_h1(&raw)
}

fn peer(ip: &str) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(ip.parse::<Ipv4Addr>().unwrap()), 40000)
}

struct TlsPair {
    _site: common::Site,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    client: Arc<rustls::ClientConfig>,
}

fn tls_pair(name: &str) -> TlsPair {
    let s = site(name);
    let issued = selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    let cert = s.0.join("cert.pem");
    let key = s.0.join("key.pem");
    std::fs::write(&cert, pem("CERTIFICATE", &issued.cert_der)).unwrap();
    std::fs::write(&key, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issued.cert_der)).unwrap();
    let client = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();
    TlsPair {
        _site: s,
        cert,
        key,
        client,
    }
}

fn parse_h2_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut out = Vec::new();
    while bytes.len() >= h2frame::HEADER_LEN {
        let header = h2frame::FrameHeader::parse(bytes[..h2frame::HEADER_LEN].try_into().unwrap());
        let end = h2frame::HEADER_LEN + header.length as usize;
        if end > bytes.len() {
            break;
        }
        out.push((
            header.kind,
            header.flags,
            header.stream,
            bytes[h2frame::HEADER_LEN..end].to_vec(),
        ));
        bytes = &bytes[end..];
    }
    out
}

async fn h2_request(
    addr: SocketAddr,
    tls_cfg: &Arc<rustls::ClientConfig>,
    method: &str,
    path: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = caph_tls::stream::connect(
        tcp,
        Arc::clone(tls_cfg),
        ServerName::try_from("localhost").unwrap(),
    )
    .await
    .unwrap();
    let mut enc = HpackEncoder::new();
    let mut block = Vec::new();
    enc.encode(
        [
            (&b":method"[..], method.as_bytes()),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
        ]
        .into_iter(),
        &mut block,
    );
    let mut wire = Vec::new();
    wire.extend_from_slice(PREFACE);
    h2frame::settings(&mut wire, &[]);
    h2frame::headers(&mut wire, 1, &block, true, 16_384);
    write_all(&mut tls, &wire).await.unwrap();
    flush(&mut tls).await.unwrap();

    let mut raw = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let frames = parse_h2_frames(&raw);
        let done = frames.iter().any(|(kind, flags, stream, _)| {
            *stream == 1
                && (*kind == h2frame::HEADERS || *kind == h2frame::DATA)
                && (*flags & h2frame::END_STREAM) != 0
        });
        if done {
            let mut dec = HpackDecoder::new(4096);
            let mut fields = Vec::new();
            let mut body = Vec::new();
            let mut status = 0u16;
            for (kind, _, stream, payload) in frames {
                if stream != 1 {
                    continue;
                }
                if kind == h2frame::HEADERS {
                    let mut list = FieldList::default();
                    dec.decode(&payload, 64 * 1024, &mut list).unwrap();
                    for (n, v) in list.iter() {
                        let name = String::from_utf8_lossy(n).into_owned();
                        let val = String::from_utf8_lossy(v).into_owned();
                        if name == ":status" {
                            status = val.parse().unwrap();
                        } else {
                            fields.push((name, val));
                        }
                    }
                } else if kind == h2frame::DATA {
                    body.extend_from_slice(&payload);
                }
            }
            return (status, fields, body);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "H2 request {method} {path} timed out"
        );
        let n = tokio::time::timeout(Duration::from_secs(2), read_buf(&mut tls, &mut raw))
            .await
            .expect("h2 read")
            .unwrap();
        assert!(n > 0, "unexpected EOF before END_STREAM");
    }
}

// =============================================================================
// Regression Guard: HTTP/1.1 smuggling matrix never reaches upstream
// =============================================================================

#[test]
fn h1_smuggling_matrix_rejected_before_upstream() {
    block_on(async {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up_listener.accept().await {
                hits2.fetch_add(1, Ordering::SeqCst);
                let _ = write_all(
                    &mut s,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
            }
        });

        let cfg =
            format!("{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  proxy {up_addr}\n}}\n");
        let (_, addr, _stop) = start_plain(&cfg).await;

        let cases: &[(&str, &[u8], &[u16])] = &[
            (
                "CL+TE",
                b"POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                &[400],
            ),
            (
                "obs-fold",
                b"GET / HTTP/1.1\r\nHost: app.test\r\nX-Fold: a\r\n b\r\n\r\n",
                &[400],
            ),
            (
                "space-before-colon",
                b"GET / HTTP/1.1\r\nHost : app.test\r\n\r\n",
                &[400],
            ),
            (
                "bare-lf",
                b"GET / HTTP/1.1\nHost: app.test\n\n",
                &[400],
            ),
            (
                "bare-cr-in-value",
                b"GET / HTTP/1.1\r\nHost: app.test\r\nX-Test: a\rb\r\n\r\n",
                &[400],
            ),
            (
                "xchunked",
                b"POST / HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
                &[400, 501],
            ),
            (
                "duplicate-chunked",
                b"POST / HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
                &[400],
            ),
            (
                "gzip-chunked",
                b"POST / HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                &[400, 501],
            ),
            (
                "http10-te",
                b"POST / HTTP/1.0\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                &[400],
            ),
            (
                "signed-cl",
                b"POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: +5\r\n\r\nhello",
                &[400],
            ),
            (
                "conflicting-comma-cl",
                b"POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5, 6\r\n\r\nhello",
                &[400],
            ),
        ];

        for &(name, raw, allowed) in cases {
            let (status, _, _) = exchange(addr, raw).await;
            assert!(
                allowed.contains(&status),
                "case {name}: got status {status}, expected one of {allowed:?}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "smuggled/malformed requests must never reach upstream"
        );
    });
}

// =============================================================================
// Finding #1: Pause-based & 0.CL early-response upstream pool poisoning
// =============================================================================

#[test]
fn finding_1_early_response_pause_and_0cl_never_poison_upstream_pool() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);

        // Vulnerable-style keep-alive backend: on POST /upload it immediately
        // replies 302 WITHOUT reading the body (classic 0.CL / pause desync),
        // keeping the socket open so any leaked request body parses as the
        // next pipelined request (`GET /secret` -> "LEAKED-SECRET").
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepts2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let end = loop {
                            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break i + 4;
                            }
                            if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                                return;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        buf.drain(..end);
                        let line = head.lines().next().unwrap_or("");
                        let resp: &[u8] = if line.starts_with("POST /upload") {
                            b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n"
                        } else if line.contains("/secret") {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nLEAKED-SECRET"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npublic-ok"
                        };
                        if write_all(&mut sock, resp).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let cfg =
            format!("{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  proxy {up_addr}\n}}\n");
        let (_, addr, _stop) = start_plain(&cfg).await;
        let smuggled = b"GET /secret HTTP/1.1\r\nHost: app.test\r\n\r\n";

        // (a) Pause-based desync with `Expect: 100-continue`.
        {
            let mut c1 = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST /upload HTTP/1.1\r\nHost: app.test\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                smuggled.len()
            );
            write_all(&mut c1, req.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = write_all(&mut c1, smuggled).await;
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(2), read_buf(&mut c1, &mut raw))
                .await
                .unwrap()
                .unwrap_or(0)
                > 0
            {}
            let (status, _, _) = split_h1_final(&raw);
            assert_eq!(status, 302, "expected early 302 response");
        }
        // Victim request MUST receive `/public`, never `LEAKED-SECRET`, on a fresh upstream socket.
        let (status, _, body) = exchange(
            addr,
            b"GET /public HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, b"public-ok", "upstream pool was poisoned!");
        let after_first = accepts.load(Ordering::SeqCst);
        assert!(
            after_first >= 2,
            "dirty Expect: 100-continue upstream socket must not be reused (accepts={after_first})"
        );

        // (b) 0.CL early response without Expect: 100-continue while client pauses mid-body.
        {
            let mut c1 = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST /upload HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                smuggled.len()
            );
            write_all(&mut c1, req.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = write_all(&mut c1, smuggled).await;
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(2), read_buf(&mut c1, &mut raw))
                .await
                .unwrap()
                .unwrap_or(0)
                > 0
            {}
            let (status, _, _) = split_h1(&raw);
            assert_eq!(status, 302, "expected early 302 response on 0.CL pause");
        }
        let (status, _, body) = exchange(
            addr,
            b"GET /public HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            body, b"public-ok",
            "0.CL early response poisoned upstream pool!"
        );
        // Victim 1's clean keep-alive socket was pooled, so Client 1(b) reused it
        // (`accepts` stayed `after_first`), then the early 302 MUST discard it so
        // Victim 2 dials a brand-new upstream connection (`accepts == after_first + 1`).
        assert!(
            accepts.load(Ordering::SeqCst) > after_first,
            "dirty 0.CL early-response upstream socket must never be pooled (accepts={}, after_first={after_first})",
            accepts.load(Ordering::SeqCst)
        );
    });
}

// =============================================================================
// Finding #2: Cache `Vary: X-Forwarded-For` & trusted `Connection:` parity
// =============================================================================

#[test]
fn finding_2_cache_vary_xff_and_trusted_connection_parity() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&hits2);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    let head = String::from_utf8_lossy(&buf[..end]);
                    let xff = head
                        .lines()
                        .find_map(|l| {
                            let (n, v) = l.split_once(':')?;
                            n.eq_ignore_ascii_case("x-forwarded-for")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let tag = head
                        .lines()
                        .find_map(|l| {
                            let (n, v) = l.split_once(':')?;
                            n.eq_ignore_ascii_case("x-custom-tag")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_else(|| "none".to_owned());
                    let body = format!("xff={xff};tag={tag}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nVary: X-Forwarded-For, X-Custom-Tag\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = write_all(&mut sock, resp.as_bytes()).await;
                });
            }
        });

        let cfg = format!(
            "{{\n  access_log off\n  trusted_proxies 10.0.0.0/8\n}}\n\
             http://app.test:8080 {{\n  cache\n  proxy {up_addr}\n}}\n"
        );
        let shared = Shared::new(load(&cfg)).unwrap();

        // (a) Untrusted clients sending the SAME spoofed X-Forwarded-For MUST
        // be isolated by Caph's regenerated X-Forwarded-For (their real peer IP).
        let spoof_req =
            b"GET /whoami HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n";
        let (s1, _, b1) = exchange_as(&shared, peer("203.0.113.10"), spoof_req).await;
        assert_eq!(s1, 200);
        assert_eq!(b1, b"xff=203.0.113.10;tag=none");

        let (s2, _, b2) = exchange_as(&shared, peer("203.0.113.20"), spoof_req).await;
        assert_eq!(s2, 200);
        assert_eq!(
            b2, b"xff=203.0.113.20;tag=none",
            "Vary: X-Forwarded-For must not leak client A's response to client B"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Repeat from client A hits cache cleanly.
        let (s3, _, b3) = exchange_as(&shared, peer("203.0.113.10"), spoof_req).await;
        assert_eq!(s3, 200);
        assert_eq!(b3, b"xff=203.0.113.10;tag=none");
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // (b) Trusted proxy: distinct client chains isolate, protected XFF cannot
        // be stripped by `Connection: X-Forwarded-For`, and non-protected
        // `Connection: X-Custom-Tag` stays 100% consistent between cache and upstream.
        let trusted_a =
            b"GET /whoami HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.1\r\nX-Custom-Tag: alpha\r\nConnection: close\r\n\r\n";
        let (s4, _, b4) = exchange_as(&shared, peer("10.0.0.1"), trusted_a).await;
        assert_eq!(s4, 200);
        assert_eq!(b4, b"xff=198.51.100.1, 10.0.0.1;tag=alpha");

        // Nominating protected X-Forwarded-For in Connection: cannot strip it (still hits cache).
        let trusted_protected_hop = b"GET /whoami HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.1\r\nX-Custom-Tag: alpha\r\nConnection: close, X-Forwarded-For\r\n\r\n";
        let (s5, _, b5) = exchange_as(&shared, peer("10.0.0.1"), trusted_protected_hop).await;
        assert_eq!(s5, 200);
        assert_eq!(b5, b"xff=198.51.100.1, 10.0.0.1;tag=alpha");
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // Nominating non-protected X-Custom-Tag in Connection: strips it for BOTH
        // cache Vary lookup and upstream forwarding (must NOT serve `tag=alpha`!).
        let trusted_custom_hop = b"GET /whoami HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.1\r\nX-Custom-Tag: alpha\r\nConnection: close, X-Custom-Tag\r\n\r\n";
        let (s6, _, b6) = exchange_as(&shared, peer("10.0.0.1"), trusted_custom_hop).await;
        assert_eq!(s6, 200);
        assert_eq!(
            b6, b"xff=198.51.100.1, 10.0.0.1;tag=none",
            "Connection: X-Custom-Tag must stay consistent between cache Vary and upstream"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    });
}

// =============================================================================
// Finding #3: Malformed upstream framing -> 502 and never pooled
// =============================================================================

#[test]
fn finding_3_malformed_upstream_framing_returns_502_and_discards_socket() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepts2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]);
                    let line = head.lines().next().unwrap_or("");
                    let raw: &[u8] = if line.contains("/te-gzip") {
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nbody"
                    } else if line.contains("/te-and-cl") {
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    } else if line.contains("/h10-te") {
                        b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean"
                    };
                    let _ = write_all(&mut sock, raw).await;
                    // Keep socket open briefly so a buggy pool would try reusing it.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
            }
        });

        let cfg =
            format!("{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  proxy {up_addr}\n}}\n");
        let (_, addr, _stop) = start_plain(&cfg).await;

        for path in ["/te-gzip", "/te-and-cl", "/h10-te"] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
            let (status, _, _) = exchange(addr, req.as_bytes()).await;
            assert_eq!(status, 502, "malformed upstream {path} must return 502");
        }
        let (status, _, body) = exchange(
            addr,
            b"GET /ok HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, b"clean");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            4,
            "malformed upstream connections must never be pooled"
        );
    });
}

// =============================================================================
// Finding #4: 204 omits CL & HEAD/304 comma CL canonicalizes on H1 & H2
// =============================================================================

#[test]
fn finding_4_204_omits_content_length_and_comma_cl_canonicalizes_on_h1_and_h2() {
    block_on(async {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = up_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]);
                    let line = head.lines().next().unwrap_or("");
                    let resp: &[u8] = if line.contains("/204") {
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if line.contains("/304") {
                        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42, 42\r\nConnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 42, 42\r\nConnection: close\r\n\r\n"
                    };
                    let _ = write_all(&mut sock, resp).await;
                });
            }
        });

        let tls = tls_pair("ps-finding-4");
        let cfg = format!(
            "{{\n  access_log off\n  https_port 8443\n}}\n\
             http://app.test:8080 {{\n  proxy {up_addr}\n}}\n\
             localhost {{\n  tls {} {}\n  proxy {up_addr}\n}}\n",
            tls.cert.display(),
            tls.key.display(),
        );
        let shared = Shared::new(load(&cfg)).unwrap();
        let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            h1_listener,
            8080,
            false,
            stopped.clone(),
        ));
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            h2_listener,
            8443,
            true,
            stopped,
        ));

        // H1 checks.
        let (s, h, b) = exchange(
            h1_addr,
            b"GET /204 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 204);
        assert!(!h.contains("content-length"), "H1 204 must omit CL: {h}");
        assert!(b.is_empty());

        let (s, h, b) = exchange(
            h1_addr,
            b"HEAD /dup HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 200);
        assert!(
            h.contains("content-length: 42\r\n") || h.ends_with("content-length: 42"),
            "{h}"
        );
        assert!(!h.contains("42, 42"), "comma CL must be canonicalized: {h}");
        assert!(b.is_empty());

        let (s, h, b) = exchange(
            h1_addr,
            b"GET /304 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 304);
        assert!(
            h.contains("content-length: 42\r\n") || h.ends_with("content-length: 42"),
            "{h}"
        );
        assert!(
            !h.contains("42, 42"),
            "comma CL on 304 must be canonicalized: {h}"
        );
        assert!(b.is_empty());

        // H2 checks.
        let (s, fields, b) = h2_request(h2_addr, &tls.client, "GET", "/204").await;
        assert_eq!(s, 204);
        assert!(
            !fields.iter().any(|(n, _)| n == "content-length"),
            "H2 204 must omit content-length: {fields:?}"
        );
        assert!(b.is_empty());

        let (s, fields, b) = h2_request(h2_addr, &tls.client, "HEAD", "/dup").await;
        assert_eq!(s, 200);
        assert_eq!(
            fields
                .iter()
                .find(|(n, _)| n == "content-length")
                .map(|(_, v)| v.as_str()),
            Some("42"),
            "H2 HEAD comma CL must canonicalize to 42: {fields:?}"
        );
        assert!(b.is_empty());

        let (s, fields, b) = h2_request(h2_addr, &tls.client, "GET", "/304").await;
        assert_eq!(s, 304);
        assert_eq!(
            fields
                .iter()
                .find(|(n, _)| n == "content-length")
                .map(|(_, v)| v.as_str()),
            Some("42"),
            "H2 304 comma CL must canonicalize to 42: {fields:?}"
        );
        assert!(b.is_empty());

        let _ = stop.send(true);
    });
}

// =============================================================================
// Finding #5 & #12: Protected headers immune to `Connection:` & CLIENT_CLAIMS
// =============================================================================

#[test]
fn finding_5_and_12_connection_cannot_strip_protected_headers_and_client_claims_stripped() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = Arc::clone(&seen);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let seen = Arc::clone(&seen2);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                    seen.lock().unwrap().push(head.clone());
                    let line = head.lines().next().unwrap_or("");
                    if line.contains("/ws") {
                        let key = head
                            .lines()
                            .find_map(|l| {
                                let (n, v) = l.split_once(':')?;
                                n.eq_ignore_ascii_case("sec-websocket-key")
                                    .then(|| v.trim().to_owned())
                            })
                            .unwrap();
                        let accept = caph_proxy::websocket::accept_for(key.as_bytes());
                        let reply = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        );
                        let _ = write_all(&mut sock, reply.as_bytes()).await;
                    } else if line.contains("/cached-resp") {
                        let reply = b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Security-Policy: default-src 'self'\r\nConnection: Cache-Control, Content-Security-Policy, X-Custom-Hop\r\nX-Custom-Hop: dropme\r\nContent-Length: 4\r\n\r\ndata";
                        let _ = write_all(&mut sock, reply).await;
                    } else {
                        let _ = write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    }
                });
            }
        });

        let cfg = format!(
            "{{\n  access_log off\n  trusted_proxies 10.0.0.0/8\n}}\n\
             http://app.test:8080 {{\n\
               cache\n\
               proxy {up_addr}\n\
             }}\n"
        );
        let shared = Shared::new(load(&cfg)).unwrap();

        // (a) Untrusted client tries to strip Origin/Authorization/Cookie/Host via Connection:
        // and injects all 9 new vendor/override CLIENT_CLAIMS.
        let req = b"GET /check HTTP/1.1\r\n\
            Host: app.test\r\n\
            Connection: close, Origin, Authorization, Cookie, Host, X-Drop-Me\r\n\
            Origin: https://evil.example\r\n\
            Authorization: Bearer secret\r\n\
            Cookie: sid=1\r\n\
            X-Drop-Me: hop\r\n\
            X-Original-URI: /admin\r\n\
            X-Forwarded-URI: /admin\r\n\
            X-HTTP-DestinationURL: /admin\r\n\
            X-Envoy-External-Address: 1.2.3.4\r\n\
            Fly-Client-IP: 1.2.3.4\r\n\
            X-Azure-ClientIP: 1.2.3.4\r\n\
            X-Vercel-Forwarded-For: 1.2.3.4\r\n\
            X-Custom-IP-Authorization: 127.0.0.1\r\n\
            X-Forwarded-Protocol: https\r\n\r\n";
        let (s, _, _) = exchange_as(&shared, peer("203.0.113.5"), req).await;
        assert_eq!(s, 200);
        let got = seen.lock().unwrap().last().unwrap().to_ascii_lowercase();
        assert!(got.contains("origin: https://evil.example"), "{got}");
        assert!(got.contains("authorization: bearer secret"), "{got}");
        assert!(got.contains("cookie: sid=1"), "{got}");
        assert!(got.contains("host: app.test"), "{got}");
        assert!(
            !got.contains("x-drop-me:"),
            "normal hop-by-hop still stripped: {got}"
        );
        for forbidden in [
            "x-original-uri:",
            "x-forwarded-uri:",
            "x-http-destinationurl:",
            "x-envoy-external-address:",
            "fly-client-ip:",
            "x-azure-clientip:",
            "x-vercel-forwarded-for:",
            "x-custom-ip-authorization:",
            "x-forwarded-protocol:",
        ] {
            assert!(
                !got.contains(forbidden),
                "untrusted CLIENT_CLAIM {forbidden} leaked upstream: {got}"
            );
        }

        // (b) Trusted proxy sending `Connection: X-Real-IP, Forwarded`: protected headers survive.
        let trusted_req = b"GET /trusted HTTP/1.1\r\n\
            Host: app.test\r\n\
            Connection: close, X-Real-IP, Forwarded\r\n\
            X-Real-IP: 198.51.100.7\r\n\
            Forwarded: for=198.51.100.7\r\n\r\n";
        let (s, _, _) = exchange_as(&shared, peer("10.0.0.2"), trusted_req).await;
        assert_eq!(s, 200);
        let got = seen.lock().unwrap().last().unwrap().to_ascii_lowercase();
        assert!(got.contains("x-real-ip: 198.51.100.7"), "{got}");
        assert!(got.contains("forwarded: for=198.51.100.7"), "{got}");

        // (c) WebSocket upgrade with `Connection: Upgrade, Origin` preserves `Origin`.
        let ws_req = b"GET /ws HTTP/1.1\r\n\
            Host: app.test\r\n\
            Upgrade: websocket\r\n\
            Connection: Upgrade, Origin\r\n\
            Origin: https://evil.example\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\n\r\n";
        let (s, _, _) = exchange_as(&shared, peer("203.0.113.5"), ws_req).await;
        assert_eq!(s, 101);
        let got = seen.lock().unwrap().last().unwrap().to_ascii_lowercase();
        assert!(
            got.contains("origin: https://evil.example"),
            "WebSocket Connection: Origin must not strip Origin: {got}"
        );

        // (d) Response & cache side: `Connection: Cache-Control, Content-Security-Policy, X-Custom-Hop`
        // preserves Cache-Control + CSP on both miss and cache hit while stripping X-Custom-Hop.
        let cache_req = b"GET /cached-resp HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n";
        for attempt in 0..2 {
            let (s, h, b) = exchange_as(&shared, peer("203.0.113.5"), cache_req).await;
            assert_eq!(s, 200);
            assert_eq!(b, b"data");
            assert!(
                h.contains("cache-control: public, max-age=60"),
                "attempt {attempt}: Cache-Control stripped: {h}"
            );
            assert!(
                h.contains("content-security-policy: default-src 'self'"),
                "attempt {attempt}: CSP stripped: {h}"
            );
            assert!(
                !h.contains("x-custom-hop"),
                "attempt {attempt}: non-protected hop-by-hop leaked: {h}"
            );
        }
    });
}

// =============================================================================
// Finding #6: Strict Host port (421), syntax/multi-dot/abs-URI (400), cache share
// =============================================================================

#[test]
fn finding_6_host_port_syntax_abs_uri_mismatch_and_canonical_cache() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&hits2);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = format!("hit-{n}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = write_all(&mut sock, resp.as_bytes()).await;
                });
            }
        });

        let cfg = format!(
            "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  cache\n  proxy {up_addr}\n}}\n"
        );
        let (_, addr, _stop) = start_plain(&cfg).await;

        // Mismatched explicit port -> 421 Misdirected Request (never hits upstream).
        let (s, _, _) = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: app.test:1337\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 421, "mismatched explicit Host port must return 421");

        // Malformed Host / abs-URI mismatch / HTTP/1.0 empty Host -> 400 Bad Request.
        let bad_400: &[(&str, &[u8])] = &[
            (
                "multi-trailing-dot",
                b"GET / HTTP/1.1\r\nHost: app.test..\r\nConnection: close\r\n\r\n",
            ),
            (
                "leading-zero-port",
                b"GET / HTTP/1.1\r\nHost: app.test:008080\r\nConnection: close\r\n\r\n",
            ),
            (
                "overflow-port",
                b"GET / HTTP/1.1\r\nHost: app.test:99999\r\nConnection: close\r\n\r\n",
            ),
            (
                "zero-port",
                b"GET / HTTP/1.1\r\nHost: app.test:0\r\nConnection: close\r\n\r\n",
            ),
            (
                "abs-uri-host-mismatch",
                b"GET http://a.test/ HTTP/1.1\r\nHost: b.test\r\nConnection: close\r\n\r\n",
            ),
        ];
        for &(name, raw) in bad_400 {
            let (s, _, _) = exchange(addr, raw).await;
            assert_eq!(s, 400, "case {name} must return 400");
        }
        // On a named site, HTTP/1.0 without Host gets 421; on a catch-all proxied
        // site without `header_up Host`, HTTP/1.0 without Host fails closed with 400.
        let (s_named_h10, _, _) = exchange(addr, b"GET / HTTP/1.0\r\n\r\n").await;
        assert_eq!(s_named_h10, 421);
        let catchall_cfg =
            format!("{{\n  access_log off\n}}\nhttp://:8080 {{\n  proxy {up_addr}\n}}\n");
        let (_, catchall_addr, _stop_ca) = start_plain(&catchall_cfg).await;
        let (s_ca_h10, _, _) = exchange(catchall_addr, b"GET / HTTP/1.0\r\n\r\n").await;
        assert_eq!(
            s_ca_h10, 400,
            "HTTP/1.0 empty Host on catch-all proxied route must return 400"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "rejected Host requests must never reach upstream"
        );

        // Case and single trailing-dot variants share ONE canonical cache entry.
        let (s1, _, b1) = exchange(
            addr,
            b"GET /doc HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (s2, _, b2) = exchange(
            addr,
            b"GET /doc HTTP/1.1\r\nHost: APP.TEST\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (s3, _, b3) = exchange(
            addr,
            b"GET /doc HTTP/1.1\r\nHost: app.test.\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (s4, _, b4) = exchange(
            addr,
            b"GET http://APP.TEST/doc HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!((s1, s2, s3, s4), (200, 200, 200, 200));
        assert_eq!(b1, b"hit-1");
        assert_eq!(b2, b"hit-1");
        assert_eq!(b3, b"hit-1");
        assert_eq!(b4, b"hit-1");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "canonical Host variants must share one cache entry"
        );
    });
}

// =============================================================================
// Finding #7 & #12: Dotfiles & ENAMETOOLONG return 404; .well-known returns 200
// =============================================================================

#[test]
fn finding_7_and_12_dotfiles_and_enametoolong_404_well_known_200() {
    block_on(async {
        let dir = std::env::temp_dir().join(format!("caph-ps-dotfiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::create_dir_all(dir.join(".well-known")).unwrap();
        std::fs::write(dir.join(".git/config"), "[core]\nsecret=1\n").unwrap();
        std::fs::write(dir.join(".env"), "DB_PASS=hunter2\n").unwrap();
        std::fs::write(dir.join("sub/.htpasswd"), "admin:hash\n").unwrap();
        std::fs::write(dir.join(".well-known/security.txt"), "Contact: sec@test\n").unwrap();
        std::fs::write(dir.join("public.txt"), "hello\n").unwrap();

        let cfg = format!(
            "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  files {}\n}}\n",
            dir.display()
        );
        let (_, addr, _stop) = start_plain(&cfg).await;

        let long_seg = format!("/{}", "a".repeat(300));
        for path in [
            "/.git/config",
            "/.env",
            "/sub/.htpasswd",
            "/%2eenv",
            "/%2egit/config",
            long_seg.as_str(),
        ] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
            let (s, _, _) = exchange(addr, req.as_bytes()).await;
            assert_eq!(s, 404, "sensitive/invalid path {path} must return 404");
        }

        let (s, _, b) = exchange(
            addr,
            b"GET /.well-known/security.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 200, "/.well-known/security.txt must remain accessible");
        assert_eq!(b, b"Contact: sec@test\n");

        let (s, _, b) = exchange(
            addr,
            b"GET /public.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(b, b"hello\n");

        let _ = std::fs::remove_dir_all(&dir);
    });
}

// =============================================================================
// Finding #8: `rewrite` re-checks `rateLimit` without double-charging
// =============================================================================

#[test]
fn finding_8_rewrite_enforces_rate_limit_without_double_charge() {
    block_on(async {
        // Case A: rewrite `/v1/login` -> `/api/login` cannot bypass `rateLimit /api/login`.
        let cfg = "{\n  access_log off\n}\n\
            http://app.test:8080 {\n\
              rateLimit /api/login 2/1m {\n\
                burst 2\n\
              }\n\
              rewrite /v1/login /api/login\n\
              respond /api/login \"ok\"\n\
            }\n";
        let (_, addr, _stop) = start_plain(cfg).await;
        let req = b"GET /v1/login HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n";
        assert_eq!(exchange(addr, req).await.0, 200);
        assert_eq!(exchange(addr, req).await.0, 200);
        let (s3, h3, _) = exchange(addr, req).await;
        assert_eq!(s3, 429, "3rd rewritten request must be rate limited");
        assert!(
            h3.contains("retry-after:"),
            "429 must include Retry-After: {h3}"
        );

        // Case B: site-wide `rateLimit 2/1m { burst 2 }` + `rewrite /old /new` must NOT double-charge.
        let cfg_wide = "{\n  access_log off\n}\n\
            http://app.test:8080 {\n\
              rateLimit 2/1m {\n\
                burst 2\n\
              }\n\
              rewrite /old /new\n\
              respond /new \"ok\"\n\
            }\n";
        let (_, addr2, _stop2) = start_plain(cfg_wide).await;
        let req2 = b"GET /old HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n";
        assert_eq!(exchange(addr2, req2).await.0, 200);
        assert_eq!(
            exchange(addr2, req2).await.0,
            200,
            "same site-wide rateLimit rule must not be charged twice across rewrite"
        );
        assert_eq!(exchange(addr2, req2).await.0, 429);
    });
}

// =============================================================================
// Finding #9: `%3B`/`%3F`/`%23` delimiter parity & fail-closed rejection
// =============================================================================

#[test]
fn finding_9_percent_encoded_semicolon_question_and_hash_delimiters() {
    block_on(async {
        let cfg = "{\n  access_log off\n}\n\
            http://app.test:8080 {\n\
              respond /public \"public-route\"\n\
              respond \"fallback\"\n\
            }\n";
        let (_, addr, _stop) = start_plain(cfg).await;

        // Encoded `;` (`%3B` / `%3b`) must NOT match exact `/public`.
        for path in ["/public%3Bfoo", "/public%3bfoo"] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
            let (s, _, b) = exchange(addr, req.as_bytes()).await;
            assert_eq!(s, 200);
            assert_eq!(b, b"fallback", "{path} must not match /public route");
        }

        // Encoded `?` (`%3F`) and `#` (`%23`) in path fail closed with 400 (WCD defense).
        for path in ["/account%3F.css", "/account%3f.css", "/account%23.css"] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
            let (s, _, _) = exchange(addr, req.as_bytes()).await;
            assert_eq!(s, 400, "encoded delimiter {path} must return 400");
        }
    });
}

// =============================================================================
// Finding #10 & #11: Template OWS, H2 TE strip, HTTP2-Settings config reject,
//                    H2 CONTINUATION timeout, H1 upstream 1xx loop cap
// =============================================================================

#[test]
fn finding_10_and_11_template_ows_h2_te_config_reject_continuation_and_1xx_cap() {
    block_on(async {
        // (a) Config rejects `requestHeader HTTP2-Settings` / `header_up HTTP2-Settings`.
        let bad_cfg = "http://app.test:8080 {\n  proxy 127.0.0.1:9999 {\n    header_up HTTP2-Settings AAMAAABkAAQAAP__\n  }\n}\n";
        assert!(
            caph_config::load_str("Caphfile", bad_cfg, &|_| None).is_err(),
            "config must reject header_up HTTP2-Settings"
        );

        // (b) Upstream emitting `TE: trailers`, 9x `103 Early Hints`, and 8x `103 Early Hints`.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = up_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if read_buf(&mut sock, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]);
                    let line = head.lines().next().unwrap_or("");
                    if line.contains("/nine-103") {
                        for _ in 0..9 {
                            let _ = write_all(
                                &mut sock,
                                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
                            )
                            .await;
                        }
                        let _ = write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    } else if line.contains("/eight-103") {
                        for _ in 0..8 {
                            let _ = write_all(
                                &mut sock,
                                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
                            )
                            .await;
                        }
                        let _ = write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    } else {
                        let _ = write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nTE: trailers\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    }
                });
            }
        });

        let tls = tls_pair("ps-finding-10-11");
        let cfg = format!(
            "{{\n  access_log off\n  https_port 8443\n  timeouts {{\n    readHeader 150ms\n    idle 10s\n  }}\n}}\n\
             http://app.test:8080 {{\n  proxy {up_addr}\n}}\n\
             localhost {{\n  tls {} {}\n  header X-Echo \" {{query}} \"\n  proxy {up_addr}\n}}\n",
            tls.cert.display(),
            tls.key.display(),
        );
        let shared = Shared::new(load(&cfg)).unwrap();
        let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            h1_listener,
            8080,
            false,
            stopped.clone(),
        ));
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            h2_listener,
            8443,
            true,
            stopped,
        ));

        // (c) H2 template value OWS trimmed & upstream `TE: trailers` stripped.
        let (s, fields, body) = h2_request(h2_addr, &tls.client, "GET", "/ows?val=1").await;
        assert_eq!(s, 200);
        assert_eq!(body, b"ok");
        assert_eq!(
            fields
                .iter()
                .find(|(n, _)| n == "x-echo")
                .map(|(_, v)| v.as_str()),
            Some("val=1"),
            "rendered template header value must trim edge OWS over H2: {fields:?}"
        );
        assert!(
            !fields.iter().any(|(n, _)| n == "te"),
            "upstream TE header must be stripped on H2 response: {fields:?}"
        );

        // (d) H2 CONTINUATION timeout end to end over TLS+ALPN h2 -> GOAWAY(ENHANCE_YOUR_CALM).
        let tcp = TcpStream::connect(h2_addr).await.unwrap();
        let mut h2_tls = caph_tls::stream::connect(
            tcp,
            Arc::clone(&tls.client),
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .unwrap();
        let mut block = Vec::new();
        HpackEncoder::new().encode([(&b":method"[..], &b"GET"[..])].into_iter(), &mut block);
        let mut init = Vec::new();
        init.extend_from_slice(PREFACE);
        h2frame::settings(&mut init, &[]);
        // Open HEADERS without END_HEADERS and stall past readHeader (150ms).
        h2frame::write_header(&mut init, block.len(), h2frame::HEADERS, 0, 1);
        init.extend_from_slice(&block);
        write_all(&mut h2_tls, &init).await.unwrap();
        flush(&mut h2_tls).await.unwrap();

        let mut raw = Vec::new();
        let mut goaway_code = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline && goaway_code.is_none() {
            match tokio::time::timeout(Duration::from_millis(200), read_buf(&mut h2_tls, &mut raw))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {
                    for (kind, _, _, payload) in parse_h2_frames(&raw) {
                        if kind == h2frame::GOAWAY && payload.len() >= 8 {
                            goaway_code =
                                Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                        }
                    }
                }
                Err(_) => {}
            }
        }
        assert_eq!(
            goaway_code,
            Some(ErrorCode::EnhanceYourCalm.to_u32()),
            "stalled H2 CONTINUATION must close with GOAWAY(ENHANCE_YOUR_CALM)"
        );

        // (e) H1 upstream 1xx interim cap: 8 consecutive 103 succeeds; 9 returns 502.
        let (s8, _, _) = exchange(
            h1_addr,
            b"GET /eight-103 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s8, 103, "first response head for 8x103 starts with 103");
        // Verify full wire stream for 8x103 contains final 200 OK.
        {
            let mut sock = TcpStream::connect(h1_addr).await.unwrap();
            write_all(
                &mut sock,
                b"GET /eight-103 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut all = Vec::new();
            while read_buf(&mut sock, &mut all).await.unwrap() > 0 {}
            let text = String::from_utf8_lossy(&all);
            assert!(
                text.contains("HTTP/1.1 200 OK") && text.ends_with("ok"),
                "8 consecutive 103 Early Hints must still succeed: {text}"
            );
        }

        // 9 consecutive 103 Early Hints exceeds MAX_INTERIM (8) -> 502 Bad Gateway.
        {
            let mut sock = TcpStream::connect(h1_addr).await.unwrap();
            write_all(
                &mut sock,
                b"GET /nine-103 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut all = Vec::new();
            while read_buf(&mut sock, &mut all).await.unwrap() > 0 {}
            let text = String::from_utf8_lossy(&all);
            assert!(
                text.contains("HTTP/1.1 502"),
                "9 consecutive 103 Early Hints must abort with 502 Bad Gateway: {text}"
            );
            assert!(
                !text.contains("HTTP/1.1 200"),
                "9th 103 must never relay a 200 OK: {text}"
            );
        }

        let _ = stop.send(true);
    });
}

// =============================================================================
// Nexus H1: HTTP/1 informational responses during upload & early final errors
// =============================================================================

async fn read_http1_head(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if read_buf(sock, buf).await.unwrap_or(0) == 0 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    buf.drain(..end);
    Some(head)
}

async fn read_fixed_body(sock: &mut TcpStream, buf: &mut Vec<u8>, len: usize) -> Option<Vec<u8>> {
    while buf.len() < len {
        if read_buf(sock, buf).await.unwrap_or(0) == 0 {
            return None;
        }
    }
    Some(buf.drain(..len).collect())
}

async fn read_chunked_body_sending(
    sock: &mut TcpStream,
    buf: &mut Vec<u8>,
    after_chunks: &[&[u8]],
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk_idx = 0usize;
    loop {
        let crlf = loop {
            if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            if read_buf(sock, buf).await.unwrap_or(0) == 0 {
                return None;
            }
        };
        let size_str = std::str::from_utf8(&buf[..crlf]).ok()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        buf.drain(..crlf + 2);
        if size == 0 {
            while buf.len() < 2 {
                if read_buf(sock, buf).await.unwrap_or(0) == 0 {
                    return None;
                }
            }
            buf.drain(..2);
            return Some(out);
        }
        while buf.len() < size + 2 {
            if read_buf(sock, buf).await.unwrap_or(0) == 0 {
                return None;
            }
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
        if let Some(reply) = after_chunks.get(chunk_idx)
            && !reply.is_empty()
        {
            let _ = write_all(sock, reply).await;
        }
        chunk_idx += 1;
    }
}

#[test]
fn h1_informational_1xx_during_upload_continues_while_excess_1xx_and_early_errors_abort() {
    block_on(async {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = up_listener.accept().await {
                accepts2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let Some(head) = read_http1_head(&mut sock, &mut buf).await else {
                            return;
                        };
                        let line = head.lines().next().unwrap_or("");
                        let content_len: usize = head
                            .lines()
                            .find_map(|l| {
                                let (n, v) = l.split_once(':')?;
                                n.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);

                        if line.starts_with("POST /103-before-fixed ") {
                            // Emit 103 Early Hints BEFORE reading the fixed-length body.
                            if write_all(
                                &mut sock,
                                b"HTTP/1.1 103 Early Hints\r\nLink: </pre.css>; rel=preload\r\n\r\n",
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                            let Some(body) =
                                read_fixed_body(&mut sock, &mut buf, content_len).await
                            else {
                                return;
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            );
                            if write_all(&mut sock, resp.as_bytes()).await.is_err()
                                || write_all(&mut sock, &body).await.is_err()
                            {
                                return;
                            }
                        } else if line.starts_with("POST /103-during-fixed ") {
                            // Wait for the first 5 bytes of the fixed-length upload,
                            // emit 103 + 100 mid-upload, then read the remaining bytes.
                            let Some(first) = read_fixed_body(&mut sock, &mut buf, 5).await else {
                                return;
                            };
                            if write_all(
                                &mut sock,
                                b"HTTP/1.1 103 Early Hints\r\nLink: </mid.js>; rel=preload\r\n\r\n\
                                  HTTP/1.1 100 Continue\r\n\r\n",
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                            let Some(rest) =
                                read_fixed_body(&mut sock, &mut buf, content_len - 5).await
                            else {
                                return;
                            };
                            let mut body = first;
                            body.extend_from_slice(&rest);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            );
                            if write_all(&mut sock, resp.as_bytes()).await.is_err()
                                || write_all(&mut sock, &body).await.is_err()
                            {
                                return;
                            }
                        } else if line.starts_with("POST /frag-103-chunked ") {
                            // Send first half of a 103 head after chunk 1, second half
                            // after chunk 2, then wait for the terminating chunk and
                            // echo the entire uploaded body.
                            let Some(body) = read_chunked_body_sending(
                                &mut sock,
                                &mut buf,
                                &[
                                    b"HTTP/1.1 103 Early ",
                                    b"Hints\r\nLink: </chunked.css>; rel=preload\r\n\r\n",
                                ],
                            )
                            .await
                            else {
                                return;
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            );
                            if write_all(&mut sock, resp.as_bytes()).await.is_err()
                                || write_all(&mut sock, &body).await.is_err()
                            {
                                return;
                            }
                        } else if line.starts_with("POST /nine-1xx-during-upload ") {
                            // Send 9 consecutive 1xx heads (> MAX_INTERIM = 8) while
                            // waiting for the body.
                            for _ in 0..9 {
                                if write_all(
                                    &mut sock,
                                    b"HTTP/1.1 103 Early Hints\r\nLink: </spam.css>; rel=preload\r\n\r\n",
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                            }
                            let _ = write_all(
                                &mut sock,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                            )
                            .await;
                            return;
                        } else if line.starts_with("POST /split-nine-1xx ") {
                            // 5x 103 during upload + 4x 103 after upload = 9 total > MAX_INTERIM.
                            for _ in 0..5 {
                                if write_all(
                                    &mut sock,
                                    b"HTTP/1.1 103 Early Hints\r\nLink: </pre.css>; rel=preload\r\n\r\n",
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                            }
                            let Some(_) = read_fixed_body(&mut sock, &mut buf, content_len).await
                            else {
                                return;
                            };
                            for _ in 0..4 {
                                if write_all(
                                    &mut sock,
                                    b"HTTP/1.1 103 Early Hints\r\nLink: </post.css>; rel=preload\r\n\r\n",
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                            }
                            let _ = write_all(
                                &mut sock,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                            )
                            .await;
                            return;
                        } else if line.starts_with("POST /early-413 ") {
                            // Immediately reject with 413 without reading body, keeping
                            // the socket open to prove Caph never pools it.
                            if write_all(
                                &mut sock,
                                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo-large",
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                        } else if line.starts_with("POST /early-401 ") {
                            if write_all(
                                &mut sock,
                                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\n\r\ndenied",
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                        } else if write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean",
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });

        let cfg =
            format!("{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  proxy {up_addr}\n}}\n");
        let (_, addr, stop) = start_plain(&cfg).await;

        // 1. 103 Early Hints arriving BEFORE a fixed-length POST upload completes
        //    normally and echoes the full uploaded body.
        {
            let payload = b"fixed-body-before-103-payload";
            let mut client = TcpStream::connect(addr).await.unwrap();
            let req_head = format!(
                "POST /103-before-fixed HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            write_all(&mut client, req_head.as_bytes()).await.unwrap();
            // Pause briefly so upstream sends 103 before body arrives.
            tokio::time::sleep(Duration::from_millis(50)).await;
            write_all(&mut client, payload).await.unwrap();
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(3), read_buf(&mut client, &mut raw))
                .await
                .expect("103-before-fixed response")
                .unwrap()
                > 0
            {}
            let lower = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            assert!(
                lower.contains("http/1.1 103") && lower.contains("link: </pre.css>; rel=preload"),
                "expected relayed 103 Early Hints before final 200: {lower}"
            );
            let (status, _, body) = split_h1_final(&raw);
            assert_eq!(status, 200, "full wire reply: {lower}");
            assert_eq!(body, payload);
        }

        // 2. 103 Early Hints + 100 Continue arriving MID fixed-length POST upload.
        {
            let part1 = b"alpha";
            let part2 = b"-omega-verified";
            let mut full = Vec::new();
            full.extend_from_slice(part1);
            full.extend_from_slice(part2);
            let mut client = TcpStream::connect(addr).await.unwrap();
            let req_head = format!(
                "POST /103-during-fixed HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                full.len()
            );
            write_all(&mut client, req_head.as_bytes()).await.unwrap();
            write_all(&mut client, part1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            write_all(&mut client, part2).await.unwrap();
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(3), read_buf(&mut client, &mut raw))
                .await
                .expect("103-during-fixed response")
                .unwrap()
                > 0
            {}
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.contains("HTTP/1.1 103"),
                "expected relayed 103 mid-upload: {text}"
            );
            assert!(
                !text.contains("HTTP/1.1 100"),
                "upstream unsolicited 100 Continue must be absorbed, not forwarded: {text}"
            );
            let (status, _, body) = split_h1_final(&raw);
            assert_eq!(status, 200, "full wire reply: {text}");
            assert_eq!(body, full);
        }

        // 3. Fragmented 103 Early Hints arriving mid-chunked upload.
        {
            let mut client = TcpStream::connect(addr).await.unwrap();
            write_all(
                &mut client,
                b"POST /frag-103-chunked HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            write_all(&mut client, b"6\r\nchunk1\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            write_all(&mut client, b"7\r\n-chunk2\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            write_all(&mut client, b"7\r\n-chunk3\r\n0\r\n\r\n")
                .await
                .unwrap();
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(3), read_buf(&mut client, &mut raw))
                .await
                .expect("frag-103-chunked response")
                .unwrap()
                > 0
            {}
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.contains("HTTP/1.1 103") && text.contains("/chunked.css"),
                "expected reassembled fragmented 103 Early Hints: {text}"
            );
            let (status, _, body) = split_h1_final(&raw);
            assert_eq!(status, 200, "full wire reply: {text}");
            assert_eq!(body, b"chunk1-chunk2-chunk3");
        }

        // 4. > MAX_INTERIM (9) 1xx heads during upload aborts cleanly with 502.
        {
            let mut client = TcpStream::connect(addr).await.unwrap();
            write_all(
                &mut client,
                b"POST /nine-1xx-during-upload HTTP/1.1\r\nHost: app.test\r\nContent-Length: 10\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            // Do NOT send body immediately; upstream floods 9x 103 during wait.
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(3), read_buf(&mut client, &mut raw))
                .await
                .expect("nine-1xx-during-upload response")
                .unwrap()
                > 0
            {}
            let (status, head, _) = split_h1_final(&raw);
            assert_eq!(
                status, 502,
                "9x 1xx during upload must abort with 502, got {status}:\n{head}"
            );
            let text = String::from_utf8_lossy(&raw);
            assert!(
                !text.contains("HTTP/1.1 200"),
                "excess 1xx must never relay 200 OK: {text}"
            );
        }

        // 5. Split 5x 103 during upload + 4x 103 post-upload shares MAX_INTERIM
        //    budget (total 9 > 8) and aborts with 502.
        {
            let mut client = TcpStream::connect(addr).await.unwrap();
            write_all(
                &mut client,
                b"POST /split-nine-1xx HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            write_all(&mut client, b"body").await.unwrap();
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(3), read_buf(&mut client, &mut raw))
                .await
                .expect("split-nine-1xx response")
                .unwrap()
                > 0
            {}
            let (status, head, _) = split_h1_final(&raw);
            assert_eq!(
                status, 502,
                "5x upload + 4x post-upload 1xx must exceed MAX_INTERIM=8 and return 502:\n{head}"
            );
        }

        // 6. Early final errors (413 and 401) abort upload immediately and never
        //    pool the incomplete upstream connection.
        for (path, expected_status, expected_body) in [
            ("/early-413", 413u16, &b"too-large"[..]),
            ("/early-401", 401u16, &b"denied"[..]),
        ] {
            // Prime a pooled clean socket first so we can observe a new dial afterwards.
            let (s_clean, _, b_clean) = exchange(
                addr,
                b"GET /clean HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert_eq!((s_clean, b_clean.as_slice()), (200, &b"clean"[..]));
            let accepts_before = accepts.load(Ordering::SeqCst);

            let mut client = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
            );
            write_all(&mut client, req.as_bytes()).await.unwrap();
            // Client intentionally does NOT send the 4096-byte body: Caph must
            // abort upload immediately on the early 413/401 instead of hanging.
            let mut raw = Vec::new();
            while tokio::time::timeout(Duration::from_secs(2), read_buf(&mut client, &mut raw))
                .await
                .expect("early final error must arrive immediately without waiting for body")
                .unwrap()
                > 0
            {}
            let (status, _, body) = split_h1(&raw);
            assert_eq!(status, expected_status);
            assert_eq!(body, expected_body);

            // Next request MUST dial a fresh upstream connection (incomplete exchange never pooled).
            let (s_after, _, b_after) = exchange(
                addr,
                b"GET /clean HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert_eq!((s_after, b_after.as_slice()), (200, &b"clean"[..]));
            assert!(
                accepts.load(Ordering::SeqCst) > accepts_before,
                "incomplete early-{expected_status} upstream connection must never be pooled"
            );
        }

        let _ = stop.send(true);
    });
}
