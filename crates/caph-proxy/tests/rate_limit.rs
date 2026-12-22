//! End-to-end tests for per-visitor HTTP request rate limiting (`rateLimit`):
//! burst & exact refill, RFC 6585 section 4 `429 Too Many Requests` + RFC 9110
//! section 10.2.3 `Retry-After`, path scoping and first-match-wins precedence,
//! IPv4 `/32` + IPv4-mapped IPv6 + IPv6 `/64` visitor bucketing, untrusted
//! `X-Forwarded-For` anti-spoofing and `trustedProxies` fail-closed chain walk,
//! shared buckets across HTTP/1.1 + HTTP/2 + HTTP/3, live reload preservation,
//! zero `Blame::Ours` anomalies, and zero heap allocations per check.

mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{
    Shared, accept_loop,
    admission::Client,
    h3::RetryPolicy,
    ratelimit::{Decision, RateLimiter, resolve_visitor},
    serve_connection,
};
use common::{block_on, have, site, url};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counted;

fn record_alloc() {
    let _ = COUNTING.try_with(|enabled| {
        if enabled.get() {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
    });
}

// SAFETY: Every allocation and deallocation forwards the caller's exact layout
// and pointer to `System`. The counter uses only thread-local `Cell`s and
// never allocates or inspects allocation memory.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Valid layout passed unchanged from the allocator caller.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            record_alloc();
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Valid layout passed unchanged from the allocator caller.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            record_alloc();
        }
        p
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: Matching pointer, layout, and requested size from caller.
        let p = unsafe { System.realloc(p, layout, size) };
        if !p.is_null() {
            record_alloc();
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: Matching pointer and layout from caller.
        unsafe { System.dealloc(p, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: Counted = Counted;

struct CountingGuard;
impl Drop for CountingGuard {
    fn drop(&mut self) {
        COUNTING.with(|enabled| enabled.set(false));
    }
}

fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOCATIONS.with(|count| count.set(0));
    COUNTING.with(|enabled| enabled.set(true));
    let _guard = CountingGuard;
    let out = f();
    COUNTING.with(|enabled| enabled.set(false));
    (out, ALLOCATIONS.with(Cell::get))
}

fn load(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

/// Starts a plain HTTP/1.1 listener on an ephemeral loopback port.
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

/// Sends one HTTP/1.1 request over a fresh connection with `Connection: close`
/// and returns `(status_code, lowercased_head, body)`.
async fn exchange_once(addr: SocketAddr, request: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_all(&mut stream, request).await.unwrap();
    let mut reply = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), read_buf(&mut stream, &mut reply))
            .await
            .expect("response")
            .unwrap();
        if n == 0 {
            break;
        }
    }
    split_http1_response(&reply)
}

/// Sends one HTTP/1.1 request through `serve_connection` pretending the peer
/// socket address is `peer` (lets tests exercise IPv4, IPv4-mapped IPv6,
/// IPv6 `/64`, and trusted proxy IPs without requiring extra interfaces).
async fn exchange_as(
    shared: &Arc<Shared>,
    peer: SocketAddr,
    request: &[u8],
) -> (u16, String, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shared_srv = Arc::clone(shared);
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(shared_srv, stream, peer, 8080, false, None).await;
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    write_all(&mut client, request).await.unwrap();
    let mut reply = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), read_buf(&mut client, &mut reply))
            .await
            .expect("response")
            .unwrap();
        if n == 0 {
            break;
        }
    }
    let _ = server.await;
    split_http1_response(&reply)
}

/// Reads one HTTP/1.1 response from a persistent keep-alive stream (handles
/// `Content-Length` responses and `HEAD` responses).
async fn read_keepalive_response(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    is_head: bool,
) -> (u16, String, Vec<u8>) {
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tokio::time::timeout(Duration::from_secs(5), read_buf(stream, buf))
            .await
            .expect("response head")
            .unwrap();
        assert!(n > 0, "unexpected EOF before response head");
    };
    let head_raw = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let head_lower = head_raw.to_ascii_lowercase();
    let status = parse_status(&head_lower);
    let content_len: usize = head_lower
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    let body_len = if is_head { 0 } else { content_len };
    let total = head_end + 4 + body_len;
    while buf.len() < total {
        let n = tokio::time::timeout(Duration::from_secs(5), read_buf(stream, buf))
            .await
            .expect("response body")
            .unwrap();
        assert!(n > 0, "unexpected EOF before response body");
    }
    let body = buf[head_end + 4..total].to_vec();
    buf.drain(..total);
    (status, head_lower, body)
}

fn split_http1_response(reply: &[u8]) -> (u16, String, Vec<u8>) {
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no HTTP head in {:?}", String::from_utf8_lossy(reply)));
    let head = String::from_utf8_lossy(&reply[..end]).to_ascii_lowercase();
    (parse_status(&head), head, reply[end + 4..].to_vec())
}

fn parse_status(head_lower: &str) -> u16 {
    head_lower
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("unparseable status line in {head_lower:?}"))
}

fn retry_after_header(head_lower: &str) -> u64 {
    let raw = head_lower
        .lines()
        .find_map(|line| line.strip_prefix("retry-after:"))
        .unwrap_or_else(|| panic!("missing Retry-After header in:\n{head_lower}"))
        .trim();
    assert!(
        !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()),
        "Retry-After must be a decimal integer per RFC 9110 section 10.2.3, got {raw:?}"
    );
    raw.parse().unwrap()
}

fn get_close(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").into_bytes()
}

fn curl_has_http3() -> bool {
    std::process::Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"))
}

#[test]
fn burst_then_429_retry_after_keep_alive_head_and_no_ours_anomaly() {
    block_on(async {
        let ours_before: u64 = caph_obs::trace::anomalies()
            .into_iter()
            .filter(|row| row.ours)
            .map(|row| row.count)
            .sum();

        let caphfile = "{\n  access_log off\n}\n\
            http://localhost:8080 {\n\
              rateLimit 3/1m {\n\
                burst 3\n\
              }\n\
              respond \"ok\"\n\
            }\n";
        let (shared, addr, _stop) = start_plain(caphfile).await;

        // Reuse ONE keep-alive connection across allowed, 429 GET, 429 HEAD,
        // and 429 POST (small body drained cleanly).
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        for i in 0..3 {
            write_all(&mut stream, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let (status, head, body) = read_keepalive_response(&mut stream, &mut buf, false).await;
            assert_eq!(status, 200, "request {i} should succeed:\n{head}");
            assert_eq!(body, b"ok");
        }

        // 4th request exceeds burst: 429 Too Many Requests + Retry-After >= 1.
        write_all(&mut stream, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let (status, head, body) = read_keepalive_response(&mut stream, &mut buf, false).await;
        assert_eq!(status, 429, "{head}");
        assert!(
            head.starts_with("http/1.1 429 too many requests\r\n"),
            "unexpected status line:\n{head}"
        );
        let retry_after = retry_after_header(&head);
        assert!(
            (19..=20).contains(&retry_after),
            "expected Retry-After ~20s for 3/1m, got {retry_after}s"
        );
        assert!(
            !head.contains("proxy-status:"),
            "429 is an edge policy decision, not an upstream error:\n{head}"
        );
        assert_eq!(body, b"429 Too Many Requests\n");

        // 5th request (HEAD) on the same persistent connection: 429 with
        // Retry-After and Content-Length, empty body.
        write_all(&mut stream, b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let (status, head, body) = read_keepalive_response(&mut stream, &mut buf, true).await;
        assert_eq!(status, 429, "{head}");
        assert!(retry_after_header(&head) >= 1);
        assert!(
            head.lines().any(|line| line == "content-length: 22"),
            "{head}"
        );
        assert!(body.is_empty());

        // 6th request (POST with small body) drains body and answers 429
        // without dropping the connection.
        write_all(
            &mut stream,
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await
        .unwrap();
        let (status, head, body) = read_keepalive_response(&mut stream, &mut buf, false).await;
        assert_eq!(status, 429, "{head}");
        assert!(retry_after_header(&head) >= 1);
        assert_eq!(body, b"429 Too Many Requests\n");

        // Verify live stats and zero Blame::Ours anomalies.
        let rules = shared.rate_limits.all();
        assert_eq!(rules.len(), 1);
        let stats = rules[0].3.stats();
        assert_eq!(stats.allowed, 3);
        assert_eq!(stats.limited, 3);
        assert_eq!(stats.active_clients, 1);

        let ours_after: u64 = caph_obs::trace::anomalies()
            .into_iter()
            .filter(|row| row.ours)
            .map(|row| row.count)
            .sum();
        assert_eq!(
            ours_after, ours_before,
            "429 responses must never record Blame::Ours anomalies"
        );
    });
}

#[test]
fn refill_after_emission_interval_permits_requests_again() {
    block_on(async {
        // 20/1s -> emission interval = 50ms, burst = 2 -> window = 100ms.
        let caphfile = "{\n  access_log off\n}\n\
            http://localhost:8080 {\n\
              rateLimit 20/1s {\n\
                burst 2\n\
              }\n\
              respond \"ok\"\n\
            }\n";
        let (_shared, addr, _stop) = start_plain(caphfile).await;

        for _ in 0..2 {
            let (status, _, body) = exchange_once(addr, &get_close("/")).await;
            assert_eq!(status, 200);
            assert_eq!(body, b"ok");
        }
        let (status, head, _) = exchange_once(addr, &get_close("/")).await;
        assert_eq!(status, 429);
        assert_eq!(
            retry_after_header(&head),
            1,
            "sub-second wait rounds up to 1s"
        );

        // Wait past one 50ms emission interval so one token refills.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (status, _, body) = exchange_once(addr, &get_close("/")).await;
        assert_eq!(status, 200, "request after refill should succeed");
        assert_eq!(body, b"ok");

        // Immediately following request is limited again.
        let (status, head, _) = exchange_once(addr, &get_close("/")).await;
        assert_eq!(status, 429);
        assert!(retry_after_header(&head) >= 1);
    });
}

#[test]
fn path_scoped_rules_first_match_wins_before_rewrite_and_skips_acme_and_options() {
    block_on(async {
        let caphfile = "{\n  access_log off\n}\n\
            http://localhost:8080 {\n\
              rateLimit /api/login 1/1m {\n\
                burst 1\n\
              }\n\
              rateLimit /api/* 3/1m {\n\
                burst 3\n\
              }\n\
              rateLimit /public/* 1/1m {\n\
                burst 1\n\
              }\n\
              rewrite /public/* /rewritten\n\
              respond /rewritten \"rewritten\"\n\
              respond /api/login \"login\"\n\
              respond /api/* \"api\"\n\
              respond \"open\"\n\
            }\n";
        let (_shared, addr, _stop) = start_plain(caphfile).await;

        // Unmatched path is never rate limited.
        for _ in 0..10 {
            let (status, _, body) = exchange_once(addr, &get_close("/health")).await;
            assert_eq!(status, 200);
            assert_eq!(body, b"open");
        }

        // /api/login matches rule 0 (burst 1) and does NOT consume rule 1 (/api/*).
        let (status, _, body) = exchange_once(addr, &get_close("/api/login")).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"login");
        let (status, _, _) = exchange_once(addr, &get_close("/api/login")).await;
        assert_eq!(status, 429);
        // Canonical path with path parameter still hits /api/login rule 0.
        let (status, _, _) = exchange_once(addr, &get_close("/api/login;jsessionid=1")).await;
        assert_eq!(status, 429);

        // /api/items matches rule 1 with its full untouched burst of 3.
        for _ in 0..3 {
            let (status, _, body) = exchange_once(addr, &get_close("/api/items")).await;
            assert_eq!(status, 200);
            assert_eq!(body, b"api");
        }
        let (status, _, _) = exchange_once(addr, &get_close("/api/items")).await;
        assert_eq!(status, 429);

        // Rate limiting runs BEFORE rewrite using external canonical path.
        let (status, _, body) = exchange_once(addr, &get_close("/public/page")).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"rewritten");
        let (status, _, _) = exchange_once(addr, &get_close("/public/page")).await;
        assert_eq!(status, 429);

        // Even with a site-wide 1/1m rule, ACME HTTP-01 challenges and
        // `OPTIONS *` finish in `prepare_request` and are never throttled.
        let strict = "{\n  access_log off\n}\n\
            http://localhost:8080 {\n\
              rateLimit 1/1m {\n\
                burst 1\n\
              }\n\
              respond \"ok\"\n\
            }\n";
        let (strict_shared, strict_addr, _strict_stop) = start_plain(strict).await;
        let _published = strict_shared
            .acme
            .challenges
            .publish("acme-token-1", "acme-token-1.thumbprint".into());

        // Exhaust the site-wide 1/1m limit on `/`.
        assert_eq!(exchange_once(strict_addr, &get_close("/")).await.0, 200);
        assert_eq!(exchange_once(strict_addr, &get_close("/")).await.0, 429);

        // ACME HTTP-01 and OPTIONS * still succeed repeatedly.
        for _ in 0..3 {
            let (status, _, body) = exchange_once(
                strict_addr,
                &get_close("/.well-known/acme-challenge/acme-token-1"),
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(body, b"acme-token-1.thumbprint");

            let (status, _, _) = exchange_once(
                strict_addr,
                b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert_eq!(status, 200);
        }
    });
}

#[test]
fn visitors_isolated_by_ipv4_32_ipv4_mapped_and_ipv6_64_prefix() {
    block_on(async {
        let shared = Shared::new(load(
            "{\n  access_log off\n}\n\
             http://localhost:8080 {\n\
               rateLimit 2/1m {\n\
                 burst 2\n\
               }\n\
               respond \"ok\"\n\
             }\n",
        ))
        .unwrap();

        let peer = |text: &str| SocketAddr::new(text.parse().unwrap(), 40000);
        let req = get_close("/");

        // IPv4 198.51.100.1 and IPv4-mapped ::ffff:198.51.100.1 share one bucket.
        assert_eq!(
            exchange_as(&shared, peer("198.51.100.1"), &req).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("::ffff:198.51.100.1"), &req)
                .await
                .0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("198.51.100.1"), &req).await.0,
            429
        );

        // Separate IPv4 gets its own bucket.
        assert_eq!(
            exchange_as(&shared, peer("198.51.100.2"), &req).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("198.51.100.2"), &req).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("198.51.100.2"), &req).await.0,
            429
        );

        // Two IPv6 addresses inside the same /64 share one bucket.
        assert_eq!(
            exchange_as(&shared, peer("2001:db8:1:2::1"), &req).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("2001:db8:1:2:ffff::99"), &req)
                .await
                .0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("2001:db8:1:2::42"), &req).await.0,
            429
        );

        // Different IPv6 /64 is isolated.
        assert_eq!(
            exchange_as(&shared, peer("2001:db8:1:3::1"), &req).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("2001:db8:1:3::2"), &req).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, peer("2001:db8:1:3::3"), &req).await.0,
            429
        );
    });
}

#[test]
fn spoofed_xff_ignored_from_untrusted_peer_and_trusted_proxies_honored_fail_closed() {
    block_on(async {
        let shared = Shared::new(load(
            "{\n  access_log off\n  trustedProxies 10.0.0.0/8\n}\n\
             http://localhost:8080 {\n\
               rateLimit 2/1m {\n\
                 burst 2\n\
               }\n\
               respond \"ok\"\n\
             }\n",
        ))
        .unwrap();

        let peer = |text: &str| SocketAddr::new(text.parse().unwrap(), 41000);
        let req_xff = |xff: &str| {
            format!(
                "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        };

        // Untrusted peer spoofing rotating X-Forwarded-For values CANNOT bypass.
        let attacker = peer("203.0.113.10");
        assert_eq!(
            exchange_as(&shared, attacker, &req_xff("1.1.1.1")).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, attacker, &req_xff("2.2.2.2")).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, attacker, &req_xff("3.3.3.3")).await.0,
            429
        );

        // Trusted proxy honors rightmost untrusted IP and ignores spoofed left entries.
        let lb = peer("10.0.0.1");
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("9.9.9.9, 198.51.100.50"))
                .await
                .0,
            200
        );
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("8.8.8.8, 198.51.100.50, 10.0.0.2"))
                .await
                .0,
            200
        );
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("7.7.7.7, 198.51.100.50"))
                .await
                .0,
            429
        );

        // Distinct real visitor behind the same trusted proxy is isolated.
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.51")).await.0,
            200
        );

        // Malformed trailing token fails closed to immediate peer 10.0.0.1
        // without charging or trusting 198.51.100.99.
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.99, not-an-ip"))
                .await
                .0,
            200
        );
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.99, also-bad"))
                .await
                .0,
            200
        );
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.99, still-bad"))
                .await
                .0,
            429
        );
        // 198.51.100.99 was never charged by the malformed chains.
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.99")).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.99")).await.0,
            200
        );
        assert_eq!(
            exchange_as(&shared, lb, &req_xff("198.51.100.99")).await.0,
            429
        );
    });
}

#[test]
fn http1_and_http2_over_tls_share_one_visitor_bucket_in_pure_rust() {
    block_on(async {
        // Rate-limited HTTPS origin speaking HTTP/1.1 + HTTP/2 over TLS.
        let site = site("ratelimit-h1-h2");
        let d = site.0.display();
        let origin_cfg = format!(
            "{{\n  access_log off\n  https_port 8443\n}}\n\
             localhost {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               rateLimit 3/1m {{\n\
                 burst 3\n\
               }}\n\
               respond \"hello\"\n\
             }}\n"
        );
        let origin_shared = Shared::new(load(&origin_cfg)).unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&origin_shared),
            origin_listener,
            8443,
            true,
            stopped.clone(),
        ));

        // Front Caph proxying over HTTP/2 (`transport http2`) to the origin,
        // and a second front Caph proxying over HTTP/1.1 to the same origin.
        // Both connect from 127.0.0.1 so the origin sees one visitor across
        // HTTP/1.1 and HTTP/2.
        let front_h2_cfg = format!(
            "{{\n  access_log off\n}}\n\
             http://front.test:8080 {{\n\
               reverseProxy https://{origin_addr} {{\n\
                 transport http2\n\
                 tlsServerName localhost\n\
                 tlsCa {d}/cert.pem\n\
                 requestHeader Host localhost\n\
               }}\n\
             }}\n"
        );
        let front_h1_cfg = format!(
            "{{\n  access_log off\n}}\n\
             http://front.test:8080 {{\n\
               reverseProxy https://{origin_addr} {{\n\
                 tlsServerName localhost\n\
                 tlsCa {d}/cert.pem\n\
                 requestHeader Host localhost\n\
               }}\n\
             }}\n"
        );
        let (_, h2_addr, _stop_h2) = start_plain(&front_h2_cfg).await;
        let (_, h1_addr, _stop_h1) = start_plain(&front_h1_cfg).await;
        let req = b"GET / HTTP/1.1\r\nHost: front.test\r\nConnection: close\r\n\r\n";

        // 1 via HTTP/1.1, 2 via HTTP/2 -> exhausts shared burst of 3.
        let (s1, _, b1) = exchange_once(h1_addr, req).await;
        assert_eq!((s1, b1.as_slice()), (200, &b"hello"[..]));
        let (s2, _, b2) = exchange_once(h2_addr, req).await;
        assert_eq!((s2, b2.as_slice()), (200, &b"hello"[..]));
        let (s3, _, b3) = exchange_once(h2_addr, req).await;
        assert_eq!((s3, b3.as_slice()), (200, &b"hello"[..]));

        // 4th via HTTP/2 and 5th via HTTP/1.1 are BOTH rejected with 429 + Retry-After.
        let (s4, h4, b4) = exchange_once(h2_addr, req).await;
        assert_eq!(s4, 429, "{h4}");
        assert!(retry_after_header(&h4) >= 1);
        assert_eq!(b4, b"429 Too Many Requests\n");

        let (s5, h5, b5) = exchange_once(h1_addr, req).await;
        assert_eq!(s5, 429, "{h5}");
        assert!(retry_after_header(&h5) >= 1);
        assert_eq!(b5, b"429 Too Many Requests\n");

        let stats = origin_shared.rate_limits.all()[0].3.stats();
        assert_eq!((stats.allowed, stats.limited), (3, 2));
        let _ = stop.send(true);
    });
}

#[test]
fn http2_concurrent_multiplexed_burst_cannot_exceed_limit() {
    block_on(async {
        let site = site("ratelimit-h2-race");
        let d = site.0.display();
        let origin_cfg = format!(
            "{{\n  access_log off\n  https_port 8443\n}}\n\
             localhost {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               rateLimit 5/1m {{\n\
                 burst 5\n\
               }}\n\
               respond \"ok\"\n\
             }}\n"
        );
        let origin_shared = Shared::new(load(&origin_cfg)).unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&origin_shared),
            origin_listener,
            8443,
            true,
            stopped,
        ));

        let front_h2_cfg = format!(
            "{{\n  access_log off\n}}\n\
             http://front.test:8080 {{\n\
               reverseProxy https://{origin_addr} {{\n\
                 transport http2\n\
                 tlsServerName localhost\n\
                 tlsCa {d}/cert.pem\n\
                 requestHeader Host localhost\n\
               }}\n\
             }}\n"
        );
        let (_, h2_addr, _stop_h2) = start_plain(&front_h2_cfg).await;
        let req = b"GET / HTTP/1.1\r\nHost: front.test\r\nConnection: close\r\n\r\n";

        // Warm one connection so the front proxy holds a pooled HTTP/2 session
        // to the origin, then fire 20 concurrent requests multiplexed onto it.
        let total = 20usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(total));
        let mut tasks = Vec::with_capacity(total);
        for _ in 0..total {
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                exchange_once(h2_addr, req).await.0
            }));
        }
        let mut ok = 0usize;
        let mut limited = 0usize;
        for task in tasks {
            match task.await.unwrap() {
                200 => ok += 1,
                429 => limited += 1,
                other => panic!("unexpected status {other}"),
            }
        }
        assert_eq!(ok, 5, "concurrent HTTP/2 burst must allow strictly 5");
        assert_eq!(
            limited,
            total - 5,
            "remaining multiplexed streams must be 429"
        );
        let stats = origin_shared.rate_limits.all()[0].3.stats();
        assert_eq!((stats.allowed, stats.limited), (5, (total - 5) as u64));
        let _ = stop.send(true);
    });
}

#[test]
fn http1_http2_and_http3_share_one_visitor_bucket_via_curl() {
    if !have("curl", "--version") || !curl_has_http3() {
        common::skip("no curl with HTTP/2 and HTTP/3");
        return;
    }
    block_on(async {
        let site = site("ratelimit-h1-h2-h3");
        let d = site.0.display();
        let caphfile = format!(
            "{{\n  access_log off\n  https_port 8443\n}}\n\
             localhost {{\n\
               tls {d}/cert.pem {d}/key.pem\n\
               rateLimit 3/1m {{\n\
                 burst 3\n\
               }}\n\
               respond /hello \"hello\"\n\
             }}\n"
        );
        let shared = Shared::new(load(&caphfile)).unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let quic_addr = udp.local_addr().unwrap();
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(caph_proxy::h3::endpoint_with_retry(
            Arc::clone(&shared),
            udp,
            8443,
            stopped.clone(),
            RetryPolicy::Auto,
        ));
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            tcp_listener,
            8443,
            true,
            stopped,
        ));
        let cert = site.0.join("cert.pem");

        let call = |version: &'static str, addr: SocketAddr| {
            let cert = cert.clone();
            async move {
                let raw =
                    common::curl(version, addr, &cert, &["-D", "-", &url(addr, "/hello")]).await;
                split_http1_response(&raw)
            }
        };

        // 1 request each over HTTP/1.1, HTTP/2, and HTTP/3 exhausts the shared
        // 3-request burst for 127.0.0.1.
        let (s1, _, b1) = call("--http1.1", tcp_addr).await;
        assert_eq!((s1, b1.as_slice()), (200, &b"hello"[..]));
        let (s2, _, b2) = call("--http2", tcp_addr).await;
        assert_eq!((s2, b2.as_slice()), (200, &b"hello"[..]));
        let (s3, _, b3) = call("--http3-only", quic_addr).await;
        assert_eq!((s3, b3.as_slice()), (200, &b"hello"[..]));

        // All three protocols now return 429 + Retry-After >= 1.
        for (proto, addr) in [
            ("--http3-only", quic_addr),
            ("--http2", tcp_addr),
            ("--http1.1", tcp_addr),
        ] {
            let (status, head, body) = call(proto, addr).await;
            assert_eq!(status, 429, "{proto} should be rate limited:\n{head}");
            assert!(retry_after_header(&head) >= 1, "{proto}:\n{head}");
            assert_eq!(body, b"429 Too Many Requests\n", "{proto}");
        }

        let stats = shared.rate_limits.all()[0].3.stats();
        assert_eq!(stats.allowed, 3);
        assert_eq!(stats.limited, 3);
        assert_eq!(stats.active_clients, 1);
        let _ = stop.send(true);
    });
}

#[test]
fn reload_preserves_unchanged_rule_buckets_and_resets_changed_rules() {
    block_on(async {
        let initial = "{\n  access_log off\n}\n\
            http://localhost:8080 {\n\
              rateLimit 2/1m {\n\
                burst 2\n\
              }\n\
              respond \"v1\"\n\
            }\n";
        let (shared, addr, _stop) = start_plain(initial).await;

        assert_eq!(exchange_once(addr, &get_close("/")).await.0, 200);
        assert_eq!(exchange_once(addr, &get_close("/")).await.0, 200);
        assert_eq!(exchange_once(addr, &get_close("/")).await.0, 429);

        // Reload with shifted line numbers, changed response body, and an extra
        // site, while keeping `rateLimit 2/1m { burst 2 }` identical.
        let unchanged_rule = "{\n  access_log off\n}\n\n\n\
            http://other.test:8080 {\n\
              respond \"other\"\n\
            }\n\
            http://localhost:8080 {\n\
              rateLimit 2/1m {\n\
                burst 2\n\
              }\n\
              respond \"v2\"\n\
            }\n";
        shared.reload(load(unchanged_rule)).unwrap();

        // Visitor bucket and counters MUST survive reload intact.
        let (status, _, _) = exchange_once(addr, &get_close("/")).await;
        assert_eq!(
            status, 429,
            "unchanged rateLimit rule must preserve active visitor bucket across reload"
        );
        let stats = shared.rate_limits.all()[0].3.stats();
        assert_eq!(
            (stats.allowed, stats.limited, stats.active_clients),
            (2, 2, 1)
        );

        // Reload changing the rule spec (`3/1m` instead of `2/1m`) creates a
        // fresh limiter and drops the obsolete one.
        let changed_rule = "{\n  access_log off\n}\n\
            http://localhost:8080 {\n\
              rateLimit 3/1m {\n\
                burst 3\n\
              }\n\
              respond \"v3\"\n\
            }\n";
        shared.reload(load(changed_rule)).unwrap();
        assert_eq!(shared.rate_limits.all().len(), 1);

        for _ in 0..3 {
            let (status, _, body) = exchange_once(addr, &get_close("/")).await;
            assert_eq!(status, 200);
            assert_eq!(body, b"v3");
        }
        assert_eq!(exchange_once(addr, &get_close("/")).await.0, 429);
        let stats = shared.rate_limits.all()[0].3.stats();
        assert_eq!(
            (stats.allowed, stats.limited, stats.active_clients),
            (3, 1, 1)
        );
    });
}

#[test]
fn ratelimit_check_and_resolve_visitor_allocate_zero_bytes() {
    let spec = caph_config::RateLimitSpec::new(5, Duration::from_secs(60), 5).unwrap();
    let limiter = RateLimiter::new(&spec);
    let global =
        load("{\n  trustedProxies 10.0.0.0/8\n}\nhttp://a.test {\n  respond \"ok\"\n}\n").global;
    let peer: IpAddr = "10.0.0.1".parse().unwrap();
    let direct: IpAddr = "203.0.113.7".parse().unwrap();
    let headers: [(&[u8], &[u8]); 3] = [
        (b"Host", b"a.test"),
        (b"X-Forwarded-For", b"1.2.3.4, 198.51.100.7"),
        (b"X-Forwarded-For", b"10.0.0.2, 10.0.0.3"),
    ];
    let malformed: [(&[u8], &[u8]); 1] = [(b"X-Forwarded-For", b"198.51.100.7, garbage")];

    let (_, allocs) = count_allocs(|| {
        // Direct peer resolution.
        let v_direct = resolve_visitor(direct, false, &global, headers.iter().copied());
        assert_eq!(v_direct, Client::of(direct));

        // Trusted proxy multi-header resolution.
        let v_trusted = resolve_visitor(peer, true, &global, headers.iter().copied());
        assert_eq!(v_trusted, Client::of("198.51.100.7".parse().unwrap()));

        // Fail-closed malformed chain resolution.
        let v_bad = resolve_visitor(peer, true, &global, malformed.iter().copied());
        assert_eq!(v_bad, Client::of(peer));

        // Allow burst + deny on hit.
        for _ in 0..5 {
            assert_eq!(limiter.check_at(v_trusted, 0), Decision::Allow);
        }
        assert_eq!(
            limiter.check_at(v_trusted, 0),
            Decision::Deny {
                retry_after_secs: 12
            }
        );

        // Spray 40,000 unique IPs forcing thousands of evictions with 0 allocs.
        for n in 0u32..40_000 {
            let spray = Client::of(IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + n)));
            assert_eq!(
                limiter.check_at(spray, u64::from(n) * 10_000),
                Decision::Allow
            );
        }
    });
    assert_eq!(
        allocs, 0,
        "ratelimit hot path (resolve_visitor + check_at + evictions) must allocate 0 bytes, got {allocs}"
    );
}

#[test]
fn rewrite_deduplication_at_and_above_rule_index_64_never_double_charges() {
    block_on(async {
        // Build a site with 66 rateLimit rules (indices 0..=65) so indices 63,
        // 64, and 65 exercise the exact u64 -> overflow bitset boundary.
        let mut cfg = String::from("{\n  access_log off\n}\nhttp://localhost:8080 {\n");
        for i in 0..66 {
            cfg.push_str(&format!("  rateLimit /r{i}/* 1/1m {{\n    burst 1\n  }}\n"));
        }
        // Rewrites staying inside the SAME matching rule at indices 63, 64, 65
        // (including a chained two-step rewrite inside rule 64), plus a rewrite
        // entering rule 64 from an unmatched path.
        cfg.push_str(
            "  rewrite /r63/start /r63/final\n\
               rewrite /r64/start /r64/mid\n\
               rewrite /r64/mid /r64/final\n\
               rewrite /r65/start /r65/final\n\
               rewrite /enter64 /r64/entered\n\
               respond /r63/final \"ok-63\"\n\
               respond /r64/final \"ok-64\"\n\
               respond /r65/final \"ok-65\"\n\
               respond /r64/entered \"entered-64\"\n\
               respond \"fallback\"\n\
             }\n",
        );

        let (shared, addr, _stop) = start_plain(&cfg).await;

        // Rule indices 63, 64, and 65 all have burst 1: the 1st request MUST
        // succeed (never double-charged by rewrites within the same rule), and
        // the 2nd request MUST be rejected with 429 + Retry-After.
        for (path, expected_body, label) in [
            ("/r63/start", &b"ok-63"[..], "index 63 (last inline bit)"),
            (
                "/r64/start",
                &b"ok-64"[..],
                "index 64 (first overflow bit, chained rewrite)",
            ),
            (
                "/r65/start",
                &b"ok-65"[..],
                "index 65 (second overflow bit)",
            ),
        ] {
            let (s1, h1, b1) = exchange_once(addr, &get_close(path)).await;
            assert_eq!(
                s1, 200,
                "{label}: 1st burst-1 request must succeed (not double-charged):\n{h1}"
            );
            assert_eq!(b1, expected_body, "{label}");

            let (s2, h2, _) = exchange_once(addr, &get_close(path)).await;
            assert_eq!(s2, 429, "{label}: 2nd request must be 429:\n{h2}");
            assert!(retry_after_header(&h2) >= 1, "{label}:\n{h2}");
        }

        // A rewrite from an unmatched path into rule 64 STILL enforces rule 64
        // for a distinct visitor (1st succeeds, 2nd is 429).
        let fresh_peer = SocketAddr::new("198.51.100.77".parse().unwrap(), 42000);
        let (s1, h1, b1) = exchange_as(&shared, fresh_peer, &get_close("/enter64")).await;
        assert_eq!(s1, 200, "first post-rewrite entry into rule 64:\n{h1}");
        assert_eq!(b1, b"entered-64");
        let (s2, h2, _) = exchange_as(&shared, fresh_peer, &get_close("/enter64")).await;
        assert_eq!(s2, 429, "second post-rewrite entry into rule 64:\n{h2}");
        assert!(retry_after_header(&h2) >= 1);

        // Exact accounting check: rule 63 and 65 each saw 1 allowed + 1 limited;
        // rule 64 saw 2 allowed + 2 limited across the two distinct visitors.
        let runtime = shared.current();
        let limiters = runtime.rate_limits(0);
        assert_eq!(limiters.len(), 66);
        let s63 = limiters[63].stats();
        let s64 = limiters[64].stats();
        let s65 = limiters[65].stats();
        assert_eq!((s63.allowed, s63.limited), (1, 1), "rule 63 stats");
        assert_eq!((s64.allowed, s64.limited), (2, 2), "rule 64 stats");
        assert_eq!((s65.allowed, s65.limited), (1, 1), "rule 65 stats");
    });
}
