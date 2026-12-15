//! The `cache` directive end to end: a real proxy in front of a scripted
//! upstream that counts what reaches it. Each test names the RFC 9111
//! behaviour it pins.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_http::{
    buf::RecvBuf,
    h1::{Decoder, Limits, RequestHead, Step},
    io::{read_buf, write_all},
};
use caph_proxy::{Shared, accept_loop};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// What the upstream answers a request head with: after how long, and the
/// raw response (empty closes the connection without answering).
type Script = Arc<dyn Fn(&str) -> (Duration, Vec<u8>) + Send + Sync>;

struct Upstream {
    addr: SocketAddr,
    /// Request heads, in arrival order.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn last(&self) -> String {
        self.seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

async fn upstream(script: Script) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (log, script) = (Arc::clone(&log), Arc::clone(&script));
            tokio::spawn(async move {
                let mut buf = RecvBuf::default();
                let mut head = RequestHead::new();
                loop {
                    let consumed = loop {
                        if let Ok(Some(n)) = head.parse(buf.as_slice(), &Limits::default()) {
                            break n;
                        }
                        match buf.read_from(&mut stream).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                    };
                    let text = String::from_utf8_lossy(&buf.as_slice()[..consumed]).into_owned();
                    buf.consume(consumed);
                    let mut decoder = Decoder::new(head.framing());
                    loop {
                        match decoder.decode(buf.as_slice()).unwrap() {
                            (n, Step::Data(_)) => buf.consume(n),
                            (n, Step::NeedMore) => {
                                buf.consume(n);
                                if buf.read_from(&mut stream).await.unwrap_or(0) == 0 {
                                    return;
                                }
                            }
                            (n, Step::End) => {
                                buf.consume(n);
                                break;
                            }
                        }
                    }
                    log.lock().unwrap().push(text.clone());
                    let (delay, response) = script(&text);
                    tokio::time::sleep(delay).await;
                    if response.is_empty() || write_all(&mut stream, &response).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Upstream { addr, seen }
}

fn response(fields: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\n{fields}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn always(fields: &'static str, body: &'static str) -> Script {
    Arc::new(move |_| (Duration::ZERO, response(fields, body)))
}

/// Serves `site` (its directives, then `proxy` to the upstream) on `:8080`.
async fn proxy(upstream: &Upstream, directives: &str) -> (SocketAddr, Arc<Shared>, String) {
    let caphfile = format!(
        "http://app.test:8080 {{\n{directives}\n  proxy 127.0.0.1:{}\n}}\n",
        upstream.addr.port()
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
    (addr, shared, caphfile)
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }

    fn cache_status(&self) -> String {
        self.header("cache-status").unwrap_or_default()
    }
}

/// One request on its own connection; the proxy closes it after the reply.
async fn send(addr: SocketAddr, method: &str, path: &str, extra: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: app.test:8080\r\n{extra}Connection: close\r\n\r\n"
    );
    write_all(&mut stream, raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    while tokio::time::timeout(Duration::from_secs(5), read_buf(&mut stream, &mut out))
        .await
        .expect("reply in time")
        .unwrap()
        > 0
    {}
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&out[..split]).into_owned();
    let status = head[9..12].parse().unwrap();
    let mut body = out[split..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = dechunk(&body);
    }
    Reply { status, head, body }
}

async fn get(addr: SocketAddr, path: &str) -> Reply {
    send(addr, "GET", path, "").await
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let end = raw.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&raw[..end]).unwrap(), 16).unwrap();
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&raw[end + 2..end + 2 + size]);
        raw = &raw[end + 2 + size + 2..];
    }
}

#[test]
fn a_fresh_response_is_served_from_the_cache_without_the_upstream() {
    block_on(async {
        let up = upstream(always(
            "Cache-Control: max-age=60\r\nETag: \"v1\"\r\n",
            "hello",
        ))
        .await;
        let (addr, shared, caphfile) = proxy(&up, "  cache").await;
        let first = get(addr, "/page?x=1").await;
        assert_eq!((first.status, first.body.as_slice()), (200, &b"hello"[..]));
        assert_eq!(first.cache_status(), "Caph; fwd=uri-miss");
        let second = get(addr, "/page?x=1").await;
        assert_eq!(
            (second.status, second.body.as_slice()),
            (200, &b"hello"[..])
        );
        assert!(
            second.cache_status().starts_with("Caph; hit; ttl="),
            "{}",
            second.head
        );
        assert!(second.header("age").is_some(), "{}", second.head);
        assert_eq!(second.header("via").as_deref(), Some("1.1 caph"));
        assert_eq!(second.header("content-length").as_deref(), Some("5"));
        assert_eq!(
            up.count(),
            1,
            "the second request never reached the upstream"
        );
        // Another query is another resource.
        get(addr, "/page?x=2").await;
        assert_eq!(up.count(), 2);
        // A reload keeps the stored responses.
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        shared.reload(config).unwrap();
        assert_eq!(get(addr, "/page?x=1").await.body, b"hello");
        assert_eq!(up.count(), 2);
    });
}

#[test]
fn private_and_personal_responses_are_never_shared() {
    block_on(async {
        let up = upstream(Arc::new(|head: &str| {
            let fields = if head.starts_with("GET /private") {
                "Cache-Control: private, max-age=60\r\n"
            } else if head.starts_with("GET /login") {
                "Cache-Control: max-age=60\r\nSet-Cookie: session=1\r\n"
            } else {
                "Cache-Control: max-age=60\r\n"
            };
            (Duration::ZERO, response(fields, "personal"))
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        for _ in 0..2 {
            get(addr, "/private").await;
            get(addr, "/login").await;
            // RFC 9111 allows storing this; our policy does not, since the
            // origin may personalise by cookie and forget `private`.
            send(addr, "GET", "/profile", "Cookie: session=1\r\n").await;
        }
        assert_eq!(up.count(), 6, "every request went to the upstream");
    });
}

#[test]
fn a_stale_response_is_revalidated_with_its_validator() {
    block_on(async {
        let up = upstream(Arc::new(|head: &str| {
            let reply = if head.to_ascii_lowercase().contains("if-none-match: \"v1\"") {
                b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nCache-Control: max-age=0\r\n\r\n"
                    .to_vec()
            } else {
                response("Cache-Control: max-age=0\r\nETag: \"v1\"\r\n", "body v1")
            };
            (Duration::ZERO, reply)
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        get(addr, "/doc").await;
        // max-age=0: stored but stale at once, so the next request asks the
        // upstream with the stored ETag (RFC 9111 section 4.3.1).
        let second = get(addr, "/doc").await;
        assert_eq!(
            (second.status, second.body.as_slice()),
            (200, &b"body v1"[..])
        );
        assert!(
            second.cache_status().starts_with("Caph; fwd=stale"),
            "{}",
            second.head
        );
        assert!(
            up.last()
                .to_ascii_lowercase()
                .contains("if-none-match: \"v1\""),
            "{}",
            up.last()
        );
        assert_eq!(up.count(), 2);
        // The client's own validator is answered from the refreshed entry.
        let third = send(addr, "GET", "/doc", "If-None-Match: \"v1\"\r\n").await;
        assert_eq!((third.status, third.body.len()), (304, 0));
    });
}

#[test]
fn stale_if_error_serves_the_stored_response_when_the_upstream_fails() {
    block_on(async {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let up = upstream(Arc::new(move |_| {
            let reply = match counter.fetch_add(1, Ordering::SeqCst) {
                0 => response("Cache-Control: max-age=0, stale-if-error=60\r\n", "saved"),
                1 => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\ndown".to_vec(),
                _ => Vec::new(), // closes without answering
            };
            (Duration::ZERO, reply)
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        assert_eq!(get(addr, "/s").await.body, b"saved");
        // RFC 5861 section 4: a 5xx from the upstream...
        let on_503 = get(addr, "/s").await;
        assert_eq!(
            (on_503.status, on_503.body.as_slice()),
            (200, &b"saved"[..])
        );
        // ...or no answer at all.
        let on_close = get(addr, "/s").await;
        assert_eq!(
            (on_close.status, on_close.body.as_slice()),
            (200, &b"saved"[..])
        );
    });
}

#[test]
fn unsafe_methods_invalidate_the_stored_response() {
    block_on(async {
        let up = upstream(always("Cache-Control: max-age=60\r\n", "item")).await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        get(addr, "/item").await;
        get(addr, "/item").await;
        assert_eq!(up.count(), 1);
        // RFC 9111 section 4.4: a successful POST invalidates the target.
        let post = send(addr, "POST", "/item", "Content-Length: 1\r\n\r\nx").await;
        assert_eq!(post.status, 200);
        get(addr, "/item").await;
        assert_eq!(up.count(), 3, "the GET after the POST went upstream again");
    });
}

#[test]
fn head_conditional_and_only_if_cached_are_answered_from_storage() {
    block_on(async {
        let up = upstream(always(
            "Cache-Control: max-age=60\r\nETag: \"e\"\r\n",
            "twelve bytes",
        ))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        get(addr, "/h").await;
        let head = send(addr, "HEAD", "/h", "").await;
        assert_eq!(head.status, 200);
        assert_eq!(head.header("content-length").as_deref(), Some("12"));
        assert!(head.body.is_empty());
        let conditional = send(addr, "GET", "/h", "If-None-Match: W/\"e\"\r\n").await;
        assert_eq!((conditional.status, conditional.body.len()), (304, 0));
        assert_eq!(conditional.header("etag").as_deref(), Some("\"e\""));
        assert_eq!(up.count(), 1);
        // RFC 9111 section 5.2.1.7: nothing stored, and the client forbids
        // asking the origin.
        let refused = send(addr, "GET", "/other", "Cache-Control: only-if-cached\r\n").await;
        assert_eq!(refused.status, 504);
        assert_eq!(up.count(), 1);
    });
}

#[test]
fn concurrent_misses_collapse_into_one_upstream_request() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            (
                Duration::from_millis(300),
                response("Cache-Control: max-age=60\r\n", "slow"),
            )
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        let clients: Vec<_> = (0..6)
            .map(|_| tokio::spawn(async move { get(addr, "/slow").await }))
            .collect();
        let mut collapsed = 0;
        for client in clients {
            let reply = client.await.unwrap();
            assert_eq!((reply.status, reply.body.as_slice()), (200, &b"slow"[..]));
            collapsed += usize::from(reply.cache_status().contains("collapsed"));
        }
        assert_eq!(up.count(), 1, "one fetch served all six");
        assert_eq!(collapsed, 5);
    });
}

#[test]
fn a_stored_response_is_compressed_for_each_client_that_asks() {
    block_on(async {
        let text: &'static str = "compressible cached text. ".repeat(100).leak();
        let up = upstream(Arc::new(move |_| {
            (
                Duration::ZERO,
                response(
                    "Cache-Control: max-age=60\r\nContent-Type: text/plain\r\n",
                    text,
                ),
            )
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  encode gzip\n  cache").await;
        let plain = get(addr, "/t").await;
        assert_eq!(plain.body, text.as_bytes());
        let gzipped = send(addr, "GET", "/t", "Accept-Encoding: gzip\r\n").await;
        assert_eq!(gzipped.header("content-encoding").as_deref(), Some("gzip"));
        assert!(
            gzipped
                .header("vary")
                .is_some_and(|v| v.contains("Accept-Encoding"))
        );
        assert!(gzipped.cache_status().starts_with("Caph; hit"));
        assert!(gzipped.body.starts_with(&[0x1f, 0x8b]), "a gzip stream");
        assert!(gzipped.body.len() < text.len() / 4);
        assert_eq!(up.count(), 1);
    });
}

#[test]
fn stale_while_revalidate_answers_at_once_and_refreshes_once_in_the_background() {
    block_on(async {
        let version = Arc::new(AtomicUsize::new(1));
        let current = Arc::clone(&version);
        let up = upstream(Arc::new(move |head: &str| {
            let v = current.load(Ordering::SeqCst);
            let fields = format!(
                "Cache-Control: max-age=0, stale-while-revalidate=60\r\nETag: \"v{v}\"\r\n"
            );
            let reply = if head
                .to_ascii_lowercase()
                .contains(&format!("if-none-match: \"v{v}\""))
            {
                format!("HTTP/1.1 304 Not Modified\r\n{fields}\r\n").into_bytes()
            } else {
                response(&fields, &format!("version {v}"))
            };
            (Duration::from_millis(100), reply)
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        assert_eq!(get(addr, "/v").await.body, b"version 1");
        version.store(2, Ordering::SeqCst);
        // Stale (max-age=0) but inside the window: answered from storage at
        // once. A revalidation on the way would have fetched version 2.
        let stale = get(addr, "/v").await;
        assert_eq!(stale.body, b"version 1");
        assert!(
            stale.cache_status().starts_with("Caph; hit"),
            "{}",
            stale.head
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(up.count(), 2, "one background refresh");
        assert!(
            up.last()
                .to_ascii_lowercase()
                .contains("if-none-match: \"v1\""),
            "{}",
            up.last()
        );
        // The refresh stored version 2. While the next refresh is under way,
        // concurrent requests are answered without starting another.
        let clients: Vec<_> = (0..6)
            .map(|_| tokio::spawn(async move { get(addr, "/v").await }))
            .collect();
        for client in clients {
            assert_eq!(client.await.unwrap().body, b"version 2");
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(up.count(), 3, "six requests, one refresh");
    });
}

#[test]
fn rejected_revalidation_304_is_not_relayed_to_unconditional_client() {
    block_on(async {
        let up = upstream(Arc::new(|head: &str| {
            let reply = if head.to_ascii_lowercase().contains("if-none-match: \"v1\"") {
                // Mismatched validator on a cache-generated conditional request.
                b"HTTP/1.1 304 Not Modified\r\nETag: \"wrong\"\r\n\r\n".to_vec()
            } else {
                response("Cache-Control: max-age=0\r\nETag: \"v1\"\r\n", "body v1")
            };
            (Duration::ZERO, reply)
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;
        assert_eq!(get(addr, "/doc").await.body, b"body v1");
        let second = get(addr, "/doc").await;
        assert_eq!(
            second.status, 502,
            "unconditional client must never receive a bare 304: {}",
            second.head
        );
    });
}

#[test]
fn reload_cancels_in_flight_stale_while_revalidate_before_poisoning_reused_cache() {
    block_on(async {
        let old_up = upstream(Arc::new(|head: &str| {
            let conditional = head.to_ascii_lowercase().contains("if-none-match:");
            let (delay, body) = if conditional {
                (Duration::from_millis(300), "stale-from-old-upstream")
            } else {
                (Duration::ZERO, "v1")
            };
            (
                delay,
                response(
                    "Cache-Control: max-age=0, stale-while-revalidate=60\r\nETag: \"v1\"\r\n",
                    body,
                ),
            )
        }))
        .await;
        let new_up = upstream(always(
            "Cache-Control: max-age=60\r\nETag: \"v2\"\r\n",
            "fresh-from-new-upstream",
        ))
        .await;
        let (addr, shared, _) = proxy(&old_up, "  cache").await;
        assert_eq!(get(addr, "/doc").await.body, b"v1");

        // Trigger background SWR refresh against `old_up` (300ms delay).
        assert_eq!(get(addr, "/doc").await.body, b"v1");
        for _ in 0..50 {
            if old_up.count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            old_up.count(),
            2,
            "background SWR refresh reached old upstream before reload"
        );

        // Reload the site to `new_up` with identical `cache` settings (cache is reused).
        let reloaded = format!(
            "http://app.test:8080 {{\n  cache\n  proxy 127.0.0.1:{}\n}}\n",
            new_up.addr.port()
        );
        let config = caph_config::load_str("Caphfile", &reloaded, &|_| None).unwrap();
        shared.reload(config).unwrap();

        // Wait past `old_up`'s 300ms reply delay: the cancelled SWR must NOT
        // have written `stale-from-old-upstream` into the reused cache.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let after = get(addr, "/doc").await;
        assert_eq!(after.body, b"v1", "old SWR must not overwrite reused cache");
        // Wait for the new generation's SWR refresh against `new_up`.
        let mut refreshed = false;
        for _ in 0..50 {
            if get(addr, "/doc").await.body == b"fresh-from-new-upstream" {
                refreshed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(refreshed, "new route refreshes cleanly");
    });
}

#[test]
fn streaming_oversized_fill_wakes_collapsed_waiter_immediately() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let first_started = Arc::new(tokio::sync::Notify::new());
        let started_tx = Arc::clone(&first_started);
        let overflow_gate = Arc::new(tokio::sync::Notify::new());
        let overflow = Arc::clone(&overflow_gate);
        let release_first = Arc::new(tokio::sync::Notify::new());
        let first_gate = Arc::clone(&release_first);
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let started_tx = Arc::clone(&started_tx);
                let overflow = Arc::clone(&overflow);
                let first_gate = Arc::clone(&first_gate);
                let n = count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = RecvBuf::default();
                    let mut head = RequestHead::new();
                    loop {
                        if head
                            .parse(buf.as_slice(), &Limits::default())
                            .unwrap()
                            .is_some()
                        {
                            break;
                        }
                        if buf.read_from(&mut stream).await.unwrap() == 0 {
                            return;
                        }
                    }
                    if n == 0 {
                        // Start a chunked response under max_entry (4 KiB) so the
                        // second request collapses onto the fill, then push past
                        // max_entry while keeping the stream open.
                        let small = "a".repeat(1024);
                        let big = "b".repeat(4 * 1024);
                        let head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nTransfer-Encoding: chunked\r\n\r\n";
                        let chunk1 = format!("{:x}\r\n{small}\r\n", small.len());
                        let chunk2 = format!("{:x}\r\n{big}\r\n", big.len());
                        write_all(&mut stream, head.as_bytes()).await.unwrap();
                        write_all(&mut stream, chunk1.as_bytes()).await.unwrap();
                        started_tx.notify_one();
                        overflow.notified().await;
                        write_all(&mut stream, chunk2.as_bytes()).await.unwrap();
                        first_gate.notified().await;
                        let _ = write_all(&mut stream, b"0\r\n\r\n").await;
                    } else {
                        let _ = write_all(
                            &mut stream,
                            &response("Cache-Control: max-age=60\r\n", "small-second"),
                        )
                        .await;
                    }
                });
            }
        });
        let caphfile = format!(
            "http://app.test:8080 {{\n  cache 64KiB {{\n    max_entry 4KiB\n  }}\n  proxy 127.0.0.1:{}\n}}\n",
            up_addr.port()
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(shared, proxy_listener, 8080, false, stopped));

        // First request holds the fill while streaming chunk1 (< max_entry).
        let first = tokio::spawn(async move { get(addr, "/big").await });
        tokio::time::timeout(Duration::from_secs(2), first_started.notified())
            .await
            .expect("first request reached upstream and sent chunk1");

        // Send the second request and verify it actively parks on the fill
        // without reaching the upstream or receiving any bytes yet.
        let mut second_stream = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut second_stream,
            b"GET /big HTTP/1.1\r\nHost: app.test:8080\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut second_out = Vec::new();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                read_buf(&mut second_stream, &mut second_out),
            )
            .await
            .is_err(),
            "second request must park on the active fill before overflow"
        );
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "second collapsed onto first"
        );

        // Crossing max_entry must wake the collapsed waiter before the stream ends.
        overflow_gate.notify_one();
        while tokio::time::timeout(
            Duration::from_millis(500),
            read_buf(&mut second_stream, &mut second_out),
        )
        .await
        .expect("collapsed waiter woke immediately after first fill aborted")
        .unwrap()
            > 0
        {}
        let split = second_out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert_eq!(&second_out[split..], b"small-second");

        release_first.notify_one();
        let first = first.await.unwrap();
        assert_eq!(first.body.len(), 5 * 1024);
        let _ = stop.send(true);
    });
}

#[test]
fn reload_prevents_in_flight_foreground_fill_from_poisoning_reused_cache() {
    block_on(async {
        let old_entered = Arc::new(tokio::sync::Notify::new());
        let entered_tx = Arc::clone(&old_entered);
        let release_old = Arc::new(tokio::sync::Notify::new());
        let release_rx = Arc::clone(&release_old);
        let old_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_addr = old_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = old_listener.accept().await {
                let entered_tx = Arc::clone(&entered_tx);
                let release_rx = Arc::clone(&release_rx);
                tokio::spawn(async move {
                    let mut buf = RecvBuf::default();
                    let mut head = RequestHead::new();
                    loop {
                        if head
                            .parse(buf.as_slice(), &Limits::default())
                            .unwrap()
                            .is_some()
                        {
                            break;
                        }
                        if buf.read_from(&mut stream).await.unwrap() == 0 {
                            return;
                        }
                    }
                    entered_tx.notify_one();
                    release_rx.notified().await;
                    let _ = write_all(
                        &mut stream,
                        &response("Cache-Control: max-age=60\r\n", "from-old-upstream"),
                    )
                    .await;
                });
            }
        });

        let new_up = upstream(always("Cache-Control: max-age=60\r\n", "from-new-upstream")).await;
        let initial = format!(
            "http://app.test:8080 {{\n  cache\n  proxy 127.0.0.1:{}\n}}\n",
            old_addr.port()
        );
        let config = caph_config::load_str("Caphfile", &initial, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            proxy_listener,
            8080,
            false,
            stopped,
        ));

        // Start a foreground cache miss against the old upstream.
        let first = tokio::spawn(async move { get(addr, "/fg").await });
        tokio::time::timeout(Duration::from_secs(2), old_entered.notified())
            .await
            .expect("foreground request reached old upstream");

        // Reload to the new upstream with identical `cache` settings (cache reused).
        let reloaded = format!(
            "http://app.test:8080 {{\n  cache\n  proxy 127.0.0.1:{}\n}}\n",
            new_up.addr.port()
        );
        let config = caph_config::load_str("Caphfile", &reloaded, &|_| None).unwrap();
        shared.reload(config).unwrap();

        // Let the old foreground response finish: its own client gets the reply,
        // but it must NOT store `from-old-upstream` into the reused cache.
        release_old.notify_one();
        let first = first.await.unwrap();
        assert_eq!(first.body, b"from-old-upstream");

        let second = get(addr, "/fg").await;
        assert_eq!(
            second.body, b"from-new-upstream",
            "old-generation foreground fill must not poison reused cache after reload"
        );
        let _ = stop.send(true);
    });
}

#[test]
fn reload_retains_cache_without_suppressing_in_flight_post_invalidation() {
    block_on(async {
        let post_entered = Arc::new(tokio::sync::Notify::new());
        let entered_tx = Arc::clone(&post_entered);
        let release_post = Arc::new(tokio::sync::Notify::new());
        let release_rx = Arc::clone(&release_post);
        let gets = Arc::new(AtomicUsize::new(0));
        let get_count = Arc::clone(&gets);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let entered_tx = Arc::clone(&entered_tx);
                let release_rx = Arc::clone(&release_rx);
                let get_count = Arc::clone(&get_count);
                tokio::spawn(async move {
                    let mut buf = RecvBuf::default();
                    let mut head = RequestHead::new();
                    loop {
                        let consumed = loop {
                            if let Ok(Some(n)) = head.parse(buf.as_slice(), &Limits::default()) {
                                break n;
                            }
                            if buf.read_from(&mut stream).await.unwrap_or(0) == 0 {
                                return;
                            }
                        };
                        let is_post = head.method() == b"POST";
                        buf.consume(consumed);
                        if is_post {
                            entered_tx.notify_one();
                            release_rx.notified().await;
                            let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
                            if write_all(&mut stream, reply).await.is_err() {
                                return;
                            }
                        } else {
                            let n = get_count.fetch_add(1, Ordering::SeqCst);
                            let body = if n == 0 { "v1" } else { "v2" };
                            let reply = response("Cache-Control: max-age=60\r\n", body);
                            if write_all(&mut stream, &reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let caphfile = format!(
            "http://app.test:8080 {{\n  cache\n  proxy 127.0.0.1:{}\n}}\n",
            up_addr.port()
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            proxy_listener,
            8080,
            false,
            stopped,
        ));

        // Populate GET /item and confirm it is served from cache.
        assert_eq!(get(addr, "/item").await.body, b"v1");
        assert_eq!(get(addr, "/item").await.body, b"v1");
        assert_eq!(gets.load(Ordering::SeqCst), 1);

        // Start an in-flight POST /item, then reload with identical cache settings
        // so the cache instance is retained across generations.
        let post = tokio::spawn(async move { send(addr, "POST", "/item", "").await });
        tokio::time::timeout(Duration::from_secs(2), post_entered.notified())
            .await
            .expect("POST reached upstream");
        let reloaded = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        shared.reload(reloaded).unwrap();

        // Completing the POST must still invalidate GET /item (RFC 9111 §4.4).
        release_post.notify_one();
        let post_reply = post.await.unwrap();
        assert_eq!(post_reply.status, 204);

        let after = get(addr, "/item").await;
        assert_eq!(
            after.body, b"v2",
            "reload must not suppress RFC 9111 §4.4 invalidation by an in-flight POST"
        );
        assert_eq!(gets.load(Ordering::SeqCst), 2);
        let _ = stop.send(true);
    });
}
