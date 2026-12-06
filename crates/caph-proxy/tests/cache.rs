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
