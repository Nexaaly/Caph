//! The `cache` directive end to end: a real proxy in front of a scripted
//! upstream that counts what reaches it. Each test names the RFC 9111
//! behaviour it pins.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    io::{Read, Write},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use caph_http::{
    buf::RecvBuf,
    h1::{Decoder, Limits, RequestHead, Step},
    io::{read_buf, write_all},
};
use caph_proxy::{Shared, accept_loop, serve_connection};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counted;

fn record_allocation() {
    let _ = COUNTING.try_with(|enabled| {
        if enabled.get() {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
    });
}

// SAFETY: pointers and layouts are forwarded unchanged to `System`; the
// counters live in const-initialized thread-local cells and do not allocate.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: caller upholds `GlobalAlloc::alloc`'s contract.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            record_allocation();
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: caller upholds `GlobalAlloc::alloc_zeroed`'s contract.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            record_allocation();
        }
        p
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: caller upholds `GlobalAlloc::realloc`'s contract.
        let p = unsafe { System.realloc(p, layout, size) };
        if !p.is_null() {
            record_allocation();
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: `p` came from `System` with matching `layout`.
        unsafe { System.dealloc(p, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: Counted = Counted;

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

fn read_n_responses(stream: &mut std::net::TcpStream, count: usize, status_line: &[u8]) {
    let mut buf = [0u8; 8192];
    let mut received = Vec::new();
    let mut seen_heads = 0usize;
    let mut seen_ends = 0usize;
    while seen_ends < count {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "premature close after {seen_ends}/{count}");
        let from = received.len();
        received.extend_from_slice(&buf[..n]);
        seen_heads += received[from.saturating_sub(status_line.len() - 1)..]
            .windows(status_line.len())
            .filter(|w| *w == status_line)
            .count();
        let end_marker: &[u8] = if status_line == b"HTTP/1.1 304" {
            b"\r\n\r\n"
        } else {
            b"\r\n\r\nok"
        };
        seen_ends += received[from.saturating_sub(end_marker.len() - 1)..]
            .windows(end_marker.len())
            .filter(|w| *w == end_marker)
            .count();
    }
    assert_eq!(seen_heads, count);
}

fn build_request_with_headers(total_headers: usize, lang: &str, inm: Option<&str>) -> Vec<u8> {
    let mut out = String::from("GET /fast HTTP/1.1\r\nHost: app.test:8080\r\n");
    out.push_str(&format!("Accept-Language: {lang}\r\n"));
    let mut used = 2usize;
    if let Some(etag) = inm {
        out.push_str(&format!("If-None-Match: {etag}\r\n"));
        used += 1;
    }
    for i in used..total_headers {
        out.push_str(&format!("X-H-{i}: val-{i}\r\n"));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn measure_cached_burst(
    request: Vec<u8>,
    expected_status: &'static [u8],
    shared: Arc<Shared>,
) -> usize {
    // 8 pipelined 64-header requests (~9.6 KiB) stay under RecvBuf's 16 KiB
    // pooled capacity, so RecvBuf recycles cleanly between rounds.
    const BATCH: usize = 8;
    const ROUNDS: usize = 32;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let srv_shared = Arc::clone(&shared);
        let conn = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            serve_connection(srv_shared, stream, peer, 8080, false, None).await;
        });

        let (warmed_tx, warmed_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (start_tx, start_rx) = mpsc::sync_channel(0);
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(proxy_addr).unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let batch_req = request.repeat(BATCH);
            for _ in 0..4 {
                stream.write_all(&batch_req).unwrap();
                read_n_responses(&mut stream, BATCH, expected_status);
            }
            warmed_tx.send(()).unwrap();
            start_rx.recv().unwrap();
            for _ in 0..ROUNDS {
                stream.write_all(&batch_req).unwrap();
                read_n_responses(&mut stream, BATCH, expected_status);
            }
            done_tx.send(()).unwrap();
            start_rx.recv().unwrap();
        });

        warmed_rx.await.unwrap();
        ALLOCATIONS.with(|c| c.set(0));
        COUNTING.with(|e| e.set(true));
        start_tx.send(()).unwrap();
        done_rx.await.unwrap();
        COUNTING.with(|e| e.set(false));
        let allocs = ALLOCATIONS.with(Cell::get);
        start_tx.send(()).unwrap();
        client.join().unwrap();
        let _ = conn.await;
        allocs
    })
}

#[test]
fn proxy_cache_hit_fast_path_scales_flat_from_4_to_64_headers_vary_and_304() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (up, shared) = runtime.block_on(async {
        let up = upstream(Arc::new(|head: &str| {
            let etag = if head.to_ascii_lowercase().contains("accept-language: fr") {
                "\"v-fr\""
            } else {
                "\"v-en\""
            };
            (
                Duration::ZERO,
                response(
                    &format!(
                        "Cache-Control: max-age=60\r\nVary: Accept-Language\r\nETag: {etag}\r\n"
                    ),
                    "ok",
                ),
            )
        }))
        .await;
        let caphfile = format!(
            "http://app.test:8080 {{\n  cache\n  proxy 127.0.0.1:{}\n}}\n",
            up.addr.port()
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
        // Prime both Vary variants once.
        assert_eq!(
            send(addr, "GET", "/fast", "Accept-Language: en\r\n")
                .await
                .body,
            b"ok"
        );
        assert_eq!(
            send(addr, "GET", "/fast", "Accept-Language: fr\r\n")
                .await
                .body,
            b"ok"
        );
        assert_eq!(up.count(), 2);
        (up, shared)
    });

    let alloc_4 = measure_cached_burst(
        build_request_with_headers(4, "en", None),
        b"HTTP/1.1 200",
        Arc::clone(&shared),
    );
    let alloc_64 = measure_cached_burst(
        build_request_with_headers(64, "en", None),
        b"HTTP/1.1 200",
        Arc::clone(&shared),
    );
    let alloc_304_64 = measure_cached_burst(
        build_request_with_headers(64, "fr", Some("\"v-fr\"")),
        b"HTTP/1.1 304",
        Arc::clone(&shared),
    );
    assert_eq!(up.count(), 2, "all measured bursts must hit cache");
    eprintln!(
        "cache-hit-cost (256 reqs): 4-hdr={alloc_4}, 64-hdr={alloc_64}, 64-hdr-304={alloc_304_64}"
    );
    // Any per-request header-list allocation or header-count-dependent copy in
    // `cache::proxy` would grow significantly across 4 vs 64 headers.
    assert!(
        alloc_64 <= alloc_4 + 16,
        "64-header cache hits added per-request allocations: 64-hdr={alloc_64} vs 4-hdr={alloc_4}"
    );
    assert!(
        alloc_304_64 <= alloc_4 + 16,
        "64-header Vary+304 cache hits added per-request allocations: 304={alloc_304_64} vs 4-hdr={alloc_4}"
    );
}

#[test]
fn compressed_cache_derivatives_reuse_gate_headers_validators_and_invalidation() {
    block_on(async {
        let text: &'static str = "compressible cached derivative text. ".repeat(120).leak();
        let up = upstream(Arc::new(move |head: &str| {
            if head.starts_with("POST ") {
                return (Duration::ZERO, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
            }
            let fields = if head.starts_with("GET /no-transform") {
                "Cache-Control: max-age=60\r\nCache-Control: no-transform\r\nContent-Type: text/plain\r\nETag: \"nt1\"\r\n"
            } else if head.starts_with("GET /img.png") {
                "Cache-Control: max-age=60\r\nContent-Type: image/png\r\nETag: \"img1\"\r\n"
            } else if head.starts_with("GET /weak") {
                "Cache-Control: max-age=60\r\nContent-Type: text/plain\r\nETag: W/\"w1\"\r\n"
            } else if head.starts_with("GET /hot") {
                "Cache-Control: max-age=60\r\nContent-Type: text/plain\r\nETag: \"v1\"\r\nVary: Origin\r\n"
            } else {
                "Cache-Control: max-age=60\r\nContent-Type: text/plain\r\n"
            };
            (Duration::ZERO, response(fields, text))
        }))
        .await;
        let (addr, shared, _) = proxy(&up, "  encode zstd br gzip deflate\n  cache").await;
        let cache = shared.caches.all()[0].2.clone();

        // 1. One-hit entries must not store compressed derivatives.
        for i in 0..4 {
            let path = format!("/once-{i}");
            assert_eq!(get(addr, &path).await.body, text.as_bytes());
            let once = send(addr, "GET", &path, "Accept-Encoding: gzip\r\n").await;
            assert_eq!(once.status, 200);
            assert_eq!(once.header("content-encoding").as_deref(), Some("gzip"));
            assert_eq!(
                once.header("transfer-encoding").as_deref(),
                Some("chunked"),
                "first compressed hit streams without storing derivative"
            );
        }
        assert_eq!(
            cache.encoded_bytes(),
            0,
            "one-hit cache workloads must waste zero extra RAM"
        );

        // 2. Repeated compressible hits promote on the 2nd hit and serve cached
        // derivative bytes identical to Hit 1 (RFC 9110 §8.8.1 strong ETag)
        // with exact Content-Length on 2nd and later hits.
        let up_before_hot = up.count();
        let plain = send(addr, "GET", "/hot", "Origin: https://site.test\r\n").await;
        assert_eq!(plain.body, text.as_bytes());
        assert_eq!(plain.header("etag").as_deref(), Some("\"v1\""));
        assert_eq!(up.count(), up_before_hot + 1);

        let gz1 = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: gzip\r\n",
        )
        .await;
        assert_eq!(gz1.status, 200);
        assert_eq!(gz1.header("content-encoding").as_deref(), Some("gzip"));
        assert_eq!(gz1.header("etag").as_deref(), Some("\"v1-gzip\""));
        assert_eq!(
            gz1.header("vary").as_deref(),
            Some("Origin, Accept-Encoding")
        );
        assert_eq!(gz1.header("transfer-encoding").as_deref(), Some("chunked"));
        assert!(gz1.body.starts_with(&[0x1f, 0x8b]));
        assert!(gz1.body.len() < text.len() / 4);
        assert_eq!(cache.encoded_bytes(), 0);

        let gz2 = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: gzip\r\n",
        )
        .await;
        assert_eq!(gz2.status, 200);
        assert_eq!(gz2.header("content-encoding").as_deref(), Some("gzip"));
        assert_eq!(gz2.header("etag").as_deref(), Some("\"v1-gzip\""));
        assert_eq!(
            gz2.header("vary").as_deref(),
            Some("Origin, Accept-Encoding")
        );
        assert!(gz2.header("transfer-encoding").is_none());
        assert_eq!(
            gz2.header("content-length"),
            Some(gz2.body.len().to_string())
        );
        assert_eq!(
            gz1.body, gz2.body,
            "gzip Hit 1 and promoted Hit 2 must match byte-for-byte under the same strong ETag"
        );
        assert_eq!(cache.encoded_bytes(), gz2.body.len());

        // Subsequent gzip hits serve the stored derivative without touching upstream.
        for _ in 0..3 {
            let gzn = send(
                addr,
                "GET",
                "/hot",
                "Origin: https://site.test\r\nAccept-Encoding: gzip\r\n",
            )
            .await;
            assert_eq!(gzn.status, 200);
            assert_eq!(gzn.body, gz2.body);
            assert_eq!(
                gzn.header("content-length"),
                Some(gz2.body.len().to_string())
            );
            assert!(gzn.cache_status().starts_with("Caph; hit"));
        }

        // Second and third codings (zstd and br) promote independently and match
        // Hit 1 byte-for-byte under the same strong ETag.
        let z1 = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: zstd\r\n",
        )
        .await;
        assert_eq!(z1.header("content-encoding").as_deref(), Some("zstd"));
        assert_eq!(z1.header("etag").as_deref(), Some("\"v1-zstd\""));
        assert!(z1.body.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
        assert_eq!(cache.encoded_bytes(), gz2.body.len());

        let z2 = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: zstd\r\n",
        )
        .await;
        assert_eq!(z2.header("content-encoding").as_deref(), Some("zstd"));
        assert_eq!(z2.header("etag").as_deref(), Some("\"v1-zstd\""));
        assert_eq!(
            z1.body, z2.body,
            "zstd Hit 1 and promoted Hit 2 must match byte-for-byte under the same strong ETag"
        );
        assert_eq!(z2.header("content-length"), Some(z2.body.len().to_string()));
        assert_eq!(cache.encoded_bytes(), gz2.body.len() + z2.body.len());

        let br1 = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: br\r\n",
        )
        .await;
        assert_eq!(br1.header("content-encoding").as_deref(), Some("br"));
        assert_eq!(br1.header("etag").as_deref(), Some("\"v1-br\""));
        let br2 = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: br\r\n",
        )
        .await;
        assert_eq!(br2.header("content-encoding").as_deref(), Some("br"));
        assert_eq!(br2.header("etag").as_deref(), Some("\"v1-br\""));
        assert_eq!(
            br1.body, br2.body,
            "br Hit 1 and promoted Hit 2 must match byte-for-byte under the same strong ETag"
        );
        assert_eq!(
            br2.header("content-length"),
            Some(br2.body.len().to_string())
        );
        let hot_encoded_total = gz2.body.len() + z2.body.len() + br2.body.len();
        assert_eq!(cache.encoded_bytes(), hot_encoded_total);

        // Plain GET still serves authoritative uncompressed body & plain ETag.
        let plain2 = send(addr, "GET", "/hot", "Origin: https://site.test\r\n").await;
        assert_eq!(plain2.body, text.as_bytes());
        assert!(plain2.header("content-encoding").is_none());
        assert_eq!(plain2.header("etag").as_deref(), Some("\"v1\""));

        // HEAD stays uncompressed with uncompressed Content-Length and empty body.
        let head_reply = send(
            addr,
            "HEAD",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: gzip\r\n",
        )
        .await;
        assert_eq!(head_reply.status, 200);
        assert!(head_reply.header("content-encoding").is_none());
        assert_eq!(
            head_reply.header("content-length"),
            Some(text.len().to_string())
        );
        assert!(head_reply.body.is_empty());

        // 304 with matching encoded ETag returns 304 + encoded ETag + Vary.
        let not_mod = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: gzip\r\nIf-None-Match: \"v1-gzip\"\r\n",
        )
        .await;
        assert_eq!(not_mod.status, 304);
        assert!(not_mod.body.is_empty());
        assert_eq!(not_mod.header("etag").as_deref(), Some("\"v1-gzip\""));
        assert_eq!(
            not_mod.header("vary").as_deref(),
            Some("Origin, Accept-Encoding")
        );
        assert!(not_mod.header("content-encoding").is_none());
        assert!(not_mod.header("content-length").is_none());
        assert_eq!(up.count(), up_before_hot + 1);

        // RFC 9110 §§13.1.2/15.4.5: client holding identity `"v1"` that asks for
        // gzip must NOT receive a 304 carrying `"v1-gzip"` it never held.
        let mismatch_identity = send(
            addr,
            "GET",
            "/hot",
            "Origin: https://site.test\r\nAccept-Encoding: gzip\r\nIf-None-Match: \"v1\"\r\n",
        )
        .await;
        assert_eq!(mismatch_identity.status, 200);
        assert_eq!(
            mismatch_identity.header("content-encoding").as_deref(),
            Some("gzip")
        );
        assert_eq!(
            mismatch_identity.header("etag").as_deref(),
            Some("\"v1-gzip\"")
        );
        assert_eq!(mismatch_identity.body, gz2.body);

        // 3. Weak ETag remains unchanged on compressed 200 and 304 hits.
        assert_eq!(get(addr, "/weak").await.body, text.as_bytes());
        for _ in 0..2 {
            let w = send(addr, "GET", "/weak", "Accept-Encoding: br\r\n").await;
            assert_eq!(w.status, 200);
            assert_eq!(w.header("content-encoding").as_deref(), Some("br"));
            assert_eq!(w.header("etag").as_deref(), Some("W/\"w1\""));
        }
        let w304 = send(
            addr,
            "GET",
            "/weak",
            "Accept-Encoding: br\r\nIf-None-Match: W/\"w1\"\r\n",
        )
        .await;
        assert_eq!(w304.status, 304);
        assert_eq!(w304.header("etag").as_deref(), Some("W/\"w1\""));
        assert_eq!(w304.header("vary").as_deref(), Some("Accept-Encoding"));
        assert!(w304.body.is_empty());

        // 4. Multi-line `Cache-Control: no-transform` and incompressible entries
        // bypass compression, never store derivatives, and reject bogus `-gzip`
        // If-None-Match validators (returning 200 instead of 304).
        let before_nt = cache.encoded_bytes();
        assert_eq!(get(addr, "/no-transform").await.body, text.as_bytes());
        for _ in 0..4 {
            let nt = send(addr, "GET", "/no-transform", "Accept-Encoding: gzip\r\n").await;
            assert_eq!(nt.status, 200);
            assert!(nt.header("content-encoding").is_none());
            assert_eq!(nt.body, text.as_bytes());
            assert_eq!(nt.header("etag").as_deref(), Some("\"nt1\""));
        }
        let nt_bogus_inm = send(
            addr,
            "GET",
            "/no-transform",
            "Accept-Encoding: gzip\r\nIf-None-Match: \"nt1-gzip\"\r\n",
        )
        .await;
        assert_eq!(nt_bogus_inm.status, 200);
        assert!(nt_bogus_inm.header("content-encoding").is_none());
        assert_eq!(nt_bogus_inm.header("etag").as_deref(), Some("\"nt1\""));
        assert_eq!(nt_bogus_inm.body, text.as_bytes());

        let nt_plain_304 = send(
            addr,
            "GET",
            "/no-transform",
            "Accept-Encoding: gzip\r\nIf-None-Match: \"nt1\"\r\n",
        )
        .await;
        assert_eq!(nt_plain_304.status, 304);
        assert_eq!(nt_plain_304.header("etag").as_deref(), Some("\"nt1\""));

        assert_eq!(get(addr, "/img.png").await.body, text.as_bytes());
        let img_bogus_inm = send(
            addr,
            "GET",
            "/img.png",
            "Accept-Encoding: gzip\r\nIf-None-Match: \"img1-gzip\"\r\n",
        )
        .await;
        assert_eq!(img_bogus_inm.status, 200);
        assert!(img_bogus_inm.header("content-encoding").is_none());
        assert_eq!(img_bogus_inm.header("etag").as_deref(), Some("\"img1\""));
        assert_eq!(img_bogus_inm.body, text.as_bytes());

        let img_plain_304 = send(
            addr,
            "GET",
            "/img.png",
            "Accept-Encoding: gzip\r\nIf-None-Match: \"img1\"\r\n",
        )
        .await;
        assert_eq!(img_plain_304.status, 304);
        assert_eq!(img_plain_304.header("etag").as_deref(), Some("\"img1\""));
        assert_eq!(
            cache.encoded_bytes(),
            before_nt,
            "no-transform and incompressible entries must never store compressed derivatives"
        );

        // 5. Unsafe-method invalidation clears `/hot`'s cached derivatives cleanly.
        let before_post = cache.encoded_bytes();
        let post = send(addr, "POST", "/hot", "").await;
        assert_eq!(post.status, 204);
        assert_eq!(
            cache.encoded_bytes(),
            before_post - hot_encoded_total,
            "invalidation must refund compressed derivative bytes"
        );
    });
}

async fn send_raw(addr: SocketAddr, raw: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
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

#[test]
fn fat_get_and_method_override_bypass_cache_without_poisoning() {
    block_on(async {
        let up = upstream(Arc::new(|head| {
            let lower = head.to_ascii_lowercase();
            if head.starts_with("POST ") {
                return (Duration::ZERO, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
            }
            let body = if lower.contains("content-length:") || lower.contains("transfer-encoding:")
            {
                "from-fat-get"
            } else if lower.contains("x-http-method-override:")
                || lower.contains("x-method-override:")
                || lower.contains("x-http-method:")
            {
                "from-override"
            } else {
                "clean"
            };
            (
                Duration::ZERO,
                response("Cache-Control: max-age=60\r\n", body),
            )
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;

        // 1. Fat GET (Content-Length > 0, Content-Length: 0, chunked) and fat HEAD
        //    must neither store into nor hit the cache.
        let fat = send_raw(
            addr,
            "GET /page HTTP/1.1\r\nHost: app.test:8080\r\nContent-Length: 6\r\nConnection: close\r\n\r\npoison",
        )
        .await;
        assert_eq!(
            (fat.status, fat.body.as_slice()),
            (200, &b"from-fat-get"[..])
        );
        assert_eq!(fat.cache_status(), "");

        let chunked = send_raw(
            addr,
            "GET /page HTTP/1.1\r\nHost: app.test:8080\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\npoison\r\n0\r\n\r\n",
        )
        .await;
        assert_eq!(
            (chunked.status, chunked.body.as_slice()),
            (200, &b"from-fat-get"[..])
        );
        assert_eq!(chunked.cache_status(), "");

        let zero = send(addr, "GET", "/page", "Content-Length: 0\r\n").await;
        assert_eq!(
            (zero.status, zero.body.as_slice()),
            (200, &b"from-fat-get"[..])
        );
        assert_eq!(zero.cache_status(), "");

        let fat_head = send_raw(
            addr,
            "HEAD /page HTTP/1.1\r\nHost: app.test:8080\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
        )
        .await;
        assert_eq!(fat_head.status, 200);
        assert_eq!(fat_head.cache_status(), "");

        // Plain GET populates cleanly and subsequent plain GET hits.
        let clean1 = get(addr, "/page").await;
        assert_eq!(
            (clean1.status, clean1.body.as_slice()),
            (200, &b"clean"[..])
        );
        assert_eq!(clean1.cache_status(), "Caph; fwd=uri-miss");
        let clean2 = get(addr, "/page").await;
        assert_eq!(
            (clean2.status, clean2.body.as_slice()),
            (200, &b"clean"[..])
        );
        assert!(clean2.cache_status().starts_with("Caph; hit;"));

        // Fat GET on an already-cached URI bypasses the stored entry without overwriting it.
        let fat_after = send_raw(
            addr,
            "GET /page HTTP/1.1\r\nHost: app.test:8080\r\nContent-Length: 6\r\nConnection: close\r\n\r\npoison",
        )
        .await;
        assert_eq!(fat_after.body, b"from-fat-get");
        assert_eq!(fat_after.cache_status(), "");
        assert_eq!(get(addr, "/page").await.body, b"clean");

        // 2. Method-override headers bypass cache lookup and storage.
        for header_line in [
            "X-HTTP-Method-Override: POST\r\n",
            "X-Method-Override: PUT\r\n",
            "X-HTTP-Method: DELETE\r\n",
        ] {
            let r = send(addr, "GET", "/override", header_line).await;
            assert_eq!(r.body, b"from-override", "{header_line}");
            assert_eq!(r.cache_status(), "", "{header_line}");
        }
        let clean_ov = get(addr, "/override").await;
        assert_eq!(clean_ov.body, b"clean");
        assert_eq!(clean_ov.cache_status(), "Caph; fwd=uri-miss");
        let bypass_cached =
            send(addr, "GET", "/override", "X-HTTP-Method-Override: POST\r\n").await;
        assert_eq!(bypass_cached.body, b"from-override");
        assert_eq!(bypass_cached.cache_status(), "");
        assert!(
            get(addr, "/override")
                .await
                .cache_status()
                .starts_with("Caph; hit;")
        );

        // 3. POST with a body still runs RFC 9111 §4.4 invalidation.
        let before = up.count();
        let post = send_raw(
            addr,
            "POST /page HTTP/1.1\r\nHost: app.test:8080\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        )
        .await;
        assert_eq!(post.status, 204);
        let after = get(addr, "/page").await;
        assert_eq!(after.cache_status(), "Caph; fwd=uri-miss");
        assert_eq!(up.count(), before + 2);

        // 4. RFC 9111 §5.2.1.7: fat GET/HEAD and method-override requests with
        //    `Cache-Control: only-if-cached` answer 504 with zero upstream hits,
        //    even when the plain URI is already cached.
        let before_oic = up.count();
        let fat_oic = send_raw(
            addr,
            "GET /page HTTP/1.1\r\nHost: app.test:8080\r\nCache-Control: only-if-cached\r\nContent-Length: 6\r\nConnection: close\r\n\r\npoison",
        )
        .await;
        assert_eq!(fat_oic.status, 504);

        let chunked_oic = send_raw(
            addr,
            "GET /page HTTP/1.1\r\nHost: app.test:8080\r\nCache-Control: only-if-cached\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\npoison\r\n0\r\n\r\n",
        )
        .await;
        assert_eq!(chunked_oic.status, 504);

        for override_header in [
            "X-HTTP-Method-Override: POST\r\n",
            "X-Method-Override: PUT\r\n",
            "X-HTTP-Method: DELETE\r\n",
        ] {
            let ov_oic = send(
                addr,
                "GET",
                "/page",
                &format!("Cache-Control: only-if-cached\r\n{override_header}"),
            )
            .await;
            assert_eq!(ov_oic.status, 504, "{override_header}");
        }
        assert_eq!(
            up.count(),
            before_oic,
            "only-if-cached fat GET and method-override requests must never reach the upstream"
        );
    });
}

#[test]
fn cache_strips_untrusted_override_headers_and_aligns_vary_with_upstream() {
    block_on(async {
        let up = upstream(Arc::new(|head| {
            let field = |name: &str| {
                head.lines().find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
                })
            };
            if head.starts_with("GET /overrides ") {
                let leaked = [
                    "x-original-url",
                    "x-rewrite-url",
                    "x-forwarded-prefix",
                    "x-host",
                    "x-http-host-override",
                    "x-original-host",
                ]
                .iter()
                .filter(|name| field(name).is_some())
                .copied()
                .collect::<Vec<_>>()
                .join(",");
                let body = if leaked.is_empty() {
                    "clean".to_owned()
                } else {
                    format!("leaked:{leaked}")
                };
                return (
                    Duration::ZERO,
                    response("Cache-Control: max-age=60\r\n", &body),
                );
            }
            if head.starts_with("GET /vary-hop ") {
                let lang = field("accept-language").unwrap_or_else(|| "default".into());
                return (
                    Duration::ZERO,
                    response(
                        "Cache-Control: max-age=60\r\nVary: Accept-Language\r\n",
                        &lang,
                    ),
                );
            }
            let scheme = field("x-forwarded-scheme").unwrap_or_else(|| "none".into());
            let custom = field("x_custom").unwrap_or_else(|| "none".into());
            let body = format!("{scheme}|{custom}");
            (
                Duration::ZERO,
                response(
                    "Cache-Control: max-age=60\r\nVary: X-Forwarded-Scheme, X_Custom\r\n",
                    &body,
                ),
            )
        }))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;

        // 1. Untrusted URL/Host override headers never reach the upstream.
        let r = send(
            addr,
            "GET",
            "/overrides",
            concat!(
                "X-Original-URL: /admin\r\n",
                "X-Rewrite-URL: /admin\r\n",
                "X-Forwarded-Prefix: /admin\r\n",
                "X-Host: evil.test\r\n",
                "X-HTTP-Host-Override: evil.test\r\n",
                "X-Original-Host: evil.test\r\n",
            ),
        )
        .await;
        assert_eq!(r.body, b"clean");

        // 2. A client naming `Accept-Language` in `Connection:` causes it to be
        //    stripped before the upstream; the cache must also ignore it in Vary
        //    so `"default"` is NOT stored under `Accept-Language: fr`.
        let stripped = send_raw(
            addr,
            "GET /vary-hop HTTP/1.1\r\nHost: app.test:8080\r\nConnection: close, accept-language\r\nAccept-Language: fr\r\n\r\n",
        )
        .await;
        assert_eq!(stripped.body, b"default");
        assert_eq!(stripped.cache_status(), "Caph; fwd=uri-miss");

        // A plain client without Accept-Language gets a hit on `"default"`.
        let plain = get(addr, "/vary-hop").await;
        assert_eq!(plain.body, b"default");
        assert!(plain.cache_status().starts_with("Caph; hit;"));

        // A legitimate French client must NOT receive `"default"`; it misses and gets `"fr"`.
        let fr = send(addr, "GET", "/vary-hop", "Accept-Language: fr\r\n").await;
        assert_eq!(fr.body, b"fr");
        assert_eq!(fr.cache_status(), "Caph; fwd=uri-miss");

        // 3. Untrusted CLIENT_CLAIMS and underscore headers are stripped from
        //    both upstream and Vary, so forged values share the clean entry.
        let forged = send(
            addr,
            "GET",
            "/vary-claims",
            "X-Forwarded-Scheme: https\r\nX_Custom: spoofed\r\n",
        )
        .await;
        assert_eq!(forged.body, b"none|none");
        assert_eq!(forged.cache_status(), "Caph; fwd=uri-miss");

        let clean = get(addr, "/vary-claims").await;
        assert_eq!(clean.body, b"none|none");
        assert!(
            clean.cache_status().starts_with("Caph; hit;"),
            "stripped forged headers must not split Vary: {}",
            clean.head
        );
    });
}

#[test]
fn websocket_upgrade_bypasses_cached_entry_and_does_not_poison_cache() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits = Arc::clone(&hits2);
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
                        let is_ws = head
                            .upgrade()
                            .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"));
                        buf.consume(consumed);
                        hits.fetch_add(1, Ordering::SeqCst);
                        if is_ws {
                            let reply = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                            if write_all(&mut stream, reply).await.is_err() {
                                return;
                            }
                            let mut data = Vec::new();
                            while let Ok(n) = read_buf(&mut stream, &mut data).await {
                                if n == 0 || write_all(&mut stream, &data).await.is_err() {
                                    break;
                                }
                                data.clear();
                            }
                            return;
                        }
                        let reply = response("Cache-Control: max-age=60\r\n", "cached-page");
                        if write_all(&mut stream, &reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let caphfile = format!("http://app.test:8080 {{\n  cache\n  proxy {up_addr}\n}}\n");
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy_listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        std::mem::forget(stop);
        tokio::spawn(accept_loop(shared, proxy_listener, 8080, false, stopped));

        // 1. Prime cache for `/live` and verify second GET is a cache hit.
        let first = get(addr, "/live").await;
        assert_eq!(
            (first.status, first.body.as_slice()),
            (200, &b"cached-page"[..])
        );
        let second = get(addr, "/live").await;
        assert_eq!(
            (second.status, second.body.as_slice()),
            (200, &b"cached-page"[..])
        );
        assert!(
            second.cache_status().starts_with("Caph; hit;"),
            "{}",
            second.head
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 2. Valid WebSocket upgrade to `/live` must bypass the cached 200 entry
        //    and open the tunnel to upstream.
        let mut ws = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut ws,
            b"GET /live HTTP/1.1\r\nHost: app.test:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let mut raw = Vec::new();
        while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
            assert!(
                tokio::time::timeout(Duration::from_secs(5), read_buf(&mut ws, &mut raw))
                    .await
                    .expect("101 head")
                    .unwrap()
                    > 0
            );
        }
        assert!(
            raw.starts_with(b"HTTP/1.1 101"),
            "WebSocket upgrade must bypass cache, got: {}",
            String::from_utf8_lossy(&raw)
        );
        write_all(&mut ws, b"ws-ok").await.unwrap();
        let mut echo = Vec::new();
        while echo.len() < 5 {
            assert!(
                tokio::time::timeout(Duration::from_secs(5), read_buf(&mut ws, &mut echo))
                    .await
                    .expect("echo")
                    .unwrap()
                    > 0
            );
        }
        assert_eq!(echo, b"ws-ok");
        drop(ws);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // 3. Subsequent plain GET still hits the intact cached 200 entry.
        let after = get(addr, "/live").await;
        assert_eq!(
            (after.status, after.body.as_slice()),
            (200, &b"cached-page"[..])
        );
        assert!(
            after.cache_status().starts_with("Caph; hit;"),
            "{}",
            after.head
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn cached_response_strips_lone_http2_settings_on_miss_and_hit() {
    block_on(async {
        let up = upstream(always(
            "Cache-Control: max-age=60\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n",
            "cached-body",
        ))
        .await;
        let (addr, _, _) = proxy(&up, "  cache").await;

        let miss = get(addr, "/h2s").await;
        assert_eq!(
            (miss.status, miss.body.as_slice()),
            (200, &b"cached-body"[..])
        );
        assert_eq!(miss.cache_status(), "Caph; fwd=uri-miss");
        assert!(
            miss.header("http2-settings").is_none(),
            "lone HTTP2-Settings must be stripped on cache MISS: {}",
            miss.head
        );

        let hit = get(addr, "/h2s").await;
        assert_eq!(
            (hit.status, hit.body.as_slice()),
            (200, &b"cached-body"[..])
        );
        assert!(hit.cache_status().starts_with("Caph; hit;"), "{}", hit.head);
        assert!(
            hit.header("http2-settings").is_none(),
            "lone HTTP2-Settings must not be stored or served on cache HIT: {}",
            hit.head
        );
        assert_eq!(up.count(), 1);
    });
}
