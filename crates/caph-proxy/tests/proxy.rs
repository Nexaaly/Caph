//! End-to-end tests: a real proxy and scripted upstreams on loopback, driven
//! with raw bytes so every framing detail is visible.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_http::{
    buf::RecvBuf,
    h1::{Decoder, Limits, RequestHead, Step},
    io::{read_buf, shutdown, write_all},
};
use caph_proxy::{Shared, accept_loop};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::watch,
};

/// Reserves a loopback address that immediately refuses every TCP connection
/// until the returned socket drops. Keeping the socket bound (without calling
/// `listen`) on `127.0.0.2` eliminates the bind-and-drop TOCTOU race with
/// parallel `127.0.0.1:0` tests.
fn dead_upstream() -> (SocketAddr, TcpSocket) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let addr = socket.local_addr().unwrap();
    (addr, socket)
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// A request as the upstream saw it.
#[derive(Debug, Clone)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

type Script = Arc<dyn Fn(&Seen) -> Vec<u8> + Send + Sync>;

/// Scripted upstream: parses each request (with our own parser), records it,
/// and writes whatever the script returns. Keeps connections alive.
struct Upstream {
    addr: SocketAddr,
    seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    accepts: Arc<AtomicUsize>,
}

async fn upstream(script: Script) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicUsize::new(0));
    let (seen2, accepts2) = (Arc::clone(&seen), Arc::clone(&accepts));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            accepts2.fetch_add(1, Ordering::SeqCst);
            let (seen, script) = (Arc::clone(&seen2), Arc::clone(&script));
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
                    let mut body = Vec::new();
                    loop {
                        match decoder.decode(buf.as_slice()).unwrap() {
                            (n, Step::Data(d)) => {
                                body.extend_from_slice(d);
                                buf.consume(n);
                            }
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
                    let request = Seen { head: text, body };
                    seen.lock().unwrap().push(request.clone());
                    let response = script(&request);
                    if response.is_empty() {
                        return; // script asks to drop the connection
                    }
                    if write_all(&mut stream, &response).await.is_err() {
                        return;
                    }
                    if response.starts_with(b"HTTP/1.1 101") {
                        // Echo tunnel bytes back until the client closes.
                        let mut data = Vec::new();
                        while let Ok(n) = read_buf(&mut stream, &mut data).await {
                            if n == 0 {
                                break;
                            }
                            let _ = write_all(&mut stream, &data).await;
                            data.clear();
                        }
                        return;
                    }
                }
            });
        }
    });
    Upstream {
        addr,
        seen,
        accepts,
    }
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Starts the proxy on an ephemeral port serving `caphfile`, whose sites
/// must use `:8080`. Returns the address to connect to.
async fn proxy(caphfile: &str) -> (SocketAddr, Arc<Shared>) {
    let config = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_stop, stopped) = watch::channel(false);
    std::mem::forget(_stop); // keep the listener running for the test
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8080,
        false,
        stopped,
    ));
    (addr, shared)
}

/// Sends raw bytes, then reads until the proxy closes or goes quiet.
async fn exchange(addr: SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_all(&mut stream, raw).await.unwrap();
    read_until_quiet(&mut stream).await
}

async fn read_until_quiet(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(400), read_buf(stream, &mut out)).await
    {
        if n == 0 {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn site(upstream: &Upstream, extra: &str) -> String {
    format!(
        "http://app.test:8080 {{\n{extra}\n  proxy 127.0.0.1:{}\n}}\n",
        upstream.addr.port()
    )
}

#[test]
fn proxies_get_with_forwarding_headers() {
    block_on(async {
        let up = upstream(Arc::new(|_| ok("hello"))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(addr, b"GET /a/../b?x=1 HTTP/1.1\r\nHost: app.test:8080\r\nX-Forwarded-For: 6.6.6.6\r\nConnection: close\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(reply.ends_with("hello"));
        assert!(reply.contains("Via: 1.1 caph\r\n"));
        let seen = up.seen.lock().unwrap()[0].clone();
        assert!(
            seen.head.starts_with("GET /b?x=1 HTTP/1.1\r\n"),
            "normalized path forwarded: {}",
            seen.head
        );
        assert_eq!(seen.header("host").as_deref(), Some("app.test:8080"));
        assert_eq!(
            seen.header("x-forwarded-for").as_deref(),
            Some("127.0.0.1"),
            "forged XFF overwritten"
        );
        assert_eq!(seen.header("x-forwarded-proto").as_deref(), Some("http"));
        assert!(
            seen.header("connection").is_none(),
            "hop-by-hop not forwarded"
        );
    });
}

#[test]
fn readable_caphfile_balances_comma_separated_apps_and_replies_locally() {
    block_on(async {
        let a = upstream(Arc::new(|_| ok("app a"))).await;
        let b = upstream(Arc::new(|_| ok("app b"))).await;
        let text = format!(
            "{{\n  accessLog off\n  maxConnectionsPerClient 64\n}}\nhttp://app.test:8080 {{\n  responseHeader X-Website friendly\n  reply /hello \"Hello\"\n  reverseProxy /api/* {}, {} {{\n    loadBalance roundRobin\n    requestHeader X-App yes\n  }}\n}}\n",
            a.addr, b.addr
        );
        let (addr, _) = proxy(&text).await;
        let local = exchange(
            addr,
            b"GET /hello HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(local.ends_with("Hello"), "{local}");
        for expected in ["app a", "app b", "app a", "app b"] {
            let response = exchange(
                addr,
                b"GET /api/users HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.ends_with(expected), "{response}");
            assert!(response.contains("X-Website: friendly"), "{response}");
        }
        for app in [a, b] {
            let requests = app.seen.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert!(
                requests
                    .iter()
                    .all(|request| request.header("X-App").as_deref() == Some("yes"))
            );
        }
    });
}

#[test]
fn keep_alive_reuses_both_connections() {
    block_on(async {
        let up = upstream(Arc::new(|s| ok(&s.head[..s.head.find(' ').unwrap()]))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        for _ in 0..3 {
            write_all(&mut stream, b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n")
                .await
                .unwrap();
            let reply = read_until_quiet(&mut stream).await;
            assert!(
                reply.starts_with("HTTP/1.1 200") && reply.ends_with("GET"),
                "{reply}"
            );
        }
        assert_eq!(
            up.accepts.load(Ordering::SeqCst),
            1,
            "one pooled upstream connection"
        );
    });
}

#[test]
fn a_keep_alive_promised_before_shutdown_is_kept() {
    // Shutdown (a stop or a binary upgrade) begins while a request is at the
    // upstream. Its response already promised keep-alive, so the client may
    // send another request at once: it must get an answer announcing the
    // close, never a connection closed under it (RFC 9112 section 9.6).
    block_on(async {
        let shared_slot = Arc::new(std::sync::OnceLock::<Arc<Shared>>::new());
        let slot = Arc::clone(&shared_slot);
        let up = upstream(Arc::new(move |_| {
            slot.get().expect("proxy started").begin_shutdown();
            ok("served")
        }))
        .await;
        let (addr, shared) = proxy(&site(&up, "")).await;
        shared_slot.set(Arc::clone(&shared)).ok().unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(&mut stream, b"GET /1 HTTP/1.1\r\nHost: app.test\r\n\r\n")
            .await
            .unwrap();
        let first = read_until_quiet(&mut stream).await;
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");
        assert!(
            !first.to_ascii_lowercase().contains("connection: close"),
            "{first}"
        );
        write_all(&mut stream, b"GET /2 HTTP/1.1\r\nHost: app.test\r\n\r\n")
            .await
            .unwrap();
        let second = read_until_quiet(&mut stream).await;
        assert!(second.starts_with("HTTP/1.1 200"), "{second}");
        assert!(
            second.to_ascii_lowercase().contains("connection: close"),
            "{second}"
        );
    });
}

#[test]
fn large_bodies_are_spliced_exactly_and_both_connections_stay_reusable() {
    // Over the splice threshold: the body moves socket to socket in the
    // kernel. Every byte must arrive in order, nothing past the body may be
    // taken from the upstream, and both connections must serve again.
    const LEN: usize = 5_000_000;
    let body: Arc<Vec<u8>> = Arc::new((0..LEN).map(|i| (i * 31 + i / 4099) as u8).collect());
    let script_body = Arc::clone(&body);
    block_on(async {
        let up = upstream(Arc::new(move |s| {
            if s.head.starts_with("GET /small") {
                return ok("small");
            }
            let mut reply =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n").into_bytes();
            reply.extend_from_slice(&script_body);
            reply
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        for round in 0..2 {
            write_all(&mut stream, b"GET /big HTTP/1.1\r\nHost: app.test\r\n\r\n")
                .await
                .unwrap();
            let mut reply = Vec::new();
            let head_end = loop {
                if let Some(i) = reply.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                assert!(read_buf(&mut stream, &mut reply).await.unwrap() > 0);
            };
            while reply.len() < head_end + LEN {
                let n = tokio::time::timeout(
                    Duration::from_secs(10),
                    read_buf(&mut stream, &mut reply),
                )
                .await
                .expect("the whole body")
                .unwrap();
                assert!(n > 0, "closed after {} body bytes", reply.len() - head_end);
            }
            assert_eq!(reply.len(), head_end + LEN, "round {round}: nothing extra");
            assert!(
                reply[head_end..] == body[..],
                "round {round}: every byte in order"
            );
        }
        write_all(
            &mut stream,
            b"GET /small HTTP/1.1\r\nHost: app.test\r\n\r\n",
        )
        .await
        .unwrap();
        let reply = read_until_quiet(&mut stream).await;
        assert!(reply.ends_with("small"), "{reply}");
        assert_eq!(
            up.accepts.load(Ordering::SeqCst),
            1,
            "one upstream connection throughout"
        );
    });
}

#[test]
fn chunked_request_bodies_are_reframed() {
    block_on(async {
        let up = upstream(Arc::new(|s| ok(&String::from_utf8_lossy(&s.body)))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(
            addr,
            b"POST /upload HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n",
        )
        .await;
        assert!(reply.ends_with("hello world"), "{reply}");
        let seen = up.seen.lock().unwrap()[0].clone();
        assert_eq!(seen.header("transfer-encoding").as_deref(), Some("chunked"));
        assert_eq!(seen.body, b"hello world");
    });
}

#[test]
fn smuggling_attempts_never_reach_the_upstream() {
    block_on(async {
        let up = upstream(Arc::new(|_| ok("x"))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(addr, b"POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG").await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        assert!(reply.contains("Connection: close"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(up.seen.lock().unwrap().is_empty());
    });
}

#[test]
fn paths_are_routed_after_canonicalization() {
    block_on(async {
        let up = upstream(Arc::new(|_| ok("api"))).await;
        let caphfile = format!(
            "http://app.test:8080 {{\n  respond /admin 403 \"no\"\n  proxy /api/* 127.0.0.1:{}\n  respond 404 \"missing\"\n}}\n",
            up.addr.port()
        );
        let (addr, _) = proxy(&caphfile).await;
        let reply = exchange(
            addr,
            b"GET /api/%2e%2e/admin HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            reply.starts_with("HTTP/1.1 403"),
            "encoded traversal routes as /admin: {reply}"
        );
        let reply = exchange(
            addr,
            b"GET /API/x HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.ends_with("api"), "case-insensitive match: {reply}");
        let reply = exchange(
            addr,
            b"GET /../etc HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        let reply = exchange(
            addr,
            b"GET /a%2Fb HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    });
}

#[test]
fn local_handlers_and_unknown_hosts() {
    block_on(async {
        let caphfile = "http://app.test:8080 {\n  header X-Frame-Options DENY\n  rewrite /login /\n  respond / 200 \"home\"\n  redirect /old https://{host}/new{query} permanent\n  respond /who \"{\\\"host\\\":\\\"{host}{path}\\\"}\"\n}\n";
        let (addr, _) = proxy(caphfile).await;
        let reply = exchange(
            addr,
            b"GET /login HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.ends_with("home"),
            "{reply}"
        );
        assert!(reply.contains("X-Frame-Options: DENY\r\n"), "{reply}");
        let reply = exchange(
            addr,
            b"GET /who HTTP/1.1\r\nHost: App.Test:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.ends_with("{\"host\":\"app.test/who\"}"), "{reply}");
        let reply = exchange(
            addr,
            b"GET /old HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 301"), "{reply}");
        assert!(
            reply.contains("Location: https://app.test/new\r\n"),
            "{reply}"
        );
        let reply = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 421"), "{reply}");
        let reply = exchange(
            addr,
            b"HEAD / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            reply.starts_with("HTTP/1.1 200")
                && reply.contains("Content-Length: 4")
                && !reply.ends_with("home"),
            "{reply}"
        );
    });
}

#[test]
fn dead_upstreams_get_502_with_proxy_status() {
    block_on(async {
        let (dead, _dead_guard) = dead_upstream();
        let (addr, _) = proxy(&format!("http://app.test:8080 {{\n  proxy {dead}\n}}\n")).await;
        let reply = exchange(addr, b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
        assert!(
            reply.contains("Proxy-Status: caph; error=connection_refused\r\n"),
            "{reply}"
        );
    });
}

#[test]
fn retries_other_upstreams_when_one_is_down() {
    block_on(async {
        let up = upstream(Arc::new(|_| ok("alive"))).await;
        let (dead, _dead_guard) = dead_upstream();
        let caphfile = format!(
            "http://app.test:8080 {{\n  proxy {dead} 127.0.0.1:{} {{\n    balance first\n    retry 1\n  }}\n}}\n",
            up.addr.port()
        );
        let (addr, _) = proxy(&caphfile).await;
        let reply = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.ends_with("alive"), "{reply}");
    });
}

#[test]
fn upstream_closing_idle_connection_is_retried_transparently() {
    block_on(async {
        // The upstream closes after every response without `Connection: close`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                accepts2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        if read_buf(&mut s, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let _ = write_all(&mut s, &ok("served")).await;
                    let _ = shutdown(&mut s).await;
                });
            }
        });
        let (addr, _) = proxy(&format!(
            "http://app.test:8080 {{\n  proxy 127.0.0.1:{port}\n}}\n"
        ))
        .await;
        for _ in 0..3 {
            let reply = exchange(
                addr,
                b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(reply.ends_with("served"), "{reply}");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "dead pooled connections were discarded, not reused"
        );
    });
}

#[test]
fn http10_clients_get_close_delimited_bodies() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
                .to_vec()
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(addr, b"GET / HTTP/1.0\r\nHost: app.test\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(!reply.contains("Transfer-Encoding"), "{reply}");
        assert!(reply.contains("Connection: close\r\n"));
        assert!(reply.ends_with("\r\n\r\nabcde"), "{reply}");
        let reply = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.contains("Transfer-Encoding: chunked\r\n"), "{reply}");
        assert!(
            reply.ends_with("\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"),
            "re-chunked by us: {reply}"
        );
    });
}

#[test]
fn websocket_upgrades_are_tunneled() {
    block_on(async {
        let up = upstream(Arc::new(|_| b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec())).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(&mut stream, b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
        let head = read_until_quiet(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(
            head.contains("Upgrade: websocket\r\n")
                && head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
            "{head}"
        );
        write_all(&mut stream, b"frame-bytes").await.unwrap();
        assert_eq!(read_until_quiet(&mut stream).await, "frame-bytes");
        let seen = up.seen.lock().unwrap()[0].clone();
        assert_eq!(seen.header("upgrade").as_deref(), Some("websocket"));
    });
}

#[test]
fn h1_websocket_rejects_mismatched_accept_and_invalid_upgrades() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong\r\n\r\n".to_vec()
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;

        // Valid H1 handshake, bogus upstream Sec-WebSocket-Accept -> 502 fail closed.
        let reply = exchange(
            addr,
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");

        // Invalid POST upgrade must not forward Upgrade and must fail closed on 101.
        let reply = exchange(
            addr,
            b"POST /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
        let seen = up.seen.lock().unwrap().last().unwrap().clone();
        assert!(
            seen.header("upgrade").is_none(),
            "invalid upgrade must not be forwarded: {}",
            seen.head
        );

        // HTTP/1.0 101 and Connection-stripped Sec-WebSocket-Accept both fail closed with 502.
        for bad_101 in [
            &b"HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"[..],
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, Sec-WebSocket-Accept\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        ] {
            let up = upstream(Arc::new(move |_| bad_101.to_vec())).await;
            let (addr, _) = proxy(&site(&up, "")).await;
            let reply = exchange(
                addr,
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await;
            assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
        }
    });
}

#[test]
fn h2c_upgrades_are_dropped() {
    block_on(async {
        let up = upstream(Arc::new(|_| ok("plain"))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(addr, b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n").await;
        assert!(reply.ends_with("plain"), "{reply}");
        let seen = up.seen.lock().unwrap()[0].clone();
        assert!(
            seen.header("upgrade").is_none() && seen.header("http2-settings").is_none(),
            "{}",
            seen.head
        );
    });
}

#[test]
fn expect_continue_is_answered_by_the_proxy() {
    block_on(async {
        let up = upstream(Arc::new(|s| ok(&format!("{} bytes", s.body.len())))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(&mut stream, b"PUT /f HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await.unwrap();
        let interim = read_until_quiet(&mut stream).await;
        assert_eq!(interim, "HTTP/1.1 100 Continue\r\n\r\n");
        write_all(&mut stream, b"data").await.unwrap();
        let reply = read_until_quiet(&mut stream).await;
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.ends_with("4 bytes"),
            "{reply}"
        );
        assert!(up.seen.lock().unwrap()[0].header("expect").is_none());
    });
}

#[test]
fn early_hints_are_relayed() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            let mut r =
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n".to_vec();
            r.extend_from_slice(&ok("page"));
            r
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            reply.starts_with(
                "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200"
            ),
            "{reply}"
        );
    });
}

#[test]
fn head_responses_keep_their_content_length() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n".to_vec()
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(&mut stream, b"HEAD / HTTP/1.1\r\nHost: app.test\r\n\r\nGET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n").await.unwrap();
        let reply = read_until_quiet(&mut stream).await;
        assert!(
            reply.starts_with("HTTP/1.1 200 OK\r\n") && reply.contains("Content-Length: 1234\r\n"),
            "{reply}"
        );
        assert_eq!(
            up.seen.lock().unwrap().len(),
            2,
            "pipelined second request served after HEAD"
        );
    });
}

#[test]
fn reload_switches_routes_for_new_requests() {
    block_on(async {
        let (addr, shared) = proxy("http://app.test:8080 {\n  respond \"one\"\n}\n").await;
        assert!(
            exchange(
                addr,
                b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
            )
            .await
            .ends_with("one")
        );
        shared
            .reload(
                caph_config::load_str(
                    "G",
                    "http://app.test:8080 {\n  respond \"two\"\n}\n",
                    &|_| None,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(
            exchange(
                addr,
                b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
            )
            .await
            .ends_with("two")
        );
    });
}

#[test]
fn path_parameters_cannot_slip_past_a_guard() {
    // A Java upstream drops `;params` from each segment before routing, so
    // `/admin;x/secret` is its `/admin/secret`: our guard must see it too,
    // and `..;` (which climbs there) is refused outright.
    block_on(async {
        let up = upstream(Arc::new(|_| ok("from upstream"))).await;
        let (addr, _) = proxy(&site(&up, "  respond /admin/* 403")).await;
        for (path, status) in [
            ("/admin;jsessionid=1/secret", "403"),
            ("/admin/secret;x", "403"),
            ("/public/..;/admin/secret", "400"),
            ("/public/%2e%2e;/admin/secret", "400"),
        ] {
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: app.test:8080\r\nConnection: close\r\n\r\n");
            let reply = exchange(addr, request.as_bytes()).await;
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {status}")),
                "{path}: {reply}"
            );
        }
        assert!(
            up.seen.lock().unwrap().is_empty(),
            "nothing reached the upstream"
        );
        // Reserved octets reach the upstream still encoded.
        let reply = exchange(
            addr,
            b"GET /files/a%3Bb%3Dc HTTP/1.1\r\nHost: app.test:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        let seen = up.seen.lock().unwrap()[0].clone();
        assert!(
            seen.head.starts_with("GET /files/a%3Bb%3Dc HTTP/1.1"),
            "{}",
            seen.head
        );
    });
}

#[test]
fn a_dead_upstream_costs_no_request_by_default() {
    // Failover without any `retry` setting: a connect failure is retried on
    // the other upstreams (nothing was sent, so this is safe even for POST),
    // and least_conn must not keep choosing the upstream that refuses fastest.
    block_on(async {
        let up = upstream(Arc::new(|_| ok("alive"))).await;
        let (dead, _dead_guard) = dead_upstream();
        for balance in ["round_robin", "least_conn", "random", "first"] {
            let caphfile = format!(
                "http://app.test:8080 {{\n  proxy {dead} 127.0.0.1:{} {{\n    balance {balance}\n  }}\n}}\n",
                up.addr.port()
            );
            let (addr, _) = proxy(&caphfile).await;
            for i in 0..20 {
                let reply = exchange(
                    addr,
                    b"POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                )
                .await;
                assert!(reply.ends_with("alive"), "{balance} request {i}: {reply}");
            }
        }
    });
}

/// Reads from `stream` into `out` until `needle` appears, or fails after 5 s.
async fn read_until(stream: &mut TcpStream, out: &mut Vec<u8>, needle: &[u8]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !out.windows(needle.len()).any(|w| w == needle) {
        let n = tokio::time::timeout_at(deadline, read_buf(stream, out))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "no {:?} within 5 s; got {:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(out)
                )
            })
            .unwrap();
        assert!(
            n > 0,
            "the stream ended: {:?}",
            String::from_utf8_lossy(out)
        );
    }
}

#[test]
fn an_event_stream_keeps_flowing_across_a_reload() {
    // Server-sent events (a dashboard, notifications) hold one response open
    // for as long as the page is. A reload must not cut it: the stream keeps
    // the config it started with, while new requests see the new one.
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut upstream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                if read_buf(&mut upstream, &mut head).await.unwrap() == 0 {
                    return;
                }
            }
            write_all(
                &mut upstream,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
            for i in 0.. {
                let event = format!("data: {i}\n\n");
                let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                if write_all(&mut upstream, chunk.as_bytes()).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let (addr, shared) = proxy(&format!(
            "http://app.test:8080 {{\n  encode gzip\n  proxy 127.0.0.1:{port}\n}}\n"
        ))
        .await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut client,
            b"GET /events HTTP/1.1\r\nHost: app.test\r\nAccept: text/event-stream\r\n\r\n",
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        read_until(&mut client, &mut got, b"data: 2\n\n").await;

        shared
            .reload(
                caph_config::load_str(
                    "G",
                    "http://app.test:8080 {\n  respond \"after the reload\"\n}\n",
                    &|_| None,
                )
                .unwrap(),
            )
            .unwrap();
        // The open stream goes on, event by event. (Compressed, each event
        // is flushed on its own: encode.rs covers that.)
        read_until(&mut client, &mut got, b"data: 8\n\n").await;
        // New requests get the new config.
        let reply = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reply.ends_with("after the reload"), "{reply}");
    });
}

#[test]
fn local_204_omits_content_length_and_body() {
    block_on(async {
        let (addr, _) = proxy("http://app.test:8080 {\n  respond /empty 204\n}\n").await;
        let reply = exchange(
            addr,
            b"GET /empty HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        let lower = reply.to_ascii_lowercase();
        assert!(lower.starts_with("http/1.1 204 "), "{reply}");
        assert!(
            !lower.contains("content-length:"),
            "RFC 9110 §8.6 forbids Content-Length on 204: {reply}"
        );
        let body = reply.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        assert!(body.is_empty(), "{reply}");
    });
}

#[test]
fn unsolicited_upstream_101_fails_502_and_does_not_poison_keep_alive_pool() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepts2.fetch_add(1, Ordering::SeqCst);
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
                        let target = head.target().to_vec();
                        buf.consume(consumed);
                        let reply = if target == b"/sneaky" {
                            // Unsolicited 101 to a plain GET: stay open so a buggy
                            // proxy that returned the socket to its keep-alive pool
                            // would reuse it instead of dialing a fresh connection.
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                                .to_vec()
                        } else {
                            ok("plain-ok")
                        };
                        if write_all(&mut stream, &reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let caphfile = format!("http://app.test:8080 {{\n  proxy {up_addr}\n}}\n");
        let (addr, _) = proxy(&caphfile).await;

        // 1. Warm the upstream keep-alive pool (accept #1).
        let warm = exchange(
            addr,
            b"GET /warm HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            warm.starts_with("HTTP/1.1 200") && warm.ends_with("plain-ok"),
            "{warm}"
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // 2. Plain GET receives unsolicited 101: must fail closed with 502 and
        //    discard the upstream socket instead of returning it to the pool.
        let sneaky = exchange(
            addr,
            b"GET /sneaky HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sneaky.starts_with("HTTP/1.1 502"), "{sneaky}");

        // 3. Next plain GET must open a fresh upstream connection (accept #2).
        let after = exchange(
            addr,
            b"GET /after HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            after.starts_with("HTTP/1.1 200") && after.ends_with("plain-ok"),
            "{after}"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "101 socket must never be returned to the keep-alive pool"
        );
    });
}

#[test]
fn websocket_pipelined_early_client_and_upstream_bytes_arrive_in_order() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let head_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if read_buf(&mut stream, &mut buf).await.unwrap() == 0 {
                    return;
                }
            };
            // Send 101 head and early upstream tunnel bytes in a single write.
            write_all(
                &mut stream,
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nUPSTREAM-EARLY-1|",
            )
            .await
            .unwrap();
            // Echo any client bytes already buffered behind the upgrade head,
            // plus subsequent tunnel bytes.
            if buf.len() > head_end {
                write_all(&mut stream, &buf[head_end..]).await.unwrap();
            }
            let mut data = Vec::new();
            while let Ok(n) = read_buf(&mut stream, &mut data).await {
                if n == 0 {
                    break;
                }
                if write_all(&mut stream, &data).await.is_err() {
                    break;
                }
                data.clear();
            }
        });

        let caphfile = format!("http://app.test:8080 {{\n  proxy {up_addr}\n}}\n");
        let (addr, _) = proxy(&caphfile).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        // Send upgrade head and pipelined client bytes in a single write.
        write_all(
            &mut client,
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nCLIENT-EARLY-1|",
        )
        .await
        .unwrap();

        let mut got = Vec::new();
        read_until(&mut client, &mut got, b"CLIENT-EARLY-1|").await;
        let split = got
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("101 head");
        let head = String::from_utf8_lossy(&got[..split]);
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert_eq!(
            &got[split + 4..],
            b"UPSTREAM-EARLY-1|CLIENT-EARLY-1|",
            "early upstream bytes must precede echoed early client bytes intact"
        );
        // Post-handshake tunnel traffic continues cleanly.
        write_all(&mut client, b"LATER-FRAME").await.unwrap();
        read_until(&mut client, &mut got, b"LATER-FRAME").await;
        assert_eq!(
            &got[split + 4..],
            b"UPSTREAM-EARLY-1|CLIENT-EARLY-1|LATER-FRAME"
        );
    });
}

#[test]
fn websocket_strips_client_claims_and_preserves_origin() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec()
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut stream,
            concat!(
                "GET /ws HTTP/1.1\r\n",
                "Host: app.test\r\n",
                "Connection: Upgrade\r\n",
                "Upgrade: websocket\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Version: 13\r\n",
                "Origin: https://app.example\r\n",
                "X-Forwarded-For: 1.2.3.4\r\n",
                "X-Forwarded-Proto: https\r\n",
                "X-Forwarded-Host: evil.test\r\n",
                "X-Real-IP: 5.6.7.8\r\n",
                "Forwarded: for=9.9.9.9\r\n",
                "X_Forwarded_For: 8.8.8.8\r\n",
                "Proxy: http://evil.test\r\n",
                "True-Client-IP: 7.7.7.7\r\n",
                "CF-Connecting-IP: 6.6.6.6\r\n",
                "\r\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let head = read_until_quiet(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        let seen = up.seen.lock().unwrap()[0].clone();
        assert_eq!(
            seen.header("origin").as_deref(),
            Some("https://app.example")
        );
        assert_eq!(seen.header("x-forwarded-for").as_deref(), Some("127.0.0.1"));
        assert_eq!(seen.header("x-forwarded-proto").as_deref(), Some("http"));
        assert_eq!(seen.header("x-forwarded-host").as_deref(), Some("app.test"));
        for forbidden in [
            "x-real-ip",
            "forwarded",
            "x_forwarded_for",
            "proxy",
            "true-client-ip",
            "cf-connecting-ip",
        ] {
            assert!(
                seen.header(forbidden).is_none(),
                "forged `{forbidden}` leaked to upstream on WebSocket upgrade:\n{}",
                seen.head
            );
        }
        assert!(
            !seen.head.to_ascii_lowercase().contains("evil.test"),
            "forged host claim leaked to upstream:\n{}",
            seen.head
        );
    });
}

#[test]
fn websocket_handshake_header_validation_edge_cases() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec()
        }))
        .await;
        let (addr, _) = proxy(&site(&up, "")).await;

        // Every malformed handshake below must NOT be treated as a WebSocket
        // upgrade: `Upgrade` is stripped before upstream, and upstream's 101
        // fails closed with 502.
        let invalid_requests: &[(&str, &[u8])] = &[
            (
                "duplicate Upgrade",
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ),
            (
                "multi-protocol Upgrade",
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket, h2c\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ),
            (
                "duplicate Sec-WebSocket-Key",
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ),
            (
                "duplicate Sec-WebSocket-Version",
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ),
            (
                "Content-Length: 0 on WS GET",
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "non-zero Content-Length on WS GET",
                b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 4\r\n\r\nbody",
            ),
        ];
        for (label, raw) in invalid_requests {
            let reply = exchange(addr, raw).await;
            assert!(
                reply.starts_with("HTTP/1.1 502"),
                "{label}: expected 502, got {reply}"
            );
            let seen = up.seen.lock().unwrap().last().unwrap().clone();
            assert!(
                seen.header("upgrade").is_none(),
                "{label}: invalid upgrade must not forward Upgrade:\n{}",
                seen.head
            );
        }

        // Upstream 101 missing `Connection: Upgrade` must fail closed with 502.
        let bad_up = upstream(Arc::new(|_| {
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec()
        }))
        .await;
        let (bad_addr, _) = proxy(&site(&bad_up, "")).await;
        let reply = exchange(
            bad_addr,
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");

        // Multiple Connection headers (`keep-alive` + `Upgrade`, as browsers send)
        // must succeed and open the tunnel.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut stream,
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let head = read_until_quiet(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        write_all(&mut stream, b"multi-conn-ok").await.unwrap();
        assert_eq!(read_until_quiet(&mut stream).await, "multi-conn-ok");
    });
}

#[test]
fn lone_http2_settings_is_stripped_without_connection_nomination() {
    block_on(async {
        let up = upstream(Arc::new(|_| ok("clean"))).await;
        let (addr, _) = proxy(&site(&up, "")).await;
        let reply = exchange(
            addr,
            b"GET / HTTP/1.1\r\nHost: app.test\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.ends_with("clean"),
            "{reply}"
        );
        let seen = up.seen.lock().unwrap()[0].clone();
        assert!(
            seen.header("http2-settings").is_none(),
            "lone HTTP2-Settings must be stripped before upstream:\n{}",
            seen.head
        );
    });
}

#[test]
fn h1_websocket_idle_timeout_closes_cleanly() {
    block_on(async {
        let up = upstream(Arc::new(|_| {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec()
        }))
        .await;
        let caphfile = format!(
            "http://app.test:8080 {{\n  proxy {} {{\n    timeout {{\n      idle 120ms\n    }}\n  }}\n}}\n",
            up.addr
        );
        let (addr, _) = proxy(&caphfile).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut stream,
            b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        read_until(&mut stream, &mut got, b"\r\n\r\n").await;
        assert!(got.starts_with(b"HTTP/1.1 101"));
        write_all(&mut stream, b"ping").await.unwrap();
        read_until(&mut stream, &mut got, b"ping").await;

        // Go silent: the proxy must close the idle tunnel promptly.
        let started = tokio::time::Instant::now();
        let mut tail = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(2), read_buf(&mut stream, &mut tail))
            .await
            .expect("idle tunnel closed within timeout")
            .unwrap();
        assert_eq!(n, 0, "expected clean EOF on idle timeout, got {tail:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
    });
}
