//! End-to-end tests for Unix domain socket upstreams (`unix:/path`,
//! `unix:///path`, `h2c+unix:/path`, and `unix:/path` with `transport http2`).
//!
//! Covers HTTP/1.1 forwarding, quoted paths with spaces, keep-alive pool reuse
//! and stale-socket recovery, large streaming bodies bypassing TCP `splice(2)`,
//! WebSocket upgrades, load balancing and failover, dead/missing socket 502
//! `Proxy-Status` without path leakage, active `healthCheck` probes with
//! `Host: localhost` / `:authority: localhost`, and multiplexed HTTP/2 over
//! Unix sockets.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_http::{
    buf::RecvBuf,
    h1::{Decoder, Limits, RequestHead, Step},
    h2::{self, PREFACE, frame},
    hpack,
    io::{Either, race, read_buf, shutdown, write_all},
};
use caph_proxy::{Shared, accept_loop, websocket};
use tokio::{
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    sync::{Notify, watch},
};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Temporary directory for Unix domain sockets, removed on drop even on panic.
struct TempSocketDir {
    path: PathBuf,
}

impl TempSocketDir {
    fn new(name: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("caph-u-{name}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn sock(&self, filename: &str) -> PathBuf {
        self.path.join(filename)
    }
}

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Keeps a proxy listener task alive until dropped, then stops it cleanly.
struct ProxyHandle {
    addr: std::net::SocketAddr,
    stop: watch::Sender<bool>,
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

async fn start_proxy(caphfile: &str, run_checks: bool) -> ProxyHandle {
    let config = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    if run_checks {
        tokio::spawn(Arc::clone(&shared.checks).run(caph_obs::tasks::Heartbeat::detached()));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));
    ProxyHandle { addr, stop }
}

/// Sends one HTTP/1.1 request (with `Connection: close`) and returns
/// `(status, lowercased_head, body)`.
async fn exchange(addr: std::net::SocketAddr, request: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_all(&mut stream, request).await.unwrap();
    let mut reply = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), read_buf(&mut stream, &mut reply))
            .await
            .expect("proxy reply timed out")
            .unwrap();
        if n == 0 {
            break;
        }
    }
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing response head terminator: {:?}",
                String::from_utf8_lossy(&reply)
            )
        });
    let head = String::from_utf8_lossy(&reply[..end]).to_ascii_lowercase();
    let status: u16 = head[9..12].parse().expect("status code");
    (status, head, reply[end + 4..].to_vec())
}

fn get_req(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n").into_bytes()
}

/// Deterministic non-repeating payload larger than `splice::MIN_BODY` (64 KiB).
fn pattern_bytes(len: usize) -> Vec<u8> {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = body.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        if size == 0 {
            break;
        }
        let start = end + 2;
        out.extend_from_slice(&body[start..start + size]);
        body = &body[start + size + 2..];
    }
    out
}

/// A parsed HTTP/1.1 request received by a mock Unix socket upstream.
#[derive(Debug, Clone)]
struct Seen {
    head: String,
    path: String,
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

/// Scripted HTTP/1.1 upstream listening on a Unix domain socket.
struct UnixH1Upstream {
    path: PathBuf,
    accepts: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Seen>>>,
    close_idle: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UnixH1Upstream {
    fn drop(&mut self) {
        self.close_idle.notify_waiters();
        self.task.abort();
    }
}

/// Returns `Some(response_bytes)` to reply (keep-alive), or `None` to drop
/// the connection without replying (for stale-socket recovery tests).
type H1Script = Arc<dyn Fn(&Seen, usize) -> Option<Vec<u8>> + Send + Sync>;

fn spawn_unix_h1(path: PathBuf, script: H1Script) -> UnixH1Upstream {
    let listener = UnixListener::bind(&path).unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let close_idle = Arc::new(Notify::new());
    let (accepts_c, seen_c, close_c) = (
        Arc::clone(&accepts),
        Arc::clone(&seen),
        Arc::clone(&close_idle),
    );
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let conn_id = accepts_c.fetch_add(1, Ordering::SeqCst) + 1;
            let (seen, script, close_idle) = (
                Arc::clone(&seen_c),
                Arc::clone(&script),
                Arc::clone(&close_c),
            );
            tokio::spawn(async move {
                let mut buf = RecvBuf::default();
                let mut head = RequestHead::new();
                loop {
                    let consumed = loop {
                        if let Ok(Some(n)) = head.parse(buf.as_slice(), &Limits::default()) {
                            break n;
                        }
                        match race(close_idle.notified(), buf.read_from(&mut stream)).await {
                            Either::Left(()) => return,
                            Either::Right(Ok(0) | Err(_)) => return,
                            Either::Right(Ok(_)) => {}
                        }
                    };
                    let head_text =
                        String::from_utf8_lossy(&buf.as_slice()[..consumed]).into_owned();
                    let req_path = head_text
                        .lines()
                        .next()
                        .and_then(|l| l.split(' ').nth(1))
                        .unwrap_or_default()
                        .to_owned();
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
                    let req = Seen {
                        head: head_text,
                        path: req_path,
                        body,
                    };
                    seen.lock().unwrap().push(req.clone());
                    let Some(reply) = script(&req, conn_id) else {
                        return;
                    };
                    if write_all(&mut stream, &reply).await.is_err() {
                        return;
                    }
                    head = RequestHead::new();
                }
            });
        }
    });
    UnixH1Upstream {
        path,
        accepts,
        seen,
        close_idle,
        task,
    }
}

fn ok_reply(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn eventually(what: &str, mut pred: impl AsyncFnMut() -> bool) {
    for _ in 0..100 {
        if pred().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

#[test]
fn http1_get_post_keepalive_reuse_quoted_space_and_stale_recovery() {
    block_on(async {
        let dir = TempSocketDir::new("h1");
        let up = spawn_unix_h1(
            dir.sock("app.sock"),
            Arc::new(|req, conn_id| {
                let body = if req.body.is_empty() {
                    format!("conn={conn_id} path={}", req.path).into_bytes()
                } else {
                    req.body.clone()
                };
                Some(ok_reply(&body))
            }),
        );

        // Use the `unix:///path` URI spelling to verify normalization end-to-end.
        let proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix://{}\n}}\n",
                up.path.display()
            ),
            false,
        )
        .await;

        // 1. GET forwards Host and X-Forwarded-* headers over the Unix socket.
        let (status, _, body) = exchange(proxy.addr, &get_req("/hello?a=1")).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"conn=1 path=/hello?a=1");
        {
            let seen = up.seen.lock().unwrap();
            assert_eq!(seen[0].header("host").as_deref(), Some("app.test"));
            assert_eq!(seen[0].header("x-forwarded-proto").as_deref(), Some("http"));
            assert_eq!(
                seen[0].header("x-forwarded-for").as_deref(),
                Some("127.0.0.1")
            );
        }

        // 2. Second GET and a POST reuse the same pooled Unix connection.
        let (status, _, body) = exchange(proxy.addr, &get_req("/second")).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"conn=1 path=/second");

        let post = b"POST /echo HTTP/1.1\r\nHost: app.test\r\nContent-Length: 17\r\nConnection: close\r\n\r\nunix-post-payload";
        let (status, _, body) = exchange(proxy.addr, post).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"unix-post-payload");
        assert_eq!(
            up.accepts.load(Ordering::SeqCst),
            1,
            "pooled Unix socket must be reused across requests"
        );

        // 3. Upstream closes the idle pooled Unix connection: a non-idempotent
        //    POST must recover cleanly by opening a fresh Unix connection.
        up.close_idle.notify_waiters();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let post2 = b"POST /after-close HTTP/1.1\r\nHost: app.test\r\nContent-Length: 15\r\nConnection: close\r\n\r\nimportant-order";
        let (status, _, body) = exchange(proxy.addr, post2).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"important-order");
        assert_eq!(
            up.accepts.load(Ordering::SeqCst),
            2,
            "stale pooled Unix connection must redial cleanly for POST"
        );

        // 4. Stale keep-alive race: upstream keeps the socket open while idle
        //    (passing checkout's idle probe), then drops it upon seeing the
        //    second request without answering; proxy retries the GET cleanly.
        let race_reqs = Arc::new(AtomicUsize::new(0));
        let race_reqs_c = Arc::clone(&race_reqs);
        let race_up = spawn_unix_h1(
            dir.sock("race.sock"),
            Arc::new(move |_req, conn_id| {
                let n = race_reqs_c.fetch_add(1, Ordering::SeqCst);
                if conn_id == 1 && n == 1 {
                    None
                } else {
                    Some(ok_reply(format!("conn={conn_id}").as_bytes()))
                }
            }),
        );
        let race_proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{}\n}}\n",
                race_up.path.display()
            ),
            false,
        )
        .await;
        let (status, _, body) = exchange(race_proxy.addr, &get_req("/warm")).await;
        assert_eq!((status, body), (200, b"conn=1".to_vec()));
        let (status, _, body) = exchange(race_proxy.addr, &get_req("/retry-me")).await;
        assert_eq!((status, body), (200, b"conn=2".to_vec()));
        assert_eq!(race_up.accepts.load(Ordering::SeqCst), 2);

        // 5. Quoted Unix socket path containing spaces.
        let spaced_up = spawn_unix_h1(
            dir.sock("my app.sock"),
            Arc::new(|_, _| Some(ok_reply(b"spaced-ok"))),
        );
        let spaced_proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy \"unix:{}\"\n}}\n",
                spaced_up.path.display()
            ),
            false,
        )
        .await;
        let (status, _, body) = exchange(spaced_proxy.addr, &get_req("/spaced")).await;
        assert_eq!((status, body), (200, b"spaced-ok".to_vec()));
    });
}

#[test]
fn streaming_large_request_and_response_bodies_bypass_splice_cleanly() {
    block_on(async {
        let dir = TempSocketDir::new("stream");
        let payload = Arc::new(pattern_bytes(256 * 1024));
        let expected_upload = Arc::clone(&payload);
        let response_blob = Arc::clone(&payload);

        let up = spawn_unix_h1(
            dir.sock("stream.sock"),
            Arc::new(move |req, _| {
                assert_eq!(req.body.len(), expected_upload.len());
                assert!(req.body == *expected_upload, "uploaded body corrupted");
                if req.path == "/chunked" {
                    let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                    for chunk in response_blob.chunks(16 * 1024) {
                        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                        out.extend_from_slice(chunk);
                        out.extend_from_slice(b"\r\n");
                    }
                    out.extend_from_slice(b"0\r\n\r\n");
                    Some(out)
                } else {
                    Some(ok_reply(&response_blob))
                }
            }),
        );

        let proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{}\n}}\n",
                up.path.display()
            ),
            false,
        )
        .await;

        // 1. Known Content-Length (> 64 KiB splice::MIN_BODY) both ways.
        let mut req = format!(
            "POST /fixed HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        req.extend_from_slice(&payload);
        let (status, head, body) = exchange(proxy.addr, &req).await;
        assert_eq!(status, 200);
        assert!(head.contains("content-length: 262144"), "{head}");
        assert!(body == *payload, "fixed-length response body mismatch");

        // 2. Chunked request and chunked response streaming (> 64 KiB).
        let mut chunked_req = b"POST /chunked HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in payload.chunks(12 * 1024) {
            chunked_req.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            chunked_req.extend_from_slice(chunk);
            chunked_req.extend_from_slice(b"\r\n");
        }
        chunked_req.extend_from_slice(b"0\r\n\r\n");
        let (status, head, body) = exchange(proxy.addr, &chunked_req).await;
        assert_eq!(status, 200);
        assert!(head.contains("transfer-encoding: chunked"), "{head}");
        assert!(dechunk(&body) == *payload, "chunked response body mismatch");
    });
}

#[test]
fn websocket_upgrade_and_bidirectional_relay_over_unix_socket() {
    block_on(async {
        let dir = TempSocketDir::new("ws");
        let sock_path = dir.sock("ws.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut up, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if read_buf(&mut up, &mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
            };
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let key = head
                .lines()
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .expect("Sec-WebSocket-Key");
            let accept = websocket::accept_for(key.as_bytes());
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            write_all(&mut up, reply.as_bytes()).await.unwrap();

            // Echo any early bytes buffered after the head, then echo all tunnel traffic.
            if buf.len() > end {
                write_all(&mut up, &buf[end..]).await.unwrap();
            }
            let mut relay = Vec::with_capacity(4096);
            loop {
                relay.clear();
                match read_buf(&mut up, &mut relay).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if write_all(&mut up, &relay).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = shutdown(&mut up).await;
        });

        let proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{}\n}}\n",
                sock_path.display()
            ),
            false,
        )
        .await;

        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let handshake = concat!(
            "GET /ws HTTP/1.1\r\n",
            "Host: app.test\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "\r\n",
        );
        write_all(&mut client, handshake.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = tokio::time::timeout(Duration::from_secs(5), read_buf(&mut client, &mut buf))
                .await
                .expect("101 head timed out")
                .unwrap();
            assert!(n > 0, "closed before 101");
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        assert!(head.starts_with("http/1.1 101"), "{head}");
        assert!(
            head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
            "{head}"
        );
        buf.drain(..head_end);

        // Bidirectional exchange across the upgraded Unix-socket tunnel.
        for msg in [
            b"ping-over-unix".as_slice(),
            b"second-frame-payload".as_slice(),
            &pattern_bytes(32 * 1024),
        ] {
            write_all(&mut client, msg).await.unwrap();
            while buf.len() < msg.len() {
                let n =
                    tokio::time::timeout(Duration::from_secs(5), read_buf(&mut client, &mut buf))
                        .await
                        .expect("echo timed out")
                        .unwrap();
                assert!(n > 0, "tunnel closed prematurely");
            }
            assert_eq!(&buf[..msg.len()], msg);
            buf.drain(..msg.len());
        }

        shutdown(&mut client).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("upstream ws task finished")
            .unwrap();
    });
}

#[test]
fn load_balancing_failover_and_dead_socket_proxy_status() {
    block_on(async {
        let dir = TempSocketDir::new("lb");
        let a_path = dir.sock("a.sock");
        let b_path = dir.sock("b.sock");

        let a = spawn_unix_h1(a_path.clone(), Arc::new(|_, _| Some(ok_reply(b"a"))));
        let _b = spawn_unix_h1(b_path.clone(), Arc::new(|_, _| Some(ok_reply(b"b"))));

        let proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{}, unix:{}\n}}\n",
                a_path.display(),
                b_path.display()
            ),
            false,
        )
        .await;

        // Round-robin across both Unix sockets.
        let mut answers = Vec::new();
        for _ in 0..6 {
            let (status, _, body) = exchange(proxy.addr, &get_req("/")).await;
            assert_eq!(status, 200);
            answers.push(String::from_utf8(body).unwrap());
        }
        assert_eq!(answers.iter().filter(|s| *s == "a").count(), 3);
        assert_eq!(answers.iter().filter(|s| *s == "b").count(), 3);

        // Stop `a` while leaving its stale `.sock` file on disk (ECONNREFUSED):
        // connect failure retries transparently onto `b`.
        drop(a);
        tokio::time::sleep(Duration::from_millis(20)).await;
        for _ in 0..6 {
            let (status, _, body) = exchange(proxy.addr, &get_req("/")).await;
            assert_eq!((status, body), (200, b"b".to_vec()));
        }

        // Remove `a.sock` completely (ENOENT): failover still succeeds for POST.
        std::fs::remove_file(&a_path).unwrap();
        let post = b"POST /failover HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata";
        for _ in 0..4 {
            let (status, _, body) = exchange(proxy.addr, post).await;
            assert_eq!((status, body), (200, b"b".to_vec()));
        }

        // Missing socket returns 502 destination_unavailable without leaking path.
        let missing = dir.sock("never-created.sock");
        let missing_str = missing.display().to_string();
        let missing_proxy = start_proxy(
            &format!("http://app.test:8080 {{\n  reverseProxy unix:{missing_str}\n}}\n"),
            false,
        )
        .await;
        let (status, head, body) = exchange(missing_proxy.addr, &get_req("/")).await;
        assert_eq!(status, 502);
        assert!(
            head.contains("proxy-status: caph; error=destination_unavailable"),
            "{head}"
        );
        assert!(!head.contains(&missing_str.to_ascii_lowercase()), "{head}");
        assert!(
            !String::from_utf8_lossy(&body).contains(&missing_str),
            "socket path must never leak in 502 body"
        );

        // Stale unbound socket file on disk returns 502 connection_refused without leaking path.
        let stale = dir.sock("refusing.sock");
        let stale_str = stale.display().to_string();
        let bound = UnixListener::bind(&stale).unwrap();
        drop(bound);
        let refusing_proxy = start_proxy(
            &format!("http://app.test:8080 {{\n  reverseProxy unix:{stale_str}\n}}\n"),
            false,
        )
        .await;
        let (status, head, body) = exchange(refusing_proxy.addr, &get_req("/")).await;
        assert_eq!(status, 502);
        assert!(
            head.contains("proxy-status: caph; error=connection_refused"),
            "{head}"
        );
        assert!(!head.contains(&stale_str.to_ascii_lowercase()), "{head}");
        assert!(
            !String::from_utf8_lossy(&body).contains(&stale_str),
            "socket path must never leak in 502 body"
        );
    });
}

#[test]
fn active_health_check_marks_unix_socket_unhealthy_and_recovers() {
    block_on(async {
        let dir = TempSocketDir::new("health");
        let a_health = Arc::new(AtomicU16::new(503));
        let a_served = Arc::new(AtomicUsize::new(0));
        let probe_hosts = Arc::new(Mutex::new(Vec::<String>::new()));

        let (a_h, a_s, hosts_c) = (
            Arc::clone(&a_health),
            Arc::clone(&a_served),
            Arc::clone(&probe_hosts),
        );
        let a = spawn_unix_h1(
            dir.sock("a.sock"),
            Arc::new(move |req, _| {
                if req.path == "/health" {
                    if let Some(h) = req.header("host") {
                        hosts_c.lock().unwrap().push(h);
                    }
                    let code = a_h.load(Ordering::SeqCst);
                    Some(
                        format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes(),
                    )
                } else {
                    a_s.fetch_add(1, Ordering::SeqCst);
                    Some(ok_reply(b"a"))
                }
            }),
        );
        let b = spawn_unix_h1(
            dir.sock("b.sock"),
            Arc::new(|req, _| {
                if req.path == "/health" {
                    Some(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                    )
                } else {
                    Some(ok_reply(b"b"))
                }
            }),
        );

        let proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{}, unix:{} {{\n    healthCheck /health {{\n      interval 100ms\n      timeout 100ms\n      passes 2\n      fails 2\n    }}\n  }}\n}}\n",
                a.path.display(),
                b.path.display()
            ),
            true,
        )
        .await;

        let spread = async |addr: std::net::SocketAddr, n: usize| {
            let mut out = Vec::new();
            for _ in 0..n {
                let (status, _, body) = exchange(addr, &get_req("/")).await;
                assert_eq!(status, 200);
                out.push(String::from_utf8(body).unwrap());
            }
            out.sort();
            out.dedup();
            out
        };

        // `a` starts failing `/health` -> marked unhealthy and removed from rotation.
        eventually("unix socket a marked unhealthy", async || {
            spread(proxy.addr, 6).await == ["b"]
        })
        .await;
        let before = a_served.load(Ordering::SeqCst);
        assert_eq!(spread(proxy.addr, 10).await, ["b"]);
        assert_eq!(
            a_served.load(Ordering::SeqCst),
            before,
            "unhealthy Unix socket must receive no client traffic"
        );
        {
            let hosts = probe_hosts.lock().unwrap();
            assert!(!hosts.is_empty(), "health check must have probed a.sock");
            assert!(
                hosts.iter().all(|h| h == "localhost"),
                "Unix health check must default Host to localhost: {hosts:?}"
            );
        }

        // `a` recovers to 200 -> returns to rotation after 2 passes.
        a_health.store(200, Ordering::SeqCst);
        eventually("unix socket a recovers", async || {
            spread(proxy.addr, 6).await == ["a", "b"]
        })
        .await;

        // Explicit `host` override is sent on Unix probes.
        let custom_hosts = Arc::new(Mutex::new(Vec::<String>::new()));
        let custom_hosts_c = Arc::clone(&custom_hosts);
        let c = spawn_unix_h1(
            dir.sock("c.sock"),
            Arc::new(move |req, _| {
                if req.path == "/health"
                    && let Some(h) = req.header("host")
                {
                    custom_hosts_c.lock().unwrap().push(h);
                }
                Some(ok_reply(b"c"))
            }),
        );
        let _custom_proxy = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{} {{\n    healthCheck /health {{\n      host probe.internal\n      interval 100ms\n      timeout 100ms\n    }}\n  }}\n}}\n",
                c.path.display()
            ),
            true,
        )
        .await;
        eventually("custom probe host observed", async || {
            !custom_hosts.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(custom_hosts.lock().unwrap()[0], "probe.internal");
    });
}

async fn read_exact_unix(stream: &mut UnixStream, buf: &mut Vec<u8>, need: usize) -> bool {
    while buf.len() < need {
        match read_buf(stream, buf).await {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
    }
    true
}

async fn read_h2_frame_unix(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
) -> Option<(frame::FrameHeader, Vec<u8>)> {
    if !read_exact_unix(stream, buf, frame::HEADER_LEN).await {
        return None;
    }
    let header = frame::FrameHeader::parse(buf[..frame::HEADER_LEN].try_into().unwrap());
    let total = frame::HEADER_LEN + header.length as usize;
    if !read_exact_unix(stream, buf, total).await {
        return None;
    }
    let payload = buf[frame::HEADER_LEN..total].to_vec();
    buf.drain(..total);
    Some((header, payload))
}

struct UnixH2Upstream {
    path: PathBuf,
    accepts: Arc<AtomicUsize>,
    health_status: Arc<AtomicU16>,
    probe_authorities: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UnixH2Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Minimal cleartext HTTP/2 (`h2c` prior knowledge) server over a Unix socket.
/// Supports `/ping`, `/echo` (streams full request body back), and `/health`.
fn spawn_unix_h2(path: PathBuf, tag: &'static str) -> UnixH2Upstream {
    let listener = UnixListener::bind(&path).unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let health_status = Arc::new(AtomicU16::new(200));
    let probe_authorities = Arc::new(Mutex::new(Vec::new()));
    let (accepts_c, health_c, auth_c) = (
        Arc::clone(&accepts),
        Arc::clone(&health_status),
        Arc::clone(&probe_authorities),
    );
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            accepts_c.fetch_add(1, Ordering::SeqCst);
            let (health_status, probe_authorities) = (Arc::clone(&health_c), Arc::clone(&auth_c));
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if !read_exact_unix(&mut sock, &mut buf, PREFACE.len()).await
                    || &buf[..PREFACE.len()] != PREFACE
                {
                    return;
                }
                buf.drain(..PREFACE.len());
                let mut init = Vec::new();
                frame::settings(&mut init, &[(h2::setting::MAX_CONCURRENT_STREAMS, 100)]);
                if write_all(&mut sock, &init).await.is_err() {
                    return;
                }

                let mut decoder = hpack::Decoder::new(4096);
                let mut encoder = hpack::Encoder::new();
                let mut streams: HashMap<u32, (String, Vec<u8>)> = HashMap::new();

                while let Some((h, payload)) = read_h2_frame_unix(&mut sock, &mut buf).await {
                    let mut out = Vec::new();
                    match h.kind {
                        frame::SETTINGS if !h.has(frame::ACK) => {
                            frame::settings_ack(&mut out);
                        }
                        frame::PING if !h.has(frame::ACK) && payload.len() == 8 => {
                            frame::ping(&mut out, payload.try_into().unwrap(), true);
                        }
                        frame::HEADERS => {
                            let (start, end) = frame::padded_range(&h, &payload).unwrap();
                            let block = if h.has(frame::PRIORITY_FLAG) {
                                &payload[start + 5..end]
                            } else {
                                &payload[start..end]
                            };
                            let mut fields = hpack::FieldList::default();
                            decoder.decode(block, 64 * 1024, &mut fields).unwrap();
                            let mut req_path = String::new();
                            let mut authority = String::new();
                            let mut scheme = String::new();
                            for (n, v) in fields.iter() {
                                match n {
                                    b":path" => req_path = String::from_utf8_lossy(v).into_owned(),
                                    b":authority" => {
                                        authority = String::from_utf8_lossy(v).into_owned()
                                    }
                                    b":scheme" => scheme = String::from_utf8_lossy(v).into_owned(),
                                    _ => {}
                                }
                            }
                            assert_eq!(scheme, "http", "h2c+unix must use :scheme http");
                            if req_path == "/health" {
                                probe_authorities.lock().unwrap().push(authority);
                            }
                            if h.has(frame::END_STREAM) {
                                write_h2_reply(
                                    &mut encoder,
                                    &mut out,
                                    h.stream,
                                    &req_path,
                                    &[],
                                    tag,
                                    &health_status,
                                );
                            } else {
                                streams.insert(h.stream, (req_path, Vec::new()));
                            }
                        }
                        frame::DATA => {
                            let (start, end) = frame::padded_range(&h, &payload).unwrap();
                            let data = &payload[start..end];
                            if !data.is_empty() {
                                let inc = data.len() as u32;
                                frame::window_update(&mut out, 0, inc);
                                frame::window_update(&mut out, h.stream, inc);
                            }
                            if let Some((_, body)) = streams.get_mut(&h.stream) {
                                body.extend_from_slice(data);
                            }
                            if h.has(frame::END_STREAM)
                                && let Some((req_path, body)) = streams.remove(&h.stream)
                            {
                                write_h2_reply(
                                    &mut encoder,
                                    &mut out,
                                    h.stream,
                                    &req_path,
                                    &body,
                                    tag,
                                    &health_status,
                                );
                            }
                        }
                        _ => {}
                    }
                    if !out.is_empty() && write_all(&mut sock, &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    UnixH2Upstream {
        path,
        accepts,
        health_status,
        probe_authorities,
        task,
    }
}

fn write_h2_reply(
    encoder: &mut hpack::Encoder,
    out: &mut Vec<u8>,
    stream: u32,
    path: &str,
    req_body: &[u8],
    tag: &str,
    health_status: &AtomicU16,
) {
    let (status_str, body): (String, Vec<u8>) = match path {
        "/health" => (health_status.load(Ordering::SeqCst).to_string(), Vec::new()),
        "/echo" => ("200".into(), req_body.to_vec()),
        _ => ("200".into(), format!("h2:{tag}").into_bytes()),
    };
    let len_str = body.len().to_string();
    let mut block = Vec::new();
    encoder.encode(
        [
            (&b":status"[..], status_str.as_bytes()),
            (b"content-length", len_str.as_bytes()),
            (b"x-transport", b"h2c-unix"),
        ]
        .into_iter(),
        &mut block,
    );
    frame::headers(out, stream, &block, body.is_empty(), 16_384);
    if !body.is_empty() {
        let mut chunks = body.chunks(16_384).peekable();
        while let Some(chunk) = chunks.next() {
            frame::data(out, stream, chunk, chunks.peek().is_none());
        }
    }
}

#[test]
fn http2_h2c_unix_and_transport_http2_over_unix_socket() {
    block_on(async {
        let dir = TempSocketDir::new("h2");
        let h2a = spawn_unix_h2(dir.sock("h2a.sock"), "a");

        // 1. `h2c+unix:/path`: basic GET, 128 KiB streaming POST echo, and
        //    20 concurrent requests multiplexed over one Unix connection.
        let proxy_a = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy h2c+unix:{}\n}}\n",
                h2a.path.display()
            ),
            false,
        )
        .await;

        let (status, head, body) = exchange(proxy_a.addr, &get_req("/ping")).await;
        assert_eq!(status, 200);
        assert!(head.contains("x-transport: h2c-unix"), "{head}");
        assert_eq!(body, b"h2:a");

        let payload = pattern_bytes(128 * 1024);
        let mut post = format!(
            "POST /echo HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        post.extend_from_slice(&payload);
        let (status, _, body) = exchange(proxy_a.addr, &post).await;
        assert_eq!(status, 200);
        assert!(body == payload, "h2c+unix 128 KiB echo mismatch");

        let tasks: Vec<_> = (0..20)
            .map(|_| tokio::spawn(async move { exchange(proxy_a.addr, &get_req("/ping")).await }))
            .collect();
        for task in tasks {
            let (status, _, body) = task.await.unwrap();
            assert_eq!((status, body), (200, b"h2:a".to_vec()));
        }
        assert_eq!(
            h2a.accepts.load(Ordering::SeqCst),
            1,
            "concurrent HTTP/2 requests must multiplex over one Unix socket connection"
        );

        // 2. `unix:/path` with `transport http2` + active HTTP/2 `healthCheck`
        //    verifying `:authority: localhost`, ejection, and recovery.
        let h2b = spawn_unix_h2(dir.sock("h2b.sock"), "b");
        let h2c = spawn_unix_h2(dir.sock("h2c.sock"), "c");
        h2b.health_status.store(503, Ordering::SeqCst);

        let proxy_b = start_proxy(
            &format!(
                "http://app.test:8080 {{\n  reverseProxy unix:{}, unix:{} {{\n    transport http2\n    healthCheck /health {{\n      interval 100ms\n      timeout 100ms\n      passes 2\n      fails 2\n    }}\n  }}\n}}\n",
                h2b.path.display(),
                h2c.path.display()
            ),
            true,
        )
        .await;

        let spread = async |addr: std::net::SocketAddr, n: usize| {
            let mut out = Vec::new();
            for _ in 0..n {
                let (status, _, body) = exchange(addr, &get_req("/ping")).await;
                assert_eq!(status, 200);
                out.push(String::from_utf8(body).unwrap());
            }
            out.sort();
            out.dedup();
            out
        };

        eventually("h2b marked unhealthy over Unix HTTP/2 check", async || {
            spread(proxy_b.addr, 6).await == ["h2:c"]
        })
        .await;
        {
            let auths = h2b.probe_authorities.lock().unwrap();
            assert!(!auths.is_empty());
            assert!(
                auths.iter().all(|a| a == "localhost"),
                "HTTP/2 Unix health check must use :authority localhost: {auths:?}"
            );
        }

        h2b.health_status.store(200, Ordering::SeqCst);
        eventually("h2b recovers over Unix HTTP/2 check", async || {
            spread(proxy_b.addr, 6).await == ["h2:b", "h2:c"]
        })
        .await;
        assert!(Path::new(&h2b.path).exists());
    });
}
