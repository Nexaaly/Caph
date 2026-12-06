//! Upstream health end to end: active checks take a failing upstream out of
//! a route's rotation and bring it back after enough passes, keep one
//! verdict per (upstream, check settings), and the passive circuit breaker
//! stops sending traffic to an upstream that answers only 502/503/504.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// An origin whose answers the test controls: `/healthz` and `/ready`
/// answer their own statuses, every other path `status` with the origin's
/// name as the body.
struct Origin {
    addr: SocketAddr,
    healthz: Arc<AtomicU16>,
    ready: Arc<AtomicU16>,
    status: Arc<AtomicU16>,
    /// Requests other than checks.
    served: Arc<AtomicUsize>,
}

async fn origin(name: &'static str) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Origin {
        addr: listener.local_addr().unwrap(),
        healthz: Arc::new(AtomicU16::new(200)),
        ready: Arc::new(AtomicU16::new(200)),
        status: Arc::new(AtomicU16::new(200)),
        served: Arc::new(AtomicUsize::new(0)),
    };
    let (healthz, ready, status, served) = (
        Arc::clone(&origin.healthz),
        Arc::clone(&origin.ready),
        Arc::clone(&origin.status),
        Arc::clone(&origin.served),
    );
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let (healthz, ready, status, served) = (
                Arc::clone(&healthz),
                Arc::clone(&ready),
                Arc::clone(&status),
                Arc::clone(&served),
            );
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let end = loop {
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break end + 4;
                        }
                        match read_buf(&mut tcp, &mut buf).await {
                            Ok(n) if n > 0 => {}
                            _ => return,
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                    buf.drain(..end);
                    let path = head.split(' ').nth(1).unwrap_or_default();
                    let code = match path {
                        "/healthz" => healthz.load(Ordering::SeqCst),
                        "/ready" => ready.load(Ordering::SeqCst),
                        _ => {
                            served.fetch_add(1, Ordering::SeqCst);
                            status.load(Ordering::SeqCst)
                        }
                    };
                    let reply = format!(
                        "HTTP/1.1 {code} X\r\nContent-Length: {}\r\n\r\n{name}",
                        name.len()
                    );
                    if write_all(&mut tcp, reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    origin
}

/// Starts the proxy and its health checker.
async fn proxy(caphfile: &str) -> SocketAddr {
    let config = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    tokio::spawn(Arc::clone(&shared.checks).run(caph_obs::tasks::Heartbeat::detached()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));
    addr
}

/// One GET on a new connection: `(status, body)`.
async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
    write_all(&mut stream, request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    while tokio::time::timeout(Duration::from_secs(5), read_buf(&mut stream, &mut reply))
        .await
        .expect("a reply")
        .unwrap()
        > 0
    {}
    let reply = String::from_utf8_lossy(&reply).into_owned();
    let status = reply[9..12].parse().unwrap();
    let body = reply
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    (status, body)
}

/// Which origins answered `n` requests to `path`.
async fn spread(addr: SocketAddr, path: &str, n: usize) -> Vec<String> {
    let mut bodies = Vec::new();
    for _ in 0..n {
        bodies.push(get(addr, path).await.1);
    }
    bodies.sort();
    bodies.dedup();
    bodies
}

/// Polls until `f` holds, for up to 5 s.
async fn eventually(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..100 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never: {what}");
}

const FAST: &str = "interval 100ms\n      timeout 100ms\n      passes 2\n      fails 2";

#[test]
fn a_failing_check_takes_an_upstream_out_until_it_passes_again() {
    caph_obs::alert::listen(Box::new(|| {}));
    block_on(async {
        let (a, b) = (origin("a").await, origin("b").await);
        a.healthz.store(503, Ordering::SeqCst);
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  reverseProxy {}, {} {{\n    healthCheck /healthz {{\n      {FAST}\n    }}\n  }}\n}}\n",
            a.addr, b.addr
        ))
        .await;
        // One failed probe takes a new check out: well before `fails` 2.
        eventually("a out", async || spread(addr, "/", 6).await == ["b"]).await;
        let before = a.served.load(Ordering::SeqCst);
        assert_eq!(spread(addr, "/", 20).await, ["b"]);
        assert_eq!(a.served.load(Ordering::SeqCst), before, "a got no traffic");
        // The operator hears of it, and of its end, under one key.
        let key = format!("upstream down: {}", a.addr);
        let alerts = |kind| {
            caph_obs::alert::drain()
                .into_iter()
                .filter(|n| n.key == key && n.kind == kind)
                .count()
        };
        assert_eq!(alerts(caph_obs::alert::Kind::Raised), 1);

        a.healthz.store(200, Ordering::SeqCst);
        eventually("a back", async || spread(addr, "/", 6).await == ["a", "b"]).await;
        assert_eq!(alerts(caph_obs::alert::Kind::Cleared), 1);

        // A dead upstream (nothing listening) fails its connect probe.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  proxy {dead_addr} {} {{\n    retry 0\n    health /healthz {{\n      {FAST}\n    }}\n  }}\n}}\n",
            b.addr
        ))
        .await;
        eventually("dead out", async || {
            let mut ok = true;
            for _ in 0..6 {
                ok &= get(addr, "/").await == (200, "b".into());
            }
            ok
        })
        .await;
    });
}

#[test]
fn check_state_is_per_upstream_and_settings() {
    block_on(async {
        let (a, b) = (origin("a").await, origin("b").await);
        // `a` fails one route's check and passes the other's.
        a.healthz.store(500, Ordering::SeqCst);
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  proxy /one/* {a} {b} {{\n    health /healthz {{\n      {FAST}\n    }}\n  }}\n  proxy /two/* {a} {b} {{\n    health /ready {{\n      {FAST}\n    }}\n  }}\n}}\n",
            a = a.addr,
            b = b.addr
        ))
        .await;
        eventually("a out of /one", async || {
            spread(addr, "/one/x", 6).await == ["b"]
        })
        .await;
        assert_eq!(spread(addr, "/two/x", 6).await, ["a", "b"], "a serves /two");
    });
}

#[test]
fn the_circuit_breaker_skips_an_upstream_answering_only_gateway_errors() {
    block_on(async {
        let (a, b) = (origin("a").await, origin("b").await);
        a.status.store(503, Ordering::SeqCst);
        let addr = proxy(&format!(
            "http://app.test:8080 {{\n  proxy {} {}\n}}\n",
            a.addr, b.addr
        ))
        .await;
        let mut replies = Vec::new();
        for _ in 0..30 {
            replies.push(get(addr, "/").await);
        }
        assert_eq!(
            a.served.load(Ordering::SeqCst),
            caph_proxy::health::GATEWAY_FAILURES as usize,
            "five 503s in a row, then skipped"
        );
        assert!(
            replies[15..].iter().all(|r| *r == (200, "b".into())),
            "{replies:?}"
        );
        // The upstream's own 503 reached the client unchanged.
        assert!(replies.contains(&(503, "a".into())), "{replies:?}");
    });
}
