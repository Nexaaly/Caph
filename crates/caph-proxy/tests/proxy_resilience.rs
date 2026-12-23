//! Integration tests for Wave 1 HTTP/1.1 proxy resilience and worker accept
//! loop fairness:
//! 1. Worker `block_on` root accept loop stays responsive for fresh TCP
//!    liveness probes under > 1,000 continuously active keep-alive connections
//!    on a single worker thread.
//! 2. Load-aware keep-alive shedding cleanly emits `Connection: close` above
//!    the per-worker active-task watermark (`4,096`) without dropping clients.
//! 3. Multi-range `Range: bytes=0-0,0-1` stays on the zero-alloc static fast
//!    path (`200 OK` full body) while single `Range: bytes=0-3` returns
//!    `206 Partial Content`.
//! 4. Worker-backed hot reload (port add/remove/re-add, plain/TLS mode switch),
//!    `percent-decode-quadratic` targets, and graceful shutdown / handover stop
//!    release all listeners, tasks, and connection counts cleanly.

mod common;

use std::{
    net::TcpListener as StdListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use caph_http::{
    h1::{Limits, ResponseHead},
    io::{read_buf, write_all},
};
use caph_proxy::{
    Listeners, Shared,
    module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
    workers::Workers,
};
use common::{block_on, site};
use tokio::net::TcpStream;

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

struct FastBaselineModule;

impl Module for FastBaselineModule {
    fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        resp.status = 200;
        resp.content_type = Some(b"text/plain");
        resp.body.extend_from_slice(b"0");
    }
}

async fn read_http1_response(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> std::io::Result<(Vec<u8>, ResponseHead, Vec<u8>)> {
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = read_buf(stream, buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before response head",
            ));
        }
    };
    let raw_head = buf[..split].to_vec();
    let mut head = ResponseHead::new();
    head.parse(&raw_head, &Limits::default())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let cl = head.content_length().unwrap_or(0) as usize;
    while buf.len() < split + cl {
        let n = read_buf(stream, buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before response body",
            ));
        }
    }
    let body = buf[split..split + cl].to_vec();
    buf.drain(..split + cl);
    Ok((raw_head, head, body))
}

async fn plain_get(port: u16, path: &str) -> Option<(Vec<u8>, ResponseHead, Vec<u8>)> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .ok()?
    .ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(
        Duration::from_secs(2),
        write_all(&mut stream, req.as_bytes()),
    )
    .await
    .ok()?
    .ok()?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        read_http1_response(&mut stream, &mut buf),
    )
    .await
    .ok()?
    .ok()
}

#[test]
fn worker_root_accept_stays_responsive_under_thousands_of_active_keep_alive_connections() {
    let _ = caph_sys::raise_open_files_limit();
    let (soft, _) = caph_sys::open_files_limit().unwrap_or((1024, 1024));
    // Target 1,500 continuously active keep-alive connections on ONE worker
    // thread (well past `CONGESTED_ACTIVE_CONNS = 256`), clamped safely if an
    // outer test runner imposes a low NOFILE limit.
    let active_target: usize = if soft >= 8192 { 1500 } else { 256 };

    let port = free_port();
    let mut registry = ModuleRegistry::new();
    registry.register("baseline", Arc::new(FastBaselineModule));

    let cfg = config(&format!(
        "{{\n  access_log off\n  max_connections 16384\n  max_connections_per_ip off\n}}\n\
         http://localhost:{port} {{\n  module baseline\n}}\n"
    ));
    let shared = Shared::new_with_modules(cfg, registry).unwrap();
    let workers = Arc::new(Workers::start(1).unwrap());

    // Run client load on a separate multi-thread runtime so client polling
    // never contends with the single Caph worker thread under test.
    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    client_rt.block_on(async {
        let mut listeners = Listeners::with_workers(Arc::clone(&workers));
        listeners.reconcile(&shared).await.unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let established = Arc::new(AtomicUsize::new(0));
        let requests_served = Arc::new(AtomicUsize::new(0));
        // Adversarial 6.5 KiB Cookie header payload mirroring `cookie-flood`.
        let mut cookie = String::with_capacity(6800);
        for i in 0..800 {
            if i > 0 {
                cookie.push(';');
            }
            cookie.push_str(&format!("a{i}=1"));
        }
        let flood_req: Arc<[u8]> = format!(
            "GET /baseline11 HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: keep-alive\r\n\r\n"
        )
        .into_bytes()
        .into();

        // Spawn `active_target` keep-alive clients continuously driving requests.
        let mut handles = Vec::with_capacity(active_target);
        for _ in 0..active_target {
            let stop = Arc::clone(&stop);
            let established = Arc::clone(&established);
            let requests_served = Arc::clone(&requests_served);
            let req = Arc::clone(&flood_req);
            handles.push(tokio::spawn(async move {
                let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await else {
                    return;
                };
                let _ = stream.set_nodelay(true);
                established.fetch_add(1, Ordering::Relaxed);
                let mut buf = Vec::with_capacity(256);
                while !stop.load(Ordering::Relaxed) {
                    if write_all(&mut stream, &req).await.is_err() {
                        break;
                    }
                    match tokio::time::timeout(
                        Duration::from_secs(4),
                        read_http1_response(&mut stream, &mut buf),
                    )
                    .await
                    {
                        Ok(Ok((_, head, body))) if head.status() == 200 && body == b"0" => {
                            requests_served.fetch_add(1, Ordering::Relaxed);
                            if head
                                .header(b"connection")
                                .is_some_and(|v| v.eq_ignore_ascii_case(b"close"))
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }));
        }

        // Wait until all flood connections are established and actively churning.
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        while (established.load(Ordering::Relaxed) < active_target
            || requests_served.load(Ordering::Relaxed) < active_target * 2)
            && Instant::now() < wait_deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            established.load(Ordering::Relaxed),
            active_target,
            "all active keep-alive clients must connect without accept starvation"
        );
        assert!(
            requests_served.load(Ordering::Relaxed) >= active_target,
            "flood connections must be actively serving on the worker"
        );

        // Fresh-TCP liveness probes while the single worker is saturated with
        // active keep-alive tasks: root accept loop must accept and serve 10/10
        // well below the 2s resilience liveness timeout.
        let mut max_probe = Duration::ZERO;
        for probe in 0..10 {
            let t0 = Instant::now();
            let (_, head, body) = plain_get(port, "/health")
                .await
                .unwrap_or_else(|| panic!("fresh-TCP liveness probe #{probe} failed/timed out"));
            let elapsed = t0.elapsed();
            max_probe = max_probe.max(elapsed);
            assert_eq!(head.status(), 200);
            assert_eq!(body, b"0");
            assert!(
                elapsed < Duration::from_millis(1500),
                "liveness probe #{probe} took {elapsed:?} under {active_target} active connections"
            );
        }

        stop.store(true, Ordering::Relaxed);
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
        shared.begin_shutdown();
        listeners.stop_all();
        tokio::time::timeout(Duration::from_secs(5), async {
            while shared.connections.load(Ordering::Relaxed) != 0 || shared.admission.open() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all connections and admission slots released on shutdown");
    });
}

#[test]
fn multi_range_uses_fast_path_200_ok_while_single_range_returns_206_partial_content() {
    let dir = std::env::temp_dir().join(format!(
        "caph-proxy-resil-range-{}-{}",
        std::process::id(),
        free_port()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let payload = b"body { margin: 0; padding: 0; }\n".repeat(64);
    std::fs::write(dir.join("reset.css"), &payload).unwrap();

    let port = free_port();
    let cfg = config(&format!(
        "{{\n  access_log off\n  max_connections_per_ip off\n}}\n\
         http://localhost:{port} {{\n  files {}\n}}\n",
        dir.display()
    ));
    let shared = Shared::new(cfg).unwrap();
    let workers = Arc::new(Workers::start(1).unwrap());

    block_on(async {
        let mut listeners = Listeners::with_workers(Arc::clone(&workers));
        listeners.reconcile(&shared).await.unwrap();

        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = Vec::new();

        // 1. Cold request warms the single worker's per-worker FILE_CACHE.
        write_all(
            &mut stream,
            b"GET /reset.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
        let (_, head0, body0) = read_http1_response(&mut stream, &mut buf).await.unwrap();
        assert_eq!(head0.status(), 200);
        assert_eq!(body0, payload);

        // 2. Simple multi-range `Range: bytes=0-0,0-1` stays on zero-alloc H1
        //    static fast path (lowercase `date:`) and returns `200 OK` full body.
        write_all(
            &mut stream,
            b"GET /reset.css HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-0,0-1\r\n\r\n",
        )
        .await
        .unwrap();
        let (raw_multi, head_multi, body_multi) =
            read_http1_response(&mut stream, &mut buf).await.unwrap();
        assert!(
            raw_multi.windows(6).any(|w| w == b"date: "),
            "multi-range must hit zero-alloc H1 static fast path: {}",
            String::from_utf8_lossy(&raw_multi)
        );
        assert_eq!(head_multi.status(), 200);
        assert_eq!(body_multi, payload);

        // 3. Full 1,000-range `range-bomb` header stays on zero-alloc fast path
        //    and returns `200 OK` full body.
        let mut range_bomb = String::from("bytes=");
        for i in 0..1000 {
            if i > 0 {
                range_bomb.push(',');
            }
            range_bomb.push_str(&format!("0-{i}"));
        }
        let bomb_req =
            format!("GET /reset.css HTTP/1.1\r\nHost: localhost\r\nRange: {range_bomb}\r\n\r\n");
        write_all(&mut stream, bomb_req.as_bytes()).await.unwrap();
        let (raw_bomb, head_bomb, body_bomb) =
            read_http1_response(&mut stream, &mut buf).await.unwrap();
        assert!(
            raw_bomb.windows(6).any(|w| w == b"date: "),
            "1000-range bomb must hit zero-alloc H1 static fast path"
        );
        assert_eq!(head_bomb.status(), 200);
        assert_eq!(body_bomb, payload);

        // 4. Single `Range: bytes=0-3` bails to slow path for exact `206 Partial Content`.
        write_all(
            &mut stream,
            b"GET /reset.css HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\n\r\n",
        )
        .await
        .unwrap();
        let (raw_single, head_single, body_single) =
            read_http1_response(&mut stream, &mut buf).await.unwrap();
        assert!(
            raw_single.windows(6).any(|w| w == b"Date: "),
            "single range must route to slow path for 206"
        );
        assert_eq!(head_single.status(), 206);
        assert_eq!(
            head_single.header(b"content-range"),
            Some(format!("bytes 0-3/{}", payload.len()).as_bytes())
        );
        assert_eq!(body_single, &payload[0..4]);

        // 5. Unsatisfiable single range still returns `416 Range Not Satisfiable`.
        write_all(
            &mut stream,
            b"GET /reset.css HTTP/1.1\r\nHost: localhost\r\nRange: bytes=999999-1000000\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let (_, head_416, _) = read_http1_response(&mut stream, &mut buf).await.unwrap();
        assert_eq!(head_416.status(), 416);

        listeners.stop_all();
    });

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn worker_hot_reload_mode_switch_percent_decode_and_graceful_shutdown() {
    let site_dir = site("proxy-resil-reload");
    let d = site_dir.0.display();
    let (main_port, extra_port, redirect_port) = (free_port(), free_port(), free_port());

    let plain_cfg = format!(
        "{{\n  access_log off\n  http_port {redirect_port}\n}}\n\
         http://localhost:{main_port} {{\n  respond /ok \"plain-v1\"\n}}\n"
    );
    let both_cfg = format!(
        "{{\n  access_log off\n  http_port {redirect_port}\n}}\n\
         http://localhost:{main_port} {{\n  respond /ok \"plain-v2\"\n}}\n\
         http://localhost:{extra_port} {{\n  respond /extra \"extra-ok\"\n}}\n"
    );
    let tls_cfg = format!(
        "{{\n  access_log off\n  http_port {redirect_port}\n}}\n\
         https://localhost:{main_port} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond /ok \"tls\"\n}}\n"
    );

    let shared = Shared::new(config(&plain_cfg)).unwrap();
    let workers = Arc::new(Workers::start(2).unwrap());

    block_on(async {
        let mut listeners = Listeners::with_workers(Arc::clone(&workers));
        listeners.reconcile(&shared).await.unwrap();

        let (_, head, body) = plain_get(main_port, "/ok").await.unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(body, b"plain-v1");

        // `percent-decode-quadratic` (2000 * `%41`) decodes cleanly over keep-alive.
        let percent_path = format!("/{}", "%41".repeat(2000));
        let mut ka = TcpStream::connect(("127.0.0.1", main_port)).await.unwrap();
        let mut buf = Vec::new();
        let req = format!("GET {percent_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        for _ in 0..8 {
            write_all(&mut ka, req.as_bytes()).await.unwrap();
            let (_, head, _) = read_http1_response(&mut ka, &mut buf).await.unwrap();
            assert_eq!(head.status(), 404);
        }
        drop(ka);

        // Hot reload: add extra port, remove it, and immediately re-add it
        // (proving worker root RemoveListener ack drops sockets before rebind).
        listeners.reload(&shared, config(&both_cfg)).await.unwrap();
        assert_eq!(plain_get(main_port, "/ok").await.unwrap().2, b"plain-v2");
        assert_eq!(
            plain_get(extra_port, "/extra").await.unwrap().2,
            b"extra-ok"
        );

        listeners.reload(&shared, config(&plain_cfg)).await.unwrap();
        assert!(
            plain_get(extra_port, "/extra").await.is_none(),
            "removed worker port must stop accepting immediately"
        );
        listeners.reload(&shared, config(&both_cfg)).await.unwrap();
        assert_eq!(
            plain_get(extra_port, "/extra").await.unwrap().2,
            b"extra-ok",
            "immediately re-added worker port must bind and serve cleanly"
        );

        // Mode switch plain -> TLS -> plain on the same worker-root sockets.
        listeners.reload(&shared, config(&tls_cfg)).await.unwrap();
        assert!(
            plain_get(main_port, "/ok").await.is_none(),
            "switched port is now TLS, not plain HTTP"
        );
        assert_eq!(
            plain_get(redirect_port, "/ok").await.unwrap().1.status(),
            308
        );
        listeners.reload(&shared, config(&plain_cfg)).await.unwrap();
        assert_eq!(plain_get(main_port, "/ok").await.unwrap().2, b"plain-v1");

        // Handover stop releases all worker-root acceptors and unregisters tasks.
        listeners.stop_for_handover().await;
        assert!(
            caph_obs::tasks::snapshot()
                .iter()
                .all(|t| !t.name.starts_with(&format!("accept :{main_port} w"))),
            "stop_for_handover must unregister all worker accept tasks"
        );
        assert!(plain_get(main_port, "/ok").await.is_none());

        shared.begin_shutdown();
        tokio::time::timeout(Duration::from_secs(2), async {
            while shared.connections.load(Ordering::Relaxed) != 0 || shared.admission.open() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("clean shutdown drain");
    });
}

#[test]
fn worker_sheds_keep_alive_cleanly_above_active_watermark_without_dropping_clients() {
    let _ = caph_sys::raise_open_files_limit();
    let (soft, _) = caph_sys::open_files_limit().unwrap_or((1024, 1024));
    if soft < 12_000 {
        return; // container/host NOFILE limit too low for > 4,096 live sockets
    }

    let port = free_port();
    let mut registry = ModuleRegistry::new();
    registry.register("baseline", Arc::new(FastBaselineModule));

    let cfg = config(&format!(
        "{{\n  access_log off\n  max_connections 16384\n  max_connections_per_ip off\n  timeouts {{\n    read_header 10s\n    idle 60s\n  }}\n}}\n\
         http://localhost:{port} {{\n  module baseline\n}}\n"
    ));
    let shared = Shared::new_with_modules(cfg, registry).unwrap();
    let workers = Arc::new(Workers::start(1).unwrap());

    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    client_rt.block_on(async {
        let mut listeners = Listeners::with_workers(Arc::clone(&workers));
        listeners.reconcile(&shared).await.unwrap();

        // Hold 4,150 active (non-parked) connections on the single worker by
        // sending a partial request line (which keeps each task active in
        // `read_head_until`, never parked!).
        const HOLDERS: usize = 4_150;
        let mut holders = Vec::with_capacity(HOLDERS);
        for _ in 0..HOLDERS {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write_all(&mut s, b"GET /").await.unwrap();
            holders.push(s);
        }
        // Wait until all 4,150 connections are admitted and active on worker 0.
        tokio::time::timeout(Duration::from_secs(10), async {
            while shared.connections.load(Ordering::Relaxed) < HOLDERS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker accepted all 4,150 active connections promptly");

        // Now send a legitimate HTTP/1.1 keep-alive request: because active
        // worker tasks exceed 4,096, the server MUST answer `200 OK` completely
        // and cleanly set `Connection: close` rather than dropping the client.
        let mut probe = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        write_all(
            &mut probe,
            b"GET /baseline11 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        let (_, head, body) = tokio::time::timeout(
            Duration::from_secs(3),
            read_http1_response(&mut probe, &mut buf),
        )
        .await
        .expect("probe responded promptly even above 4,096 active tasks")
        .unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(body, b"0");
        assert_eq!(
            head.header(b"connection"),
            Some(&b"close"[..]),
            "above 4,096 active worker tasks, response must shed keep-alive cleanly"
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), read_buf(&mut probe, &mut buf))
                .await
                .unwrap()
                .unwrap(),
            0,
            "server must close cleanly after Connection: close response"
        );

        // Drop holders so active count falls back below 4,096 -> keep-alive resumes!
        drop(holders);
        tokio::time::timeout(Duration::from_secs(5), async {
            while shared.connections.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let mut ka_probe = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        write_all(
            &mut ka_probe,
            b"GET /baseline11 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        buf.clear();
        let (_, head_ka, body_ka) = read_http1_response(&mut ka_probe, &mut buf).await.unwrap();
        assert_eq!(head_ka.status(), 200);
        assert_eq!(body_ka, b"0");
        assert!(
            head_ka.header(b"connection").is_none(),
            "below watermark, keep-alive must remain enabled"
        );

        drop(ka_probe);
        shared.begin_shutdown();
        listeners.stop_all();
    });
}
