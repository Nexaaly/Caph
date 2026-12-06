//! A plain keep-alive socket survives parking and still obeys admission.
//! Exercise handoff timing, pipelined body leftovers, slot reuse and drain.
mod common;

use std::{net::TcpListener as StdListener, time::Duration};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{Listeners, Shared};
use common::block_on;
use tokio::net::TcpStream;

async fn response(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !bytes.ends_with(b"\r\n\r\nok") {
            assert!(
                read_buf(socket, &mut bytes).await.unwrap() > 0,
                "premature EOF"
            );
        }
    })
    .await
    .expect("request timed out");
    assert!(bytes.starts_with(b"HTTP/1.1 200"));
    bytes
}

#[test]
fn parked_socket_wakes_and_releases_admission_on_close() {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    block_on(async {
        let config = caph_config::load_str(
            "Caphfile",
            &format!(
                "{{\n max_connections 1\n max_connections_per_ip off\n}}\nhttp://localhost:{port} {{\n respond \"ok\"\n}}\n"
            ),
            &|_| None,
        )
        .unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let get = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        write_all(&mut socket, get).await.unwrap();
        response(&mut socket).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(shared.admission.open(), 1, "parked socket retains its slot");
        let mut denied = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut bytes = Vec::new();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), read_buf(&mut denied, &mut bytes))
                .await
                .unwrap()
                .unwrap(),
            0,
            "a parked socket must still enforce the total admission cap"
        );
        write_all(&mut socket, get).await.unwrap();
        response(&mut socket).await;
        write_all(&mut socket, get).await.unwrap();
        response(&mut socket).await;
        drop(socket);
        for _ in 0..100 {
            if shared.admission.open() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("closed parked socket retained admission");
    });
}

async fn plain_proxy(timeouts: &str) -> (std::sync::Arc<Shared>, u16, Listeners) {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = caph_config::load_str(
        "Caphfile",
        &format!(
            "{{\n access_log off\n max_connections_per_ip off\n{timeouts}}}\nhttp://localhost:{port} {{\n respond \"ok\"\n}}\n"
        ),
        &|_| None,
    )
    .unwrap();
    let shared = Shared::new(config).unwrap();
    let mut listeners = Listeners::default();
    listeners.reconcile(&shared).await.unwrap();
    (shared, port, listeners)
}

async fn get(socket: &mut TcpStream) {
    write_all(socket, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    response(socket).await;
}

#[test]
fn a_slow_rhythm_parks_warm_and_cools_into_the_registry() {
    block_on(async {
        let (shared, port, _listeners) = plain_proxy("").await;
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        get(&mut socket).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(caph_proxy::parked(&shared), (0, 1), "no rhythm yet: cold");
        // A 1.2 s rhythm: too slow to stay active, inside the warm period.
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            get(&mut socket).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                caph_proxy::parked(&shared),
                (1, 0),
                "a slow rhythm parks warm"
            );
        }
        // Quiet past the 5 s warm period: into the registry, still served.
        tokio::time::sleep(Duration::from_millis(5200)).await;
        assert_eq!(caph_proxy::parked(&shared), (0, 1), "cooled");
        get(&mut socket).await;
        assert_eq!(shared.admission.open(), 1);
        assert_eq!(
            shared
                .connections
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    });
}

#[test]
fn a_steady_rhythm_stays_active() {
    block_on(async {
        let (shared, port, _listeners) = plain_proxy("").await;
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        get(&mut socket).await;
        // A 300 ms rhythm keeps the connection's task: nothing parks.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            get(&mut socket).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(caph_proxy::parked(&shared), (0, 0));
        // Three times the pause later it parks after all (warm: a known rhythm).
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(caph_proxy::parked(&shared), (1, 0));
    });
}

#[test]
fn a_socket_parks_cold_and_is_rearmed_again_and_again() {
    block_on(async {
        // 1.2 s pauses are too slow to stay active, and a 3 s idle deadline is
        // too near to park warm: every park is cold, and every park after the
        // first re-arms the socket's disarmed registration.
        let (shared, port, _listeners) = plain_proxy(" timeouts {\n idle 3s\n }\n").await;
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        get(&mut socket).await;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            get(&mut socket).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(caph_proxy::parked(&shared), (0, 1));
        }
        assert_eq!(shared.admission.open(), 1);
    });
}

#[test]
fn a_parked_socket_closes_at_its_idle_deadline_and_warm_ones_at_shutdown() {
    block_on(async {
        let (shared, port, _listeners) = plain_proxy(" timeouts {\n idle 2s\n }\n").await;
        let mut expiring = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        get(&mut expiring).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        get(&mut expiring).await;
        let answered = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            caph_proxy::parked(&shared),
            (0, 1),
            "a deadline nearer than the warm period parks cold"
        );
        let mut bytes = Vec::new();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(4), read_buf(&mut expiring, &mut bytes))
                .await
                .unwrap()
                .unwrap(),
            0,
            "an idle parked socket closes"
        );
        assert!(
            answered.elapsed() < Duration::from_millis(2400),
            "at its 2 s idle deadline, not after the 5 s warm period"
        );
        let (shared, port, _listeners) = plain_proxy("").await;
        let mut warm = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        get(&mut warm).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        get(&mut warm).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(caph_proxy::parked(&shared), (1, 0));
        shared.begin_shutdown();
        let mut bytes = Vec::new();
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(500), read_buf(&mut warm, &mut bytes))
                .await
                .expect("shutdown closes warm sockets promptly")
                .unwrap(),
            0
        );
        tokio::time::timeout(Duration::from_millis(500), async {
            while shared.admission.open() != 0
                || shared
                    .connections
                    .load(std::sync::atomic::Ordering::Relaxed)
                    != 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("counts return after shutdown");
    });
}

#[test]
fn quiet_boundary_pipeline_bodies_and_reused_slots_stay_exact() {
    block_on(async {
        let config = caph_config::load_str("Caphfile", "{\n access_log off\n max_connections 16\n max_connections_per_ip off\n}\nhttp://localhost:8080 {\n respond \"ok\"\n}\n", &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(caph_proxy::accept_loop(
            std::sync::Arc::clone(&shared),
            listener,
            8080,
            false,
            stopped,
        ));
        // Reopen sockets each round to exercise both descriptor and dense-slot
        // reuse. Send around the 10ms boundary, and after a definite park.
        for _ in 0..3 {
            let mut sockets = Vec::new();
            for _ in 0..16 {
                let mut socket = TcpStream::connect(addr).await.unwrap();
                write_all(&mut socket, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                response(&mut socket).await;
                sockets.push(socket);
            }
            for delay in [0, 8, 10, 12, 30] {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                for socket in &mut sockets {
                    // Local response drains the first body without consuming
                    // the next head, which is already in the receive buffer.
                    write_all(socket, b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\ndataGET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
                }
                for socket in &mut sockets {
                    let mut bytes = Vec::new();
                    tokio::time::timeout(Duration::from_secs(3), async {
                        for _ in 0..2 {
                            let end = loop {
                                if let Some(at) = bytes.windows(4).position(|s| s == b"\r\n\r\n") {
                                    break at + 4;
                                }
                                assert!(read_buf(socket, &mut bytes).await.unwrap() > 0);
                            };
                            while bytes.len() < end + 2 {
                                assert!(read_buf(socket, &mut bytes).await.unwrap() > 0);
                            }
                            assert!(bytes.starts_with(b"HTTP/1.1 200"));
                            assert!(
                                String::from_utf8_lossy(&bytes[..end])
                                    .contains("Content-Length: 2\r\n")
                            );
                            assert_eq!(&bytes[end..end + 2], b"ok");
                            bytes.drain(..end + 2);
                        }
                    })
                    .await
                    .expect("pipeline stranded at handoff");
                    assert!(bytes.is_empty(), "extra/duplicate response bytes");
                    assert_eq!(shared.admission.open(), 16);
                }
            }
            // A duplicate late response must not be mistaken for the next one.
            for socket in &mut sockets {
                let mut bytes = Vec::new();
                assert!(
                    tokio::time::timeout(Duration::from_millis(15), read_buf(socket, &mut bytes))
                        .await
                        .is_err(),
                    "unexpected response/EOF"
                );
            }
            drop(sockets);
            tokio::time::timeout(Duration::from_secs(1), async {
                while shared.admission.open() != 0
                    || shared
                        .connections
                        .load(std::sync::atomic::Ordering::Relaxed)
                        != 0
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("slot/count leak after churn");
        }
        stop.send(true).unwrap();
        shared.begin_shutdown();
    });
}

#[test]
fn parked_socket_expires_and_returns_its_admission_slot() {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    block_on(async {
        let config = caph_config::load_str("Caphfile", &format!(
            "{{\n max_connections 1\n max_connections_per_ip off\n timeouts {{\n idle 1s\n }}\n}}\nhttp://localhost:{port} {{\n respond \"ok\"\n}}\n"
        ), &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        write_all(&mut socket, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        response(&mut socket).await;
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(shared.admission.open(), 1, "parked socket retains its slot");
        // The idle limit starts at the response, not at the later park.
        // Allow 200 ms for timer scheduling, not an extra park window or
        // the poller's former one-second scan interval.
        tokio::time::timeout(Duration::from_millis(850), async {
            while shared.admission.open() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("idle expiry exceeded the configured 1s by over 200ms");
        let mut bytes = Vec::new();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), read_buf(&mut socket, &mut bytes))
                .await
                .unwrap()
                .unwrap(),
            0,
            "expired socket must close"
        );
    });
}

#[test]
fn parked_socket_uses_reloaded_route_on_next_request() {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    block_on(async {
        let caphfile = |text: &str| {
            caph_config::load_str(
                "Caphfile",
                &format!("http://localhost:{port} {{\n respond \"{text}\"\n}}\n"),
                &|_| None,
            )
            .unwrap()
        };
        let shared = Shared::new(caphfile("before")).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let get = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        write_all(&mut socket, get).await.unwrap();
        let mut before = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !before.ends_with(b"\r\n\r\nbefore") {
                assert!(read_buf(&mut socket, &mut before).await.unwrap() > 0);
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(shared.admission.open(), 1);
        shared.reload(caphfile("after")).unwrap();
        write_all(&mut socket, get).await.unwrap();
        let mut after = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !after.ends_with(b"\r\n\r\nafter") {
                assert!(read_buf(&mut socket, &mut after).await.unwrap() > 0);
            }
        })
        .await
        .unwrap();
        assert!(after.starts_with(b"HTTP/1.1 200"));
    });
}

#[test]
fn simultaneous_idle_wakes_and_parked_closes_release_slots() {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    block_on(async {
        let config = caph_config::load_str(
            "Caphfile",
            &format!(
                "{{\n max_connections 128\n max_connections_per_ip off\n}}\nhttp://localhost:{port} {{\n respond \"ok\"\n}}\n"
            ),
            &|_| None,
        )
        .unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let get = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut sockets = Vec::new();
        for _ in 0..32 {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write_all(&mut socket, get).await.unwrap();
            response(&mut socket).await;
            sockets.push(socket);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(shared.admission.open(), 32);
        // All reads become ready in one epoll batch; none may be stranded.
        for socket in &mut sockets {
            write_all(socket, get).await.unwrap();
        }
        for socket in &mut sockets {
            response(socket).await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(sockets);
        tokio::time::timeout(Duration::from_secs(3), async {
            while shared.admission.open() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a closed parked socket retained admission");
    });
}

#[test]
fn shutdown_closes_parked_sockets_and_returns_all_counts_promptly() {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    block_on(async {
        let config = caph_config::load_str("Caphfile", &format!("{{\n max_connections 256\n max_connections_per_ip 256\n}}\nhttp://localhost:{port} {{\n respond \"ok\"\n}}\n"), &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let mut sockets = Vec::new();
        for _ in 0..128 {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write_all(&mut socket, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            response(&mut socket).await;
            sockets.push(socket);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(shared.admission.open(), 128);
        assert_eq!(
            shared
                .connections
                .load(std::sync::atomic::Ordering::Relaxed),
            128
        );
        let started = std::time::Instant::now();
        shared.begin_shutdown();
        tokio::time::timeout(Duration::from_millis(500), async {
            while shared.admission.open() != 0
                || shared
                    .connections
                    .load(std::sync::atomic::Ordering::Relaxed)
                    != 0
            {
                tokio::task::yield_now().await;
            }
            for socket in &mut sockets {
                let mut bytes = Vec::new();
                assert_eq!(read_buf(socket, &mut bytes).await.unwrap(), 0);
            }
        })
        .await
        .expect("parked sockets waited for grace/idle timeout");
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            shared.admission.stats().clients,
            0,
            "per-IP slots also released"
        );
    });
}

#[test]
fn buffered_partial_pipeline_uses_header_not_idle_deadline() {
    block_on(async {
        let config = caph_config::load_str("Caphfile", "{\n access_log off\n timeouts {\n idle 3s\n read_header 1s\n }\n}\nhttp://localhost:8080 {\n respond \"ok\"\n}\n", &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(caph_proxy::accept_loop(
            std::sync::Arc::clone(&shared),
            listener,
            8080,
            false,
            stopped,
        ));
        let mut socket = TcpStream::connect(addr).await.unwrap();
        // The incomplete second head is already buffered at first response
        // completion: no idle deadline may be used or required on this path.
        write_all(
            &mut socket,
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\nGET / HTTP/1.1\r\nHost:",
        )
        .await
        .unwrap();
        let started = std::time::Instant::now();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_millis(1400), async {
            while read_buf(&mut socket, &mut bytes).await.unwrap() != 0 {}
        })
        .await
        .expect("buffered partial head used idle timeout or parked");
        assert!(bytes.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            bytes.windows(12).filter(|w| *w == b"HTTP/1.1 408").count(),
            1
        );
        assert!(
            started.elapsed() >= Duration::from_millis(850),
            "head closed before its deadline"
        );
        assert_eq!(shared.admission.open(), 0);
        stop.send(true).unwrap();
        shared.begin_shutdown();
    });
}

// Consume one length-framed response only. Any coalesced next response stays
// in `bytes` for the next request or the no-extra-response assertion.
fn consume_pipeline_response(bytes: &mut Vec<u8>, body: &[u8]) -> Result<bool, &'static str> {
    let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(false);
    };
    let end = at + 4;
    let head = std::str::from_utf8(&bytes[..at]).map_err(|_| "invalid response head")?;
    let mut lines = head.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return Err("unexpected response status");
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("invalid response field")?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unexpected response framing");
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("duplicate response length");
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid response length")?,
            );
        }
    }
    if length != Some(body.len()) {
        return Err("unexpected response length");
    }
    if bytes.len() < end + body.len() {
        return Ok(false);
    }
    if &bytes[end..end + body.len()] != body {
        return Err("unexpected response body/order");
    }
    bytes.drain(..end + body.len());
    Ok(true)
}

async fn pipeline_response(socket: &mut TcpStream, bytes: &mut Vec<u8>, body: &[u8]) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !consume_pipeline_response(bytes, body).expect("invalid pipeline response") {
            assert!(read_buf(socket, bytes).await.unwrap() > 0, "premature EOF");
        }
    })
    .await
    .expect("pipeline response timed out");
}

fn assert_pipeline_empty(bytes: &[u8]) {
    assert!(
        bytes.is_empty(),
        "extra/duplicate pipeline response bytes before EOF"
    );
}

#[test]
fn pipeline_response_oracle_preserves_and_rejects_coalesced_duplicates() {
    let first = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
    let last = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlast";
    let mut bytes = [first.as_slice(), first, last].concat();
    assert_eq!(consume_pipeline_response(&mut bytes, b"first"), Ok(true));
    assert_eq!(bytes, [first.as_slice(), last].concat());
    // A duplicate first response cannot be mistaken for the final response.
    assert_eq!(
        consume_pipeline_response(&mut bytes, b"last"),
        Err("unexpected response length")
    );
    let mut bytes = [first.as_slice(), last, last].concat();
    assert_eq!(consume_pipeline_response(&mut bytes, b"first"), Ok(true));
    assert_eq!(consume_pipeline_response(&mut bytes, b"last"), Ok(true));
    // The duplicate final response must remain visible before checking EOF.
    assert_eq!(bytes, last);
    assert!(std::panic::catch_unwind(|| assert_pipeline_empty(&bytes)).is_err());
    // Even equal-length bodies cannot let a duplicate satisfy the next request.
    let mut bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\none!".to_vec();
    assert_eq!(
        consume_pipeline_response(&mut bytes, b"two!"),
        Err("unexpected response body/order")
    );
    // A fragmented body is not drained or accepted until complete.
    let mut bytes = last[..last.len() - 1].to_vec();
    let saved = bytes.clone();
    assert_eq!(consume_pipeline_response(&mut bytes, b"last"), Ok(false));
    assert_eq!(bytes, saved);
    bytes.push(b't');
    assert_eq!(consume_pipeline_response(&mut bytes, b"last"), Ok(true));
    assert!(bytes.is_empty());
}

#[test]
fn completed_buffered_pipeline_starts_idle_deadline_at_last_response() {
    block_on(async {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (release_final, wait_final) = tokio::sync::oneshot::channel();
        let origin_task = tokio::spawn(async move {
            let (mut upstream, _) = origin.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut wait_final = Some(wait_final);
            for (path, body) in [
                (b"/first".as_slice(), b"one!"),
                (b"/last".as_slice(), b"two!"),
            ] {
                let end = loop {
                    if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    assert!(read_buf(&mut upstream, &mut bytes).await.unwrap() > 0);
                };
                assert!(bytes.starts_with(&[b"GET ".as_slice(), path, b" HTTP/1.1\r\n"].concat()));
                bytes.drain(..end);
                if path == b"/last" {
                    // The client releases this only after observing the first
                    // response and delaying most of one idle interval.
                    wait_final.take().unwrap().await.unwrap();
                }
                write_all(
                    &mut upstream,
                    &[
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".as_slice(),
                        body,
                    ]
                    .concat(),
                )
                .await
                .unwrap();
            }
        });
        let config = caph_config::load_str("Caphfile", &format!("{{\n access_log off\n timeouts {{\n idle 1s\n }}\n}}\nhttp://localhost:8080 {{\n proxy {origin_addr}\n}}\n"), &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(caph_proxy::accept_loop(
            std::sync::Arc::clone(&shared),
            listener,
            8080,
            false,
            stopped,
        ));
        let mut socket = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut socket,
            b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\nGET /last HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
        let mut bytes = Vec::new();
        pipeline_response(&mut socket, &mut bytes, b"one!").await;
        assert_pipeline_empty(&bytes);
        let first_completed = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(750)).await;
        release_final.send(()).unwrap();
        pipeline_response(&mut socket, &mut bytes, b"two!").await;
        let final_completed = std::time::Instant::now();
        assert_pipeline_empty(&bytes);
        assert!(first_completed.elapsed() >= Duration::from_millis(700));
        origin_task.await.unwrap();
        assert_eq!(
            tokio::time::timeout(
                Duration::from_millis(1400),
                read_buf(&mut socket, &mut bytes)
            )
            .await
            .expect("pipeline left no deadline for the final empty response")
            .unwrap(),
            0,
            "unexpected extra response after the completed pipeline"
        );
        let idle_elapsed = final_completed.elapsed();
        assert!(
            idle_elapsed >= Duration::from_millis(850),
            "idle closed {idle_elapsed:?} after the final response: reused an earlier deadline"
        );
        assert_eq!(shared.admission.open(), 0);
        assert_eq!(
            shared
                .connections
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        stop.send(true).unwrap();
        shared.begin_shutdown();
    });
}

#[test]
fn partial_head_after_wake_never_parks_and_obeys_header_deadline() {
    let port = StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    block_on(async {
        let config = caph_config::load_str("Caphfile", &format!("{{\n timeouts {{\n read_header 1s\n }}\n}}\nhttp://localhost:{port} {{\n respond \"ok\"\n}}\n"), &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        write_all(&mut socket, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        response(&mut socket).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        write_all(&mut socket, b"GET / HTTP/1.1\r\nHost:")
            .await
            .unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_millis(1250), async {
            while read_buf(&mut socket, &mut bytes).await.unwrap() != 0 {}
        })
        .await
        .expect("partial head was parked or deadline restarted");
        assert!(bytes.starts_with(b"HTTP/1.1 408"), "{bytes:?}");
        assert_eq!(shared.admission.open(), 0);
    });
}
