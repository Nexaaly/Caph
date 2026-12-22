//! Reload moves listeners atomically: a new config's ports are bound before
//! it goes live, so a bind failure keeps the running config and ports; a
//! port switching between plain HTTP and TLS keeps its socket; removed ports
//! stop accepting.

mod common;

use std::{net::TcpListener as StdListener, time::Duration};

use caph_http::io::{read_buf, write_all};
use caph_proxy::{Listeners, Shared};
use common::{block_on, site};
use tokio::net::TcpStream;

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A plain GET; the reply text, or `None` when nothing listens.
async fn get(port: u16) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    write_all(
        &mut stream,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .ok()?;
    let mut reply = Vec::new();
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_secs(2), read_buf(&mut stream, &mut reply)).await
    {
        if n == 0 {
            break;
        }
    }
    Some(String::from_utf8_lossy(&reply).into_owned())
}

fn config(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

#[test]
fn reload_adds_removes_and_switches_ports_atomically() {
    let site = site("listeners");
    let d = site.0.display();
    let (main, extra, redirect) = (free_port(), free_port(), free_port());
    let plain = format!(
        "{{\n  http_port {redirect}\n}}\nhttp://localhost:{main} {{\n  respond \"plain\"\n}}\n"
    );
    let both = format!(
        "{{\n  http_port {redirect}\n}}\nhttp://localhost:{main} {{\n  respond \"plain\"\n}}\nhttp://localhost:{extra} {{\n  respond \"extra\"\n}}\n"
    );
    let tls = format!(
        "{{\n  http_port {redirect}\n}}\nhttps://localhost:{main} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond \"tls\"\n}}\n"
    );
    block_on(async {
        let shared = Shared::new(config(&plain)).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        assert!(get(main).await.unwrap().ends_with("plain"));

        // Add a port, then remove it again.
        listeners.reload(&shared, config(&both)).await.unwrap();
        assert!(get(extra).await.unwrap().ends_with("extra"));
        listeners.reload(&shared, config(&plain)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(get(extra).await.is_none(), "a removed port stops accepting");

        // Switch the same port from plain HTTP to TLS and back: the socket
        // is kept, so there is no address-in-use race with the old loop.
        listeners.reload(&shared, config(&tls)).await.unwrap();
        let reply = get(main).await.unwrap_or_default();
        assert!(
            !reply.contains("HTTP/1.1 200"),
            "now TLS, not plain: {reply}"
        );
        assert!(
            get(redirect).await.unwrap().contains("308"),
            "HTTP redirect port added"
        );
        listeners.reload(&shared, config(&plain)).await.unwrap();
        assert!(get(main).await.unwrap().ends_with("plain"), "and back");
    });
}

#[test]
fn a_bind_failure_keeps_the_running_config_and_ports() {
    let (main, taken) = (free_port(), free_port());
    let holder = StdListener::bind(("0.0.0.0", taken)).unwrap();
    let before = format!("http://localhost:{main} {{\n  respond \"before\"\n}}\n");
    let after = format!(
        "http://localhost:{main} {{\n  respond \"after\"\n}}\nhttp://localhost:{taken} {{\n  respond \"never\"\n}}\n"
    );
    block_on(async {
        let shared = Shared::new(config(&before)).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let generation = shared.generation();

        let error = listeners.reload(&shared, config(&after)).await.unwrap_err();
        assert!(error.contains(&format!("port {taken}")), "{error}");
        assert_eq!(
            shared.generation(),
            generation,
            "the new config never went live"
        );
        assert!(
            get(main).await.unwrap().ends_with("before"),
            "the old routes still answer"
        );
        drop(holder);
    });
}

#[test]
fn workers_each_accept_on_their_own_socket_and_reload_with_them() {
    let (main, extra) = (free_port(), free_port());
    let one = format!("http://localhost:{main} {{\n  respond \"one\"\n}}\n");
    let two = format!(
        "http://localhost:{main} {{\n  respond \"two\"\n}}\nhttp://localhost:{extra} {{\n  respond \"extra\"\n}}\n"
    );
    let workers = std::sync::Arc::new(caph_proxy::workers::Workers::start(3).unwrap());
    block_on(async {
        let shared = Shared::new(config(&one)).unwrap();
        let mut listeners = Listeners::with_workers(std::sync::Arc::clone(&workers));
        listeners.reconcile(&shared).await.unwrap();
        // Many connections: the kernel spreads them over the three sockets,
        // and every one is served whichever worker got it.
        for _ in 0..30 {
            assert!(get(main).await.unwrap().ends_with("one"));
        }
        let accepting = caph_obs::tasks::snapshot()
            .into_iter()
            .filter(|t| t.name.starts_with(&format!("accept :{main} w")))
            .count();
        assert_eq!(accepting, 3, "one supervised accept loop per worker");

        listeners.reload(&shared, config(&two)).await.unwrap();
        assert!(get(main).await.unwrap().ends_with("two"));
        assert!(get(extra).await.unwrap().ends_with("extra"));
        listeners.stop_all();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(get(main).await.is_none(), "stopped on every worker");
    });
}

#[test]
fn a_port_another_process_shares_with_so_reuseport_is_refused() {
    // SO_REUSEPORT would let us join another listener's port group and
    // silently split its traffic (an old instance still running, say).
    let port = free_port();
    let other = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _held = other.block_on(async {
        let socket = tokio::net::TcpSocket::new_v6().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.set_reuseport(true).unwrap();
        socket
            .bind(std::net::SocketAddr::from((
                std::net::Ipv6Addr::UNSPECIFIED,
                port,
            )))
            .unwrap();
        socket.listen(16).unwrap()
    });
    let workers = std::sync::Arc::new(caph_proxy::workers::Workers::start(2).unwrap());
    block_on(async {
        let shared = Shared::new(config(&format!(
            "http://localhost:{port} {{\n  respond \"x\"\n}}\n"
        )))
        .unwrap();
        let mut listeners = Listeners::with_workers(workers);
        let error = listeners.reconcile(&shared).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("another process is listening there"),
            "{error}"
        );
    });
}

#[test]
fn tls_workers_bind_per_worker_reuseport_udp_and_detect_udp_port_conflicts() {
    let site = site("listeners-quic-workers");
    let d = site.0.display();
    let (tls_port, redirect) = (free_port(), free_port());
    let cfg = format!(
        "{{\n  http_port {redirect}\n}}\nhttps://localhost:{tls_port} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond \"tls\"\n}}\n"
    );
    let workers = std::sync::Arc::new(caph_proxy::workers::Workers::start(3).unwrap());
    block_on(async {
        let shared = Shared::new(config(&cfg)).unwrap();
        let mut listeners = Listeners::with_workers(std::sync::Arc::clone(&workers));
        listeners.reconcile(&shared).await.unwrap();

        let quic_tasks = caph_obs::tasks::snapshot()
            .into_iter()
            .filter(|t| t.name.starts_with(&format!("http3 :{tls_port} w")))
            .count();
        assert_eq!(quic_tasks, 3, "one supervised QUIC reactor per worker");

        let exported = listeners.socket_fds();
        let udp_workers: Vec<usize> = exported
            .iter()
            .filter_map(|s| match (s.port == tls_port, s.kind) {
                (true, caph_proxy::listeners::ExportedKind::Udp(i)) => Some(i),
                _ => None,
            })
            .collect();
        assert_eq!(udp_workers, vec![0, 1, 2], "V2 exports all worker UDP fds");

        // Another listener trying to start QUIC on a UDP port already held via
        // SO_REUSEPORT by another process must fail the plain UDP probe bind
        // cleanly (disabling HTTP/3 on that port rather than silently splitting).
        let (conflict_port, redirect2) = (free_port(), free_port());
        let _udp_holder = caph_sys::bind_udp_dual_stack_reuseport(
            conflict_port,
            caph_sys::DEFAULT_UDP_BUF_SIZE,
            caph_sys::DEFAULT_UDP_BUF_SIZE,
            true,
        )
        .unwrap();
        let cfg2 = format!(
            "{{\n  http_port {redirect2}\n}}\nhttps://localhost:{conflict_port} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond \"tls2\"\n}}\n"
        );
        let shared2 = Shared::new(config(&cfg2)).unwrap();
        let mut listeners2 = Listeners::with_workers(std::sync::Arc::clone(&workers));
        listeners2.reconcile(&shared2).await.unwrap();
        let conflict_udp = listeners2
            .socket_fds()
            .into_iter()
            .filter(|s| {
                s.port == conflict_port
                    && matches!(s.kind, caph_proxy::listeners::ExportedKind::Udp(_))
            })
            .count();
        assert_eq!(
            conflict_udp, 0,
            "plain UDP probe must refuse silently joining an external SO_REUSEPORT group"
        );
    });
}
