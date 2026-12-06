//! Loopback DNS fixture shared by the external-tool integration tests.

#![allow(dead_code)]

use caph_dns::{
    answer::Zone,
    rrl::Limiter,
    server::{self, Handler, Snapshot},
    wire::Name,
};
use std::{
    net::SocketAddr,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

pub fn skip(reason: &str) {
    if std::env::var_os("CAPH_REQUIRE_TOOLS").is_some_and(|v| v == "1") {
        panic!("{reason} (CAPH_REQUIRE_TOOLS=1: every tool-based test must run)");
    }
    eprintln!("skipped: {reason}");
}
pub fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}
pub fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

pub struct Running {
    pub address: SocketAddr,
    udp: JoinHandle<()>,
    tcp: JoinHandle<()>,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.udp.abort();
        self.tcp.abort();
    }
}

pub async fn start(many: bool) -> Running {
    // One port number for both transports, as a DNS server has; the TCP
    // half of a free UDP port can be taken, so try until a pair binds.
    let (udp, tcp, address) = 'bind: {
        for _ in 0..50 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap();
            if let Ok(tcp) = TcpListener::bind(address).await {
                break 'bind (Arc::new(udp), Arc::new(tcp), address);
            }
        }
        panic!("no port free for both UDP and TCP");
    };
    let apex = Name::parse("acme.test").unwrap();
    let owner = Name::parse("example.org.acme.test").unwrap();
    let zone = Arc::new(
        Zone::new(
            apex,
            Name::parse("ns.example").unwrap(),
            Name::parse("hostmaster.acme.test").unwrap(),
            vec![owner.clone()],
        )
        .unwrap(),
    );
    let snapshot = Arc::new(Snapshot {
        zone,
        txt: Arc::new(move |name: &Name| {
            if !name.eq_dns(&owner) {
                return Vec::new();
            }
            if many {
                vec![vec![b'x'; 200]; 8]
            } else {
                vec![b"dns01-proof".to_vec()]
            }
        }),
    });
    let handler: Handler = Arc::new(move || snapshot.clone());
    let rrl = Arc::new(Mutex::new(Limiter::new(10000, 10000, 1024)));
    let tcp_handler = handler.clone();
    let tcp_rrl = rrl.clone();
    let udp_task = tokio::spawn(async move {
        server::serve_udp(udp, handler, rrl, caph_obs::tasks::Heartbeat::detached())
            .await
            .unwrap();
    });
    let tcp_task = tokio::spawn(async move {
        server::serve_tcp(
            tcp,
            tcp_handler,
            tcp_rrl,
            caph_obs::tasks::Heartbeat::detached(),
        )
        .await
        .unwrap();
    });
    Running {
        address,
        udp: udp_task,
        tcp: tcp_task,
    }
}

pub async fn dig(address: SocketAddr, args: &[&str]) -> std::process::Output {
    let port = address.port().to_string();
    let mut cmd = Command::new("dig");
    cmd.args(["@127.0.0.1", "-p", &port, "+time=2", "+tries=1"])
        .args(args);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

pub async fn pause() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}
