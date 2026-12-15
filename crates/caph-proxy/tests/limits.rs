//! Connection caps end to end (rpxy #541): one client opening connections
//! until the process runs out of descriptors would break the server for
//! everyone. A client past `max_connections_per_ip` has its next connection
//! closed unread, and gets the slot back when one of its connections ends;
//! `max_connections` holds over all clients; trusted proxies carry many
//! clients and skip the per-client share; over QUIC the share is checked
//! once the handshake proves the address.

mod common;

use std::{net::TcpListener as StdListener, process::Command, time::Duration};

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

fn config(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

async fn serve(text: &str) -> (std::sync::Arc<Shared>, Listeners) {
    let shared = Shared::new(config(text)).unwrap();
    let mut listeners = Listeners::default();
    listeners.reconcile(&shared).await.unwrap();
    (shared, listeners)
}

/// Opens a connection the server keeps idle: it waits for a request.
async fn hold(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).await.unwrap()
}

/// Whether the server closed the connection without reading it: EOF (or a
/// reset) within a moment, before any request is sent.
async fn refused(stream: &mut TcpStream) -> bool {
    let mut buf = Vec::new();
    match tokio::time::timeout(Duration::from_millis(500), read_buf(stream, &mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(_)) => panic!("sent something: {}", String::from_utf8_lossy(&buf)),
        Err(_) => false, // still open, waiting for a request
    }
}

async fn get(stream: &mut TcpStream) -> String {
    write_all(
        stream,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut reply = Vec::new();
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_secs(2), read_buf(stream, &mut reply)).await
    {
        if n == 0 {
            break;
        }
    }
    String::from_utf8_lossy(&reply).into_owned()
}

/// Waits for the server to notice closed connections.
async fn settle(shared: &Shared, open: usize) {
    for _ in 0..100 {
        if shared.admission.open() == open {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} open, expected {open}", shared.admission.open());
}

#[test]
fn one_client_cannot_take_more_than_its_share() {
    let port = free_port();
    block_on(async {
        let (shared, _listeners) = serve(&format!(
            "{{\n  max_connections_per_ip 4\n}}\nhttp://localhost:{port} {{\n  respond \"ok\"\n}}\n"
        ))
        .await;
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(hold(port).await);
        }
        settle(&shared, 4).await;
        let mut fifth = hold(port).await;
        assert!(refused(&mut fifth).await, "the fifth is closed unread");
        assert!(!refused(&mut held[0]).await, "the first four stay open");
        let stats = shared.admission.stats();
        assert_eq!((stats.open, stats.refused_per_client), (4, 1));
        assert_eq!(stats.top[0].1, 4);

        // One ends, and the client may connect again.
        let mut first = held.remove(0);
        assert!(get(&mut first).await.ends_with("ok"));
        drop(first);
        settle(&shared, 3).await;
        let mut again = hold(port).await;
        assert!(get(&mut again).await.ends_with("ok"));
    });
}

#[test]
fn the_total_cap_holds_over_all_clients() {
    let port = free_port();
    block_on(async {
        let (shared, _listeners) = serve(&format!(
            "{{\n  max_connections 3\n  max_connections_per_ip off\n}}\nhttp://localhost:{port} {{\n  respond \"ok\"\n}}\n"
        ))
        .await;
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(hold(port).await);
        }
        settle(&shared, 3).await;
        let mut fourth = hold(port).await;
        assert!(refused(&mut fourth).await);
        assert_eq!(shared.admission.stats().refused_total, 1);
        drop(held.pop());
        settle(&shared, 2).await;
        assert!(get(&mut hold(port).await).await.ends_with("ok"));
    });
}

#[test]
fn trusted_proxies_carry_many_clients() {
    let port = free_port();
    block_on(async {
        let (shared, _listeners) = serve(&format!(
            "{{\n  max_connections_per_ip 2\n  trusted_proxies 127.0.0.1\n}}\nhttp://localhost:{port} {{\n  respond \"ok\"\n}}\n"
        ))
        .await;
        let mut held = Vec::new();
        for _ in 0..5 {
            held.push(hold(port).await);
        }
        settle(&shared, 5).await;
        for stream in &mut held {
            assert!(!refused(stream).await);
        }
        assert!(get(&mut held[4]).await.ends_with("ok"));
    });
}

/// Opens `count` HTTP/3 connections at once and reports each one's close
/// code after a GET (`ok` when it was answered).
const QUIC_CLIENTS: &str = r#"
import asyncio, ssl, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3 import exceptions as h3_exceptions
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated

CLOSING_ERRORS = tuple(
    e for e in (getattr(h3_exceptions, "InvalidConnectionStateError", None),) if e is not None
)

class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.closed = None
        self.body = b""
    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.closed = event.error_code
        for e in self.h3.handle_event(event):
            if isinstance(e, DataReceived):
                self.body += e.data

async def one(port, results, i, hold):
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                               verify_mode=ssl.CERT_NONE, server_name="localhost")
    async with connect("127.0.0.1", port, configuration=config,
                       create_protocol=Client, wait_connected=True) as client:
        is_closing = getattr(client._quic, "is_closing", lambda: False)
        if not is_closing():
            stream = client._quic.get_next_available_stream_id()
            try:
                client.h3.send_headers(stream, [
                    (b":method", b"GET"), (b":scheme", b"https"),
                    (b":authority", b"localhost"), (b":path", b"/"),
                ], end_stream=True)
                client.transmit()
            except CLOSING_ERRORS:
                pass
        for _ in range(250):
            if client.closed is not None or client.body:
                break
            await asyncio.sleep(0.02)
        results[i] = "ok" if client.body == b"ok" else str(client.closed)
        await hold.wait()

async def main(port, count):
    results = [None] * count
    hold = asyncio.Event()
    tasks = []
    for i in range(count):
        tasks.append(asyncio.create_task(one(port, results, i, hold)))
        await asyncio.sleep(0.2)  # in order: the last one is over the share
    while None in results:
        for t in tasks:
            if t.done():
                hold.set()
                t.result()
                raise RuntimeError("client task exited before recording a result")
        await asyncio.sleep(0.02)
    print(" ".join(results))
    hold.set()
    await asyncio.gather(*tasks)

asyncio.run(main(int(sys.argv[1]), int(sys.argv[2])))
"#;

#[test]
fn quic_checks_the_share_after_the_handshake() {
    if !Command::new("python3")
        .args(["-c", "import aioquic"])
        .status()
        .is_ok_and(|s| s.success())
    {
        common::skip("aioquic is not installed (pip install aioquic)");
        return;
    }
    let site = site("limits-quic");
    let d = site.0.display();
    let port = free_port();
    block_on(async {
        let (shared, _listeners) = serve(&format!(
            "{{\n  max_connections_per_ip 2\n  http_port {}\n}}\nhttps://localhost:{port} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond \"ok\"\n}}\n",
            free_port()
        ))
        .await;
        let mut client = Command::new("python3");
        client.args(["-c", QUIC_CLIENTS, &port.to_string(), "3"]);
        let output = tokio::time::timeout(Duration::from_secs(60), common::run(client))
            .await
            .expect("QUIC clients finished");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // 0x107 = 263: H3_EXCESSIVE_LOAD.
        assert_eq!(stdout.trim(), "ok ok 263", "the third is over the share");
        assert_eq!(shared.admission.stats().refused_per_client, 1);
    });
}
