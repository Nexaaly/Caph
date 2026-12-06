//! WebSockets over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) through the
//! proxy, to an ordinary HTTP/1.1 WebSocket server, as browsers do once a
//! server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL. Real clients: Python
//! `h2` and aioquic open an extended CONNECT, exchange masked frames with
//! the `websockets` library's echo server through Caph, then close.
//! Checked: the setting is advertised, the answer is 200 with the chosen
//! subprotocol (no Sec-WebSocket-Accept), messages round-trip both ways,
//! and the WebSocket close handshake passes through.
//!
//! Dev-only: `pip install h2 aioquic websockets`.

mod common;

use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use caph_proxy::{Shared, accept_loop};
use common::{block_on, run, site};
use tokio::{net::TcpListener, sync::watch};

/// A WebSocket echo server that picks the `chat` subprotocol.
const ECHO: &str = r#"
from websockets.sync.server import serve
def echo(ws):
    for message in ws:
        ws.send(message)
with serve(echo, "127.0.0.1", 0, subprotocols=["chat"]) as server:
    print(server.socket.getsockname()[1], flush=True)
    server.serve_forever()
"#;

/// Masked client frames and unmasked server frames (RFC 6455 section 5).
const FRAMES: &str = r#"
import os, struct
def frame(opcode, payload):
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else bytes([0xfe]) + struct.pack("!H", n))
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
def parse(buf):
    if len(buf) < 2: return None
    n, at = buf[1] & 0x7f, 2
    if n == 126: n, at = struct.unpack("!H", buf[2:4])[0], 4
    if len(buf) < at + n: return None
    return buf[0] & 0x0f, buf[at:at + n], buf[at + n:]
"#;

const H2_CLIENT: &str = r#"
import socket, ssl, sys
import h2.connection, h2.config, h2.events, h2.settings
port, cafile = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=cafile); ctx.set_alpn_protocols(["h2"])
sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost")
sock.settimeout(10)
assert sock.selected_alpn_protocol() == "h2"
conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
conn.initiate_connection(); sock.sendall(conn.data_to_send())
events = []
def pump():
    data = sock.recv(65536)
    assert data, "the proxy closed the connection"
    events.extend(conn.receive_data(data)); sock.sendall(conn.data_to_send())
while conn.remote_settings.enable_connect_protocol != 1:
    pump()
sid = conn.get_next_available_stream_id()
conn.send_headers(sid, [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
    (":path", "/chat"), (":authority", "localhost"), ("sec-websocket-version", "13"),
    ("sec-websocket-protocol", "chat")])
sock.sendall(conn.data_to_send())
buf, status, headers, ended = b"", None, {}, False
def step():
    global buf, status, headers, ended
    pump()
    for e in events:
        if isinstance(e, h2.events.ResponseReceived):
            headers = dict(e.headers); status = headers[":status"]
        elif isinstance(e, h2.events.DataReceived):
            buf += e.data; conn.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
        elif isinstance(e, h2.events.StreamEnded):
            ended = True
        # RFC 9113 section 8.1: NO_ERROR after a complete response only
        # stops a request body the server will not read.
        elif isinstance(e, h2.events.StreamReset) and e.error_code != 0:
            raise SystemExit(f"stream reset {e.error_code}")
    events.clear(); sock.sendall(conn.data_to_send())
while status is None:
    step()
if len(sys.argv) > 3:
    assert status == sys.argv[3], headers
    print("OK"); raise SystemExit
assert status == "200", headers
assert headers.get("sec-websocket-protocol") == "chat", headers
assert "sec-websocket-accept" not in headers, headers
got = []
for text in [b"hello over h2", b"x" * 300]:
    conn.send_data(sid, frame(1, text)); sock.sendall(conn.data_to_send())
    while (parsed := parse(buf)) is None:
        step()
    opcode, payload, buf = parsed
    assert opcode == 1 and payload == text, (opcode, payload[:40])
conn.send_data(sid, frame(8, struct.pack("!H", 1000))); sock.sendall(conn.data_to_send())
while (parsed := parse(buf)) is None:
    step()
opcode, payload, buf = parsed
assert opcode == 8 and payload[:2] == struct.pack("!H", 1000), (opcode, payload)
conn.end_stream(sid); sock.sendall(conn.data_to_send())
while not ended:
    step()
print("OK")
"#;

const H3_CLIENT: &str = r#"
import asyncio, ssl, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
port, cafile = int(sys.argv[1]), sys.argv[2]
class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic)
        self.buf, self.status, self.headers, self.ended = b"", None, {}, False
        self.changed = asyncio.Event()
    def quic_event_received(self, event):
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                self.headers = dict(e.headers); self.status = self.headers[b":status"]
            elif isinstance(e, DataReceived):
                self.buf += e.data
            if getattr(e, "stream_ended", False): self.ended = True
            self.changed.set()
    async def until(self, test):
        while not test():
            self.changed.clear(); await asyncio.wait_for(self.changed.wait(), 10)
async def main():
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost")
    config.load_verify_locations(cafile)
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Client) as c:
        for _ in range(50):
            if c.h3.received_settings is not None: break
            await asyncio.sleep(0.02)
        assert c.h3.received_settings.get(0x8) == 1, c.h3.received_settings
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"CONNECT"), (b":protocol", b"websocket"),
            (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"localhost"),
            (b"sec-websocket-version", b"13"), (b"sec-websocket-protocol", b"chat")])
        c.transmit()
        await c.until(lambda: c.status is not None)
        assert c.status == b"200", c.headers
        assert c.headers.get(b"sec-websocket-protocol") == b"chat", c.headers
        for text in [b"hello over h3", b"y" * 300]:
            c.h3.send_data(sid, frame(1, text), end_stream=False); c.transmit()
            await c.until(lambda: parse(c.buf) is not None)
            opcode, payload, c.buf = parse(c.buf)
            assert opcode == 1 and payload == text, (opcode, payload[:40])
        c.h3.send_data(sid, frame(8, struct.pack("!H", 1000)), end_stream=True); c.transmit()
        await c.until(lambda: parse(c.buf) is not None)
        opcode, payload, c.buf = parse(c.buf)
        assert opcode == 8, opcode
        await c.until(lambda: c.ended)
    print("OK")
asyncio.run(main())
"#;

struct Echo(Child);

impl Drop for Echo {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn python_has(modules: &str) -> bool {
    Command::new("python3")
        .args(["-c", &format!("import {modules}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn echo_server() -> (Echo, u16) {
    let mut child = Command::new("python3")
        .args(["-c", ECHO])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (Echo(child), line.trim().parse().unwrap())
}

/// Caph for `localhost` over TLS (HTTP/2) and QUIC (HTTP/3).
async fn proxy(site: &common::Site, echo: u16) -> (SocketAddr, SocketAddr) {
    let d = site.0.display();
    let caphfile = format!(
        "{{\n  https_port 8443\n}}\nlocalhost {{\n  tls {d}/cert.pem {d}/key.pem\n  proxy 127.0.0.1:{echo}\n}}\n"
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let quic = socket.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(caph_proxy::h3::endpoint(
        Arc::clone(&shared),
        socket,
        8443,
        stopped.clone(),
    ));
    tokio::spawn(accept_loop(shared, listener, 8443, true, stopped));
    (tcp, quic)
}

async fn client(script: &str, port: u16, cafile: &std::path::Path, extra: &[&str]) {
    let mut command = Command::new("python3");
    command
        .args(["-c", &format!("{FRAMES}{script}")])
        .arg(port.to_string())
        .arg(cafile)
        .args(extra);
    let output = tokio::time::timeout(Duration::from_secs(30), run(command))
        .await
        .expect("the client finished");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("OK"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn websockets_over_http2_extended_connect() {
    if !python_has("h2, websockets") {
        common::skip("python modules h2 and websockets (pip install h2 websockets)");
        return;
    }
    let site = site("ws-h2");
    let (_echo, port) = echo_server();
    block_on(async {
        let (tcp, _) = proxy(&site, port).await;
        client(H2_CLIENT, tcp.port(), &site.0.join("cert.pem"), &[]).await;
    });
}

#[test]
fn websockets_over_http3_extended_connect() {
    if !python_has("aioquic, websockets") {
        common::skip("python modules aioquic and websockets (pip install aioquic websockets)");
        return;
    }
    let site = site("ws-h3");
    let (_echo, port) = echo_server();
    block_on(async {
        let (_, quic) = proxy(&site, port).await;
        client(H3_CLIENT, quic.port(), &site.0.join("cert.pem"), &[]).await;
    });
}

/// An upstream that answers the upgrade without proving it read our key
/// (RFC 6455 section 4.1) is not a WebSocket server: 502, no tunnel.
#[test]
fn a_wrong_accept_from_the_upstream_fails_closed() {
    if !python_has("h2") {
        common::skip("python module h2 (pip install h2)");
        return;
    }
    let site = site("ws-bad-accept");
    block_on(async {
        let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = fake.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = fake.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        if caph_http::io::read_buf(&mut stream, &mut head)
                            .await
                            .unwrap_or(0)
                            == 0
                        {
                            return;
                        }
                    }
                    let reply = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bm90IHRoZSByaWdodCBoYXNo\r\n\r\n";
                    let _ = caph_http::io::write_all(&mut stream, reply).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        let (tcp, _) = proxy(&site, port).await;
        client(H2_CLIENT, tcp.port(), &site.0.join("cert.pem"), &["502"]).await;
    });
}
