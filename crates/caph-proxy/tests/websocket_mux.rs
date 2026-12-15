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

/// Starts Caph serving `localhost` over TLS (HTTP/2) and QUIC (HTTP/3) with
/// custom site directives.
async fn proxy_with(site: &common::Site, body: &str) -> (SocketAddr, SocketAddr) {
    let d = site.0.display();
    let caphfile = format!(
        "{{\n  https_port 8443\n}}\nlocalhost {{\n  tls {d}/cert.pem {d}/key.pem\n{body}\n}}\n"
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

/// Checks extended CONNECT responses on one H2 connection: args after cafile
/// are `path=status[|proxy_status_sub[|body]]` specs, plus optional `@max_ms`
/// elapsed bound per request.
const H2_CHECK_RESPONSES: &str = r#"
import socket, ssl, sys, time
import h2.connection, h2.config, h2.events
port, cafile = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=cafile); ctx.set_alpn_protocols(["h2"])
sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost")
sock.settimeout(10)
conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
conn.initiate_connection(); sock.sendall(conn.data_to_send())
events = []
def pump():
    data = sock.recv(65536)
    assert data, "proxy closed connection"
    events.extend(conn.receive_data(data)); sock.sendall(conn.data_to_send())
while conn.remote_settings.enable_connect_protocol != 1:
    pump()
for spec in sys.argv[3:]:
    max_ms = None
    if "@" in spec:
        spec, ms = spec.rsplit("@", 1)
        max_ms = float(ms)
    path, expected = spec.split("=", 1)
    parts = expected.split("|")
    want_status = parts[0]
    want_ps = parts[1] if len(parts) > 1 and parts[1] else None
    want_body = parts[2].encode() if len(parts) > 2 and parts[2] else None
    want_allow = parts[3] if len(parts) > 3 and parts[3] else None
    sid = conn.get_next_available_stream_id()
    t0 = time.monotonic()
    conn.send_headers(sid, [
        (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
        (":path", path), (":authority", "localhost"),
        ("sec-websocket-version", "13"), ("accept-encoding", "gzip"),
    ])
    sock.sendall(conn.data_to_send())
    status, headers, body, ended = None, {}, b"", False
    while not ended:
        pump()
        for e in events:
            if getattr(e, "stream_id", None) != sid:
                continue
            if isinstance(e, h2.events.ResponseReceived):
                headers = dict(e.headers); status = headers[":status"]
            elif isinstance(e, h2.events.DataReceived):
                body += e.data; conn.acknowledge_received_data(e.flow_controlled_length, sid)
            elif isinstance(e, h2.events.StreamEnded):
                ended = True
            elif isinstance(e, h2.events.StreamReset) and e.error_code != 0:
                raise SystemExit(f"{path}: unexpected stream reset {e.error_code}")
        events.clear(); sock.sendall(conn.data_to_send())
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert status == want_status, (path, status, headers)
    if want_ps is not None:
        assert want_ps in headers.get("proxy-status", ""), (path, headers)
    if want_body is not None:
        assert body == want_body, (path, body)
    if want_allow is not None:
        assert headers.get("allow") == want_allow, (path, headers)
    if max_ms is not None:
        assert elapsed_ms < max_ms, f"{path} took {elapsed_ms:.1f}ms >= {max_ms}ms"
print("OK")
"#;

/// Same response checks over HTTP/3 (aioquic).
const H3_CHECK_RESPONSES: &str = r#"
import asyncio, sys, time
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamReset
port, cafile = int(sys.argv[1]), sys.argv[2]
class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic)
        self.streams = {}; self.resets = {}; self.changed = asyncio.Event()
    def quic_event_received(self, event):
        if isinstance(event, StreamReset):
            self.resets[event.stream_id] = event.error_code
            self.changed.set()
        for e in self.h3.handle_event(event):
            st = self.streams.setdefault(e.stream_id, {"headers": {}, "body": b"", "ended": False})
            if isinstance(e, HeadersReceived):
                st["headers"] = dict(e.headers)
            elif isinstance(e, DataReceived):
                st["body"] += e.data
            if getattr(e, "stream_ended", False):
                st["ended"] = True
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
        for spec in sys.argv[3:]:
            max_ms = None
            if "@" in spec:
                spec, ms = spec.rsplit("@", 1)
                max_ms = float(ms)
            path, expected = spec.split("=", 1)
            parts = expected.split("|")
            want_status = parts[0].encode()
            want_ps = parts[1].encode() if len(parts) > 1 and parts[1] else None
            want_body = parts[2].encode() if len(parts) > 2 and parts[2] else None
            want_allow = parts[3].encode() if len(parts) > 3 and parts[3] else None
            sid = c._quic.get_next_available_stream_id()
            t0 = time.monotonic()
            c.h3.send_headers(sid, [
                (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
                (b":path", path.encode()), (b":authority", b"localhost"),
                (b"sec-websocket-version", b"13"), (b"accept-encoding", b"gzip"),
            ])
            c.transmit()
            await c.until(lambda: c.streams.get(sid, {}).get("ended") or sid in c.resets)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            assert sid not in c.resets, (path, f"unexpected reset {hex(c.resets[sid])}")
            st = c.streams[sid]
            headers = st["headers"]
            assert headers.get(b":status") == want_status, (path, headers)
            if want_ps is not None:
                assert want_ps in headers.get(b"proxy-status", b""), (path, headers)
            if want_body is not None:
                assert st["body"] == want_body, (path, st["body"])
            if want_allow is not None:
                assert headers.get(b"allow") == want_allow, (path, headers)
            if max_ms is not None:
                assert elapsed_ms < max_ms, f"{path} took {elapsed_ms:.1f}ms >= {max_ms}ms"
    print("OK")
asyncio.run(main())
"#;

/// Sends malformed extended CONNECT field blocks over H2 and asserts every
/// stream is reset with PROTOCOL_ERROR (1) at framing.
const H2_MALFORMED_EXTENDED_CONNECT: &str = r#"
import socket, ssl, sys
import h2.connection, h2.config, h2.events
port, cafile = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=cafile); ctx.set_alpn_protocols(["h2"])
sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost")
sock.settimeout(10)
cfg = h2.config.H2Configuration(
    client_side=True, header_encoding="utf-8", validate_outbound_headers=False
)
conn = h2.connection.H2Connection(cfg)
conn.initiate_connection(); sock.sendall(conn.data_to_send())
events = []
def pump():
    data = sock.recv(65536)
    assert data, "proxy closed connection"
    events.extend(conn.receive_data(data)); sock.sendall(conn.data_to_send())
while conn.remote_settings.enable_connect_protocol != 1:
    pump()
cases = [
    ("missing version", [
        (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
        (":path", "/ws"), (":authority", "localhost"),
    ]),
    ("wrong version", [
        (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
        (":path", "/ws"), (":authority", "localhost"), ("sec-websocket-version", "8"),
    ]),
    ("duplicate version", [
        (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
        (":path", "/ws"), (":authority", "localhost"),
        ("sec-websocket-version", "13"), ("sec-websocket-version", "13"),
    ]),
    ("missing authority with host", [
        (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
        (":path", "/ws"), ("host", "localhost"), ("sec-websocket-version", "13"),
    ]),
    ("sec-websocket-key present", [
        (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
        (":path", "/ws"), (":authority", "localhost"),
        ("sec-websocket-version", "13"), ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ]),
    ("unsupported protocol", [
        (":method", "CONNECT"), (":protocol", "webtransport"), (":scheme", "https"),
        (":path", "/ws"), (":authority", "localhost"), ("sec-websocket-version", "13"),
    ]),
]
for name, headers in cases:
    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, headers)
    sock.sendall(conn.data_to_send())
    reset = None
    while reset is None:
        pump()
        for e in events:
            if isinstance(e, h2.events.StreamReset) and e.stream_id == sid:
                reset = e.error_code
            elif isinstance(e, h2.events.ResponseReceived) and e.stream_id == sid:
                raise SystemExit(f"{name}: unexpectedly answered {e.headers}")
        events.clear()
    assert reset == 1, f"{name}: expected PROTOCOL_ERROR (1), got {reset}"
print("OK")
"#;

/// Sends malformed extended CONNECT field blocks over H3 and asserts every
/// stream is reset with H3_MESSAGE_ERROR (0x10e) at framing.
const H3_MALFORMED_EXTENDED_CONNECT: &str = r#"
import asyncio, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamReset
port, cafile = int(sys.argv[1]), sys.argv[2]
class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic)
        self.resets = {}; self.responses = {}; self.changed = asyncio.Event()
    def quic_event_received(self, event):
        if isinstance(event, StreamReset):
            self.resets[event.stream_id] = event.error_code
            self.changed.set()
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                self.responses[e.stream_id] = dict(e.headers)
                self.changed.set()
    async def until(self, test):
        while not test():
            self.changed.clear(); await asyncio.wait_for(self.changed.wait(), 10)
async def main():
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost")
    config.load_verify_locations(cafile)
    cases = [
        ("missing version", [
            (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
            (b":path", b"/ws"), (b":authority", b"localhost"),
        ]),
        ("wrong version", [
            (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
            (b":path", b"/ws"), (b":authority", b"localhost"), (b"sec-websocket-version", b"8"),
        ]),
        ("duplicate version", [
            (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
            (b":path", b"/ws"), (b":authority", b"localhost"),
            (b"sec-websocket-version", b"13"), (b"sec-websocket-version", b"13"),
        ]),
        ("missing authority with host", [
            (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
            (b":path", b"/ws"), (b"host", b"localhost"), (b"sec-websocket-version", b"13"),
        ]),
        ("sec-websocket-key present", [
            (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
            (b":path", b"/ws"), (b":authority", b"localhost"),
            (b"sec-websocket-version", b"13"), (b"sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ]),
        ("unsupported protocol", [
            (b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"),
            (b":path", b"/ws"), (b":authority", b"localhost"), (b"sec-websocket-version", b"13"),
        ]),
    ]
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Client) as c:
        for _ in range(50):
            if c.h3.received_settings is not None: break
            await asyncio.sleep(0.02)
        for name, headers in cases:
            sid = c._quic.get_next_available_stream_id()
            c.h3.send_headers(sid, headers)
            c.transmit()
            await c.until(lambda: sid in c.resets or sid in c.responses)
            assert sid not in c.responses, f"{name}: unexpectedly answered {c.responses[sid]}"
            assert c.resets[sid] == 0x10e, f"{name}: expected H3_MESSAGE_ERROR (0x10e), got {hex(c.resets[sid])}"
    print("OK")
asyncio.run(main())
"#;

/// Opens an H2 extended CONNECT tunnel, exchanges one frame, then stays silent
/// until the route's idle timeout closes the stream cleanly (END_STREAM + NO_ERROR).
const H2_IDLE_TIMEOUT: &str = r#"
import socket, ssl, sys
import h2.connection, h2.config, h2.events
port, cafile = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=cafile); ctx.set_alpn_protocols(["h2"])
sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost")
sock.settimeout(10)
conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
conn.initiate_connection(); sock.sendall(conn.data_to_send())
events = []
def pump():
    data = sock.recv(65536)
    assert data, "proxy closed connection"
    events.extend(conn.receive_data(data)); sock.sendall(conn.data_to_send())
while conn.remote_settings.enable_connect_protocol != 1:
    pump()
sid = conn.get_next_available_stream_id()
conn.send_headers(sid, [
    (":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"),
    (":path", "/chat"), (":authority", "localhost"),
    ("sec-websocket-version", "13"), ("sec-websocket-protocol", "chat"),
])
sock.sendall(conn.data_to_send())
buf, status, ended, resets = b"", None, False, []
def step():
    global buf, status, ended
    pump()
    for e in events:
        if isinstance(e, h2.events.ResponseReceived):
            status = dict(e.headers)[":status"]
        elif isinstance(e, h2.events.DataReceived):
            buf += e.data; conn.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
        elif isinstance(e, h2.events.StreamEnded):
            ended = True
        elif isinstance(e, h2.events.StreamReset):
            resets.append(e.error_code)
    events.clear(); sock.sendall(conn.data_to_send())
while status is None:
    step()
assert status == "200", status
conn.send_data(sid, frame(1, b"hi-h2")); sock.sendall(conn.data_to_send())
while (parsed := parse(buf)) is None:
    step()
opcode, payload, buf = parsed
assert opcode == 1 and payload == b"hi-h2", (opcode, payload)
# Go silent: idle timeout must end the stream with END_STREAM and never INTERNAL_ERROR.
while not ended:
    step()
assert all(code == 0 for code in resets), f"unexpected stream reset codes: {resets}"
print("OK")
"#;

/// Same idle-timeout test over HTTP/3 (aioquic).
const H3_IDLE_TIMEOUT: &str = r#"
import asyncio, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamReset, StopSendingReceived
port, cafile = int(sys.argv[1]), sys.argv[2]
class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic)
        self.buf, self.status, self.ended = b"", None, False
        self.resets, self.stops = [], []
        self.changed = asyncio.Event()
    def quic_event_received(self, event):
        if isinstance(event, StreamReset):
            self.resets.append((event.stream_id, event.error_code))
            self.changed.set()
        elif isinstance(event, StopSendingReceived):
            self.stops.append((event.stream_id, event.error_code))
            self.changed.set()
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                self.status = dict(e.headers)[b":status"]
            elif isinstance(e, DataReceived):
                self.buf += e.data
            if getattr(e, "stream_ended", False):
                self.ended = True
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
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [
            (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
            (b":path", b"/chat"), (b":authority", b"localhost"),
            (b"sec-websocket-version", b"13"), (b"sec-websocket-protocol", b"chat"),
        ])
        c.transmit()
        await c.until(lambda: c.status is not None)
        assert c.status == b"200", c.status
        c.h3.send_data(sid, frame(1, b"hi-h3"), end_stream=False); c.transmit()
        await c.until(lambda: parse(c.buf) is not None)
        opcode, payload, c.buf = parse(c.buf)
        assert opcode == 1 and payload == b"hi-h3", (opcode, payload)
        # Go silent: idle timeout must close with FIN + optional STOP_SENDING(H3_NO_ERROR),
        # never StreamReset(H3_INTERNAL_ERROR).
        await c.until(lambda: c.ended or bool(c.resets))
        assert c.ended, f"expected clean FIN on idle timeout, resets={c.resets}"
        assert not c.resets, f"unexpected H3 stream reset on idle timeout: {c.resets}"
        assert all(code == 0x100 for _, code in c.stops), f"unexpected STOP_SENDING: {c.stops}"
    print("OK")
asyncio.run(main())
"#;

#[test]
fn extended_connect_rejects_non_101_2xx_and_relays_403_over_h2_and_h3() {
    if !python_has("h2, aioquic") {
        common::skip("python modules h2 and aioquic (pip install h2 aioquic)");
        return;
    }
    let site = site("ws-non-101-2xx");
    block_on(async {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = up.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        if caph_http::io::read_buf(&mut stream, &mut buf)
                            .await
                            .unwrap_or(0)
                            == 0
                        {
                            return;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let reply: Vec<u8> = if head.starts_with("GET /ok200 ") {
                        // Body >= 512 bytes (default `encode` minimum_length) so
                        // `encode gzip` would compress it if not intercepted as 502.
                        let payload = "compressible-text-".repeat(40);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        )
                        .into_bytes()
                    } else if head.starts_with("GET /ok204 ") {
                        b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()
                    } else {
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\ndenied".to_vec()
                    };
                    let _ = caph_http::io::write_all(&mut stream, &reply).await;
                });
            }
        });
        // Enable `encode gzip` too, verifying non-101 2xx is turned into 502
        // before response compression or relaying.
        let (tcp, quic) = proxy_with(
            &site,
            &format!("  encode gzip\n  proxy 127.0.0.1:{up_port}"),
        )
        .await;
        let ca = site.0.join("cert.pem");
        let args = [
            "/ok200=502|http_upgrade_failed",
            "/ok204=502|http_upgrade_failed",
            "/deny=403||denied",
        ];
        client(H2_CHECK_RESPONSES, tcp.port(), &ca, &args).await;
        client(H3_CHECK_RESPONSES, quic.port(), &ca, &args).await;
    });
}

#[test]
fn extended_connect_to_local_routes_returns_405_without_discard_stall() {
    if !python_has("h2, aioquic") {
        common::skip("python modules h2 and aioquic (pip install h2 aioquic)");
        return;
    }
    let site = site("ws-local-405");
    std::fs::write(site.0.join("index.txt"), "static file body").unwrap();
    block_on(async {
        let d = site.0.display();
        let (tcp, quic) = proxy_with(
            &site,
            &format!(
                "  respond /resp 200 \"local-ok\"\n  redirect /redir /elsewhere 302\n  files {d}"
            ),
        )
        .await;
        let ca = site.0.join("cert.pem");
        // Each rejection must be immediate (< 150 ms), proving extended CONNECT
        // skips the 250 ms `discard_body` wait, and carry RFC 9110 `Allow`.
        let args = [
            "/resp=405|||GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS@150",
            "/index.txt=405|||GET, HEAD@150",
            "/redir=405|||GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS@150",
        ];
        client(H2_CHECK_RESPONSES, tcp.port(), &ca, &args).await;
        client(H3_CHECK_RESPONSES, quic.port(), &ca, &args).await;
    });
}

#[test]
fn malformed_extended_connect_rejected_at_framing_before_upstream() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    if !python_has("h2, aioquic") {
        common::skip("python modules h2 and aioquic (pip install h2 aioquic)");
        return;
    }
    let site = site("ws-malformed-ec");
    block_on(async {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((_stream, _)) = up.accept().await {
                hits2.fetch_add(1, Ordering::SeqCst);
            }
        });
        let (tcp, quic) = proxy_with(&site, &format!("  cache\n  proxy 127.0.0.1:{up_port}")).await;
        let ca = site.0.join("cert.pem");
        client(H2_MALFORMED_EXTENDED_CONNECT, tcp.port(), &ca, &[]).await;
        client(H3_MALFORMED_EXTENDED_CONNECT, quic.port(), &ca, &[]).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "malformed extended CONNECT must be rejected at framing before upstream"
        );
    });
}

#[test]
fn extended_connect_idle_timeout_closes_cleanly_over_h2_and_h3() {
    if !python_has("h2, aioquic, websockets") {
        common::skip("python modules h2, aioquic, and websockets");
        return;
    }
    let site = site("ws-idle-mux");
    let (_echo, port) = echo_server();
    block_on(async {
        let (tcp, quic) = proxy_with(
            &site,
            &format!("  proxy 127.0.0.1:{port} {{\n    timeout {{\n      idle 150ms\n    }}\n  }}"),
        )
        .await;
        let ca = site.0.join("cert.pem");
        client(H2_IDLE_TIMEOUT, tcp.port(), &ca, &[]).await;
        client(H3_IDLE_TIMEOUT, quic.port(), &ca, &[]).await;
    });
}

#[test]
fn extended_connect_to_h2_upstream_returns_502_http_upgrade_failed() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    if !python_has("h2, aioquic") {
        common::skip("python modules h2 and aioquic (pip install h2 aioquic)");
        return;
    }
    let site = site("ws-h2up-502");
    block_on(async {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((_stream, _)) = up.accept().await {
                hits2.fetch_add(1, Ordering::SeqCst);
            }
        });
        let (tcp, quic) = proxy_with(&site, &format!("  proxy h2c://127.0.0.1:{up_port}")).await;
        let ca = site.0.join("cert.pem");
        let args = ["/ws=502|http_upgrade_failed@150"];
        client(H2_CHECK_RESPONSES, tcp.port(), &ca, &args).await;
        client(H3_CHECK_RESPONSES, quic.port(), &ca, &args).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "extended CONNECT must fail closed before dialing h2up"
        );
    });
}
