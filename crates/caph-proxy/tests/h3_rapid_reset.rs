//! HTTP/3 "rapid reset" (the HTTP/2 CVE-2023-44487 pattern over QUIC): a
//! client opens request streams and cancels each at once. If the stream slot
//! came back before the request's handler ended, one connection could run
//! unbounded handlers and upstream connections. An independent client
//! (aioquic) sends requests with FIN followed by STOP_SENDING, staying within
//! the stream limit it is given; a slow upstream counts concurrent requests.
//! The proxy must keep them within the connection's stream limit (128),
//! cancel each handler (so the upstream connection closes), and end the
//! connection with H3_EXCESSIVE_LOAD once the cancel budget is spent.

mod common;

use std::{
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use caph_http::io::read_buf;
use common::{block_on, shared, site};
use tokio::{net::TcpListener, sync::watch};

/// The stream limit we advertise (`caph_quic::streams::Limits::max_bidi`).
const MAX_BIDI: usize = 128;

/// An upstream that reads each request and never answers, counting how
/// many are open at once. A closed connection (the proxy gave up) counts down.
async fn slow_upstream() -> (std::net::SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (open, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (o, p) = (Arc::clone(&open), Arc::clone(&peak));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (open, peak) = (Arc::clone(&o), Arc::clone(&p));
            tokio::spawn(async move {
                let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let mut buf = Vec::new();
                while read_buf(&mut stream, &mut buf).await.unwrap_or(0) > 0 {}
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, open, peak)
}

const ATTACK: &str = r#"
import asyncio, ssl, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3 import exceptions as h3_exceptions
from aioquic.h3.connection import H3_ALPN, H3Connection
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
    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.closed = event.error_code
            print("reason", event.error_code, event.frame_type, repr(event.reason_phrase), file=sys.stderr)
        for _ in self.h3.handle_event(event):
            pass

async def main(port, count, delay):
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                               verify_mode=ssl.CERT_NONE, server_name="localhost")
    sent = 0
    async with connect("127.0.0.1", port, configuration=config,
                       create_protocol=Client, wait_connected=True) as client:
        is_closing = getattr(client._quic, "is_closing", lambda: False)
        for _ in range(count):
            if client.closed is not None or is_closing():
                break
            stream = client._quic.get_next_available_stream_id()
            # Stay within the stream limit we are given: the only lever left
            # is cancelling fast.
            waited = 0
            while stream // 4 >= client._quic._remote_max_streams_bidi and client.closed is None and not is_closing():
                await asyncio.sleep(0.001)
                waited += 1
                if waited == 3000:
                    print("stalled at", stream, "limit", client._quic._remote_max_streams_bidi, file=sys.stderr)
                    print(sent, "stalled")
                    return
            if client.closed is not None or is_closing():
                break
            try:
                client.h3.send_headers(stream, [
                    (b":method", b"GET"), (b":scheme", b"https"),
                    (b":authority", b"localhost"), (b":path", b"/upload/slow"),
                ], end_stream=True)
            except CLOSING_ERRORS:
                break
            if delay:
                client.transmit()
                await asyncio.sleep(delay)  # let the handler reach the upstream
            if client.closed is not None or is_closing():
                break
            client._quic.stop_stream(stream, 0x10c)  # H3_REQUEST_CANCELLED
            client.transmit()
            sent += 1
            await asyncio.sleep(0.001)
        for _ in range(250):
            if client.closed is not None:
                break
            await asyncio.sleep(0.02)
        print(sent, client.closed)

asyncio.run(main(int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])))
"#;

struct Attack {
    sent: String,
    closed: String,
    peak: usize,
    report: String,
}

/// One attack against a fresh proxy: `count` requests, each cancelled with
/// STOP_SENDING `delay` seconds after it was sent.
async fn attack(count: usize, delay: f64) -> Attack {
    // The two attack scenarios run in parallel. Each needs its own certificate
    // directory: Site::drop must not remove the other scenario's key or files.
    let site = site(&format!("h3-rapid-reset-{count}-{}", delay.to_bits()));
    let (upstream, open, peak) = slow_upstream().await;
    let shared = shared(&site, upstream);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(caph_proxy::h3::endpoint(shared, socket, 8443, stopped));

    let mut client = Command::new("python3");
    client.args([
        "-c",
        ATTACK,
        &port.to_string(),
        &count.to_string(),
        &delay.to_string(),
    ]);
    let output = tokio::time::timeout(Duration::from_secs(120), common::run(client))
        .await
        .expect("attack client finished");
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let report = format!(
        "{stdout} | {} | open upstream now {}",
        String::from_utf8_lossy(&output.stderr).trim(),
        open.load(Ordering::SeqCst)
    );
    assert!(output.status.success(), "attack client failed: {report}");
    let (sent, closed) = stdout.split_once(' ').expect("sent and close code");
    Attack {
        sent: sent.to_owned(),
        closed: closed.to_owned(),
        peak: peak.load(Ordering::SeqCst),
        report,
    }
}

fn have_aioquic() -> bool {
    Command::new("python3")
        .args(["-c", "import aioquic"])
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn requests_cancelled_in_their_own_packet_never_start() {
    if !have_aioquic() {
        common::skip("aioquic is not installed (pip install aioquic)");
        return;
    }
    block_on(async {
        let result = attack(1000, 0.0).await;
        assert_eq!(result.peak, 0, "no handler started: {}", result.report);
        // 0x107: H3_EXCESSIVE_LOAD, the same budget as HTTP/2's resets.
        assert_eq!(
            result.closed, "263",
            "abusive connection closed: {}",
            result.report
        );
    });
}

#[test]
fn cancelled_running_requests_stay_within_the_stream_limit() {
    if !have_aioquic() {
        common::skip("aioquic is not installed (pip install aioquic)");
        return;
    }
    block_on(async {
        let result = attack(1000, 0.005).await;
        assert!(
            result.peak > 0,
            "handlers reached the upstream: {}",
            result.report
        );
        assert!(
            result.peak <= MAX_BIDI,
            "{} upstream requests at once from one connection ({} sent): {}",
            result.peak,
            result.sent,
            result.report
        );
        assert_eq!(
            result.closed, "263",
            "abusive connection closed: {}",
            result.report
        );
    });
}
