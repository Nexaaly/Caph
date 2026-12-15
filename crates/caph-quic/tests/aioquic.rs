//! Interoperability with an independent QUIC implementation: aioquic (a
//! dev-only Python package) connects over real UDP and echoes data through
//! concurrent streams. Skipped when aioquic is not installed.
//!
//! The server here is the sans-IO crate driven by a plain blocking socket:
//! route each datagram, run timers, then drain every connection's output.

use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use caph_quic::{
    conn::{CidEvent, Config, Connection},
    endpoint::{Route, Router},
    retry::RetryTokens,
    streams::Read,
};
use caph_tls::{CertStore, Certs, config, selfsigned, store::certified_key};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn server_config() -> Arc<Config> {
    let store = Arc::new(CertStore::new());
    let issued = selfsigned::generate(&["quic.test"], Duration::from_secs(3600), &[]).unwrap();
    let key = certified_key(
        vec![CertificateDer::from(issued.cert_der)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
    )
    .unwrap();
    let mut certs = Certs::default();
    certs.insert("quic.test", key);
    store.replace_files(certs);
    Arc::new(Config::new(config::server_config(store, &[b"h3"]).unwrap()))
}

/// Drops every `nth` datagram in each direction when non-zero, to exercise
/// loss recovery.
#[derive(Clone, Copy)]
struct Loss {
    inbound: u32,
    outbound: u32,
}

impl Loss {
    const NONE: Loss = Loss {
        inbound: 0,
        outbound: 0,
    };
}

fn drop_this(nth: u32, counter: &mut u32) -> bool {
    *counter += 1;
    nth != 0 && (*counter).is_multiple_of(nth)
}

/// Echoes every bidirectional stream back once the client finishes it.
/// Returns `(retries_sent, retried_connections_accepted)`.
fn serve(
    socket: UdpSocket,
    config: Arc<Config>,
    stop: Arc<AtomicBool>,
    loss: Loss,
    require_retry: bool,
) -> (usize, usize) {
    let (mut received, mut sent) = (0, 0);
    let (mut retries_sent, mut retried_accepted) = (0, 0);
    let mut router = Router::new();
    let mut retry_tokens = RetryTokens::new(Instant::now());
    let mut connections: HashMap<u64, Connection> = HashMap::new();
    let mut echoes: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    let mut next = 0;
    let mut buf = vec![0u8; 65_536];
    let mut out = Vec::new();
    let mut scratch = vec![0u8; 65_536];
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let wake = connections
            .values()
            .filter_map(Connection::poll_timeout)
            .min();
        let wait = wake.map_or(Duration::from_millis(20), |at| {
            at.saturating_duration_since(now)
        });
        socket
            .set_read_timeout(Some(
                wait.clamp(Duration::from_millis(1), Duration::from_millis(20)),
            ))
            .unwrap();
        if let Ok((n, remote)) = socket.recv_from(&mut buf)
            && !drop_this(loss.inbound, &mut received)
        {
            let now = Instant::now();
            match router.route_with_retry(
                &buf[..n],
                remote,
                &config.reset_key,
                &mut retry_tokens,
                require_retry,
                now,
            ) {
                Route::Connection(handle) => {
                    if let Some(conn) = connections.get_mut(&handle) {
                        conn.handle_datagram(remote, &mut buf[..n], now);
                    }
                }
                Route::Accept {
                    original_dcid,
                    retry_scid,
                    client_scid,
                } => {
                    let local = match retry_scid {
                        Some(ref rscid) => router.fresh_cid_avoiding(rscid),
                        None => router.fresh_cid(),
                    };
                    let mut conn = match retry_scid {
                        Some(retry_scid) => {
                            retried_accepted += 1;
                            Connection::new_after_retry(
                                config.clone(),
                                remote,
                                original_dcid,
                                retry_scid,
                                client_scid,
                                local,
                                now,
                            )
                            .unwrap()
                        }
                        None => Connection::new(
                            config.clone(),
                            remote,
                            original_dcid,
                            client_scid,
                            local,
                            now,
                        )
                        .unwrap(),
                    };
                    router.insert(local, next);
                    router.insert_initial(conn.initial_dcid(), remote, next);
                    conn.handle_datagram(remote, &mut buf[..n], now);
                    connections.insert(next, conn);
                    next += 1;
                }
                Route::Respond(bytes) => {
                    if bytes.first().is_some_and(|b| b & 0xf0 == 0xf0) {
                        retries_sent += 1;
                    }
                    socket.send_to(&bytes, remote).unwrap();
                }
                Route::Drop => {}
            }
        }
        let now = Instant::now();
        for (&handle, conn) in &mut connections {
            if conn.poll_timeout().is_some_and(|at| at <= now) {
                conn.handle_timeout(now);
            }
            let streams = conn.streams();
            while let Some(id) = streams.accept_bidi() {
                echoes.insert((handle, id), Vec::new());
            }
            let readable: Vec<u64> = streams.take_readable().collect();
            for id in readable {
                loop {
                    match streams.read(id, &mut scratch) {
                        Some(Read::Data(n)) => echoes
                            .entry((handle, id))
                            .or_default()
                            .extend_from_slice(&scratch[..n]),
                        Some(Read::Finished) => {
                            let data = echoes.remove(&(handle, id)).unwrap_or_default();
                            assert!(streams.write(id, &data));
                            streams.finish(id);
                            break;
                        }
                        _ => break,
                    }
                }
            }
            for event in conn.take_cid_events() {
                match event {
                    CidEvent::Issued(id) => router.insert(id, handle),
                    CidEvent::Retired(id) => router.remove(&id),
                }
            }
            while let Some(to) = conn.poll_transmit(now, &mut out) {
                if !drop_this(loss.outbound, &mut sent) {
                    socket.send_to(&out, to).unwrap();
                }
            }
        }
        connections.retain(|_, conn| {
            if conn.is_closed() {
                for id in conn.local_cids() {
                    router.remove(&id);
                }
            }
            !conn.is_closed()
        });
    }
    (retries_sent, retried_accepted)
}

const CLIENT: &str = r#"
import asyncio, ssl, sys
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

async def echo(client, size, seed):
    reader, writer = await client.create_stream()
    payload = bytes((i * 7 + seed) % 251 for i in range(size))
    writer.write(payload)
    writer.write_eof()
    data = await reader.read()
    assert data == payload, (size, len(data))
    return len(data)

async def main(port):
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="quic.test")
    config.verify_mode = ssl.CERT_NONE
    async with connect("127.0.0.1", port, configuration=config) as client:
        sizes = [0, 1, 1200, 70_000, 1_000_000]
        results = await asyncio.gather(*(echo(client, s, i) for i, s in enumerate(sizes)))
        await client.ping()
        print("OK", sum(results))

asyncio.run(asyncio.wait_for(main(int(sys.argv[1])), 30))
"#;

fn echo_with_aioquic(loss: Loss, require_retry: bool) {
    if !Command::new("python3")
        .args(["-c", "import aioquic"])
        .status()
        .is_ok_and(|s| s.success())
    {
        skip("aioquic is not installed (pip install aioquic)");
        return;
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let stop = stop.clone();
        std::thread::spawn(move || serve(socket, server_config(), stop, loss, require_retry))
    };
    let output = Command::new("python3")
        .args(["-c", CLIENT, &addr.port().to_string()])
        .output()
        .unwrap();
    stop.store(true, Ordering::Relaxed);
    let (retries_sent, retried_accepted) = server.join().expect("server thread");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "client failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        stdout.trim(),
        format!("OK {}", 1 + 1200 + 70_000 + 1_000_000)
    );
    if require_retry {
        assert!(retries_sent >= 1, "expected at least one Retry packet sent");
        assert_eq!(
            retried_accepted, 1,
            "expected aioquic connection accepted after Retry"
        );
    }
}

#[test]
fn aioquic_echoes_through_concurrent_streams() {
    echo_with_aioquic(Loss::NONE, false);
}

#[test]
fn aioquic_echoes_despite_lost_datagrams_both_ways() {
    echo_with_aioquic(
        Loss {
            inbound: 11,
            outbound: 7,
        },
        false,
    );
}

#[test]
fn aioquic_completes_handshake_and_streams_across_mandatory_retry() {
    echo_with_aioquic(Loss::NONE, true);
}

/// A test that needs an external tool (curl, h2spec, Pebble, reference
/// codecs, ...) calls this instead of running when the tool is missing. With
/// `CAPH_REQUIRE_TOOLS=1`, which `tools/gate.sh` sets, a missing tool fails
/// the test instead: a release is never built on a silently skipped test.
fn skip(reason: &str) {
    if std::env::var_os("CAPH_REQUIRE_TOOLS").is_some_and(|v| v == "1") {
        panic!("{reason} (CAPH_REQUIRE_TOOLS=1: every tool-based test must run)");
    }
    eprintln!("skipped: {reason}");
}
