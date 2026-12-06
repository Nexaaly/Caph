//! gRPC through the proxy, checked by gRPC's own interoperability suite
//! (grpc-go's `interop/client` and `interop/server`): a real gRPC client
//! talks HTTP/2 over TLS to Caph, which relays each call to a real gRPC
//! server over cleartext HTTP/2 (`h2c://`) or HTTP/2 over TLS (`transport
//! http2`). The cases cover unary calls, client, server and bidirectional
//! streaming, empty streams, deadlines, cancellation, status codes and
//! messages, custom metadata in headers and trailers, and trailers-only
//! errors (`unimplemented_method`).
//!
//! Dev-only tools: `go install google.golang.org/grpc/interop/server@latest`
//! and `.../interop/client@latest`, renamed `grpc-interop-server` and
//! `grpc-interop-client` in ~/go/bin (or set GRPC_INTEROP_SERVER and
//! GRPC_INTEROP_CLIENT).

mod common;

use std::{
    net::{SocketAddr, TcpListener as StdListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use caph_codec::base64::pem;
use caph_proxy::{Shared, accept_loop};
use common::{block_on, go_tool, run, site};
use tokio::{net::TcpListener, sync::watch};

/// Every interop case that needs no cloud credentials or compression flags.
const CASES: &[&str] = &[
    "empty_unary",
    "large_unary",
    "client_streaming",
    "server_streaming",
    "ping_pong",
    "empty_stream",
    "timeout_on_sleeping_server",
    "cancel_after_begin",
    "cancel_after_first_response",
    "status_code_and_message",
    "special_status_message",
    "custom_metadata",
    "unimplemented_method",
    "unimplemented_service",
];

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts the interop server (TLS with `tls` = (cert, key) files) and waits
/// until it accepts connections.
async fn interop_server(tool: &Path, tls: Option<(&Path, &Path)>) -> (Server, u16) {
    let port = free_port();
    let mut command = Command::new(tool);
    command
        .arg(format!("-port={port}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match tls {
        Some((cert, key)) => {
            command
                .arg("-use_tls=true")
                .arg(format!("-tls_cert_file={}", cert.display()))
                .arg(format!("-tls_key_file={}", key.display()));
        }
        None => {
            command.arg("-use_tls=false");
        }
    }
    let server = Server(command.spawn().unwrap());
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return (server, port);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the interop server did not start");
}

/// Serves `localhost` over TLS (HTTP/2) with one `proxy` route.
async fn proxy(site_dir: &Path, proxy_line: &str) -> SocketAddr {
    let d = site_dir.display();
    let caphfile = format!(
        "{{\n  https_port 8443\n}}\nlocalhost {{\n  tls {d}/cert.pem {d}/key.pem\n  {proxy_line}\n}}\n"
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8443,
        true,
        stopped,
    ));
    addr
}

/// Runs one interop case through the proxy; returns why it failed.
async fn case(client: &Path, addr: SocketAddr, ca: &Path, name: &str) -> Result<(), String> {
    let mut command = Command::new(client);
    command.args([
        "-server_host=127.0.0.1",
        &format!("-server_port={}", addr.port()),
        "-use_tls=true",
        // grpc-go reads -ca_file only with -use_test_ca=true.
        "-use_test_ca=true",
        &format!("-ca_file={}", ca.display()),
        "-server_host_override=localhost",
        &format!("-test_case={name}"),
    ]);
    let output = tokio::time::timeout(Duration::from_secs(60), run(command))
        .await
        .map_err(|_| format!("{name}: timed out"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{name}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn tools() -> Option<(PathBuf, PathBuf)> {
    let server = go_tool("grpc-interop-server");
    let client = go_tool("grpc-interop-client");
    if !(server.exists() || common::have(server.to_str()?, "-help"))
        || !(client.exists() || common::have(client.to_str()?, "-help"))
    {
        common::skip(
            "no grpc-interop-server/client (go install google.golang.org/grpc/interop/{server,client}@latest, renamed)",
        );
        return None;
    }
    Some((server, client))
}

async fn all_cases(client: &Path, addr: SocketAddr, ca: &Path) {
    let mut failures = Vec::new();
    for name in CASES {
        if let Err(why) = case(client, addr, ca, name).await {
            failures.push(why);
        }
    }
    assert!(
        failures.is_empty(),
        "failed cases:\n{}",
        failures.join("\n")
    );
}

#[test]
fn grpc_interop_over_h2c_upstream() {
    let Some((server_tool, client_tool)) = tools() else {
        return;
    };
    let site = site("grpc-h2c");
    block_on(async {
        let (_server, port) = interop_server(&server_tool, None).await;
        let addr = proxy(&site.0, &format!("proxy h2c://127.0.0.1:{port}")).await;
        all_cases(&client_tool, addr, &site.0.join("cert.pem")).await;
    });
}

#[test]
fn grpc_interop_over_tls_upstream() {
    let Some((server_tool, client_tool)) = tools() else {
        return;
    };
    let site = site("grpc-tls");
    // The backend's own certificate, for a name only the proxy asks for.
    let issued =
        caph_tls::selfsigned::generate(&["backend.test"], Duration::from_secs(3600), &[]).unwrap();
    let cert = site.0.join("backend-cert.pem");
    let key = site.0.join("backend-key.pem");
    std::fs::write(&cert, pem("CERTIFICATE", &issued.cert_der)).unwrap();
    std::fs::write(&key, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
    block_on(async {
        let (_server, port) = interop_server(&server_tool, Some((&cert, &key))).await;
        let line = format!(
            "proxy https://127.0.0.1:{port} {{\n    transport http2\n    tls_server_name backend.test\n    tls_ca {}\n  }}",
            cert.display()
        );
        let addr = proxy(&site.0, &line).await;
        all_cases(&client_tool, addr, &site.0.join("cert.pem")).await;
    });
}
