//! Alerts end to end: a real `caph` tells an HTTPS receiver (trusted
//! through `SSL_CERT_FILE`, as a real CA would be) that the previous process
//! died without stopping, `caph alert-test` reaches it too, and a clean
//! stop leaves no marker behind for the next start to report.

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use caph_codec::{base64::pem, json};
use caph_http::io::{read_buf, write_all};
use rustls::pki_types::PrivateKeyDer;

const BINARY: &str = env!("CARGO_BIN_EXE_caph");

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

type Received = Arc<Mutex<Vec<(String, json::Value)>>>;

/// An HTTPS endpoint for `localhost` that records each request's line and
/// JSON body and answers 200. Its certificate goes to `ca.pem` in `dir`.
fn receiver(dir: &Path) -> (u16, Received) {
    let issued =
        caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    fs::write(dir.join("ca.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
    let key = caph_tls::store::certified_key(
        vec![issued.cert_der.into()],
        PrivateKeyDer::Pkcs8(issued.key_pkcs8.into()),
    )
    .unwrap();
    let store = Arc::new(caph_tls::CertStore::new());
    let mut certs = caph_tls::Certs::default();
    certs.insert("localhost", key);
    store.replace_files(certs);
    let config = caph_tls::config::server_config(store, &[b"http/1.1"]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let received: Received = Arc::default();
    let recorded = Arc::clone(&received);
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            while let Ok((tcp, _)) = listener.accept().await {
                let (config, recorded) = (Arc::clone(&config), Arc::clone(&recorded));
                tokio::spawn(async move {
                    let Ok(mut tls) = caph_tls::accept(tcp, config).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let (head_end, length) = loop {
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                            let length = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .map_or(0, |n| n.trim().parse().unwrap());
                            break (end + 4, length);
                        }
                        if read_buf(&mut tls, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    while buf.len() < head_end + length {
                        if read_buf(&mut tls, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let line = String::from_utf8_lossy(&buf[..head_end])
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let body = String::from_utf8_lossy(&buf[head_end..head_end + length]);
                    recorded
                        .lock()
                        .unwrap()
                        .push((line, json::parse(&body).unwrap()));
                    let _ = write_all(
                        &mut tls,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                });
            }
        });
    });
    (port, received)
}

fn wait_for(received: &Received, what: &str, test: impl Fn(&json::Value) -> bool) -> json::Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some((_, body)) = received.lock().unwrap().iter().find(|(_, b)| test(b)) {
            return body.clone();
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("no {what} alert arrived: {:?}", received.lock().unwrap());
}

fn cli(config: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BINARY)
        .args(args)
        .arg("--config")
        .arg(config)
        .output()
        .unwrap()
}

#[test]
fn an_unclean_exit_and_a_test_alert_reach_the_target_and_a_clean_stop_is_quiet() {
    let dir: PathBuf = std::env::temp_dir().join(format!("caph-alerts-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let (receiver_port, received) = receiver(&dir);
    // The previous process died without cleaning up (a pid that cannot be
    // alive: above the kernel's limit).
    fs::write(
        state.join("running"),
        "pid 4194305\nboot unknown-boot\nstarted 2026-09-30T00:00:00.000Z\nversion 0.0.0\n",
    )
    .unwrap();
    let port = free_port();
    let config = dir.join("Caphfile");
    fs::write(
        &config,
        format!(
            "{{\n  admin {dir}/admin.sock\n  storage {state}\n  alert https://localhost:{receiver_port}/caph-e2e ntfy\n}}\nhttp://localhost:{port} {{\n  respond \"up\"\n}}\n",
            dir = dir.display(),
            state = state.display(),
        ),
    )
    .unwrap();
    let mut server = Command::new(BINARY)
        .arg("run")
        .arg("--config")
        .arg(&config)
        .env("SSL_CERT_FILE", dir.join("ca.pem"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let unclean = wait_for(&received, "unclean-exit", |b| {
        b.get("title")
            .and_then(json::Value::as_str)
            .is_some_and(|t| t.ends_with(": unclean exit"))
    });
    assert_eq!(
        unclean.get("topic").and_then(json::Value::as_str),
        Some("caph-e2e")
    );
    let text = unclean
        .get("message")
        .and_then(json::Value::as_str)
        .unwrap();
    assert!(text.contains("pid 4194305"), "{text}");
    assert!(text.contains("machine restarted"), "another boot: {text}");
    let (line, _) = received.lock().unwrap()[0].clone();
    assert_eq!(line, "POST / HTTP/1.1", "ntfy's JSON goes to the root");

    // `alert-test` goes through the running server, once its admin socket is.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cli(&config, &["status"]).status.success() {
        assert!(Instant::now() < deadline, "caph did not start");
        thread::sleep(Duration::from_millis(20));
    }
    let output = cli(&config, &["alert-test"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"status\":200"), "{stdout}");
    assert!(
        !stdout.contains("caph-e2e"),
        "the topic is a secret: {stdout}"
    );
    wait_for(&received, "test", |b| {
        b.get("title")
            .and_then(json::Value::as_str)
            .is_some_and(|t| t.ends_with(": test alert"))
    });

    let status = String::from_utf8(cli(&config, &["status"]).stdout).unwrap();
    let status = json::parse(&status).unwrap();
    let alerts = status.get("alerts").unwrap();
    assert_eq!(
        alerts.get("target").and_then(json::Value::as_str),
        Some(format!("https://localhost:{receiver_port}/…").as_str())
    );
    assert_eq!(alerts.get("sent").and_then(json::Value::as_u64), Some(1));

    // A clean stop removes the marker: the next start reports nothing.
    Command::new("kill")
        .arg("-TERM")
        .arg(server.id().to_string())
        .status()
        .unwrap();
    assert!(server.wait().unwrap().success());
    assert!(
        !state.join("running").exists(),
        "a clean stop leaves no marker"
    );
    let _ = fs::remove_dir_all(&dir);
}
