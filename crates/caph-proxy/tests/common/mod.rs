//! Helpers shared by the HTTP/2 and HTTP/3 end-to-end tests: a site with a
//! certificate and files, an upstream that counts request bodies, and a
//! curl runner.

#![allow(dead_code)]

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use caph_codec::base64::pem;
use caph_http::io::{read_buf, write_all};
use caph_proxy::{Shared, accept_loop};
use caph_tls::selfsigned;
use tokio::{net::TcpListener, sync::watch};

pub fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

pub struct Site(pub PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A certificate for `localhost` and some files to serve.
pub fn site(name: &str) -> Site {
    let dir = std::env::temp_dir().join(format!("caph-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("www")).unwrap();
    let issued = selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
    std::fs::write(dir.join("key.pem"), pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
    std::fs::write(dir.join("www/big.bin"), big()).unwrap();
    std::fs::write(dir.join("www/page.html"), "<p>h2 page</p>\n".repeat(500)).unwrap();
    Site(dir)
}

/// 3 MB that neither compresses nor repeats: flow control must carry it.
pub fn big() -> Vec<u8> {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    (0..3_000_000)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

/// An upstream answering every request with the size of its body.
pub async fn counting_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
                // The proxy frames bodies of unknown length as chunked.
                let body_len = if let Some(len) =
                    head.lines().find_map(|l| l.strip_prefix("content-length:"))
                {
                    let len: usize = len.trim().parse().unwrap();
                    while buf.len() < head_end + len {
                        if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    len
                } else if head.contains("transfer-encoding: chunked") {
                    while !buf.ends_with(b"0\r\n\r\n") {
                        if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    dechunked_len(&buf[head_end..])
                } else {
                    0
                };
                let body = format!("received {body_len}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = write_all(&mut stream, response.as_bytes()).await;
            });
        }
    });
    addr
}

pub fn dechunked_len(mut body: &[u8]) -> usize {
    let mut total = 0;
    while let Some(end) = body.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        if size == 0 {
            break;
        }
        total += size;
        body = &body[end + 2 + size + 2..];
    }
    total
}

/// The Caphfile every end-to-end test serves, and the live state for it.
pub fn shared(site: &Site, upstream: SocketAddr) -> Arc<Shared> {
    let d = site.0.display();
    let caphfile = format!(
        "{{\n  https_port 8443\n}}\n\
         localhost {{\n  tls {d}/cert.pem {d}/key.pem\n  encode zstd gzip\n  \
         respond /hello \"hello\"\n  proxy /upload/* {upstream}\n  files {d}/www\n}}\n"
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    Shared::new(config).unwrap()
}

/// Serves the site over TCP with TLS (HTTP/1.1 and HTTP/2).
pub async fn start(site: &Site, upstream: SocketAddr) -> SocketAddr {
    let shared = shared(site, upstream);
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

/// A Go-installed dev tool: `$NAME` in the environment (upper case, `-` as
/// `_`), else `~/go/bin/<name>`, else the bare name on PATH.
pub fn go_tool(name: &str) -> PathBuf {
    let var = name.to_ascii_uppercase().replace('-', "_");
    if let Some(path) = std::env::var_os(var) {
        return PathBuf::from(path);
    }
    std::env::var_os("HOME")
        .map(|home| Path::new(&home).join("go/bin").join(name))
        .filter(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from(name))
}

pub fn have(tool: &str, arg: &str) -> bool {
    Command::new(tool)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// Runs a tool to completion without pinning a blocking worker if cancelled
/// (tokio's `process` feature is not enabled). Dropping the future kills and
/// reaps the child so a timed-out test cannot hang `Runtime::drop`.
pub async fn run(mut command: Command) -> std::process::Output {
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut guard = ChildGuard(Some(child));

    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stderr, &mut buf);
        buf
    });

    let status = loop {
        if let Some(status) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            guard.0 = None;
            break status;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let stdout = out_reader.join().unwrap();
    let stderr = err_reader.join().unwrap();
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}

/// Runs curl with `version` (`--http2`, `--http3-only`) against the proxy;
/// returns stdout.
pub async fn curl(version: &str, addr: SocketAddr, cert: &Path, args: &[&str]) -> Vec<u8> {
    let resolve = format!("localhost:{}:127.0.0.1", addr.port());
    let mut command = Command::new("curl");
    command
        .args(["-s", version, "--resolve", &resolve, "--cacert"])
        .arg(cert)
        .args(args);
    let output = run(command).await;
    assert!(
        output.status.success(),
        "curl {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

pub fn url(addr: SocketAddr, path: &str) -> String {
    format!("https://localhost:{}{path}", addr.port())
}

/// A test that needs an external tool (curl, h2spec, Pebble, reference
/// codecs, ...) calls this instead of running when the tool is missing. With
/// `CAPH_REQUIRE_TOOLS=1`, which `tools/gate.sh` sets, a missing tool fails
/// the test instead: a release is never built on a silently skipped test.
pub fn skip(reason: &str) {
    if std::env::var_os("CAPH_REQUIRE_TOOLS").is_some_and(|v| v == "1") {
        panic!("{reason} (CAPH_REQUIRE_TOOLS=1: every tool-based test must run)");
    }
    eprintln!("skipped: {reason}");
}
