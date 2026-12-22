//! Process handover tests: a real `caph` upgraded under load, and the
//! failures that must leave the old process serving. They need loopback TCP
//! and subprocesses, like the rest of the suite.

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const BINARY: &str = env!("CARGO_BIN_EXE_caph");

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Upstream {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Upstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let ending = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !ending.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut input = Vec::new();
                            let mut byte = [0];
                            while let Ok(1) = stream.read(&mut byte) {
                                input.push(byte[0]);
                                if input.ends_with(b"\r\n\r\n") {
                                    if stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok").is_err() { break; }
                                    input.clear();
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("upstream accept: {e}"),
                }
            }
        });
        Self {
            port,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

struct Server {
    dir: PathBuf,
    config: PathBuf,
    port: u16,
    old: Child,
    replacement: Option<u32>,
}

impl Server {
    fn start(origin: u16) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "caph-upgrade-{}-{}",
            std::process::id(),
            free_port()
        ));
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("Caphfile");
        let port = free_port();
        fs::write(&config, caphfile(&dir, port, origin, None)).unwrap();
        let old = Command::new(BINARY)
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self {
            dir,
            config,
            port,
            old,
            replacement: None,
        };
        server.wait_status();
        server
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(BINARY)
            .args(args)
            .arg("--config")
            .arg(&self.config)
            .output()
            .unwrap()
    }

    fn status(&self) -> Option<String> {
        let output = self.cli(&["status"]);
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).unwrap())
    }

    fn wait_status(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.status().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("caph did not start");
    }

    fn upgrade(&self, binary: Option<&Path>) -> Output {
        let mut command = Command::new(BINARY);
        command.arg("upgrade").arg("--config").arg(&self.config);
        if let Some(binary) = binary {
            command.arg("--binary").arg(binary);
        }
        command.output().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(pid) = self.replacement {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .status();
        }
        let _ = self.old.kill();
        let _ = self.old.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn caphfile(dir: &Path, port: u16, origin: u16, extra: Option<u16>) -> String {
    let extra = extra.map_or(String::new(), |port| {
        format!("http://localhost:{port} {{\n  respond \"extra\"\n}}\n")
    });
    format!(
        "{{\n  admin {}/admin.sock\n  timeouts {{\n    grace 2s\n  }}\n}}\nhttp://localhost:{port} {{\n  proxy 127.0.0.1:{origin}\n}}\n{extra}",
        dir.display()
    )
}

fn pid(status: &str) -> u32 {
    status
        .split("\"pid\":")
        .nth(1)
        .unwrap()
        .trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn request(stream: &mut TcpStream) -> std::io::Result<bool> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")?;
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
        if head.len() > 8192 {
            return Err(std::io::Error::other("large response head"));
        }
    }
    let text = String::from_utf8_lossy(&head);
    if !text.starts_with("HTTP/1.1 200") {
        return Err(std::io::Error::other("non-200 response"));
    }
    let len = text
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .ok_or_else(|| std::io::Error::other("no content length"))?;
    let mut body = vec![0; len];
    stream.read_exact(&mut body)?;
    if body != b"ok" {
        return Err(std::io::Error::other("wrong response body"));
    }
    Ok(!text.to_ascii_lowercase().contains("connection: close"))
}

/// Runs keep-alive and new-connection load against `port` while `upgrade`
/// runs, and returns what it printed. Asserts no request failed and no
/// connection was refused.
fn under_load(port: u16, upgrade: impl FnOnce() -> Output) -> Output {
    let stop = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let mut loads = Vec::new();
    for persistent in [true, true, true, false, false, false] {
        let (stop, failed, refused, completed) = (
            Arc::clone(&stop),
            Arc::clone(&failed),
            Arc::clone(&refused),
            Arc::clone(&completed),
        );
        loads.push(thread::spawn(move || {
            let mut stream = None;
            while !stop.load(Ordering::Relaxed) {
                if stream.is_none() {
                    match TcpStream::connect_timeout(
                        &format!("127.0.0.1:{port}").parse().unwrap(),
                        Duration::from_secs(2),
                    ) {
                        Ok(s) => stream = Some(s),
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                                refused.fetch_add(1, Ordering::Relaxed);
                            }
                            failed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                }
                match request(stream.as_mut().unwrap()) {
                    Ok(keep) => {
                        completed.fetch_add(1, Ordering::Relaxed);
                        if !persistent || !keep {
                            stream = None;
                        }
                    }
                    Err(_) => {
                        failed.fetch_add(1, Ordering::Relaxed);
                        stream = None;
                    }
                }
            }
        }));
    }
    thread::sleep(Duration::from_millis(300));
    let output = upgrade();
    thread::sleep(Duration::from_millis(500));
    stop.store(true, Ordering::Relaxed);
    for load in loads {
        load.join().unwrap();
    }
    assert!(completed.load(Ordering::Relaxed) > 100, "too few requests");
    assert_eq!(
        refused.load(Ordering::Relaxed),
        0,
        "connection refused during upgrade"
    );
    assert_eq!(
        failed.load(Ordering::Relaxed),
        0,
        "request failed during upgrade"
    );
    output
}

/// Whether `pid` runs; a zombie waiting for its reaper counts as exited.
fn alive(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| Some(stat[stat.rfind(')')? + 2..].starts_with('Z')))
        .is_some_and(|zombie| !zombie)
}

fn wait_exit(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(pid) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn live_upgrade_keeps_new_and_keepalive_requests_served() {
    let upstream = Upstream::start();
    let mut server = Server::start(upstream.port);
    let old_pid = pid(&server.status().unwrap());
    assert_eq!(old_pid, server.old.id());
    let output = under_load(server.port, || server.upgrade(None));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let first = pid(&String::from_utf8_lossy(&output.stdout));
    server.replacement = Some(first);
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.old.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        server.old.try_wait().unwrap().is_some(),
        "old process did not exit"
    );
    let status = server.status().expect("new process status");
    assert_eq!(pid(&status), first);
    assert_ne!(first, old_pid);
    assert!(request(&mut TcpStream::connect(("127.0.0.1", server.port)).unwrap()).is_ok());

    // A process that was itself handed its sockets hands them on again.
    let output = under_load(server.port, || server.upgrade(None));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let second = pid(&String::from_utf8_lossy(&output.stdout));
    server.replacement = Some(second);
    wait_exit(first);
    assert!(!alive(first), "first replacement did not exit");
    assert_eq!(pid(&server.status().expect("status")), second);
    assert!(request(&mut TcpStream::connect(("127.0.0.1", server.port)).unwrap()).is_ok());
}

#[test]
fn failed_check_keeps_old_process_serving() {
    let upstream = Upstream::start();
    let mut server = Server::start(upstream.port);
    let script = server.dir.join("failed-check");
    fs::write(&script, "#!/bin/sh\nexit 42\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let output = server.upgrade(Some(&script));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("replacement check failed"));
    assert!(server.old.try_wait().unwrap().is_none());
    assert_eq!(pid(&server.status().unwrap()), server.old.id());
    assert!(request(&mut TcpStream::connect(("127.0.0.1", server.port)).unwrap()).is_ok());
}

#[test]
fn hanging_check_times_out_and_keeps_old_process_serving() {
    let upstream = Upstream::start();
    let mut server = Server::start(upstream.port);
    let script = server.dir.join("hanging-check");
    fs::write(&script, "#!/bin/sh\nexec sleep 60\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let started = Instant::now();
    let output = server.upgrade(Some(&script));
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("timed out"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        started.elapsed() < Duration::from_secs(25),
        "preflight check did not time out promptly"
    );
    assert!(server.old.try_wait().unwrap().is_none());
    assert_eq!(pid(&server.status().unwrap()), server.old.id());
    assert!(request(&mut TcpStream::connect(("127.0.0.1", server.port)).unwrap()).is_ok());
}

#[test]
fn child_bind_failure_keeps_old_process_serving() {
    let upstream = Upstream::start();
    let mut server = Server::start(upstream.port);
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked = holder.local_addr().unwrap().port();
    fs::write(
        &server.config,
        caphfile(&server.dir, server.port, upstream.port, Some(blocked)),
    )
    .unwrap();
    let output = server.upgrade(None);
    assert!(!output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("did not become ready"));
    assert!(server.old.try_wait().unwrap().is_none());
    assert_eq!(pid(&server.status().unwrap()), server.old.id());
    assert!(request(&mut TcpStream::connect(("127.0.0.1", server.port)).unwrap()).is_ok());
}

/// The `acme_dns` port is not in the handover: the replacement waits for the
/// old process to let go, says why (at info, as `status` shows), then binds.
#[test]
fn upgrade_takes_over_the_acme_dns_port_after_the_old_process() {
    let upstream = Upstream::start();
    let mut server = Server::start(upstream.port);
    let dns = free_port();
    let base = caphfile(&server.dir, server.port, upstream.port, None);
    fs::write(
        &server.config,
        base.replacen(
            "  timeouts {",
            &format!(
                "  acme_dns acme.test ns acme-ns.test {{\n    port {dns}\n    listen 127.0.0.1\n  }}\n  timeouts {{"
            ),
            1,
        ),
    )
    .unwrap();
    let output = server.cli(&["reload"]);
    assert!(output.status.success(), "{output:?}");
    let listening = |status: &str| {
        status
            .split("\"listening\":")
            .nth(1)
            .map(|rest| rest.trim_start().split('"').nth(1).unwrap_or("").to_owned())
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while listening(&server.status().unwrap()).as_deref() != Some(&format!("port {dns}"))
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    let status = server.status().unwrap();
    assert_eq!(
        listening(&status).as_deref(),
        Some(format!("port {dns}").as_str()),
        "{status}"
    );

    let output = server.upgrade(None);
    assert!(output.status.success(), "{output:?}");
    server.replacement = Some(pid(&String::from_utf8_lossy(&output.stdout)));
    let status = server.status().expect("status");
    let waiting = listening(&status).unwrap();
    assert!(
        waiting.contains("still held by the previous process"),
        "{waiting} from pid {} (old {}, new {:?})",
        pid(&status),
        server.old.id(),
        server.replacement
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut now = waiting;
    while now != format!("port {dns}") && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
        now = listening(&server.status().expect("status")).unwrap();
    }
    assert_eq!(now, format!("port {dns}"), "the replacement took the port");
    assert!(
        server.old.try_wait().unwrap().is_some(),
        "the old one exited"
    );
}

#[test]
fn upgrade_closes_parked_sockets_without_waiting_for_grace() {
    let upstream = Upstream::start();
    let mut server = Server::start(upstream.port);
    fs::write(
        &server.config,
        caphfile(&server.dir, server.port, upstream.port, None).replace("grace 2s", "grace 10s"),
    )
    .unwrap();
    assert!(server.cli(&["reload"]).status.success());
    let mut sockets = Vec::new();
    for _ in 0..64 {
        let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
        assert!(request(&mut stream).unwrap());
        sockets.push(stream);
    }
    thread::sleep(Duration::from_millis(400));
    let started = Instant::now();
    let output = server.upgrade(None);
    assert!(output.status.success(), "{output:?}");
    server.replacement = Some(pid(&String::from_utf8_lossy(&output.stdout)));
    let deadline = started + Duration::from_secs(3);
    while server.old.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        server.old.try_wait().unwrap().is_some(),
        "old process waited for its 10s grace with only idle sockets"
    );
    for stream in &mut sockets {
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        assert_eq!(
            stream.read(&mut [0]).unwrap(),
            0,
            "parked socket still open after upgrade"
        );
    }
    assert!(request(&mut TcpStream::connect(("127.0.0.1", server.port)).unwrap()).is_ok());
}

fn free_tcp_udp_port() -> u16 {
    for _ in 0..64 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free TCP+UDP port found");
}

fn udp_probe_version_negotiation(port: u16) {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut probe = vec![0u8; 1200];
    probe[0] = 0xc0;
    probe[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
    probe[5] = 8;
    probe[6..14].copy_from_slice(&[0x11; 8]);
    probe[14] = 8;
    probe[15..23].copy_from_slice(&[0x22; 8]);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reply = [0u8; 256];
    while Instant::now() < deadline {
        sock.send_to(&probe, ("127.0.0.1", port)).unwrap();
        if let Ok((n, _)) = sock.recv_from(&mut reply)
            && n >= 7
            && reply[1..5] == [0, 0, 0, 0]
        {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("QUIC UDP port {port} did not answer Version Negotiation");
}

fn curl_has_http3() -> bool {
    Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"))
}

fn curl_http3_get(port: u16, cert: &Path, path: &str) -> String {
    let output = Command::new("curl")
        .args([
            "--http3-only",
            "-sS",
            "--cacert",
            cert.to_str().unwrap(),
            "--resolve",
            &format!("localhost:{port}:127.0.0.1"),
            "-w",
            "\n%{http_version}",
            &format!("https://localhost:{port}{path}"),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "curl --http3-only failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn tls_and_http3_v2_handover_double_upgrade_and_failed_upgrade_recovery() {
    let dir = std::env::temp_dir().join(format!(
        "caph-upgrade-h3-{}-{}",
        std::process::id(),
        free_port()
    ));
    fs::create_dir_all(&dir).unwrap();
    let issued =
        caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    fs::write(
        &cert,
        caph_codec::base64::pem("CERTIFICATE", &issued.cert_der),
    )
    .unwrap();
    fs::write(
        &key,
        caph_codec::base64::pem("PRIVATE KEY", &issued.key_pkcs8),
    )
    .unwrap();

    let tls_port = free_tcp_udp_port();
    let mut http_port = free_port();
    while http_port == tls_port {
        http_port = free_port();
    }
    let config = dir.join("Caphfile");
    let caphfile = format!(
        "{{\n  admin {d}/admin.sock\n  http_port {http_port}\n  https_port {tls_port}\n  timeouts {{\n    grace 2s\n  }}\n}}\n\
         https://localhost:{tls_port} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond /hello \"h3-ok\"\n}}\n",
        d = dir.display()
    );
    fs::write(&config, caphfile).unwrap();

    let old = Command::new(BINARY)
        .arg("run")
        .arg("--config")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        dir,
        config,
        port: tls_port,
        old,
        replacement: None,
    };
    server.wait_status();

    let status0 = server.status().unwrap();
    assert!(
        status0.contains(&format!("http3 :{tls_port} w0")),
        "per-worker QUIC reactor task must be registered: {status0}"
    );
    udp_probe_version_negotiation(tls_port);
    let has_h3_curl = curl_has_http3();
    if has_h3_curl {
        assert_eq!(curl_http3_get(tls_port, &cert, "/hello"), "h3-ok\n3");
    }

    // Failed replacement check must leave the parent's QUIC/H3 serving intact.
    let bad_script = server.dir.join("bad-check");
    fs::write(&bad_script, "#!/bin/sh\nexit 17\n").unwrap();
    fs::set_permissions(&bad_script, fs::Permissions::from_mode(0o755)).unwrap();
    let failed = server.upgrade(Some(&bad_script));
    assert!(!failed.status.success());
    assert_eq!(pid(&server.status().unwrap()), server.old.id());
    udp_probe_version_negotiation(tls_port);
    if has_h3_curl {
        assert_eq!(curl_http3_get(tls_port, &cert, "/hello"), "h3-ok\n3");
    }

    // V2 -> V2 live upgrade #1: all per-worker SO_REUSEPORT UDP sockets hand over.
    let up1 = server.upgrade(None);
    assert!(
        up1.status.success(),
        "{}",
        String::from_utf8_lossy(&up1.stderr)
    );
    let pid1 = pid(&String::from_utf8_lossy(&up1.stdout));
    server.replacement = Some(pid1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.old.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(server.old.try_wait().unwrap().is_some(), "parent exited");
    let status1 = server.status().expect("replacement 1 status");
    assert_eq!(pid(&status1), pid1);
    assert!(
        status1.contains(&format!("http3 :{tls_port} w0")),
        "replacement 1 must run per-worker QUIC reactors: {status1}"
    );
    udp_probe_version_negotiation(tls_port);
    if has_h3_curl {
        assert_eq!(curl_http3_get(tls_port, &cert, "/hello"), "h3-ok\n3");
    }

    // V2 -> V2 live upgrade #2: a process that adopted V2 UDP sockets hands them on again.
    let up2 = server.upgrade(None);
    assert!(
        up2.status.success(),
        "{}",
        String::from_utf8_lossy(&up2.stderr)
    );
    let pid2 = pid(&String::from_utf8_lossy(&up2.stdout));
    server.replacement = Some(pid2);
    wait_exit(pid1);
    assert!(!alive(pid1), "replacement 1 exited");
    let status2 = server.status().expect("replacement 2 status");
    assert_eq!(pid(&status2), pid2);
    assert!(status2.contains(&format!("http3 :{tls_port} w0")));
    udp_probe_version_negotiation(tls_port);
    if has_h3_curl {
        assert_eq!(curl_http3_get(tls_port, &cert, "/hello"), "h3-ok\n3");
    }
}

#[test]
fn non_utf8_env_var_does_not_panic_startup_or_chunked_handover() {
    use std::{
        ffi::OsStr,
        os::{
            fd::AsRawFd,
            unix::{ffi::OsStrExt, net::UnixListener, process::CommandExt},
        },
    };

    let bad_val = OsStr::from_bytes(b"bad\xff\xfeutf8");
    let bad_key = OsStr::from_bytes(b"NON_UTF8_KEY_\xff");

    // 1. Ordinary `caph run` startup with unrelated non-UTF-8 env key & value
    //    and NO handover manifest must start and serve without panicking.
    let dir1 = std::env::temp_dir().join(format!(
        "caph-nonutf8-plain-{}-{}",
        std::process::id(),
        free_port()
    ));
    fs::create_dir_all(&dir1).unwrap();
    let port1 = free_port();
    let config1 = dir1.join("Caphfile");
    fs::write(
        &config1,
        format!(
            "{{\n  admin {}/admin.sock\n}}\nhttp://localhost:{port1} {{\n  respond \"ok\"\n}}\n",
            dir1.display()
        ),
    )
    .unwrap();
    let old1 = Command::new(BINARY)
        .arg("run")
        .arg("--config")
        .arg(&config1)
        .env("UNRELATED_NON_UTF8", bad_val)
        .env(bad_key, bad_val)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server1 = Server {
        dir: dir1,
        config: config1,
        port: port1,
        old: old1,
        replacement: None,
    };
    server1.wait_status();
    let mut stream = TcpStream::connect(("127.0.0.1", port1)).unwrap();
    assert!(request(&mut stream).unwrap());
    drop(server1);

    // 2. Startup with a valid 2-chunk V2 handover manifest AND unrelated
    //    non-UTF-8 env vars must decode both chunks cleanly, signal ready,
    //    activate, and serve over the inherited socket.
    let dir2 = std::env::temp_dir().join(format!(
        "caph-nonutf8-chunked-{}-{}",
        std::process::id(),
        free_port()
    ));
    fs::create_dir_all(&dir2).unwrap();
    let port2 = free_port();
    let config2 = dir2.join("Caphfile");
    let admin_path = dir2.join("admin.sock");
    fs::write(
        &config2,
        format!(
            "{{\n  admin {}\n}}\nhttp://localhost:{port2} {{\n  respond \"ok\"\n}}\n",
            admin_path.display()
        ),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tcp_std = rt.block_on(async {
        caph_proxy::listeners::bind(port2)
            .unwrap()
            .into_std()
            .unwrap()
    });
    let admin_listener = UnixListener::bind(&admin_path).unwrap();
    let (ready_read, ready_write) = caph_sys::handover_pipe().unwrap();
    let (activate_read, activate_write) = caph_sys::handover_pipe().unwrap();
    let fds = vec![
        admin_listener.as_raw_fd(),
        ready_write.as_raw_fd(),
        activate_read.as_raw_fd(),
        tcp_std.as_raw_fd(),
    ];
    let chunk0 = format!(
        "2|chunks=2|1|{}|{}|{}",
        admin_listener.as_raw_fd(),
        ready_write.as_raw_fd(),
        activate_read.as_raw_fd()
    );
    let chunk1 = format!("t0,{port2},{}", tcp_std.as_raw_fd());

    let mut cmd = Command::new(BINARY);
    cmd.arg("run")
        .arg("--config")
        .arg(&config2)
        .env("CAPH_HANDOVER_V1", chunk0)
        .env("CAPH_HANDOVER_V1_1", chunk1)
        .env("UNRELATED_NON_UTF8", bad_val)
        .env(bad_key, bad_val)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: runs post-fork / pre-exec and only clears FD_CLOEXEC via fcntl on
    // our preallocated descriptor list in the child process.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &fds {
                caph_sys::inherit_fd(fd)?;
            }
            Ok(())
        });
    }
    let child2 = cmd.spawn().unwrap();
    drop(ready_write);
    drop(activate_read);
    drop(tcp_std);
    drop(admin_listener);
    let server2 = Server {
        dir: dir2,
        config: config2,
        port: port2,
        old: child2,
        replacement: None,
    };

    let mut ready_file = fs::File::from(ready_read);
    let mut activate_file = fs::File::from(activate_write);
    let mut byte = [0u8; 1];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match ready_file.read(&mut byte) {
            Ok(1) => break,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            other => panic!("child did not signal ready on chunked handover: {other:?}"),
        }
    }
    assert_eq!(byte[0], b'R');
    activate_file.write_all(b"A").unwrap();

    server2.wait_status();
    let mut stream2 = TcpStream::connect(("127.0.0.1", port2)).unwrap();
    assert!(request(&mut stream2).unwrap());
}
