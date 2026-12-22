//! One-shot CLI commands exit cleanly with status 0 and no panic or stderr
//! noise when a downstream pipe consumer closes stdout early.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

const BINARY: &str = env!("CARGO_BIN_EXE_caph");
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "caph-cli-pipe-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn caph_cmd() -> Command {
    let mut cmd = Command::new(BINARY);
    cmd.env("CAPH_COMPLETION", "off");
    cmd
}

#[test]
fn check_piped_to_early_reader_close_exits_cleanly() {
    let dir = TempDir::new();
    let config = dir.0.join("Caphfile");

    // Generate enough shadowed-route warnings (> 128 KiB) to exceed Linux's
    // 64 KiB default pipe buffer so `caph check` is guaranteed to hit EPIPE
    // after the reader reads one line and closes the pipe.
    let mut body = String::new();
    for i in 0..800 {
        body.push_str(&format!(
            "http://site-{i}.example.test:8080 {{\n    reply \"ok\"\n    reply /sub \"dead\"\n}}\n"
        ));
    }
    fs::write(&config, body).unwrap();

    let mut child = caph_cmd()
        .args(["check", "--offline", "--config"])
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    assert!(
        first_line.contains(": valid (800 sites, 1 listeners)"),
        "unexpected first line: {first_line:?}"
    );
    // Close the read end immediately, just like `head -n 1`.
    drop(reader);

    let mut err_buf = String::new();
    stderr.read_to_string(&mut err_buf).unwrap();
    let status = child.wait().unwrap();

    assert_eq!(status.code(), Some(0), "stderr: {err_buf}");
    assert!(
        err_buf.is_empty(),
        "expected empty stderr on broken pipe, got: {err_buf}"
    );
    assert!(!err_buf.contains("Broken pipe"), "stderr: {err_buf}");
    assert!(!err_buf.contains("panicked"), "stderr: {err_buf}");
}

#[test]
fn one_shot_cli_commands_exit_cleanly_on_broken_pipe() {
    let dir = TempDir::new();

    let config = dir.0.join("Caphfile");
    fs::write(&config, ":8080 {\n    reply \"ok\"\n}\n").unwrap();

    let caddyfile = dir.0.join("Caddyfile");
    fs::write(
        &caddyfile,
        "example.com {\n    reverse_proxy 127.0.0.1:9000 127.0.0.1:9001\n}\n",
    )
    .unwrap();

    let run_broken_stdout = |args: &[&str]| {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let output = caph_cmd()
            .args(args)
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "args={args:?} stderr={stderr}"
        );
        assert!(
            !stderr.contains("Broken pipe") && !stderr.contains("panicked"),
            "args={args:?} stderr={stderr}"
        );
        stderr.into_owned()
    };

    assert!(run_broken_stdout(&["--help"]).is_empty());
    assert!(run_broken_stdout(&["--version"]).is_empty());
    assert!(run_broken_stdout(&["completion", "bash"]).is_empty());
    assert!(
        run_broken_stdout(&["check", "--offline", "--config", config.to_str().unwrap()]).is_empty()
    );

    // `import-caddy` writes notes to stderr and the Caphfile to stdout; closing
    // stdout must exit 0 cleanly, and closing both stdout and stderr (like
    // `2>&1 | head`) must also exit 0 cleanly without panicking.
    let import_stderr = run_broken_stdout(&["import-caddy", caddyfile.to_str().unwrap()]);
    assert!(
        import_stderr.contains("note:") && import_stderr.contains("roundRobin"),
        "expected translation note on stderr: {import_stderr}"
    );
    {
        let (out_r, out_w) = io::pipe().unwrap();
        let (err_r, err_w) = io::pipe().unwrap();
        drop(out_r);
        drop(err_r);
        let status = caph_cmd()
            .args(["import-caddy", caddyfile.to_str().unwrap()])
            .stdout(Stdio::from(out_w))
            .stderr(Stdio::from(err_w))
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
    }

    // `caph status` talking to a live admin socket with broken stdout exits 0
    // and emits no panic or broken-pipe message on stderr.
    let sock_path = dir.0.join("admin.sock");
    let status_config = dir.0.join("StatusCaphfile");
    fs::write(
        &status_config,
        format!(
            "{{\n    adminSocket {}\n}}\n:8080 {{\n    reply \"ok\"\n}}\n",
            sock_path.display()
        ),
    )
    .unwrap();
    let listener = UnixListener::bind(&sock_path).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req = [0u8; 512];
        let _ = stream.read(&mut req);
        let body = "{\"ok\":true}\n";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });
    assert!(run_broken_stdout(&["status", "--config", status_config.to_str().unwrap()]).is_empty());
    server.join().unwrap();
}
