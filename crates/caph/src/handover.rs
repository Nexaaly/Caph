//! The exec handover descriptor manifest and ready/activation channel.
//!
//! The old process owns every socket until the child has started its TCP
//! accept loops. Only the child clears FD_CLOEXEC; a malformed manifest or
//! mismatched descriptor set fails before it signals ready.

use std::{
    collections::HashSet,
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use caph_proxy::listeners::InheritedSockets;

const ENV: &str = "CAPH_HANDOVER_V1";
const READY: u8 = b'R';
const ACTIVATE: u8 = b'A';
/// Longest the parent waits for the replacement's `check --offline`.
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// Cap on stderr buffered from `check --offline`.
const MAX_CHECK_STDERR: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    Tcp(usize),
    Udp(usize),
    /// Legacy Handover V1 single non-`SO_REUSEPORT` UDP descriptor.
    UdpLegacy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketFd {
    pub port: u16,
    pub kind: SocketKind,
    pub fd: RawFd,
}

#[derive(Debug, PartialEq, Eq)]
struct Manifest {
    workers: usize,
    admin: RawFd,
    ready: RawFd,
    activate: RawFd,
    sockets: Vec<SocketFd>,
}

impl Manifest {
    fn encode(&self) -> String {
        let mut out = format!(
            "2|{}|{}|{}|{}",
            self.workers, self.admin, self.ready, self.activate
        );
        for socket in &self.sockets {
            let kind = match socket.kind {
                SocketKind::Tcp(i) => format!("t{i}"),
                SocketKind::Udp(i) => format!("u{i}"),
                SocketKind::UdpLegacy => "u".into(),
            };
            out.push_str(&format!("|{kind},{},{}", socket.port, socket.fd));
        }
        out
    }

    fn decode(raw: &str) -> Result<Self, &'static str> {
        let mut parts = raw.split('|');
        let allow_worker_udp = match parts.next() {
            Some("1") => false,
            Some("2") => true,
            _ => return Err("unsupported handover version"),
        };
        let workers = parts
            .next()
            .ok_or("missing worker count")?
            .parse()
            .map_err(|_| "bad worker count")?;
        let admin = parse_fd(parts.next())?;
        let ready = parse_fd(parts.next())?;
        let activate = parse_fd(parts.next())?;
        if workers == 0
            || workers > 4096
            || admin == ready
            || admin == activate
            || ready == activate
        {
            return Err("invalid handover header");
        }
        let mut seen = HashSet::from([admin, ready, activate]);
        let mut sockets = Vec::new();
        for part in parts {
            let (kind, rest) = part.split_once(',').ok_or("bad socket entry")?;
            let (port, fd) = rest.split_once(',').ok_or("bad socket entry")?;
            let port = port.parse().map_err(|_| "bad socket port")?;
            let fd = parse_fd(Some(fd))?;
            let kind = if kind == "u" {
                SocketKind::UdpLegacy
            } else if allow_worker_udp && let Some(index) = kind.strip_prefix('u') {
                let index = index.parse().map_err(|_| "bad worker index")?;
                if index >= workers {
                    return Err("worker index out of range");
                }
                SocketKind::Udp(index)
            } else if let Some(index) = kind.strip_prefix('t') {
                let index = index.parse().map_err(|_| "bad worker index")?;
                if index >= workers {
                    return Err("worker index out of range");
                }
                SocketKind::Tcp(index)
            } else {
                return Err("bad socket kind");
            };
            if !seen.insert(fd) {
                return Err("duplicate descriptor");
            }
            sockets.push(SocketFd { port, kind, fd });
        }
        Ok(Self {
            workers,
            admin,
            ready,
            activate,
            sockets,
        })
    }
}

fn parse_fd(raw: Option<&str>) -> Result<RawFd, &'static str> {
    let fd: RawFd = raw
        .ok_or("missing descriptor")?
        .parse()
        .map_err(|_| "bad descriptor")?;
    if fd < 3 {
        return Err("reserved descriptor");
    }
    Ok(fd)
}

pub struct Received {
    pub sockets: InheritedSockets,
    pub admin: OwnedFd,
    pub ready: File,
    pub activate: File,
}

/// Consume the manifest before Tokio registers inherited sockets. The
/// manifest is internal process state, not a user Caphfile setting.
pub fn receive() -> Result<Option<Received>, String> {
    let Ok(raw) = std::env::var(ENV) else {
        return Ok(None);
    };
    // SAFETY: startup has one thread, and no other thread reads this variable.
    unsafe { std::env::remove_var(ENV) };
    let manifest = Manifest::decode(&raw).map_err(str::to_owned)?;
    for fd in std::iter::once(manifest.admin)
        .chain(std::iter::once(manifest.ready))
        .chain(std::iter::once(manifest.activate))
        .chain(manifest.sockets.iter().map(|socket| socket.fd))
    {
        caph_sys::close_on_exec(fd)
            .map_err(|e| format!("invalid inherited descriptor {fd}: {e}"))?;
    }
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for socket in manifest.sockets {
        // SAFETY: the manifest was produced by our parent, lists each live fd
        // exactly once, and ownership moves to one OwnedFd here.
        let fd = unsafe { OwnedFd::from_raw_fd(socket.fd) };
        match socket.kind {
            SocketKind::Tcp(index) => tcp.push((socket.port, index, fd)),
            SocketKind::Udp(index) => udp.push((socket.port, Some(index), fd)),
            SocketKind::UdpLegacy => udp.push((socket.port, None, fd)),
        }
    }
    // SAFETY: admin and pipe descriptors were validated as unique inherited fds.
    let admin = unsafe { OwnedFd::from_raw_fd(manifest.admin) };
    // SAFETY: each descriptor is an open, unique end of its signal pipe.
    let ready = File::from(unsafe { OwnedFd::from_raw_fd(manifest.ready) });
    // SAFETY: as above, for the activation pipe's read end.
    let activate = File::from(unsafe { OwnedFd::from_raw_fd(manifest.activate) });
    Ok(Some(Received {
        sockets: InheritedSockets {
            tcp,
            udp,
            workers: manifest.workers,
        },
        admin,
        ready,
        activate,
    }))
}

pub fn ready_and_wait(ready: &mut File, activate: &mut File) -> io::Result<()> {
    ready.write_all(&[READY])?;
    let mut answer = [0];
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match activate.read(&mut answer) {
            Ok(1) => break,
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "parent exited",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for parent activation",
                    ));
                }
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for parent activation",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
            _ => return Err(io::Error::other("invalid activation pipe read")),
        }
    }
    if answer[0] != ACTIVATE {
        return Err(io::Error::other("parent did not activate child"));
    }
    Ok(())
}

pub struct Pending {
    pub child: Child,
    ready: File,
    activate: File,
}

/// Drains currently available bytes from a non-blocking stderr pipe, keeping
/// at most [`MAX_CHECK_STDERR`] bytes in memory and stopping early on
/// `WouldBlock`, EOF, `deadline`, or a per-pass cap so the parent loop stays
/// bounded even if a child floods stderr or a grandchild inherits the pipe.
fn drain_nonblocking_stderr(
    stderr: &mut Option<std::process::ChildStderr>,
    captured: &mut Vec<u8>,
    overflowed: &mut bool,
    deadline: std::time::Instant,
) {
    let Some(pipe) = stderr.as_mut() else {
        return;
    };
    let mut buf = [0u8; 1024];
    let mut drained = 0usize;
    while drained < 64 * 1024 {
        if std::time::Instant::now() >= deadline {
            return;
        }
        match pipe.read(&mut buf) {
            Ok(0) => {
                *stderr = None;
                return;
            }
            Ok(n) => {
                drained += n;
                let room = MAX_CHECK_STDERR.saturating_sub(captured.len());
                let take = n.min(room);
                captured.extend_from_slice(&buf[..take]);
                if take < n {
                    *overflowed = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => {
                *stderr = None;
                return;
            }
        }
    }
}

fn check_binary(binary: &Path, config: &Path, timeout: Duration) -> Result<(), String> {
    let mut child = Command::new(binary)
        .arg("check")
        .arg("--offline")
        .arg("--config")
        .arg(config)
        .env("CAPH_COMPLETION", "off")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot check {}: {e}", binary.display()))?;
    let mut stderr = child.stderr.take();
    if let Some(pipe) = stderr.as_ref()
        && let Err(e) = caph_sys::set_nonblocking(pipe.as_raw_fd())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("cannot configure check stderr: {e}"));
    }
    let mut captured = Vec::new();
    let mut overflowed = false;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        drain_nonblocking_stderr(&mut stderr, &mut captured, &mut overflowed, deadline);
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(stderr);
                    return Err(format!(
                        "replacement check timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(stderr);
                return Err(format!("cannot check {}: {e}", binary.display()));
            }
        }
    };
    // Drain whatever the exited child already wrote into the kernel pipe, then
    // drop the read end immediately so stderr-inheriting grandchildren cannot hang.
    drain_nonblocking_stderr(
        &mut stderr,
        &mut captured,
        &mut overflowed,
        std::time::Instant::now() + Duration::from_millis(50),
    );
    drop(stderr);
    if !status.success() {
        let detail = String::from_utf8_lossy(&captured);
        let detail = detail.trim();
        let detail = if overflowed || detail.len() > 2048 {
            "check stderr exceeds 2048 bytes"
        } else {
            detail
        };
        return Err(if detail.is_empty() {
            format!("replacement check failed: {status}")
        } else {
            format!("replacement check failed: {status}: {detail}")
        });
    }
    Ok(())
}

/// Check the replacement and start it with only the listening descriptors
/// marked inheritable in the child. The parent keeps every socket intact.
pub fn start(
    binary: &Path,
    config: &Path,
    workers: usize,
    admin: RawFd,
    sockets: Vec<SocketFd>,
) -> Result<Pending, String> {
    check_binary(binary, config, CHECK_TIMEOUT)?;
    let (ready_read, ready_write) = caph_sys::handover_pipe().map_err(|e| e.to_string())?;
    let (activate_read, activate_write) = caph_sys::handover_pipe().map_err(|e| e.to_string())?;
    let manifest = Manifest {
        workers,
        admin,
        ready: ready_write.as_raw_fd(),
        activate: activate_read.as_raw_fd(),
        sockets,
    };
    let fds: Vec<_> = std::iter::once(admin)
        .chain(std::iter::once(ready_write.as_raw_fd()))
        .chain(std::iter::once(activate_read.as_raw_fd()))
        .chain(manifest.sockets.iter().map(|s| s.fd))
        .collect();
    let mut command = Command::new(binary);
    command
        .arg("run")
        .arg("--config")
        .arg(config)
        .env(ENV, manifest.encode())
        .env_remove("WATCHDOG_PID");
    // SAFETY: the closure runs after fork and before exec, calls only fcntl
    // on a preallocated fd list, and changes flags in the child alone.
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(move || {
            for &fd in &fds {
                caph_sys::inherit_fd(fd)?;
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .map_err(|e| format!("cannot start replacement: {e}"))?;
    drop(ready_write);
    drop(activate_read);
    Ok(Pending {
        child,
        ready: File::from(ready_read),
        activate: File::from(activate_write),
    })
}

impl Pending {
    pub fn abort(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn wait_ready(&mut self) -> Result<(), String> {
        let mut ready = [0];
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let result = loop {
            match self.ready.read(&mut ready) {
                Ok(1) => break Ok(()),
                Ok(0) => break Err(io::Error::new(io::ErrorKind::UnexpectedEof, "child exited")),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if std::time::Instant::now() >= deadline {
                        break Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for replacement readiness",
                        ));
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(Some(status)) = self.child.try_wait() {
                        break Err(io::Error::other(format!("child exited: {status}")));
                    }
                    if std::time::Instant::now() >= deadline {
                        break Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for replacement readiness",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => break Err(e),
                _ => break Err(io::Error::other("invalid ready pipe read")),
            }
        };
        if let Err(e) = result {
            let status = self.child.try_wait().ok().flatten();
            let _ = self.child.kill();
            let _ = self.child.wait();
            return Err(format!(
                "replacement did not become ready: {e}{}",
                status.map_or(String::new(), |s| format!(" ({s})"))
            ));
        }
        if ready[0] != READY {
            let _ = self.child.kill();
            let _ = self.child.wait();
            return Err("replacement sent an invalid ready message".into());
        }
        Ok(())
    }

    pub fn activate(mut self) -> Result<u32, String> {
        self.activate
            .write_all(&[ACTIVATE])
            .map_err(|e| e.to_string())?;
        Ok(self.child.id())
    }
}

/// The path used to start this process remains a pathname after install.sh
/// replaces the inode. `current_exe` would resolve to the *old* inode.
pub fn started_binary() -> Result<PathBuf, String> {
    let arg = std::env::args_os().next().ok_or("missing argv[0]")?;
    let path = PathBuf::from(&arg);
    if path.is_absolute() {
        return Ok(path);
    }
    if path.components().count() > 1 {
        return std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|e| e.to_string());
    }
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let candidate = dir.join(&arg);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("cannot resolve the started binary path; use --binary".into())
}

pub fn encode_path(path: &Path) -> String {
    let mut out = String::with_capacity(path.as_os_str().as_bytes().len() * 2);
    for byte in path.as_os_str().as_bytes() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn decode_path(hex: &str) -> Result<PathBuf, &'static str> {
    if !hex.len().is_multiple_of(2) || hex.len() > 8192 {
        return Err("bad binary path length");
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let text = std::str::from_utf8(pair).map_err(|_| "bad binary path")?;
        bytes.push(u8::from_str_radix(text, 16).map_err(|_| "bad binary path")?);
    }
    if bytes.contains(&0) {
        return Err("binary path contains NUL");
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_manifest_round_trip() {
        let manifest = Manifest {
            workers: 2,
            admin: 9,
            ready: 10,
            activate: 14,
            sockets: vec![
                SocketFd {
                    port: 443,
                    kind: SocketKind::Tcp(0),
                    fd: 11,
                },
                SocketFd {
                    port: 443,
                    kind: SocketKind::Tcp(1),
                    fd: 12,
                },
                SocketFd {
                    port: 443,
                    kind: SocketKind::Udp(0),
                    fd: 13,
                },
                SocketFd {
                    port: 443,
                    kind: SocketKind::Udp(1),
                    fd: 15,
                },
            ],
        };
        let encoded = manifest.encode();
        assert!(
            encoded.starts_with("2|"),
            "must emit Handover V2: {encoded}"
        );
        assert_eq!(Manifest::decode(&encoded), Ok(manifest));

        // Rolling upgrade from legacy Handover V1 (`u,{port},{fd}`) decodes cleanly.
        let v1 = Manifest::decode("1|2|9|10|14|t0,443,11|t1,443,12|u,443,13").unwrap();
        assert_eq!(v1.workers, 2);
        assert_eq!(
            v1.sockets,
            vec![
                SocketFd {
                    port: 443,
                    kind: SocketKind::Tcp(0),
                    fd: 11,
                },
                SocketFd {
                    port: 443,
                    kind: SocketKind::Tcp(1),
                    fd: 12,
                },
                SocketFd {
                    port: 443,
                    kind: SocketKind::UdpLegacy,
                    fd: 13,
                },
            ]
        );
    }

    #[test]
    fn rejects_ambiguous_descriptors() {
        assert!(Manifest::decode("1|2|9|10|14|t0,80,11|u,80,11").is_err());
        assert!(Manifest::decode("1|2|9|10|14|t2,80,11").is_err());
        assert!(Manifest::decode("1|2|9|10|14|u0,443,11").is_err());
        assert!(Manifest::decode("2|2|9|10|14|u2,443,11").is_err());
        assert!(Manifest::decode("2|2|9|10|14|t0,443,11|u0,443,11").is_err());
        assert!(Manifest::decode("3|2|9|10|14").is_err());
        assert!(Manifest::decode("1|0|9|10|14").is_err());
        assert!(Manifest::decode("1|2|9|9|14").is_err());
    }

    #[test]
    fn binary_path_round_trip() {
        let path = Path::new("/tmp/new binary");
        assert_eq!(decode_path(&encode_path(path)).unwrap(), path);
        assert!(decode_path("zz").is_err());
    }

    // Serialize tests that write executable scripts and fork children: on Linux
    // a concurrent `fork()` can briefly inherit a writable script fd before
    // `execve`, causing transient `ETXTBSY` (`os error 26`).
    static EXEC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn hanging_preflight_check_times_out_and_kills_child() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = EXEC_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("caph-handover-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("hang.sh");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = dir.join("Caphfile");
        std::fs::write(&config, "").unwrap();
        let started = std::time::Instant::now();
        let err = check_binary(&script, &config, Duration::from_millis(150)).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn grandchild_inheriting_stderr_does_not_hang_preflight_check() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = EXEC_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir =
            std::env::temp_dir().join(format!("caph-handover-grandchild-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("grandchild.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n(sleep 2) &\necho bad-config >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = dir.join("Caphfile");
        std::fs::write(&config, "").unwrap();
        let started = std::time::Instant::now();
        let err = check_binary(&script, &config, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("replacement check failed"), "{err}");
        assert!(err.contains("bad-config"), "{err}");
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "preflight check waited for stderr-inheriting grandchild ({:?})",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_ready_byte_kills_and_reaps_child() {
        let _guard = EXEC_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (ready_read, ready_write) = caph_sys::handover_pipe().unwrap();
        let (_activate_read, activate_write) = caph_sys::handover_pipe().unwrap();
        let mut ready_write = File::from(ready_write);
        ready_write.write_all(b"X").unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "exec sleep 30"])
            .spawn()
            .unwrap();
        let mut pending = Pending {
            child,
            ready: File::from(ready_read),
            activate: File::from(activate_write),
        };
        let err = pending.wait_ready().unwrap_err();
        assert!(err.contains("invalid ready message"), "{err}");
        assert!(
            pending.child.try_wait().unwrap().is_some(),
            "child must be killed and reaped on invalid ready byte"
        );
    }
}
