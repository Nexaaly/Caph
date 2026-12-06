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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    Tcp(usize),
    Udp,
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
            "1|{}|{}|{}|{}",
            self.workers, self.admin, self.ready, self.activate
        );
        for socket in &self.sockets {
            let kind = match socket.kind {
                SocketKind::Tcp(i) => format!("t{i}"),
                SocketKind::Udp => "u".into(),
            };
            out.push_str(&format!("|{kind},{},{}", socket.port, socket.fd));
        }
        out
    }

    fn decode(raw: &str) -> Result<Self, &'static str> {
        let mut parts = raw.split('|');
        if parts.next() != Some("1") {
            return Err("unsupported handover version");
        }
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
                SocketKind::Udp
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
            SocketKind::Udp => udp.push((socket.port, fd)),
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
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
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

/// Check the replacement and start it with only the listening descriptors
/// marked inheritable in the child. The parent keeps every socket intact.
pub fn start(
    binary: &Path,
    config: &Path,
    workers: usize,
    admin: RawFd,
    sockets: Vec<SocketFd>,
) -> Result<Pending, String> {
    let checked = Command::new(binary)
        .arg("check")
        .arg("--offline")
        .arg("--config")
        .arg(config)
        .env("CAPH_COMPLETION", "off")
        .stdout(Stdio::null())
        .output()
        .map_err(|e| format!("cannot check {}: {e}", binary.display()))?;
    if !checked.status.success() {
        let detail = String::from_utf8_lossy(&checked.stderr);
        let detail = detail.trim();
        let detail = if detail.len() > 2048 {
            "check stderr exceeds 2048 bytes"
        } else {
            detail
        };
        return Err(if detail.is_empty() {
            format!("replacement check failed: {}", checked.status)
        } else {
            format!("replacement check failed: {}: {detail}", checked.status)
        });
    }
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
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    if let Ok(Some(status)) = self.child.try_wait() {
                        break Err(io::Error::other(format!("child exited: {status}")));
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
                    kind: SocketKind::Udp,
                    fd: 13,
                },
            ],
        };
        assert_eq!(Manifest::decode(&manifest.encode()), Ok(manifest));
    }

    #[test]
    fn rejects_ambiguous_descriptors() {
        assert!(Manifest::decode("1|2|9|10|14|t0,80,11|u,80,11").is_err());
        assert!(Manifest::decode("1|2|9|10|14|t2,80,11").is_err());
        assert!(Manifest::decode("1|0|9|10|14").is_err());
        assert!(Manifest::decode("1|2|9|9|14").is_err());
    }

    #[test]
    fn binary_path_round_trip() {
        let path = Path::new("/tmp/new binary");
        assert_eq!(decode_path(&encode_path(path)).unwrap(), path);
        assert!(decode_path("zz").is_err());
    }
}
