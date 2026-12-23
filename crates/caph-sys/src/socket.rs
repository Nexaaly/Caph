//! Linux TCP socket options for slow-attack and Sockstress defense.
//!
//! - [`set_tcp_user_timeout`]: sets `TCP_USER_TIMEOUT` (`IPPROTO_TCP = 6`,
//!   `TCP_USER_TIMEOUT = 18`; RFC 5482, `tcp(7)`). Linux only runs this timer
//!   while sent bytes remain unacknowledged or blocked behind a zero TCP
//!   receive window, so idle keep-alive sockets, quiet WebSockets, and paused
//!   SSE streams are unaffected while Sockstress zero-window stalls terminate
//!   in seconds instead of waiting for `tcp_retries2` (~15 minutes).
//! - [`set_tcp_notsent_lowat`]: sets `TCP_NOTSENT_LOWAT` (`IPPROTO_TCP = 6`,
//!   `TCP_NOTSENT_LOWAT = 25`; `tcp(7)`), capping unsent bytes queued in the
//!   kernel write buffer so slow readers hit `EAGAIN` backpressure promptly
//!   instead of inflating `sk_wmem` across tens of thousands of sockets.
//! - [`set_linger_abort`]: sets `SO_LINGER` (`SOL_SOCKET = 1`, `SO_LINGER = 13`)
//!   with `{ l_onoff: 1, l_linger: 0 }` (`socket(7)`), forcing a single TCP
//!   `RST` and immediate kernel buffer/orphan reclamation on `close(2)`.
//!
//! `TCP_DEFER_ACCEPT` is intentionally omitted: holding silent sockets inside
//! the kernel accept queue hides them from Caph's per-client admission limits
//! (`maxConnectionsPerClient`) and stalls TCP health probes.

#[cfg(target_os = "linux")]
use std::ffi::c_ulong;
use std::{
    ffi::{c_int, c_void},
    io,
    os::fd::RawFd,
    time::Duration,
};

/// Default `TCP_USER_TIMEOUT` (`30s`) applied to TCP listeners and accepted
/// client sockets.
pub const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);

/// Default `TCP_NOTSENT_LOWAT` (32 KiB) applied to TCP listeners (inherited
/// onto accepted client sockets by Linux) so slow readers stall after one small
/// unsent window instead of inflating kernel `sk_wmem`.
pub const DEFAULT_TCP_NOTSENT_LOWAT: u32 = 32 * 1024;

// Linux UAPI ABI constants, verified for x86_64 and aarch64:
// - include/uapi/linux/in.h: IPPROTO_TCP = 6
// - include/uapi/linux/tcp.h: TCP_NODELAY = 1, TCP_USER_TIMEOUT = 18, TCP_NOTSENT_LOWAT = 25
// - include/uapi/asm-generic/socket.h: SOL_SOCKET = 1, SO_LINGER = 13
// - include/uapi/asm-generic/errno.h: ENOPROTOOPT = 92
const IPPROTO_TCP: c_int = 6;
const TCP_NODELAY: c_int = 1;
const TCP_USER_TIMEOUT: c_int = 18;
const TCP_NOTSENT_LOWAT: c_int = 25;
const SOL_SOCKET: c_int = 1;
const SO_LINGER: c_int = 13;
const ENOPROTOOPT: i32 = 92;
// include/uapi/linux/sockios.h: SIOCOUTQNSD = 0x894B
#[cfg(target_os = "linux")]
const SIOCOUTQNSD: c_ulong = 0x894B;

/// Linux `struct linger` (`bits/socket.h`, 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Linger {
    l_onoff: c_int,
    l_linger: c_int,
}

unsafe extern "C" {
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    #[cfg(target_os = "linux")]
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

/// Sets `TCP_NODELAY` on a listening or accepted TCP socket (`tcp(7)`).
///
/// Setting `TCP_NODELAY` on a listening socket causes Linux to inherit the flag
/// onto accepted sockets during `inet_csk_clone_lock`, avoiding a per-accept
/// `setsockopt(2)` syscall on high-churn workloads.
pub fn set_tcp_nodelay(fd: RawFd, nodelay: bool) -> io::Result<()> {
    let val = c_int::from(nodelay);
    // SAFETY: `val` is a valid initialized `c_int` for the duration of the
    // call, `len` matches its exact byte size, and `setsockopt` does not
    // retain the pointer.
    let rc = unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_NODELAY,
            (&val as *const c_int).cast(),
            std::mem::size_of::<c_int>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sets `TCP_USER_TIMEOUT` on a listening or accepted TCP socket
/// (RFC 5482, `tcp(7)`).
///
/// Setting it on a listening socket causes Linux to inherit the value onto
/// accepted connections before userspace wakes. `Duration::ZERO` passes `0`
/// (kernel default); any non-zero sub-millisecond duration rounds up to `1` ms
/// so a short timeout never silently disables enforcement.
pub fn set_tcp_user_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let ms = u32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX);
    // SAFETY: `ms` is a valid initialized `u32` (Linux `unsigned int`) for the
    // duration of the call, `len` matches its exact byte size, and `setsockopt`
    // does not retain the pointer.
    let rc = unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_USER_TIMEOUT,
            (&ms as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sets `TCP_NOTSENT_LOWAT` on a listening or accepted TCP socket (`tcp(7)`).
///
/// Setting it on a listening socket causes Linux to inherit the threshold onto
/// accepted connections. `ENOPROTOOPT` is ignored gracefully so older or
/// restricted kernels without `TCP_NOTSENT_LOWAT` keep serving cleanly.
pub fn set_tcp_notsent_lowat(fd: RawFd, bytes: u32) -> io::Result<()> {
    // SAFETY: `bytes` is a valid initialized `u32` (Linux `unsigned int`) for
    // the duration of the call, `len` matches its exact byte size, and
    // `setsockopt` does not retain the pointer.
    let rc = unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&bytes as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ENOPROTOOPT) {
            Ok(())
        } else {
            Err(err)
        }
    }
}

/// Configures `SO_LINGER` with `l_onoff = 1, l_linger = 0` (`socket(7)`) so
/// closing `fd` sends a TCP `RST` and reclaims kernel buffers immediately
/// without leaving a `FIN-WAIT-1` or `TIME-WAIT` orphan.
///
/// Call ONLY when aborting a confirmed slow-attack connection (slow TLS
/// handshake timeout, slow-read stall, H2 slow-header/write abort, or stalled
/// `408` write). Never call on normal keep-alive closes, idle expirations,
/// graceful shutdowns, or admission refusals: an abortive `RST` can discard
/// unread response bytes still in flight (RFC 9112 section 9.6).
pub fn set_linger_abort(fd: RawFd) -> io::Result<()> {
    let linger = Linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `linger` is a valid initialized `struct linger` for the duration
    // of the call, `len` matches its exact byte size, and `setsockopt` does
    // not retain the pointer.
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_LINGER,
            (&linger as *const Linger).cast(),
            std::mem::size_of::<Linger>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Queries unsent bytes currently queued in the Linux kernel TCP write buffer
/// (`SIOCOUTQNSD = 0x894B`, `tcp(7)`).
///
/// Intended strictly for cold write stall checks before aborting so steady slow
/// downloads survive under higher `TCP_NOTSENT_LOWAT` thresholds with zero hot
/// path syscalls.
#[cfg(target_os = "linux")]
pub fn tcp_notsent_bytes(fd: RawFd) -> io::Result<u32> {
    let mut val: c_int = 0;
    // SAFETY: `val` is a valid initialized `c_int` for the duration of the
    // call, `SIOCOUTQNSD` writes a single `int`, and `ioctl` does not retain
    // the pointer.
    let rc = unsafe { ioctl(fd, SIOCOUTQNSD, &mut val as *mut c_int) };
    if rc == 0 {
        Ok(u32::try_from(val).unwrap_or(0))
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn tcp_notsent_bytes(_fd: RawFd) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SIOCOUTQNSD is only supported on Linux",
    ))
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::{c_int, c_void},
        io::{self, Read},
        net::{TcpListener, TcpStream},
        os::fd::{AsRawFd, RawFd},
        time::Duration,
    };

    use super::*;

    unsafe extern "C" {
        fn getsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *mut c_void,
            len: *mut u32,
        ) -> c_int;
    }

    fn get_tcp_user_timeout(fd: RawFd) -> io::Result<u32> {
        let mut ms = 0u32;
        let mut len = std::mem::size_of::<u32>() as u32;
        // SAFETY: `ms` is writable and `len` is its exact byte size.
        let rc = unsafe {
            getsockopt(
                fd,
                IPPROTO_TCP,
                TCP_USER_TIMEOUT,
                (&mut ms as *mut u32).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, std::mem::size_of::<u32>());
        Ok(ms)
    }

    fn get_tcp_notsent_lowat(fd: RawFd) -> io::Result<u32> {
        let mut bytes = 0u32;
        let mut len = std::mem::size_of::<u32>() as u32;
        // SAFETY: `bytes` is writable and `len` is its exact byte size.
        let rc = unsafe {
            getsockopt(
                fd,
                IPPROTO_TCP,
                TCP_NOTSENT_LOWAT,
                (&mut bytes as *mut u32).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, std::mem::size_of::<u32>());
        Ok(bytes)
    }

    fn get_linger(fd: RawFd) -> io::Result<Linger> {
        let mut linger = Linger {
            l_onoff: 0,
            l_linger: 0,
        };
        let mut len = std::mem::size_of::<Linger>() as u32;
        // SAFETY: `linger` is writable and `len` is its exact byte size.
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_LINGER,
                (&mut linger as *mut Linger).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, std::mem::size_of::<Linger>());
        Ok(linger)
    }

    #[test]
    fn tcp_user_timeout_round_trips_and_inherits_on_accept() {
        assert_eq!(IPPROTO_TCP, 6, "Linux IPPROTO_TCP");
        assert_eq!(TCP_USER_TIMEOUT, 18, "Linux TCP_USER_TIMEOUT");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_tcp_user_timeout(listener.as_raw_fd(), DEFAULT_TCP_USER_TIMEOUT).unwrap();
        assert_eq!(get_tcp_user_timeout(listener.as_raw_fd()).unwrap(), 30_000);

        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(
            get_tcp_user_timeout(accepted.as_raw_fd()).unwrap(),
            30_000,
            "accepted socket inherits listener TCP_USER_TIMEOUT"
        );

        set_tcp_user_timeout(accepted.as_raw_fd(), Duration::from_millis(2_500)).unwrap();
        assert_eq!(get_tcp_user_timeout(accepted.as_raw_fd()).unwrap(), 2_500);

        // Sub-millisecond positive timeout rounds up to 1 ms rather than 0 (disabled).
        set_tcp_user_timeout(accepted.as_raw_fd(), Duration::from_micros(500)).unwrap();
        assert_eq!(get_tcp_user_timeout(accepted.as_raw_fd()).unwrap(), 1);

        // Zero restores kernel default.
        set_tcp_user_timeout(accepted.as_raw_fd(), Duration::ZERO).unwrap();
        assert_eq!(get_tcp_user_timeout(accepted.as_raw_fd()).unwrap(), 0);

        assert!(set_tcp_user_timeout(-1, DEFAULT_TCP_USER_TIMEOUT).is_err());
    }

    #[test]
    fn tcp_notsent_lowat_round_trips_and_inherits_on_accept() {
        assert_eq!(IPPROTO_TCP, 6, "Linux IPPROTO_TCP");
        assert_eq!(TCP_NOTSENT_LOWAT, 25, "Linux TCP_NOTSENT_LOWAT");
        assert_eq!(ENOPROTOOPT, 92, "Linux ENOPROTOOPT");
        assert_eq!(DEFAULT_TCP_NOTSENT_LOWAT, 32 * 1024);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_tcp_notsent_lowat(listener.as_raw_fd(), DEFAULT_TCP_NOTSENT_LOWAT).unwrap();
        assert_eq!(
            get_tcp_notsent_lowat(listener.as_raw_fd()).unwrap(),
            DEFAULT_TCP_NOTSENT_LOWAT
        );

        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(
            get_tcp_notsent_lowat(accepted.as_raw_fd()).unwrap(),
            DEFAULT_TCP_NOTSENT_LOWAT,
            "accepted IPv4 TCP socket must inherit listener TCP_NOTSENT_LOWAT"
        );

        set_tcp_notsent_lowat(accepted.as_raw_fd(), 16 * 1024).unwrap();
        assert_eq!(
            get_tcp_notsent_lowat(accepted.as_raw_fd()).unwrap(),
            16 * 1024
        );

        // Negotiated HTTP/2 connections can raise TCP_NOTSENT_LOWAT per socket
        // (64 KiB) while leaving the listener at 32 KiB and preserving
        // TCP_USER_TIMEOUT on the accepted socket.
        set_tcp_user_timeout(accepted.as_raw_fd(), DEFAULT_TCP_USER_TIMEOUT).unwrap();
        set_tcp_notsent_lowat(accepted.as_raw_fd(), 64 * 1024).unwrap();
        assert_eq!(
            get_tcp_notsent_lowat(accepted.as_raw_fd()).unwrap(),
            64 * 1024
        );
        assert_eq!(
            get_tcp_notsent_lowat(listener.as_raw_fd()).unwrap(),
            DEFAULT_TCP_NOTSENT_LOWAT
        );
        assert_eq!(get_tcp_user_timeout(accepted.as_raw_fd()).unwrap(), 30_000);

        set_tcp_notsent_lowat(accepted.as_raw_fd(), u32::MAX).unwrap();
        assert_eq!(
            get_tcp_notsent_lowat(accepted.as_raw_fd()).unwrap(),
            u32::MAX
        );

        if let Ok(v6_listener) = TcpListener::bind("[::1]:0") {
            set_tcp_notsent_lowat(v6_listener.as_raw_fd(), DEFAULT_TCP_NOTSENT_LOWAT).unwrap();
            let _v6_client = TcpStream::connect(v6_listener.local_addr().unwrap()).unwrap();
            let (v6_accepted, _) = v6_listener.accept().unwrap();
            assert_eq!(
                get_tcp_notsent_lowat(v6_accepted.as_raw_fd()).unwrap(),
                DEFAULT_TCP_NOTSENT_LOWAT,
                "accepted IPv6 TCP socket must inherit listener TCP_NOTSENT_LOWAT"
            );
        }

        assert!(set_tcp_notsent_lowat(-1, DEFAULT_TCP_NOTSENT_LOWAT).is_err());
    }

    #[test]
    fn linger_abort_sets_exact_linger_and_resets_peer() {
        assert_eq!(SOL_SOCKET, 1, "Linux SOL_SOCKET");
        assert_eq!(SO_LINGER, 13, "Linux SO_LINGER");
        assert_eq!(std::mem::size_of::<Linger>(), 8, "Linux struct linger");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = listener.accept().unwrap();

        set_linger_abort(server.as_raw_fd()).unwrap();
        assert_eq!(
            get_linger(server.as_raw_fd()).unwrap(),
            Linger {
                l_onoff: 1,
                l_linger: 0,
            }
        );

        drop(server);
        let mut buf = [0u8; 8];
        let err = client
            .read(&mut buf)
            .expect_err("SO_LINGER(1, 0) close must send RST");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

        assert!(set_linger_abort(-1).is_err());
    }

    #[test]
    fn tcp_nodelay_round_trips_and_inherits_on_accept() {
        assert_eq!(IPPROTO_TCP, 6, "Linux IPPROTO_TCP");
        assert_eq!(TCP_NODELAY, 1, "Linux TCP_NODELAY");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_tcp_nodelay(listener.as_raw_fd(), true).unwrap();

        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert!(
            accepted.nodelay().unwrap(),
            "accepted IPv4 TCP socket must inherit listener TCP_NODELAY"
        );

        set_tcp_nodelay(accepted.as_raw_fd(), false).unwrap();
        assert!(!accepted.nodelay().unwrap());
        set_tcp_nodelay(accepted.as_raw_fd(), true).unwrap();
        assert!(accepted.nodelay().unwrap());

        if let Ok(v6_listener) = TcpListener::bind("[::1]:0") {
            set_tcp_nodelay(v6_listener.as_raw_fd(), true).unwrap();
            let _v6_client = TcpStream::connect(v6_listener.local_addr().unwrap()).unwrap();
            let (v6_accepted, _) = v6_listener.accept().unwrap();
            assert!(
                v6_accepted.nodelay().unwrap(),
                "accepted IPv6 TCP socket must inherit listener TCP_NODELAY"
            );
        }

        assert!(set_tcp_nodelay(-1, true).is_err());
    }

    #[test]
    fn tcp_notsent_bytes_tracks_queued_unsent_data_and_rejects_invalid_fds() {
        use std::io::Write;

        assert_eq!(SIOCOUTQNSD, 0x894B, "Linux SIOCOUTQNSD");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(
            tcp_notsent_bytes(listener.as_raw_fd()).is_err(),
            "TCP_LISTEN socket must reject SIOCOUTQNSD"
        );
        assert!(tcp_notsent_bytes(-1).is_err(), "invalid fd must fail");

        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        set_tcp_notsent_lowat(server.as_raw_fd(), 64 * 1024).unwrap();

        assert_eq!(tcp_notsent_bytes(server.as_raw_fd()).unwrap(), 0);

        // Fill kernel buffers until nonblocking writes hit WouldBlock so unsent
        // bytes sit in the kernel TCP write queue.
        let chunk = vec![b'A'; 64 * 1024];
        let mut pushed = 0usize;
        for _ in 0..512 {
            match server.write(&chunk) {
                Ok(n) if n > 0 => pushed += n,
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        assert!(pushed > 64 * 1024, "expected > 64 KiB queued, got {pushed}");
        let initial_notsent = tcp_notsent_bytes(server.as_raw_fd()).unwrap();
        assert!(
            initial_notsent > 0,
            "blocked TCP socket must report positive SIOCOUTQNSD"
        );

        // Reading from the peer drains kernel TCP unsent bytes cleanly.
        let mut sink = vec![0u8; 64 * 1024];
        let mut drained = 0usize;
        while drained < 256 * 1024 && drained < pushed {
            let n = client.read(&mut sink).unwrap();
            assert!(n > 0);
            drained += n;
        }
        std::thread::sleep(Duration::from_millis(20));
        let after_notsent = tcp_notsent_bytes(server.as_raw_fd()).unwrap();
        assert!(
            after_notsent < initial_notsent,
            "SIOCOUTQNSD must drop as peer reads: before={initial_notsent} after={after_notsent}"
        );
    }
}
