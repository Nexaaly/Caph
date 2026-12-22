//! Linux TCP socket options for slow-attack and Sockstress defense.
//!
//! - [`set_tcp_user_timeout`]: sets `TCP_USER_TIMEOUT` (`IPPROTO_TCP = 6`,
//!   `TCP_USER_TIMEOUT = 18`; RFC 5482, `tcp(7)`). Linux only runs this timer
//!   while sent bytes remain unacknowledged or blocked behind a zero TCP
//!   receive window, so idle keep-alive sockets, quiet WebSockets, and paused
//!   SSE streams are unaffected while Sockstress zero-window stalls terminate
//!   in seconds instead of waiting for `tcp_retries2` (~15 minutes).
//! - [`set_linger_abort`]: sets `SO_LINGER` (`SOL_SOCKET = 1`, `SO_LINGER = 13`)
//!   with `{ l_onoff: 1, l_linger: 0 }` (`socket(7)`), forcing a single TCP
//!   `RST` and immediate kernel buffer/orphan reclamation on `close(2)`.
//!
//! `TCP_DEFER_ACCEPT` is intentionally omitted: holding silent sockets inside
//! the kernel accept queue hides them from Caph's per-client admission limits
//! (`maxConnectionsPerClient`) and stalls TCP health probes.

use std::{
    ffi::{c_int, c_void},
    io,
    os::fd::RawFd,
    time::Duration,
};

/// Default `TCP_USER_TIMEOUT` (`30s`) applied to TCP listeners and accepted
/// client sockets.
pub const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);

// Linux UAPI ABI constants, verified for x86_64 and aarch64:
// - include/uapi/linux/in.h: IPPROTO_TCP = 6
// - include/uapi/linux/tcp.h: TCP_USER_TIMEOUT = 18
// - include/uapi/asm-generic/socket.h: SOL_SOCKET = 1, SO_LINGER = 13
const IPPROTO_TCP: c_int = 6;
const TCP_USER_TIMEOUT: c_int = 18;
const SOL_SOCKET: c_int = 1;
const SO_LINGER: c_int = 13;

/// Linux `struct linger` (`bits/socket.h`, 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Linger {
    l_onoff: c_int,
    l_linger: c_int,
}

unsafe extern "C" {
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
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
}
