//! Linux UDP dual-stack binding, batched `recvmmsg`/`sendmmsg`, and `UDP_SEGMENT` GSO.
//!
//! Keeps all batch syscalls allocation-free by bounding each call to
//! [`MAX_UDP_BATCH`] descriptors on the stack. Linux LP64 little-endian ABI
//! layouts (`x86_64` and `aarch64`) are verified in unit tests via `size_of`,
//! `align_of`, and `offset_of!`.

#[cfg(not(target_endian = "little"))]
compile_error!("caph-sys UDP msghdr/cmsghdr layout assumes little-endian LP64 Linux");

mod ffi;
#[cfg(test)]
mod tests;

use std::{
    ffi::{c_int, c_uint},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::fd::{FromRawFd, RawFd},
};

#[cfg(test)]
pub(crate) use ffi::SockaddrIn6;

/// Default socket buffer size (4 MiB) requested for both `SO_RCVBUF` and
/// `SO_SNDBUF` on QUIC UDP sockets. The kernel caps the effective value at
/// `net.core.rmem_max` / `net.core.wmem_max`.
pub const DEFAULT_UDP_BUF_SIZE: i32 = 4 << 20;

/// Maximum number of datagrams processed in a single `recvmmsg_batch` or
/// `sendmmsg_batch` syscall. Callers passing a larger slice have the leading
/// `MAX_UDP_BATCH` entries processed so stack usage stays bounded and zero
/// heap allocation occurs per syscall.
pub const MAX_UDP_BATCH: usize = 64;

/// Configuration for [`bind_udp_dual_stack_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpBindOptions {
    /// Requested `SO_RCVBUF` in bytes (best effort; kernel caps at `rmem_max`).
    pub rcvbuf: i32,
    /// Requested `SO_SNDBUF` in bytes (best effort; kernel caps at `wmem_max`).
    pub sndbuf: i32,
    /// Set `SO_REUSEPORT` before `bind` so per-worker sockets can share `port`.
    pub reuse_port: bool,
    /// Set `IP_MTU_DISCOVER = IP_PMTUDISC_DO` and
    /// `IPV6_MTU_DISCOVER = IPV6_PMTUDISC_DO` (best effort, ignoring
    /// `ENOPROTOOPT` and `EINVAL` on restricted kernels).
    pub pmtu_discover: bool,
}

impl Default for UdpBindOptions {
    fn default() -> Self {
        Self {
            rcvbuf: DEFAULT_UDP_BUF_SIZE,
            sndbuf: DEFAULT_UDP_BUF_SIZE,
            reuse_port: false,
            pmtu_discover: true,
        }
    }
}

/// One reusable receive slot for [`recvmmsg_batch`].
///
/// Pre-allocate up to [`MAX_UDP_BATCH`] slots once per worker; each
/// [`recvmmsg_batch`] call writes directly into `buf` without heap allocation
/// and populates `len`, `from`, and `truncated`.
#[derive(Clone, Debug)]
pub struct UdpRxSlot {
    /// Backing receive buffer. `recvmmsg_batch` reads up to `buf.len()` bytes.
    pub buf: Vec<u8>,
    /// Valid payload byte count written by the last `recvmmsg_batch` call
    /// (`<= buf.len()`).
    pub len: usize,
    /// Source socket address reported by the kernel.
    pub from: SocketAddr,
    /// `true` if the kernel set `MSG_TRUNC` (datagram exceeded `buf.len()`).
    pub truncated: bool,
}

impl UdpRxSlot {
    /// Allocates one receive slot with a zeroed buffer of `buf_size` bytes.
    pub fn new(buf_size: usize) -> Self {
        Self {
            buf: vec![0u8; buf_size],
            len: 0,
            from: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            truncated: false,
        }
    }

    /// Valid received payload bytes from the most recent `recvmmsg_batch` call.
    pub fn payload(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Mutable view of the valid received payload bytes.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }
}

/// One outbound datagram (or coalesced `UDP_SEGMENT` GSO burst) for
/// [`sendmmsg_batch`].
#[derive(Clone, Copy, Debug)]
pub struct UdpTxSlot<'a> {
    /// Destination address. When `dual_stack_v6` is `true`, `SocketAddr::V4`
    /// is automatically encoded as an IPv4-mapped `::ffff:a.b.c.d`
    /// `sockaddr_in6`.
    pub to: SocketAddr,
    /// Contiguous datagram payload (or concatenated equal-sized segments with
    /// an optional shorter final segment when `segment_size > 0`).
    pub data: &'a [u8],
    /// `0` sends a plain single datagram without ancillary data; `> 0` attaches
    /// a `SOL_UDP` / `UDP_SEGMENT` `u16` control message with this segment size.
    pub segment_size: u16,
}

impl<'a> UdpTxSlot<'a> {
    /// Constructs a plain single-datagram transmit slot (`segment_size = 0`).
    pub const fn plain(to: SocketAddr, data: &'a [u8]) -> Self {
        Self {
            to,
            data,
            segment_size: 0,
        }
    }

    /// Constructs a `UDP_SEGMENT` GSO transmit slot.
    pub const fn gso(to: SocketAddr, data: &'a [u8], segment_size: u16) -> Self {
        Self {
            to,
            data,
            segment_size,
        }
    }
}

fn set_int(fd: RawFd, level: c_int, name: c_int, value: i32) -> io::Result<()> {
    // SAFETY: `value` is a live initialized `c_int` for the duration of the
    // call, `len` matches its exact size, and `setsockopt` does not retain the
    // pointer.
    let rc = unsafe {
        ffi::setsockopt(
            fd,
            level,
            name,
            (&value as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_mtu_discover_best_effort(
    fd: RawFd,
    level: c_int,
    name: c_int,
    value: i32,
) -> io::Result<()> {
    match set_int(fd, level, name, value) {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(ffi::ENOPROTOOPT | ffi::EINVAL)) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Enables best-effort Path MTU Discovery (`IP_PMTUDISC_DO` and, for IPv6
/// sockets, `IPV6_PMTUDISC_DO`) on an already-bound UDP descriptor so the
/// kernel sets the Don't Fragment bit instead of silently fragmenting QUIC
/// datagrams (RFC 8899 / RFC 9000 section 14). Ignores `ENOPROTOOPT` and
/// `EINVAL` on restricted kernels.
pub fn set_udp_pmtu_discover(fd: RawFd, is_v6: bool) -> io::Result<()> {
    if is_v6 {
        set_mtu_discover_best_effort(
            fd,
            ffi::IPPROTO_IPV6,
            ffi::IPV6_MTU_DISCOVER,
            ffi::IPV6_PMTUDISC_DO,
        )?;
    }
    set_mtu_discover_best_effort(
        fd,
        ffi::IPPROTO_IP,
        ffi::IP_MTU_DISCOVER,
        ffi::IP_PMTUDISC_DO,
    )
}

/// Binds a non-blocking UDP socket to `[::]:port` accepting IPv4 too, with full
/// control over buffer sizes, `SO_REUSEPORT`, and Path MTU Discovery
/// (`IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`).
pub fn bind_udp_dual_stack_with(port: u16, options: UdpBindOptions) -> io::Result<UdpSocket> {
    // SAFETY: plain socket(2) call; ownership of the fd moves into the
    // `UdpSocket` below, or it is closed on every error path.
    let fd = unsafe {
        ffi::socket(
            ffi::AF_INET6,
            ffi::SOCK_DGRAM | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let setup = || -> io::Result<()> {
        crate::set_ipv6_only(fd, false)?;
        // Intentionally omit `SO_REUSEADDR` on UDP: UDP has no `TIME_WAIT`
        // state, and on Linux setting `SO_REUSEADDR` on UDP lets other
        // processes (even other UIDs) steal the port and defeats the
        // non-`SO_REUSEPORT` probe bind that detects port conflicts.
        if options.reuse_port {
            set_int(fd, ffi::SOL_SOCKET, ffi::SO_REUSEPORT, 1)?;
        }
        if options.rcvbuf > 0 {
            let _ = set_int(fd, ffi::SOL_SOCKET, ffi::SO_RCVBUF, options.rcvbuf);
        }
        if options.sndbuf > 0 {
            let _ = set_int(fd, ffi::SOL_SOCKET, ffi::SO_SNDBUF, options.sndbuf);
        }
        if options.pmtu_discover {
            // RFC 8899 / RFC 9000 section 14: set DF (Don't Fragment) for both
            // IPv6 and IPv4-mapped traffic so DPLPMTUD probes fail cleanly
            // instead of silently fragmenting. Ignore ENOPROTOOPT/EINVAL so
            // restricted kernels still bind.
            set_udp_pmtu_discover(fd, true)?;
        }
        let addr = ffi::SockaddrIn6 {
            sin6_family: ffi::AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        // SAFETY: `addr` is a valid initialized `sockaddr_in6` that outlives
        // the call, and the length matches its exact size.
        let rc = unsafe {
            ffi::bind(
                fd,
                (&addr as *const ffi::SockaddrIn6).cast(),
                std::mem::size_of::<ffi::SockaddrIn6>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    match setup() {
        // SAFETY: `fd` is an open, owned datagram socket used nowhere else.
        Ok(()) => Ok(unsafe { UdpSocket::from_raw_fd(fd) }),
        Err(e) => {
            // SAFETY: `fd` came from socket(2) above and is closed once.
            unsafe { ffi::close(fd) };
            Err(e)
        }
    }
}

/// Binds a non-blocking dual-stack UDP socket on `[::]:port` with configurable
/// `SO_RCVBUF`, `SO_SNDBUF`, optional `SO_REUSEPORT`, and best-effort Path MTU
/// Discovery (`IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO`).
pub fn bind_udp_dual_stack_reuseport(
    port: u16,
    rcvbuf: i32,
    sndbuf: i32,
    reuse_port: bool,
) -> io::Result<UdpSocket> {
    bind_udp_dual_stack_with(
        port,
        UdpBindOptions {
            rcvbuf,
            sndbuf,
            reuse_port,
            pmtu_discover: true,
        },
    )
}

/// Binds a non-blocking UDP socket to `[::]:port` accepting IPv4 too (the
/// QUIC/DNS listener). std binds in one step, before `IPV6_V6ONLY` could be
/// set, hence our own `socket(2)` and `bind(2)`. Receive and send buffers are
/// raised best effort (the kernel caps them at `rmem_max`/`wmem_max`).
pub fn bind_udp_dual_stack(port: u16, rcvbuf: i32) -> io::Result<UdpSocket> {
    bind_udp_dual_stack_reuseport(port, rcvbuf, DEFAULT_UDP_BUF_SIZE, false)
}

fn write_sockaddr(addr: SocketAddr, dual_stack_v6: bool, dst: &mut ffi::SockaddrStorage) -> u32 {
    match addr {
        SocketAddr::V4(v4) if dual_stack_v6 => {
            dst.v6 = ffi::SockaddrIn6 {
                sin6_family: ffi::AF_INET6 as u16,
                sin6_port: v4.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: v4.ip().to_ipv6_mapped().octets(),
                sin6_scope_id: 0,
            };
            std::mem::size_of::<ffi::SockaddrIn6>() as u32
        }
        SocketAddr::V4(v4) => {
            dst.v4 = ffi::SockaddrIn {
                sin_family: ffi::AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                sin_zero: [0; 8],
            };
            std::mem::size_of::<ffi::SockaddrIn>() as u32
        }
        SocketAddr::V6(v6) => {
            dst.v6 = ffi::SockaddrIn6 {
                sin6_family: ffi::AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            std::mem::size_of::<ffi::SockaddrIn6>() as u32
        }
    }
}

fn read_sockaddr(src: &ffi::SockaddrStorage, len: usize) -> io::Result<SocketAddr> {
    if len < std::mem::size_of::<u16>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated socket address",
        ));
    }
    // SAFETY: `src` was zero-initialized before `recvmmsg` and the kernel wrote
    // `len >= 2` bytes; `family` is the common `sa_family_t` prefix of both
    // `sockaddr_in` and `sockaddr_in6`.
    let family = unsafe { src.family } as c_int;
    match family {
        ffi::AF_INET if len >= std::mem::size_of::<ffi::SockaddrIn>() => {
            // SAFETY: kernel wrote a valid `sockaddr_in` (`len >= 16`) and all
            // fields are plain integers.
            let v4 = unsafe { src.v4 };
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(v4.sin_addr.to_ne_bytes()),
                u16::from_be(v4.sin_port),
            )))
        }
        ffi::AF_INET6 if len >= std::mem::size_of::<ffi::SockaddrIn6>() => {
            // SAFETY: kernel wrote a valid `sockaddr_in6` (`len >= 28`) and all
            // fields are plain integers.
            let v6 = unsafe { src.v6 };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported socket address family",
        )),
    }
}

/// Receives up to `slots.len().min(MAX_UDP_BATCH)` UDP datagrams in one
/// non-blocking `recvmmsg(2)` (`MSG_DONTWAIT`) syscall without heap allocation.
///
/// Retries automatically on `EINTR`. Returns `Err(WouldBlock)` when no datagram
/// is queued (`EAGAIN` / `EWOULDBLOCK`), and `Ok(n)` with `slots[..n]`
/// populated (`len`, `from`, `truncated`) otherwise.
pub fn recvmmsg_batch(fd: RawFd, slots: &mut [UdpRxSlot]) -> io::Result<usize> {
    let count = slots.len().min(MAX_UDP_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let slots = &mut slots[..count];
    let mut iovs = [ffi::Iovec::ZERO; MAX_UDP_BATCH];
    let mut addrs = [ffi::SockaddrStorage::ZERO; MAX_UDP_BATCH];
    let mut mmsgs = [ffi::Mmsghdr::ZERO; MAX_UDP_BATCH];

    for (((slot, iov), addr), mmsg) in slots
        .iter_mut()
        .zip(&mut iovs[..count])
        .zip(&mut addrs[..count])
        .zip(&mut mmsgs[..count])
    {
        *iov = ffi::Iovec {
            iov_base: slot.buf.as_mut_ptr().cast(),
            iov_len: slot.buf.len(),
        };
        mmsg.msg_hdr = ffi::Msghdr {
            msg_name: (addr as *mut ffi::SockaddrStorage).cast(),
            msg_namelen: std::mem::size_of::<ffi::SockaddrStorage>() as u32,
            msg_iov: iov as *mut ffi::Iovec,
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
    }

    let n = loop {
        // SAFETY: `mmsgs[..count]` holds valid, disjoint pointers into
        // `slots[..count]` backing buffers, `iovs[..count]`, and
        // `addrs[..count]`, all of which outlive the syscall and are not
        // accessed while `recvmmsg` executes. `timeout` is null (valid for
        // non-blocking `MSG_DONTWAIT`). On `EINTR` zero datagrams were written
        // and all descriptors remain valid for retry.
        let rc = unsafe {
            ffi::recvmmsg(
                fd,
                mmsgs.as_mut_ptr(),
                count as c_uint,
                ffi::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if rc >= 0 {
            break (rc as usize).min(count);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ffi::EINTR) {
            continue;
        }
        return Err(err);
    };

    let mut valid = 0usize;
    for i in 0..n {
        let Ok(from) = read_sockaddr(&addrs[i], mmsgs[i].msg_hdr.msg_namelen as usize) else {
            // Skip an individual unreadable peer address instead of discarding
            // the remaining valid datagrams in this batch.
            continue;
        };
        let slot = &mut slots[i];
        let raw_len = mmsgs[i].msg_len as usize;
        slot.len = raw_len.min(slot.buf.len());
        slot.truncated = (mmsgs[i].msg_hdr.msg_flags & ffi::MSG_TRUNC) != 0;
        slot.from = from;
        if valid != i {
            slots.swap(valid, i);
        }
        valid += 1;
    }

    Ok(valid)
}

/// Sends up to `slots.len().min(MAX_UDP_BATCH)` UDP datagrams (or `UDP_SEGMENT`
/// GSO bursts) in one non-blocking `sendmmsg(2)` (`MSG_DONTWAIT`) syscall
/// without heap allocation.
///
/// Set `dual_stack_v6 = true` when `fd` is a dual-stack `AF_INET6` socket so
/// `SocketAddr::V4` destinations are automatically mapped to `::ffff:a.b.c.d`.
///
/// Retries automatically on `EINTR` when zero messages were sent. Returns
/// `Ok(k)` with the exact number of slots accepted by the kernel (`1..=count`),
/// or `Err` when zero slots could be sent (including `WouldBlock`, GSO errors
/// classified by [`is_gso_unsupported_err`], or `EMSGSIZE` classified by
/// [`is_emsgsize`]).
pub fn sendmmsg_batch(
    fd: RawFd,
    dual_stack_v6: bool,
    slots: &[UdpTxSlot<'_>],
) -> io::Result<usize> {
    let count = slots.len().min(MAX_UDP_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let slots = &slots[..count];
    let mut iovs = [ffi::Iovec::ZERO; MAX_UDP_BATCH];
    let mut addrs = [ffi::SockaddrStorage::ZERO; MAX_UDP_BATCH];
    let mut cmsgs = [ffi::UdpSegmentCmsg::ZERO; MAX_UDP_BATCH];
    let mut mmsgs = [ffi::Mmsghdr::ZERO; MAX_UDP_BATCH];

    for ((((slot, iov), addr), cmsg), mmsg) in slots
        .iter()
        .zip(&mut iovs[..count])
        .zip(&mut addrs[..count])
        .zip(&mut cmsgs[..count])
        .zip(&mut mmsgs[..count])
    {
        let addr_len = write_sockaddr(slot.to, dual_stack_v6, addr);
        *iov = ffi::Iovec {
            // `struct iovec` uses `*mut c_void` for both recv and send, but
            // `sendmmsg` only reads from `iov_base`.
            iov_base: slot.data.as_ptr().cast_mut().cast(),
            iov_len: slot.data.len(),
        };
        let (msg_control, msg_controllen) = if slot.segment_size > 0 {
            *cmsg = ffi::UdpSegmentCmsg::new(slot.segment_size);
            (
                (cmsg as *mut ffi::UdpSegmentCmsg).cast(),
                ffi::cmsg_space(std::mem::size_of::<u16>()),
            )
        } else {
            (std::ptr::null_mut(), 0)
        };
        mmsg.msg_hdr = ffi::Msghdr {
            msg_name: (addr as *mut ffi::SockaddrStorage).cast(),
            msg_namelen: addr_len,
            msg_iov: iov as *mut ffi::Iovec,
            msg_iovlen: 1,
            msg_control,
            msg_controllen,
            msg_flags: 0,
        };
    }

    loop {
        // SAFETY: `mmsgs[..count]` holds valid pointers into `slots[..count]`
        // payload slices (read-only for `sendmmsg`), `iovs[..count]`,
        // `addrs[..count]`, and `cmsgs[..count]`, all of which outlive the
        // syscall. When `sendmmsg` returns `-1` with `EINTR`, zero messages
        // were transmitted and all buffers remain intact for retry.
        let rc =
            unsafe { ffi::sendmmsg(fd, mmsgs.as_mut_ptr(), count as c_uint, ffi::MSG_DONTWAIT) };
        if rc >= 0 {
            return Ok((rc as usize).min(count));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ffi::EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Returns `true` when `err` indicates that Linux `UDP_SEGMENT` GSO is
/// permanently unsupported by the kernel or NIC (`EIO` or `ENOPROTOOPT`), so
/// callers should latch GSO off globally and split the pending burst into plain
/// datagrams.
pub fn is_gso_permanent_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(ffi::EIO | ffi::ENOPROTOOPT))
}

/// Returns `true` when `err` indicates a per-flow or per-burst `UDP_SEGMENT`
/// rejection (`EINVAL` — e.g. Linux 6.1 path MTU smaller than segment size —
/// or `EPERM` from a flow firewall rule), so callers should split and resend
/// only that burst without disabling GSO process-wide.
pub fn is_gso_transient_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(ffi::EINVAL | ffi::EPERM))
}

/// Returns `true` for either a permanent ([`is_gso_permanent_err`]) or
/// per-burst transient ([`is_gso_transient_err`]) `UDP_SEGMENT` GSO send error.
pub fn is_gso_unsupported_err(err: &io::Error) -> bool {
    is_gso_permanent_err(err) || is_gso_transient_err(err)
}

/// Returns `true` when `err` is Linux `EMSGSIZE` (datagram exceeded path MTU),
/// allowing QUIC DPLPMTUD to clamp back to `MIN_DATAGRAM_SIZE` without
/// disabling GSO globally.
pub fn is_emsgsize(err: &io::Error) -> bool {
    err.raw_os_error() == Some(ffi::EMSGSIZE)
}
