//! The few OS calls Rust std and tokio do not expose, as our own FFI
//! declarations against the platform C library (no `libc` crate).
//!
//! Linux only. Constants are the Linux ABI values; each one is checked in a
//! test against its documented value. Every `unsafe` block states why it is
//! sound.

// The constants below are Linux ABI values: on another OS they would compile
// and then pass wrong numbers to the kernel.
#[cfg(not(target_os = "linux"))]
compile_error!("caph-sys (and Caph) supports Linux only");

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("caph-sys ABI constants are verified for x86_64 and aarch64 Linux only");

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

mod identity;
pub mod ktls;
mod memory;
mod socket;
mod udp;
pub use identity::{effective_user_id, peer_user_id};
pub use ktls::{
    IPPROTO_TCP, KtlsCryptoInfo, KtlsRecv, KtlsSupport, MSG_CTRUNC, MSG_DONTWAIT, MSG_EOR,
    MSG_NOSIGNAL, SOL_TLS, TCP_ULP, TLS_1_2_VERSION, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128,
    TLS_CIPHER_AES_GCM_256, TLS_CIPHER_CHACHA20_POLY1305, TLS_GET_RECORD_TYPE,
    TLS_RECORD_TYPE_ALERT, TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC, TLS_RECORD_TYPE_DATA,
    TLS_RECORD_TYPE_HANDSHAKE, TLS_RX, TLS_SET_RECORD_TYPE, TLS_TX, Tls12CryptoInfoAesGcm128,
    Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChaCha20Poly1305, TlsCryptoInfo, TlsDirection,
    probe_ktls_support, recv_tls_record, send_tls_record, send_vectored_nonblocking,
    set_tcp_ulp_tls, set_tls_crypto,
};
pub use memory::{disable_transparent_huge_pages, trim_allocator};
pub use socket::{
    DEFAULT_TCP_NOTSENT_LOWAT, DEFAULT_TCP_USER_TIMEOUT, set_linger_abort, set_tcp_nodelay,
    set_tcp_notsent_lowat, set_tcp_user_timeout, tcp_notsent_bytes,
};
pub use udp::{
    DEFAULT_UDP_BUF_SIZE, MAX_UDP_BATCH, UdpBindOptions, UdpRxSlot, UdpTxSlot, bind_udp_dual_stack,
    bind_udp_dual_stack_reuseport, bind_udp_dual_stack_with, is_emsgsize, is_gso_permanent_err,
    is_gso_transient_err, is_gso_unsupported_err, recvmmsg_batch, sendmmsg_batch,
    set_udp_pmtu_discover,
};

mod ffi {
    use std::ffi::{c_int, c_ulong, c_void};

    pub const IPPROTO_IPV6: c_int = 41;
    pub const IPV6_V6ONLY: c_int = 26;
    pub const RLIMIT_NOFILE: c_int = 7;
    pub const O_NONBLOCK: c_int = 0o4000;
    pub const O_CLOEXEC: c_int = 0o2000000;
    pub const EFD_NONBLOCK: c_int = 0o4000;
    pub const EFD_CLOEXEC: c_int = 0o2000000;
    pub const F_SETPIPE_SZ: c_int = 1031;
    pub const F_GETPIPE_SZ: c_int = 1032;
    pub const F_GETFD: c_int = 1;
    pub const F_SETFD: c_int = 2;
    pub const F_GETFL: c_int = 3;
    pub const F_SETFL: c_int = 4;
    pub const FD_CLOEXEC: c_int = 1;
    pub const SPLICE_F_MOVE: u32 = 1;
    pub const SPLICE_F_NONBLOCK: u32 = 2;
    pub const SPLICE_F_MORE: u32 = 4;
    pub const EPOLL_CTL_ADD: c_int = 1;
    pub const EPOLL_CTL_DEL: c_int = 2;
    pub const EPOLL_CTL_MOD: c_int = 3;
    pub const EPOLLIN: u32 = 0x0000_0001;
    pub const EPOLLOUT: u32 = 0x0000_0004;
    pub const EPOLLERR: u32 = 0x0000_0008;
    pub const EPOLLHUP: u32 = 0x0000_0010;
    pub const EPOLLRDHUP: u32 = 0x0000_2000;
    pub const EPOLLONESHOT: u32 = 1 << 30;
    pub const EINVAL: c_int = 22;
    pub const MSG_DONTWAIT: c_int = 0x40;
    pub const MSG_NOSIGNAL: c_int = 0x4000;

    /// `struct rlimit`: `rlim_t` is `unsigned long` on Linux.
    #[repr(C)]
    pub struct Rlimit {
        pub cur: c_ulong,
        pub max: c_ulong,
    }

    unsafe extern "C" {
        pub fn setsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *const c_void,
            len: u32,
        ) -> c_int;
        pub fn getrlimit(resource: c_int, limit: *mut Rlimit) -> c_int;
        pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
        pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        pub fn epoll_create1(flags: c_int) -> c_int;
        pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *const c_void) -> c_int;
        pub fn epoll_wait(
            epfd: c_int,
            events: *mut c_void,
            maxevents: c_int,
            timeout: c_int,
        ) -> c_int;
        pub fn eventfd(initval: u32, flags: c_int) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        pub fn splice(
            fd_in: c_int,
            off_in: *mut i64,
            fd_out: c_int,
            off_out: *mut i64,
            len: usize,
            flags: u32,
        ) -> isize;
        pub fn setrlimit(resource: c_int, limit: *const Rlimit) -> c_int;
        pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        pub fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
        pub fn sched_getaffinity(pid: c_int, cpusetsize: usize, mask: *mut c_ulong) -> c_int;
        pub fn sched_setaffinity(pid: c_int, cpusetsize: usize, mask: *const c_ulong) -> c_int;
    }
}

/// Experiment-only glibc retention control.
#[cfg(feature = "idle-profile")]
pub fn trim_heap() -> bool {
    trim_allocator()
}

/// One Linux epoll interest record. `EPOLL_PACKED` (uapi/linux/eventpoll.h)
/// packs it to 12 bytes on x86-64 only; everywhere else, aarch64 included, it
/// has natural alignment and is 16 bytes. A wrong layout makes the kernel read
/// and write the token at the wrong offset.
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    events: u32,
    data: u64,
}

impl EpollEvent {
    #[inline]
    pub fn token(self) -> u64 {
        self.data
    }

    #[inline]
    pub fn events(self) -> u32 {
        self.events
    }

    #[inline]
    pub fn is_readable(self) -> bool {
        (self.events & ffi::EPOLLIN) != 0
    }

    #[inline]
    pub fn is_writable(self) -> bool {
        (self.events & ffi::EPOLLOUT) != 0
    }

    #[inline]
    pub fn is_error_or_hup(self) -> bool {
        (self.events & (ffi::EPOLLERR | ffi::EPOLLHUP | ffi::EPOLLRDHUP)) != 0
    }
}

/// A one-shot, level-triggered readiness selector for idle TCP descriptors.
/// The caller retains ownership of every registered socket.
pub struct Epoll(OwnedFd);

impl AsRawFd for Epoll {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Epoll {
    pub fn new() -> io::Result<Self> {
        // SAFETY: epoll_create1 returns a new owned descriptor on success.
        let fd = unsafe { ffi::epoll_create1(ffi::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: ownership of the new descriptor moves here exactly once.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn add(&self, fd: RawFd) -> io::Result<()> {
        self.add_token(fd, fd as u64)
    }

    pub fn add_token(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(
            ffi::EPOLL_CTL_ADD,
            fd,
            ffi::EPOLLIN | ffi::EPOLLONESHOT,
            token,
        )
    }

    /// Registers `fd` with level triggered persistent `EPOLLIN | EPOLLRDHUP`
    /// (no `EPOLLOUT`, no `EPOLLONESHOT`) carrying `token`.
    pub fn add_persistent_in_rdhup(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(
            ffi::EPOLL_CTL_ADD,
            fd,
            ffi::EPOLLIN | ffi::EPOLLRDHUP,
            token,
        )
    }

    /// Registers `fd` with level triggered persistent
    /// `EPOLLIN | EPOLLOUT | EPOLLRDHUP` carrying `token`.
    pub fn add_persistent_rw_rdhup(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(
            ffi::EPOLL_CTL_ADD,
            fd,
            ffi::EPOLLIN | ffi::EPOLLOUT | ffi::EPOLLRDHUP,
            token,
        )
    }

    /// Modifies an existing registration on `fd` to persistent
    /// `EPOLLIN | EPOLLRDHUP` carrying `token` (`EPOLL_CTL_MOD`).
    pub fn modify_in_rdhup(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(
            ffi::EPOLL_CTL_MOD,
            fd,
            ffi::EPOLLIN | ffi::EPOLLRDHUP,
            token,
        )
    }

    /// Modifies an existing registration on `fd` to persistent
    /// `EPOLLIN | EPOLLOUT | EPOLLRDHUP` carrying `token` (`EPOLL_CTL_MOD`).
    pub fn modify_rw_rdhup(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(
            ffi::EPOLL_CTL_MOD,
            fd,
            ffi::EPOLLIN | ffi::EPOLLOUT | ffi::EPOLLRDHUP,
            token,
        )
    }

    /// Modifies an existing registration on `fd` to persistent `EPOLLOUT`
    /// carrying `token` (`EPOLL_CTL_MOD`), pausing `EPOLLIN` and `EPOLLRDHUP`
    /// while waiting for TCP send space to drain under output backpressure.
    pub fn modify_out(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(ffi::EPOLL_CTL_MOD, fd, ffi::EPOLLOUT, token)
    }

    /// Removes `fd` from this epoll instance (`EPOLL_CTL_DEL`), returning any
    /// OS error (for example `ENOENT` or `EBADF`).
    pub fn del(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: EPOLL_CTL_DEL ignores the event pointer; the kernel
        // validates both descriptors.
        if unsafe { ffi::epoll_ctl(self.0.as_raw_fd(), ffi::EPOLL_CTL_DEL, fd, std::ptr::null()) }
            < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Re-enables a registration that its one-shot event disarmed, with a new
    /// token (EPOLL_CTL_MOD). A disarmed registration reports nothing, costs
    /// no syscall to keep, and goes away when the socket closes; re-arming it
    /// replaces a delete plus an add. ENOENT when `fd` is not registered here.
    pub fn rearm_token(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.control_events(
            ffi::EPOLL_CTL_MOD,
            fd,
            ffi::EPOLLIN | ffi::EPOLLONESHOT,
            token,
        )
    }

    fn control_events(
        &self,
        op: std::ffi::c_int,
        fd: RawFd,
        events: u32,
        token: u64,
    ) -> io::Result<()> {
        let event = EpollEvent {
            events,
            data: token,
        };
        // SAFETY: event points to an initialized Linux epoll_event for this call.
        if unsafe {
            ffi::epoll_ctl(
                self.0.as_raw_fd(),
                op,
                fd,
                (&event as *const EpollEvent).cast(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn delete(&self, fd: RawFd) {
        // SAFETY: EPOLL_CTL_DEL ignores the event pointer; closing a socket
        // may already have removed it, in which case the error is harmless.
        unsafe { ffi::epoll_ctl(self.0.as_raw_fd(), ffi::EPOLL_CTL_DEL, fd, std::ptr::null()) };
    }

    pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        // SAFETY: the kernel writes at most events.len() records, in the
        // layout EpollEvent matches on this architecture.
        let n = unsafe {
            ffi::epoll_wait(
                self.0.as_raw_fd(),
                events.as_mut_ptr().cast(),
                events.len() as i32,
                timeout_ms,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

/// Nonblocking, close-on-exec Linux `eventfd(2)` wakeup descriptor for
/// cross-thread notifications into an [`Epoll`] reactor.
pub struct EventFd(OwnedFd);

impl AsRawFd for EventFd {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl EventFd {
    /// Creates a new `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` descriptor.
    pub fn new() -> io::Result<Self> {
        // SAFETY: `eventfd` returns a new owned descriptor on success or -1.
        let fd = unsafe { ffi::eventfd(0, ffi::EFD_NONBLOCK | ffi::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: ownership of the newly created descriptor moves here once.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Increments the `eventfd` counter by `1` to wake any epoll waiter.
    /// Treats `WouldBlock` (counter saturated) as success because the
    /// descriptor is already readable.
    #[inline]
    pub fn signal(&self) -> io::Result<()> {
        let val: u64 = 1;
        loop {
            // SAFETY: `val` is a valid 8-byte `u64` for the duration of `write`.
            let rc = unsafe {
                ffi::write(
                    self.0.as_raw_fd(),
                    (&val as *const u64).cast(),
                    std::mem::size_of::<u64>(),
                )
            };
            if rc == std::mem::size_of::<u64>() as isize {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(err);
        }
    }

    /// Resets and returns the current `eventfd` counter (`0` on `WouldBlock`).
    #[inline]
    pub fn drain(&self) -> io::Result<u64> {
        let mut val: u64 = 0;
        loop {
            // SAFETY: `val` is a valid writable 8-byte `u64` for `read`.
            let rc = unsafe {
                ffi::read(
                    self.0.as_raw_fd(),
                    (&mut val as *mut u64).cast(),
                    std::mem::size_of::<u64>(),
                )
            };
            if rc == std::mem::size_of::<u64>() as isize {
                return Ok(val);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }
    }
}

/// Makes one descriptor survive exec. Call only in a `pre_exec` child: the
/// parent's descriptors retain close-on-exec. fcntl(2) F_GETFD/F_SETFD.
pub fn inherit_fd(fd: RawFd) -> io::Result<()> {
    set_cloexec(fd, false)
}

/// Restore close-on-exec on an adopted fd before this process can launch
/// another subprocess. fcntl(2) descriptor flags are per process.
pub fn close_on_exec(fd: RawFd) -> io::Result<()> {
    set_cloexec(fd, true)
}

/// Sets `O_NONBLOCK` on an open descriptor (such as a child's piped stderr
/// read end) without changing the peer's open file description flags.
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl(F_GETFL) takes no pointer arguments on this live fd.
    let flags = unsafe { ffi::fcntl(fd, ffi::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl(F_SETFL) takes an integer file status flag mask.
    if unsafe { ffi::fcntl(fd, ffi::F_SETFL, flags | ffi::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A nonblocking, close-on-exec pipe for process handover signals.
pub fn handover_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` is a writable pair of integers and pipe2 initializes
    // both on success. Neither descriptor is exposed before ownership moves.
    if unsafe { ffi::pipe2(fds.as_mut_ptr(), ffi::O_NONBLOCK | ffi::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: each returned descriptor is live and moves into exactly one
    // OwnedFd. The caller owns and closes them independently.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn set_cloexec(fd: RawFd, enabled: bool) -> io::Result<()> {
    // SAFETY: fcntl takes a live fd and these commands have no pointer args.
    let flags = unsafe { ffi::fcntl(fd, ffi::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFD takes an integer descriptor flag mask.
    let flags = if enabled {
        flags | ffi::FD_CLOEXEC
    } else {
        flags & !ffi::FD_CLOEXEC
    };
    // SAFETY: F_SETFD takes an integer descriptor flag mask for this live fd.
    if unsafe { ffi::fcntl(fd, ffi::F_SETFD, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_int(fd: RawFd, level: std::ffi::c_int, name: std::ffi::c_int, value: i32) -> io::Result<()> {
    // SAFETY: `value` is a live c_int for the duration of the call and the
    // length passed matches its size; `setsockopt` does not retain the pointer.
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

/// Sets `IPV6_V6ONLY` on an IPv6 socket before `bind`. Caph binds `[::]`
/// with `only = false` so one listener serves IPv4 and IPv6 regardless of the
/// host's `net.ipv6.bindv6only` default.
pub fn set_ipv6_only(fd: RawFd, only: bool) -> io::Result<()> {
    set_int(fd, ffi::IPPROTO_IPV6, ffi::IPV6_V6ONLY, i32::from(only))
}

/// The open-file limit: `(soft, hard)`. `u64::MAX` means unlimited.
pub fn open_files_limit() -> io::Result<(u64, u64)> {
    let mut limit = ffi::Rlimit { cur: 0, max: 0 };
    // SAFETY: `limit` is a valid, writable `struct rlimit` for the call.
    if unsafe { ffi::getrlimit(ffi::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // `c_ulong` is 32 bits on 32-bit targets, so the widening is not a no-op
    // everywhere.
    #[allow(clippy::useless_conversion)]
    Ok((u64::from(limit.cur), u64::from(limit.max)))
}

/// Raises the soft open-file limit to the hard one, as Go and nginx do: the
/// soft default (often 1024) is a leftover of select(2), which we never use,
/// and every client and upstream connection is a descriptor. Returns the
/// soft limit now in force.
pub fn raise_open_files_limit() -> io::Result<u64> {
    let (soft, hard) = open_files_limit()?;
    if soft >= hard {
        return Ok(soft);
    }
    let limit = ffi::Rlimit {
        cur: hard as std::ffi::c_ulong,
        max: hard as std::ffi::c_ulong,
    };
    // SAFETY: `limit` is a valid `struct rlimit` that outlives the call.
    if unsafe { ffi::setrlimit(ffi::RLIMIT_NOFILE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(hard)
}

/// A kernel pipe for moving bytes between sockets with [`splice`], without
/// copying them through user space. Both ends are non-blocking.
pub struct Pipe {
    pub read: OwnedFd,
    pub write: OwnedFd,
    /// Bytes the pipe holds at most.
    pub capacity: usize,
}

impl Pipe {
    /// A pipe grown toward `size` bytes, best effort (the kernel caps it at
    /// `/proc/sys/fs/pipe-max-size`, 1 MiB by default).
    pub fn new(size: usize) -> io::Result<Pipe> {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a writable array of two c_ints, as pipe2 expects.
        if unsafe { ffi::pipe2(fds.as_mut_ptr(), ffi::O_NONBLOCK | ffi::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 succeeded, so both descriptors are open and owned by
        // us alone; each moves into exactly one OwnedFd.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let wanted = std::ffi::c_int::try_from(size).unwrap_or(std::ffi::c_int::MAX);
        // SAFETY: F_SETPIPE_SZ takes one int argument; the fd is open.
        let granted = unsafe { ffi::fcntl(write.as_raw_fd(), ffi::F_SETPIPE_SZ, wanted) };
        let capacity = if granted > 0 {
            granted as usize
        } else {
            // Query the actual pipe capacity when resize is refused (Linux may
            // create 1-page pipes once a user exceeds pipe-user-pages-soft).
            // SAFETY: F_GETPIPE_SZ takes no pointer arguments on this live fd.
            let actual = unsafe { ffi::fcntl(write.as_raw_fd(), ffi::F_GETPIPE_SZ) };
            usize::try_from(actual).unwrap_or(64 * 1024)
        };
        Ok(Pipe {
            read,
            write,
            capacity,
        })
    }
}

/// Receives into the spare capacity of `buf` without waiting (recv(2) with
/// MSG_DONTWAIT) and extends it by what arrived: 0 means the peer closed,
/// `WouldBlock` that nothing is buffered. Std's `Read` needs an initialized
/// slice; this avoids zeroing a pooled buffer for every read.
pub fn recv_spare(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<usize> {
    let spare = buf.spare_capacity_mut();
    // SAFETY: the pointer and length describe `buf`'s spare capacity, which
    // recv(2) may write; it initializes exactly the returned byte count.
    let n = unsafe {
        ffi::recv(
            fd,
            spare.as_mut_ptr().cast(),
            spare.len(),
            ffi::MSG_DONTWAIT,
        )
    };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    // SAFETY: recv(2) initialized these `n` bytes of spare capacity.
    unsafe { buf.set_len(buf.len() + n) };
    Ok(n)
}

/// Sends bytes from `data` without waiting (`send(2)` with
/// `MSG_DONTWAIT | MSG_NOSIGNAL`) so writing to a closed peer yields
/// `BrokenPipe` instead of raising `SIGPIPE` and full buffers yield
/// `WouldBlock`.
#[inline]
pub fn send_nonblocking(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    // SAFETY: `data.as_ptr()` is valid for `data.len()` readable bytes for the
    // duration of the synchronous `send(2)` call and the kernel validates `fd`.
    let n = unsafe {
        ffi::send(
            fd,
            data.as_ptr().cast(),
            data.len(),
            ffi::MSG_DONTWAIT | ffi::MSG_NOSIGNAL,
        )
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Moves up to `len` bytes from `from` to `to` inside the kernel, where one of
/// them is a pipe. Non-blocking: `WouldBlock` when nothing can move now. `more`
/// says further data follows (MSG_MORE on a socket).
pub fn splice(from: RawFd, to: RawFd, len: usize, more: bool) -> io::Result<usize> {
    let flags =
        ffi::SPLICE_F_MOVE | ffi::SPLICE_F_NONBLOCK | if more { ffi::SPLICE_F_MORE } else { 0 };
    // SAFETY: null offsets are valid (both ends use their file position or
    // are sockets/pipes); the kernel validates both descriptors.
    let n = unsafe {
        ffi::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            len,
            flags,
        )
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Standard glibc `cpu_set_t` size in `c_ulong` words (`1024` CPUs).
const DEFAULT_CPUSET_WORDS: usize = 1024 / (std::mem::size_of::<std::ffi::c_ulong>() * 8);
/// Upper bound on dynamically grown `cpu_set_t` words (`65536` CPUs).
const MAX_CPUSET_WORDS: usize = 65_536 / (std::mem::size_of::<std::ffi::c_ulong>() * 8);

/// Returns the sorted logical CPU IDs currently allowed for the calling thread
/// via Linux `sched_getaffinity(0, ...)`, automatically respecting any
/// inherited `taskset`, cgroup, or container cpuset.
pub fn allowed_cpus() -> Vec<usize> {
    let bits_per_word = std::mem::size_of::<std::ffi::c_ulong>() * 8;
    let mut words = DEFAULT_CPUSET_WORDS;
    loop {
        let mut mask: Vec<std::ffi::c_ulong> = vec![0; words];
        let byte_len = mask.len() * std::mem::size_of::<std::ffi::c_ulong>();
        // SAFETY: `mask` is a writable `cpu_set_t` buffer of `byte_len` bytes
        // (`pid = 0` queries the calling thread) and `sched_getaffinity` does
        // not retain the pointer after returning.
        let rc = unsafe { ffi::sched_getaffinity(0, byte_len, mask.as_mut_ptr()) };
        if rc == 0 {
            let mut cpus = Vec::new();
            for (word_idx, &word) in mask.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    cpus.push(word_idx * bits_per_word + tz);
                    bits &= bits - 1;
                }
            }
            return cpus;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ffi::EINVAL) && words < MAX_CPUSET_WORDS {
            words = (words * 2).min(MAX_CPUSET_WORDS);
            continue;
        }
        return Vec::new();
    }
}

/// Sets the calling thread's CPU affinity mask to the exact set of logical CPU
/// IDs in `cpus` via Linux `sched_setaffinity(0, ...)`, automatically sizing
/// the bitmask up to 65536 CPUs.
pub fn set_current_thread_affinity(cpus: &[usize]) -> io::Result<()> {
    if cpus.is_empty() {
        return Err(io::Error::from_raw_os_error(ffi::EINVAL));
    }
    let bits_per_word = std::mem::size_of::<std::ffi::c_ulong>() * 8;
    let max_cpus = MAX_CPUSET_WORDS * bits_per_word;
    let mut max_cpu = 0usize;
    for &cpu in cpus {
        if cpu >= max_cpus {
            return Err(io::Error::from_raw_os_error(ffi::EINVAL));
        }
        if cpu > max_cpu {
            max_cpu = cpu;
        }
    }
    let words = (max_cpu / bits_per_word + 1).max(DEFAULT_CPUSET_WORDS);
    let mut mask: Vec<std::ffi::c_ulong> = vec![0; words];
    for &cpu in cpus {
        let word_idx = cpu / bits_per_word;
        let bit_idx = cpu % bits_per_word;
        mask[word_idx] |= (1 as std::ffi::c_ulong) << bit_idx;
    }
    let byte_len = mask.len() * std::mem::size_of::<std::ffi::c_ulong>();
    // SAFETY: `mask` is a valid initialized `cpu_set_t` buffer of `byte_len`
    // bytes (`pid = 0` targets the calling thread) and `sched_setaffinity`
    // does not retain the pointer after returning.
    if unsafe { ffi::sched_setaffinity(0, byte_len, mask.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Pins the calling thread exclusively to logical CPU `cpu` via Linux
/// `sched_setaffinity(0, ...)`.
pub fn pin_current_thread_to_cpu(cpu: usize) -> io::Result<()> {
    set_current_thread_affinity(&[cpu])
}

#[cfg(test)]
mod tests {
    use std::{ffi::c_int, os::fd::AsRawFd};

    // Test-only: an unbound socket, which std cannot create.
    unsafe extern "C" {
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
    }
    const AF_INET6: c_int = 10;
    const SOCK_STREAM: c_int = 1;

    #[test]
    fn handover_pipe_and_descriptor_flags() {
        assert_eq!(
            (
                super::ffi::F_GETFD,
                super::ffi::F_SETFD,
                super::ffi::F_GETFL,
                super::ffi::F_SETFL,
                super::ffi::FD_CLOEXEC
            ),
            (1, 2, 3, 4, 1)
        );
        let (read, write) = super::handover_pipe().unwrap();
        let flags = |fd| {
            // SAFETY: F_GETFD only reads flags for this live owned fd.
            unsafe { super::ffi::fcntl(fd, super::ffi::F_GETFD) }
        };
        assert_ne!(flags(read.as_raw_fd()) & super::ffi::FD_CLOEXEC, 0);
        super::inherit_fd(write.as_raw_fd()).unwrap();
        assert_eq!(flags(write.as_raw_fd()) & super::ffi::FD_CLOEXEC, 0);
        assert_ne!(flags(read.as_raw_fd()) & super::ffi::FD_CLOEXEC, 0);
        super::close_on_exec(write.as_raw_fd()).unwrap();
        assert_ne!(flags(write.as_raw_fd()) & super::ffi::FD_CLOEXEC, 0);

        let blocking = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        super::set_nonblocking(blocking.as_raw_fd()).unwrap();
        // SAFETY: F_GETFL reads file status flags for this live owned fd.
        let status = unsafe { super::ffi::fcntl(blocking.as_raw_fd(), super::ffi::F_GETFL) };
        assert_ne!(status & super::ffi::O_NONBLOCK, 0);
    }

    #[test]
    fn sets_v6only_before_bind() {
        // SAFETY: plain socket(2) call; the returned fd is closed below.
        let fd = unsafe { socket(AF_INET6, SOCK_STREAM, 0) };
        if fd < 0 {
            return; // host without IPv6
        }
        let results = (
            super::set_ipv6_only(fd, true),
            super::set_ipv6_only(fd, false),
        );
        // SAFETY: `fd` came from socket(2) above and is closed exactly once.
        unsafe { close(fd) };
        results.0.unwrap();
        results.1.unwrap();
    }

    #[test]
    fn udp_sockets_bind_dual_stack() {
        assert_eq!(
            std::mem::size_of::<super::udp::SockaddrIn6>(),
            28,
            "Linux sockaddr_in6"
        );
        let socket = match super::bind_udp_dual_stack(0, 1 << 20) {
            Ok(socket) => socket,
            Err(_) => return, // host without IPv6
        };
        let port = socket.local_addr().unwrap().port();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(b"ping", ("127.0.0.1", port)).unwrap();
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0; 8];
        let (n, from) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping", "IPv4 reaches the [::] socket");
        assert!(from.ip().to_canonical().is_ipv4());
    }

    #[test]
    fn open_file_limits_read_and_raise() {
        assert_eq!(super::ffi::RLIMIT_NOFILE, 7, "Linux RLIMIT_NOFILE");
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            std::mem::size_of::<super::ffi::Rlimit>(),
            16,
            "64-bit rlim_t"
        );
        let (soft, hard) = super::open_files_limit().unwrap();
        assert!(soft > 0 && soft <= hard);
        let raised = super::raise_open_files_limit().unwrap();
        assert_eq!(raised, hard);
        assert_eq!(super::open_files_limit().unwrap(), (hard, hard));
    }

    #[test]
    fn splices_between_sockets_through_a_pipe() {
        use std::io::{Read, Write};
        assert_eq!(
            (
                super::ffi::F_SETPIPE_SZ,
                super::ffi::F_GETPIPE_SZ,
                super::ffi::SPLICE_F_NONBLOCK
            ),
            (1031, 1032, 2),
            "Linux values"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (from, _) = listener.accept().unwrap();
        let mut receiver = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (to, _) = listener.accept().unwrap();
        // As tokio's sockets are: SPLICE_F_NONBLOCK only covers the pipe.
        from.set_nonblocking(true).unwrap();
        to.set_nonblocking(true).unwrap();
        let pipe = super::Pipe::new(1 << 20).unwrap();
        assert!(pipe.capacity >= 4 * 1024);
        // SAFETY: F_GETPIPE_SZ reads the live pipe's capacity with no pointer args.
        let reported =
            unsafe { super::ffi::fcntl(pipe.write.as_raw_fd(), super::ffi::F_GETPIPE_SZ) };
        assert_eq!(pipe.capacity, usize::try_from(reported).unwrap());
        // Even an oversized resize request that fails F_SETPIPE_SZ must query F_GETPIPE_SZ.
        let refused = super::Pipe::new(usize::MAX).unwrap();
        // SAFETY: F_GETPIPE_SZ reads the live pipe's capacity with no pointer args.
        let refused_reported =
            unsafe { super::ffi::fcntl(refused.write.as_raw_fd(), super::ffi::F_GETPIPE_SZ) };
        assert_eq!(refused.capacity, usize::try_from(refused_reported).unwrap());
        assert_eq!(
            super::splice(from.as_raw_fd(), pipe.write.as_raw_fd(), 1024, false)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock,
            "nothing to move yet"
        );
        sender.write_all(b"spliced bytes").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let n = super::splice(from.as_raw_fd(), pipe.write.as_raw_fd(), 1024, false).unwrap();
        assert_eq!(n, 13);
        let out = super::splice(pipe.read.as_raw_fd(), to.as_raw_fd(), n, false).unwrap();
        assert_eq!(out, 13);
        let mut got = [0; 13];
        receiver.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"spliced bytes");
    }

    #[test]
    fn epoll_returns_the_registered_tokens() {
        use std::io::Write;
        let expected = if cfg!(target_arch = "x86_64") { 12 } else { 16 };
        assert_eq!(
            std::mem::size_of::<super::EpollEvent>(),
            expected,
            "Linux epoll_event"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut clients = Vec::new();
        let mut servers = Vec::new();
        for _ in 0..3 {
            clients.push(std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            servers.push(listener.accept().unwrap().0);
        }
        let epoll = super::Epoll::new().unwrap();
        // The last token needs all 64 bits: a misplaced field loses its top.
        let tokens = [7, 42, (1 << 40) | 5];
        for (server, token) in servers.iter().zip(tokens) {
            epoll.add_token(server.as_raw_fd(), token).unwrap();
        }
        clients[1].write_all(b"a").unwrap();
        clients[2].write_all(b"b").unwrap();
        let mut events = [super::EpollEvent::default(); 8];
        let mut seen = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while seen.len() < 2 && std::time::Instant::now() < deadline {
            let n = epoll.wait(&mut events, 100).unwrap();
            seen.extend(events[..n].iter().map(|event| event.token()));
        }
        seen.sort_unstable();
        assert_eq!(
            seen,
            [42, (1 << 40) | 5],
            "exactly the readable sockets, by token"
        );
        // One-shot: unread bytes do not report again until re-armed.
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);
        epoll.rearm_token(servers[1].as_raw_fd(), 99).unwrap();
        assert_eq!(epoll.wait(&mut events, 1000).unwrap(), 1);
        assert_eq!(events[0].token(), 99, "re-armed with its new token");
        let unregistered = listener.as_raw_fd();
        assert_eq!(
            epoll
                .rearm_token(unregistered, 1)
                .unwrap_err()
                .raw_os_error(),
            Some(2),
            "ENOENT"
        );
    }

    #[test]
    fn receives_into_spare_capacity_without_waiting() {
        use std::io::Write;
        assert_eq!(super::ffi::MSG_DONTWAIT, 0x40, "Linux MSG_DONTWAIT");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"kept:");
        assert_eq!(
            super::recv_spare(server.as_raw_fd(), &mut buf)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock,
            "nothing buffered: no wait even on a blocking socket"
        );
        client.write_all(b"GET /").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(super::recv_spare(server.as_raw_fd(), &mut buf).unwrap(), 5);
        assert_eq!(buf, b"kept:GET /");
        drop(client);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(
            super::recv_spare(server.as_raw_fd(), &mut buf).unwrap(),
            0,
            "EOF"
        );
    }

    #[test]
    fn epoll_persistent_in_rdhup_stays_armed_and_detects_peer_half_close() {
        use std::io::Write;
        assert_eq!(
            (
                super::ffi::EPOLL_CTL_ADD,
                super::ffi::EPOLL_CTL_DEL,
                super::ffi::EPOLL_CTL_MOD,
                super::ffi::EPOLLIN,
                super::ffi::EPOLLRDHUP,
                super::ffi::EPOLLONESHOT,
            ),
            (1, 2, 3, 0x1, 0x2000, 1 << 30),
            "Linux epoll ABI constants"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let epoll = super::Epoll::new().unwrap();
        let tok = (7u64 << 32) | 3;
        epoll
            .add_persistent_in_rdhup(server.as_raw_fd(), tok)
            .unwrap();
        let mut events = [super::EpollEvent::default(); 4];
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        client.write_all(b"hi").unwrap();
        assert_eq!(epoll.wait(&mut events, 1000).unwrap(), 1);
        assert_eq!(events[0].token(), tok);
        // Persistent level triggered: unread bytes remain reported without rearming.
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 1);
        assert_eq!(events[0].token(), tok);

        let mut buf = Vec::with_capacity(16);
        assert_eq!(super::recv_spare(server.as_raw_fd(), &mut buf).unwrap(), 2);
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        // Peer half close fires EPOLLRDHUP readiness immediately.
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(epoll.wait(&mut events, 1000).unwrap(), 1);
        assert_eq!(events[0].token(), tok);
        epoll.delete(server.as_raw_fd());
    }

    #[test]
    fn send_nonblocking_delivers_bytes_and_reports_epipe_without_sigpipe() {
        use std::io::Read;
        assert_eq!(super::ffi::MSG_DONTWAIT, 0x40, "Linux MSG_DONTWAIT");
        assert_eq!(super::ffi::MSG_NOSIGNAL, 0x4000, "Linux MSG_NOSIGNAL");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();

        let n = super::send_nonblocking(server.as_raw_fd(), b"hello").unwrap();
        assert_eq!(n, 5);
        let mut got = [0u8; 5];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");

        // Closing the peer produces BrokenPipe or ConnectionReset rather than SIGPIPE.
        drop(client);
        let mut saw_err = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            match super::send_nonblocking(server.as_raw_fd(), b"after-close") {
                Ok(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(e) => {
                    assert!(
                        matches!(
                            e.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        ),
                        "expected BrokenPipe or ConnectionReset, got {e:?}"
                    );
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err, "sending to a closed peer must report an error");
        assert!(super::send_nonblocking(-1, b"x").is_err());
    }

    #[test]
    fn reports_os_errors() {
        assert!(super::set_ipv6_only(-1, true).is_err(), "invalid fd");
        if let Ok(bound) = std::net::TcpListener::bind("[::1]:0") {
            // Linux refuses IPV6_V6ONLY after bind with EINVAL.
            assert_eq!(
                super::set_ipv6_only(bound.as_raw_fd(), true)
                    .unwrap_err()
                    .raw_os_error(),
                Some(22)
            );
        }
    }

    #[test]
    fn allowed_cpus_returns_non_empty_sorted_and_pins_spawned_thread() {
        assert_eq!(super::ffi::EINVAL, 22, "Linux EINVAL");
        let cpus = super::allowed_cpus();
        assert!(
            !cpus.is_empty(),
            "process must have at least one allowed CPU"
        );
        assert!(
            cpus.windows(2).all(|pair| pair[0] < pair[1]),
            "allowed_cpus must be strictly sorted and unique: {cpus:?}"
        );

        let target_cpu = cpus[0];
        let full_cpus = cpus.clone();
        let (pinned_mask, restored_mask) = std::thread::spawn(move || {
            super::pin_current_thread_to_cpu(target_cpu).unwrap();
            let pinned = super::allowed_cpus();
            super::set_current_thread_affinity(&full_cpus).unwrap();
            let restored = super::allowed_cpus();
            (pinned, restored)
        })
        .join()
        .unwrap();
        assert_eq!(pinned_mask, vec![target_cpu]);
        assert_eq!(
            restored_mask, cpus,
            "set_current_thread_affinity must restore the full inherited CPU mask"
        );

        // Empty and out of range CPU masks fail cleanly with EINVAL.
        assert_eq!(
            super::set_current_thread_affinity(&[])
                .unwrap_err()
                .raw_os_error(),
            Some(super::ffi::EINVAL)
        );
        assert_eq!(
            super::set_current_thread_affinity(&[usize::MAX])
                .unwrap_err()
                .raw_os_error(),
            Some(super::ffi::EINVAL)
        );
        assert_eq!(
            super::pin_current_thread_to_cpu(usize::MAX)
                .unwrap_err()
                .raw_os_error(),
            Some(super::ffi::EINVAL)
        );
    }

    #[test]
    fn epoll_modify_rw_in_rdhup_flags_and_del_on_socketpair() {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
        };

        assert_eq!(
            (
                super::ffi::EPOLLIN,
                super::ffi::EPOLLOUT,
                super::ffi::EPOLLERR,
                super::ffi::EPOLLHUP,
                super::ffi::EPOLLRDHUP,
            ),
            (0x0001, 0x0004, 0x0008, 0x0010, 0x2000),
            "Linux epoll flag ABI values"
        );

        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();

        let epoll = super::Epoll::new().unwrap();
        let mut events = [super::EpollEvent::default(); 4];

        // Start armed with IN | RDHUP: idle socket reports neither read nor write.
        let tok_in = (1u64 << 32) | 7;
        epoll
            .add_persistent_in_rdhup(a.as_raw_fd(), tok_in)
            .unwrap();
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        // Modify to IN | OUT | RDHUP: empty send buffer reports writable immediately.
        let tok_rw = (2u64 << 32) | 7;
        epoll.modify_rw_rdhup(a.as_raw_fd(), tok_rw).unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token(), tok_rw);
        assert!(events[0].is_writable());
        assert!(!events[0].is_readable());
        assert!(!events[0].is_error_or_hup());
        assert_ne!(events[0].events() & super::ffi::EPOLLOUT, 0);

        // Modify back to IN | RDHUP: writable event disappears, readable still fires on write.
        let tok_in2 = (3u64 << 32) | 7;
        epoll.modify_in_rdhup(a.as_raw_fd(), tok_in2).unwrap();
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        b.write_all(b"ping").unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token(), tok_in2);
        assert!(events[0].is_readable());
        assert!(!events[0].is_writable());
        assert!(!events[0].is_error_or_hup());

        let mut buf = [0u8; 4];
        a.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        // Peer close triggers HUP/RDHUP via `is_error_or_hup()`.
        drop(b);
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token(), tok_in2);
        assert!(events[0].is_error_or_hup());

        // `del()` removes the descriptor and a second `del()` returns ENOENT.
        epoll.del(a.as_raw_fd()).unwrap();
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);
        assert_eq!(
            epoll.del(a.as_raw_fd()).unwrap_err().raw_os_error(),
            Some(2),
            "second del must return ENOENT"
        );

        // `add_persistent_rw_rdhup` directly arms writable readiness on a fresh socketpair.
        let (c, _d) = UnixStream::pair().unwrap();
        let tok_direct = (4u64 << 32) | 9;
        epoll
            .add_persistent_rw_rdhup(c.as_raw_fd(), tok_direct)
            .unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token(), tok_direct);
        assert!(events[0].is_writable());
        epoll.del(c.as_raw_fd()).unwrap();
    }

    #[test]
    fn eventfd_and_epoll_modify_out_work_nonblockingly() {
        use std::{io::Write, os::unix::net::UnixStream};

        assert_eq!(super::ffi::EFD_NONBLOCK, 0o4000, "Linux EFD_NONBLOCK");
        assert_eq!(super::ffi::EFD_CLOEXEC, 0o2000000, "Linux EFD_CLOEXEC");

        let efd = super::EventFd::new().unwrap();
        assert_eq!(efd.drain().unwrap(), 0, "fresh eventfd drains to 0");

        let epoll = super::Epoll::new().unwrap();
        let mut events = [super::EpollEvent::default(); 4];
        epoll
            .add_persistent_in_rdhup(efd.as_raw_fd(), u64::MAX)
            .unwrap();
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        efd.signal().unwrap();
        efd.signal().unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token(), u64::MAX);
        assert!(events[0].is_readable());
        assert_eq!(efd.drain().unwrap(), 2);
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);
        epoll.del(efd.as_raw_fd()).unwrap();

        // `modify_out` suppresses `EPOLLIN` even when peer bytes sit unread.
        let (a, mut b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        b.write_all(b"unread").unwrap();
        let tok_out = (5u64 << 32) | 1;
        epoll
            .add_persistent_in_rdhup(a.as_raw_fd(), tok_out)
            .unwrap();
        epoll.modify_out(a.as_raw_fd(), tok_out).unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token(), tok_out);
        assert!(events[0].is_writable());
        assert!(!events[0].is_readable());
        epoll.del(a.as_raw_fd()).unwrap();
    }
}
