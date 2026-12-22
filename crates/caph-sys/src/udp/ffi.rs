//! Linux LP64 little-endian UAPI constants, `#[repr(C)]` socket structures,
//! and `extern "C"` bindings for UDP dual-stack binding, `recvmmsg`/`sendmmsg`,
//! and `UDP_SEGMENT` GSO.
//!
//! Verified for `x86_64` and `aarch64` Linux; every layout and constant is
//! checked in `udp::tests::abi_layouts_and_linux_constants`.

use std::ffi::{c_int, c_uint, c_void};

// Linux UAPI ABI constants, identical on x86_64 and aarch64:
// - include/linux/socket.h
// - include/uapi/asm-generic/socket.h
// - include/uapi/asm-generic/errno-base.h, errno.h
// - include/uapi/linux/in.h, in6.h, udp.h
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_NONBLOCK: c_int = 0o4000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_SNDBUF: c_int = 7;
pub const SO_RCVBUF: c_int = 8;
pub const SO_REUSEPORT: c_int = 15;

pub const IPPROTO_IP: c_int = 0;
pub const IP_MTU_DISCOVER: c_int = 10;
pub const IP_PMTUDISC_DO: c_int = 2;

pub const IPPROTO_IPV6: c_int = 41;
pub const IPV6_MTU_DISCOVER: c_int = 23;
pub const IPV6_PMTUDISC_DO: c_int = 2;

pub const SOL_UDP: c_int = 17;
pub const UDP_SEGMENT: c_int = 103;

pub const MSG_TRUNC: c_int = 0x20;
pub const MSG_DONTWAIT: c_int = 0x40;

pub const EPERM: i32 = 1;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EINVAL: i32 = 22;
pub const EMSGSIZE: i32 = 90;
pub const ENOPROTOOPT: i32 = 92;

/// `struct sockaddr_in` (16 bytes, align 4 on Linux).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn {
    pub sin_family: u16,
    /// Network byte order.
    pub sin_port: u16,
    /// Network byte order (`struct in_addr` = `u32`, giving 4-byte alignment).
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

/// `struct sockaddr_in6` (28 bytes, align 4 on Linux).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn6 {
    pub sin6_family: u16,
    /// Network byte order.
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

/// Stack storage big enough and aligned for either `sockaddr_in` (16 B) or
/// `sockaddr_in6` (28 B), matching `sockaddr_storage`'s 8-byte alignment.
#[repr(C)]
#[derive(Clone, Copy)]
pub union SockaddrStorage {
    pub family: u16,
    pub v4: SockaddrIn,
    pub v6: SockaddrIn6,
    pub raw: [u64; 4],
}

impl SockaddrStorage {
    pub const ZERO: Self = Self { raw: [0; 4] };
}

/// `struct iovec` (16 bytes, align 8 on LP64 Linux).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Iovec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

impl Iovec {
    pub const ZERO: Self = Self {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
}

/// `struct msghdr` (56 bytes, align 8 on LP64 little-endian Linux).
///
/// On glibc and kernel `struct user_msghdr`, `msg_iovlen` and `msg_controllen`
/// are `size_t` (8 bytes). On LP64 little-endian musl, they are 32-bit values
/// followed by explicit 4-byte zeroed padding fields at the exact same offsets;
/// keeping values `< 2^32` in `usize` produces the identical little-endian byte
/// representation for both ABIs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Msghdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub msg_iov: *mut Iovec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: c_int,
}

impl Msghdr {
    pub const ZERO: Self = Self {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: std::ptr::null_mut(),
        msg_iovlen: 0,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
}

/// `struct mmsghdr` (64 bytes, align 8 on LP64 Linux).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Mmsghdr {
    pub msg_hdr: Msghdr,
    pub msg_len: c_uint,
}

impl Mmsghdr {
    pub const ZERO: Self = Self {
        msg_hdr: Msghdr::ZERO,
        msg_len: 0,
    };
}

/// `struct cmsghdr` (16 bytes, align 8 on LP64 little-endian Linux).
///
/// Same glibc/musl LP64 little-endian equivalence as [`Msghdr`]: `cmsg_len` is
/// `size_t` in glibc/kernel and `socklen_t` + 4-byte zero pad in musl.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Cmsghdr {
    pub cmsg_len: usize,
    pub cmsg_level: c_int,
    pub cmsg_type: c_int,
}

/// `CMSG_ALIGN(len)` on Linux (`sizeof(size_t)` = 8 on LP64).
pub const fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// `CMSG_LEN(len)` on Linux (`CMSG_ALIGN(sizeof(cmsghdr)) + len`).
pub const fn cmsg_len(len: usize) -> usize {
    cmsg_align(std::mem::size_of::<Cmsghdr>()) + len
}

/// `CMSG_SPACE(len)` on Linux (`CMSG_ALIGN(sizeof(cmsghdr)) + CMSG_ALIGN(len)`).
pub const fn cmsg_space(len: usize) -> usize {
    cmsg_align(std::mem::size_of::<Cmsghdr>()) + cmsg_align(len)
}

/// Aligned control message buffer for a single `SOL_UDP` / `UDP_SEGMENT`
/// (`u16`) payload: 16-byte `cmsghdr` + 2-byte `segment_size` + 6-byte pad
/// = 24 bytes (`CMSG_SPACE(2)`), aligned to 8 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpSegmentCmsg {
    pub hdr: Cmsghdr,
    pub segment_size: u16,
    pub _pad: [u8; 6],
}

impl UdpSegmentCmsg {
    pub const ZERO: Self = Self {
        hdr: Cmsghdr {
            cmsg_len: 0,
            cmsg_level: 0,
            cmsg_type: 0,
        },
        segment_size: 0,
        _pad: [0; 6],
    };

    pub const fn new(segment_size: u16) -> Self {
        Self {
            hdr: Cmsghdr {
                cmsg_len: cmsg_len(std::mem::size_of::<u16>()),
                cmsg_level: SOL_UDP,
                cmsg_type: UDP_SEGMENT,
            },
            segment_size,
            _pad: [0; 6],
        }
    }
}

unsafe extern "C" {
    pub fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    pub fn setsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *const c_void,
        len: u32,
    ) -> c_int;
    pub fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn recvmmsg(
        fd: c_int,
        msgvec: *mut Mmsghdr,
        vlen: c_uint,
        flags: c_int,
        timeout: *mut c_void,
    ) -> c_int;
    pub fn sendmmsg(fd: c_int, msgvec: *mut Mmsghdr, vlen: c_uint, flags: c_int) -> c_int;
}
