//! Safe Linux kernel TLS (kTLS) UAPI structures, socket option wrappers,
//! record type control messages, and runtime kernel capability probing.
//!
//! All constants and `#[repr(C)]` layouts match `/usr/include/linux/tls.h` and
//! Linux LP64 little endian socket headers (`x86_64` and `aarch64`) verbatim.
//! Secret bearing crypto structs overwrite all key material with volatile
//! writes and a compiler fence on drop.

#[cfg(not(target_endian = "little"))]
compile_error!("caph-sys kTLS msghdr/cmsghdr layout assumes little endian LP64 Linux");

use std::{
    ffi::{c_int, c_void},
    fmt,
    io::{self, IoSlice},
    mem::{MaybeUninit, size_of},
    net::{TcpListener, TcpStream},
    os::fd::{AsRawFd, RawFd},
    sync::{
        OnceLock,
        atomic::{Ordering, compiler_fence},
    },
};

/// Socket option level for Linux kTLS (`bits/socket.h`).
pub const SOL_TLS: c_int = 282;
/// TCP protocol level (`linux/in.h`).
pub const IPPROTO_TCP: c_int = 6;
/// Upper Layer Protocol socket option (`linux/tcp.h`).
pub const TCP_ULP: c_int = 31;

/// Configure kTLS transmit parameters (`linux/tls.h`).
pub const TLS_TX: c_int = 1;
/// Configure kTLS receive parameters (`linux/tls.h`).
pub const TLS_RX: c_int = 2;

/// Ancillary `cmsg_type` for setting outbound TLS record type (`linux/tls.h`).
pub const TLS_SET_RECORD_TYPE: c_int = 1;
/// Ancillary `cmsg_type` for reading inbound TLS record type (`linux/tls.h`).
pub const TLS_GET_RECORD_TYPE: c_int = 2;

/// TLS 1.2 protocol version number in host byte order (`linux/tls.h`).
pub const TLS_1_2_VERSION: u16 = 0x0303;
/// TLS 1.3 protocol version number in host byte order (`linux/tls.h`).
pub const TLS_1_3_VERSION: u16 = 0x0304;

/// AES 128 GCM cipher identifier (`linux/tls.h`).
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
/// AES 256 GCM cipher identifier (`linux/tls.h`).
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
/// ChaCha20 Poly1305 cipher identifier (`linux/tls.h`).
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// Control data was truncated (`bits/socket.h`).
pub const MSG_CTRUNC: c_int = 0x08;
/// Nonblocking operation flag (`bits/socket.h`).
pub const MSG_DONTWAIT: c_int = 0x40;
/// End of TLS record boundary (`bits/socket.h`).
pub const MSG_EOR: c_int = 0x80;
/// Suppress `SIGPIPE` on send (`bits/socket.h`).
pub const MSG_NOSIGNAL: c_int = 0x4000;

/// TLS ChangeCipherSpec content type (RFC 8446).
pub const TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
/// TLS Alert content type (RFC 8446).
pub const TLS_RECORD_TYPE_ALERT: u8 = 21;
/// TLS Handshake content type (RFC 8446).
pub const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;
/// TLS ApplicationData content type (RFC 8446).
pub const TLS_RECORD_TYPE_DATA: u8 = 23;

// Linux errno values (`asm-generic/errno-base.h`, `asm-generic/errno.h`).
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const EBUSY: i32 = 16;
const EBADMSG: i32 = 74;
const EMSGSIZE: i32 = 90;
const ENOPROTOOPT: i32 = 92;
const EPROTONOSUPPORT: i32 = 93;

/// Maximum stack allocated `iovec` entries submitted in one `sendmsg` call.
const MAX_SEND_IOV: usize = 64;

/// Control buffer capacity for `recvmsg` (`CMSG_SPACE(1) == 24`, padded to 64 B
/// so any auxiliary kernel cmsg never triggers spurious `MSG_CTRUNC`).
const RECV_CONTROL_BUF_LEN: usize = 64;

/// Common header for Linux kTLS crypto structures (`struct tls_crypto_info`, 4 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsCryptoInfo {
    pub version: u16,
    pub cipher_type: u16,
}

/// Linux `struct tls12_crypto_info_aes_gcm_128` (40 B, align 2).
#[repr(C)]
pub struct Tls12CryptoInfoAesGcm128 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

impl Tls12CryptoInfoAesGcm128 {
    /// Constructs a TLS 1.3 AES 128 GCM kTLS crypto descriptor.
    pub const fn new_tls13(iv: [u8; 8], key: [u8; 16], salt: [u8; 4], rec_seq: [u8; 8]) -> Self {
        Self {
            info: TlsCryptoInfo {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_AES_GCM_128,
            },
            iv,
            key,
            salt,
            rec_seq,
        }
    }
}

impl fmt::Debug for Tls12CryptoInfoAesGcm128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CryptoInfoAesGcm128")
            .field("info", &self.info)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for Tls12CryptoInfoAesGcm128 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.iv);
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.salt);
        zeroize_bytes(&mut self.rec_seq);
    }
}

/// Linux `struct tls12_crypto_info_aes_gcm_256` (56 B, align 2).
#[repr(C)]
pub struct Tls12CryptoInfoAesGcm256 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

impl Tls12CryptoInfoAesGcm256 {
    /// Constructs a TLS 1.3 AES 256 GCM kTLS crypto descriptor.
    pub const fn new_tls13(iv: [u8; 8], key: [u8; 32], salt: [u8; 4], rec_seq: [u8; 8]) -> Self {
        Self {
            info: TlsCryptoInfo {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_AES_GCM_256,
            },
            iv,
            key,
            salt,
            rec_seq,
        }
    }
}

impl fmt::Debug for Tls12CryptoInfoAesGcm256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CryptoInfoAesGcm256")
            .field("info", &self.info)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for Tls12CryptoInfoAesGcm256 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.iv);
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.salt);
        zeroize_bytes(&mut self.rec_seq);
    }
}

/// Linux `struct tls12_crypto_info_chacha20_poly1305` (56 B, align 2).
#[repr(C)]
pub struct Tls12CryptoInfoChaCha20Poly1305 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub salt: [u8; 0],
    pub rec_seq: [u8; 8],
}

impl Tls12CryptoInfoChaCha20Poly1305 {
    /// Constructs a TLS 1.3 ChaCha20 Poly1305 kTLS crypto descriptor.
    pub const fn new_tls13(iv: [u8; 12], key: [u8; 32], rec_seq: [u8; 8]) -> Self {
        Self {
            info: TlsCryptoInfo {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
            },
            iv,
            key,
            salt: [],
            rec_seq,
        }
    }
}

impl fmt::Debug for Tls12CryptoInfoChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CryptoInfoChaCha20Poly1305")
            .field("info", &self.info)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for Tls12CryptoInfoChaCha20Poly1305 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.iv);
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.rec_seq);
    }
}

/// Direction for [`set_tls_crypto`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsDirection {
    Tx,
    Rx,
}

impl TlsDirection {
    const fn optname(self) -> c_int {
        match self {
            Self::Tx => TLS_TX,
            Self::Rx => TLS_RX,
        }
    }
}

/// Supported kTLS cipher key material passed to [`set_tls_crypto`].
#[derive(Debug)]
pub enum KtlsCryptoInfo {
    AesGcm128(Tls12CryptoInfoAesGcm128),
    AesGcm256(Tls12CryptoInfoAesGcm256),
    ChaCha20Poly1305(Tls12CryptoInfoChaCha20Poly1305),
}

/// Result of one [`recv_tls_record`] syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KtlsRecv {
    /// Number of decrypted payload bytes written into the caller buffer.
    pub len: usize,
    /// TLS record content type from `TLS_GET_RECORD_TYPE`, defaulting to
    /// [`TLS_RECORD_TYPE_DATA`] when the kernel emits no `SOL_TLS` cmsg.
    pub record_type: u8,
    /// `true` when the kernel attached a `SOL_TLS` / `TLS_GET_RECORD_TYPE`
    /// control message (distinguishing bare TCP EOF from a zero length TLS
    /// record).
    pub has_record_type_cmsg: bool,
    /// `true` when the kernel set `MSG_EOR` (complete TLS record delivered).
    pub eor: bool,
    /// `true` when the kernel set `MSG_CTRUNC` (control data truncated).
    pub ctrunc: bool,
}

/// Cached Linux kernel kTLS capability summary returned by
/// [`probe_ktls_support`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KtlsSupport {
    pub enabled: bool,
    pub aes_128_gcm: bool,
    pub aes_256_gcm: bool,
    pub chacha20_poly1305: bool,
    pub aes128_rekey: bool,
    pub aes256_rekey: bool,
    pub chacha20_rekey: bool,
    pub supports_rekey: bool,
}

impl KtlsSupport {
    /// Returns a capability descriptor with kTLS completely disabled.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            aes_128_gcm: false,
            aes_256_gcm: false,
            chacha20_poly1305: false,
            aes128_rekey: false,
            aes256_rekey: false,
            chacha20_rekey: false,
            supports_rekey: false,
        }
    }
}

#[inline(never)]
fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed `&mut u8`.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// `struct iovec` (16 bytes, align 8 on LP64 Linux).
#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    iov_base: *mut c_void,
    iov_len: usize,
}

/// `struct msghdr` (56 bytes, align 8 on LP64 little endian Linux).
///
/// Mirrors `crates/caph-sys/src/udp/ffi.rs` so glibc and musl LP64 layouts
/// agree bit for bit when `msg_iovlen` and `msg_controllen` stay under `2^32`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Msghdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

/// `struct cmsghdr` (16 bytes, align 8 on LP64 little endian Linux).
#[repr(C)]
#[derive(Clone, Copy)]
struct Cmsghdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

/// `CMSG_ALIGN(len)` on Linux (`sizeof(size_t)` = 8 on LP64).
pub(crate) const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// `CMSG_LEN(len)` on Linux (`CMSG_ALIGN(sizeof(cmsghdr)) + len`).
pub(crate) const fn cmsg_len(len: usize) -> usize {
    cmsg_align(size_of::<Cmsghdr>()) + len
}

/// `CMSG_SPACE(len)` on Linux (`CMSG_ALIGN(sizeof(cmsghdr)) + CMSG_ALIGN(len)`).
pub(crate) const fn cmsg_space(len: usize) -> usize {
    cmsg_align(size_of::<Cmsghdr>()) + cmsg_align(len)
}

/// Aligned control message carrying a single `SOL_TLS` / `TLS_SET_RECORD_TYPE`
/// (`u8`) payload: 16 B `cmsghdr` + 1 B `record_type` + 7 B pad = 24 B.
#[repr(C)]
#[derive(Clone, Copy)]
struct TlsRecordTypeCmsg {
    hdr: Cmsghdr,
    record_type: u8,
    _pad: [u8; 7],
}

impl TlsRecordTypeCmsg {
    const fn new(record_type: u8) -> Self {
        Self {
            hdr: Cmsghdr {
                cmsg_len: cmsg_len(size_of::<u8>()),
                cmsg_level: SOL_TLS,
                cmsg_type: TLS_SET_RECORD_TYPE,
            },
            record_type,
            _pad: [0; 7],
        }
    }
}

#[repr(C, align(8))]
struct AlignedControlBuf {
    bytes: [u8; RECV_CONTROL_BUF_LEN],
}

impl AlignedControlBuf {
    const ZERO: Self = Self {
        bytes: [0u8; RECV_CONTROL_BUF_LEN],
    };
}

unsafe extern "C" {
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn sendmsg(fd: c_int, msg: *const Msghdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut Msghdr, flags: c_int) -> isize;
}

/// Returns `true` when `err` is Linux `EBUSY` (kernel rejected a second
/// `TLS_TX`/`TLS_RX` `setsockopt` rekey on kernels without in place rekey
/// support).
pub fn is_ebusy(err: &io::Error) -> bool {
    err.raw_os_error() == Some(EBUSY)
}

/// Returns `true` when `err` is Linux `EIO` (kTLS record decryption or
/// state abort error).
pub fn is_eio(err: &io::Error) -> bool {
    err.raw_os_error() == Some(EIO)
}

/// Returns `true` when `err` is Linux `EBADMSG` (kTLS AEAD authentication tag
/// failure from `net/tls`).
pub fn is_ebadmsg(err: &io::Error) -> bool {
    err.raw_os_error() == Some(EBADMSG)
}

/// Returns `true` when `err` is Linux `EMSGSIZE` (oversized or invalid kTLS
/// record length reported by `net/tls`).
pub fn is_emsgsize(err: &io::Error) -> bool {
    err.raw_os_error() == Some(EMSGSIZE)
}

/// Attaches the Linux `"tls"` Upper Layer Protocol (`TCP_ULP`) to an
/// established TCP socket descriptor.
pub fn set_tcp_ulp_tls(fd: RawFd) -> io::Result<()> {
    const ULP_TLS: &[u8; 4] = b"tls\0";
    // SAFETY: `ULP_TLS` is a valid 4 byte NUL terminated C string matching
    // `sizeof("tls")`; `setsockopt` reads `len` bytes synchronously and does
    // not retain the pointer.
    let rc = unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_ULP,
            ULP_TLS.as_ptr().cast(),
            ULP_TLS.len() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Installs (or updates on recent Linux 6.x kernels that support in place
/// `TLS_TX`/`TLS_RX` rekey) kTLS symmetric traffic keys for `dir` (`TLS_TX` or
/// `TLS_RX`) on a TCP socket with `"tls"` ULP attached.
pub fn set_tls_crypto(fd: RawFd, dir: TlsDirection, info: &KtlsCryptoInfo) -> io::Result<()> {
    let (ptr, len): (*const c_void, u32) = match info {
        KtlsCryptoInfo::AesGcm128(s) => (
            (s as *const Tls12CryptoInfoAesGcm128).cast(),
            size_of::<Tls12CryptoInfoAesGcm128>() as u32,
        ),
        KtlsCryptoInfo::AesGcm256(s) => (
            (s as *const Tls12CryptoInfoAesGcm256).cast(),
            size_of::<Tls12CryptoInfoAesGcm256>() as u32,
        ),
        KtlsCryptoInfo::ChaCha20Poly1305(s) => (
            (s as *const Tls12CryptoInfoChaCha20Poly1305).cast(),
            size_of::<Tls12CryptoInfoChaCha20Poly1305>() as u32,
        ),
    };
    // SAFETY: `ptr` points to a valid initialized `#[repr(C)]` Linux kTLS
    // crypto info struct of exact byte length `len` for the duration of the
    // synchronous `setsockopt` call.
    let rc = unsafe { setsockopt(fd, SOL_TLS, dir.optname(), ptr, len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sends a TLS record of explicit `record_type` (such as Alert `21` or
/// Handshake `22`) using `sendmsg(2)` with a `SOL_TLS` / `TLS_SET_RECORD_TYPE`
/// control message and `MSG_DONTWAIT | MSG_NOSIGNAL`, retrying on `EINTR`.
pub fn send_tls_record(fd: RawFd, record_type: u8, payload: &[u8]) -> io::Result<usize> {
    let mut iov = Iovec {
        // `struct iovec` uses `*mut c_void`, but `sendmsg` only reads from it.
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cmsg = TlsRecordTypeCmsg::new(record_type);
    let msg = Msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov as *mut Iovec,
        msg_iovlen: 1,
        msg_control: (&mut cmsg as *mut TlsRecordTypeCmsg).cast(),
        msg_controllen: cmsg_space(size_of::<u8>()),
        msg_flags: 0,
    };
    loop {
        // SAFETY: `msg`, `iov`, `payload`, and `cmsg` are valid, aligned, and
        // outlive the synchronous `sendmsg(2)` call. `MSG_NOSIGNAL` prevents
        // `SIGPIPE`. On `EINTR`, zero bytes were sent so retry is sound.
        let rc = unsafe { sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Receives decrypted bytes and TLS record metadata directly into an
/// uninitialized buffer using `recvmsg(2)` with `MSG_DONTWAIT`, retrying on
/// `EINTR` without any prior zero fill.
///
/// The kernel initializes `buf[..rec.len]` on success; the caller must only
/// read up to `rec.len` bytes. Defaults `record_type` to
/// [`TLS_RECORD_TYPE_DATA`] when no `SOL_TLS` / `TLS_GET_RECORD_TYPE` control
/// message is present, and reports `MSG_EOR` and `MSG_CTRUNC`.
pub fn recv_tls_record_uninit(fd: RawFd, buf: &mut [MaybeUninit<u8>]) -> io::Result<KtlsRecv> {
    let mut iov = Iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = AlignedControlBuf::ZERO;
    loop {
        let mut msg = Msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov as *mut Iovec,
            msg_iovlen: 1,
            msg_control: control.bytes.as_mut_ptr().cast(),
            msg_controllen: control.bytes.len(),
            msg_flags: 0,
        };
        // SAFETY: `msg`, `iov`, `buf`, and `control` are valid, aligned,
        // disjoint writable buffers that outlive the synchronous `recvmsg(2)`
        // call. `recvmsg(2)` writes at most `buf.len()` initialized bytes into
        // `buf` without reading uninitialized memory. On `EINTR`, zero bytes
        // were consumed so resetting `msg` and retrying is sound.
        let rc = unsafe { recvmsg(fd, &mut msg, MSG_DONTWAIT) };
        if rc >= 0 {
            let ctrl_len = msg.msg_controllen.min(control.bytes.len());
            let (record_type, has_record_type_cmsg) =
                match parse_tls_record_type(&control.bytes[..ctrl_len]) {
                    Some(typ) => (typ, true),
                    None => (TLS_RECORD_TYPE_DATA, false),
                };
            return Ok(KtlsRecv {
                len: rc as usize,
                record_type,
                has_record_type_cmsg,
                eor: (msg.msg_flags & MSG_EOR) != 0,
                ctrunc: (msg.msg_flags & MSG_CTRUNC) != 0,
            });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Receives decrypted bytes and TLS record metadata directly into `buf`'s spare
/// capacity using `recvmsg(2)` with `MSG_DONTWAIT` and zero prior zero fill.
///
/// When `rec.ctrunc` is false and `rec.record_type == TLS_RECORD_TYPE_DATA`
/// with `rec.len > 0`, extends `buf` in place by `rec.len` bytes. When a non
/// application data control record arrives (and `rec.ctrunc` is false), leaves
/// `buf.len()` unchanged and copies `rec.len.min(ctrl_buf.len())` initialized
/// bytes into `ctrl_buf` while returning the full `rec.len` so the caller can
/// fail closed on oversized control records.
pub fn recv_tls_record_spare(
    fd: RawFd,
    buf: &mut Vec<u8>,
    ctrl_buf: &mut [u8],
) -> io::Result<KtlsRecv> {
    let old_len = buf.len();
    let spare = buf.spare_capacity_mut();
    let spare_len = spare.len();
    let rec = recv_tls_record_uninit(fd, spare)?;
    assert!(
        rec.len <= spare_len,
        "kernel recvmsg returned {} bytes exceeding spare capacity {}",
        rec.len,
        spare_len
    );
    if !rec.ctrunc {
        if rec.record_type == TLS_RECORD_TYPE_DATA {
            if rec.len > 0 {
                // SAFETY: `recv_tls_record_uninit` initialized `rec.len <= spare_len`
                // bytes starting at `old_len`, so `old_len + rec.len <= buf.capacity()`
                // and every byte up to `old_len + rec.len` is initialized.
                unsafe { buf.set_len(old_len + rec.len) };
            }
        } else if rec.len > 0 {
            let copy_len = rec.len.min(ctrl_buf.len());
            if copy_len > 0 {
                // SAFETY: `recv_tls_record_uninit` initialized `spare[..rec.len]`,
                // `copy_len <= rec.len <= spare_len`, `copy_len <= ctrl_buf.len()`,
                // and `spare` and `ctrl_buf` are disjoint mutable borrows.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        spare.as_ptr().cast::<u8>(),
                        ctrl_buf.as_mut_ptr(),
                        copy_len,
                    );
                }
            }
        }
    }
    Ok(rec)
}

/// Receives decrypted bytes and TLS record metadata using `recvmsg(2)` with
/// `MSG_DONTWAIT`, retrying on `EINTR`.
///
/// Defaults `record_type` to [`TLS_RECORD_TYPE_DATA`] when no `SOL_TLS` /
/// `TLS_GET_RECORD_TYPE` control message is present, and reports `MSG_EOR` and
/// `MSG_CTRUNC`.
pub fn recv_tls_record(fd: RawFd, buf: &mut [u8]) -> io::Result<KtlsRecv> {
    // SAFETY: `MaybeUninit<u8>` has identical size and alignment to `u8`, and
    // `recv_tls_record_uninit` only writes initialized kernel bytes into the
    // slice and never writes uninitialized bytes.
    let uninit = unsafe {
        std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<MaybeUninit<u8>>(), buf.len())
    };
    recv_tls_record_uninit(fd, uninit)
}

#[inline]
fn send_single_nonblocking(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `data.as_ptr()` is valid for `data.len()` readable bytes for
        // the duration of the synchronous `send(2)` call. `MSG_NOSIGNAL`
        // suppresses `SIGPIPE`. On `EINTR`, zero bytes were sent so retry is
        // sound.
        let rc = unsafe {
            send(
                fd,
                data.as_ptr().cast(),
                data.len(),
                MSG_DONTWAIT | MSG_NOSIGNAL,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Sends vectored application data slices without blocking using direct
/// `send(2)` for a single non empty slice or `sendmsg(2)` with zero ancillary
/// data for multiple slices, always passing `MSG_DONTWAIT | MSG_NOSIGNAL` and
/// retrying on `EINTR`.
///
/// Passing `MSG_NOSIGNAL` avoids `SIGPIPE` on closed sockets (unlike raw
/// `writev(2)`) while keeping zero heap allocation and zero stack zeroing via
/// an uninitialized bounded stack `iovec` array.
pub fn send_vectored_nonblocking(fd: RawFd, slices: &[IoSlice<'_>]) -> io::Result<usize> {
    if let [only] = slices {
        if only.is_empty() {
            return Ok(0);
        }
        return send_single_nonblocking(fd, only);
    }
    let mut iovs: [MaybeUninit<Iovec>; MAX_SEND_IOV] = [MaybeUninit::uninit(); MAX_SEND_IOV];
    let mut count = 0usize;
    let mut first_slice: &[u8] = &[];
    for slice in slices {
        if slice.is_empty() {
            continue;
        }
        if count == 0 {
            first_slice = slice;
        }
        iovs[count].write(Iovec {
            // `struct iovec` uses `*mut c_void`, but `sendmsg` only reads from it.
            iov_base: slice.as_ptr().cast_mut().cast(),
            iov_len: slice.len(),
        });
        count += 1;
        if count == MAX_SEND_IOV {
            break;
        }
    }
    if count == 0 {
        return Ok(0);
    }
    if count == 1 {
        return send_single_nonblocking(fd, first_slice);
    }
    let msg = Msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: iovs.as_mut_ptr().cast::<Iovec>(),
        msg_iovlen: count,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    loop {
        // SAFETY: `iovs[..count]` was initialized above with valid read only
        // pointers into `slices`, `msg_iovlen == count`, and `msg` and `iovs`
        // outlive the synchronous `sendmsg(2)` call. `MSG_NOSIGNAL` suppresses
        // `SIGPIPE`. On `EINTR`, zero bytes were sent so retry is sound.
        let rc = unsafe { sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn parse_tls_record_type(control: &[u8]) -> Option<u8> {
    let hdr_size = size_of::<Cmsghdr>();
    let data_off = cmsg_align(hdr_size);
    let min_tls_len = cmsg_len(size_of::<u8>());
    let mut offset = 0usize;
    while offset + hdr_size <= control.len() {
        let len_bytes: [u8; size_of::<usize>()] = control[offset..offset + size_of::<usize>()]
            .try_into()
            .unwrap();
        let level_off = offset + size_of::<usize>();
        let level_bytes: [u8; size_of::<c_int>()] = control
            [level_off..level_off + size_of::<c_int>()]
            .try_into()
            .unwrap();
        let type_off = level_off + size_of::<c_int>();
        let type_bytes: [u8; size_of::<c_int>()] = control[type_off..type_off + size_of::<c_int>()]
            .try_into()
            .unwrap();

        let len = usize::from_ne_bytes(len_bytes);
        let level = c_int::from_ne_bytes(level_bytes);
        let typ = c_int::from_ne_bytes(type_bytes);

        if len < hdr_size || offset.saturating_add(len) > control.len() {
            break;
        }
        if level == SOL_TLS && typ == TLS_GET_RECORD_TYPE && len >= min_tls_len {
            return Some(control[offset + data_off]);
        }
        let step = cmsg_align(len);
        if step == 0 {
            break;
        }
        match offset.checked_add(step) {
            Some(next) => offset = next,
            None => break,
        }
    }
    None
}

fn open_loopback_pair(listener: &TcpListener) -> io::Result<(TcpStream, TcpStream)> {
    let addr = listener.local_addr()?;
    let client = TcpStream::connect(addr)?;
    let (server, _) = listener.accept()?;
    Ok((client, server))
}

/// Returns `true` when `err` indicates the kernel lacks the `"tls"` TCP ULP
/// (`ENOENT`, `ENOPROTOOPT`, or `EPROTONOSUPPORT`).
pub fn is_ulp_unavailable_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(ENOENT | ENOPROTOOPT | EPROTONOSUPPORT)
    )
}

fn probe_cipher_and_rekey(
    listener: &TcpListener,
    first: &KtlsCryptoInfo,
    second: &KtlsCryptoInfo,
) -> (bool, bool) {
    let Ok((_client, server)) = open_loopback_pair(listener) else {
        return (false, false);
    };
    let fd = server.as_raw_fd();
    if set_tcp_ulp_tls(fd).is_err() {
        return (false, false);
    }
    if set_tls_crypto(fd, TlsDirection::Tx, first).is_err()
        || set_tls_crypto(fd, TlsDirection::Rx, first).is_err()
    {
        return (false, false);
    }
    let rekey = set_tls_crypto(fd, TlsDirection::Tx, second).is_ok()
        && set_tls_crypto(fd, TlsDirection::Rx, second).is_ok();
    (true, rekey)
}

fn probe_ktls_support_uncached() -> KtlsSupport {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return KtlsSupport::disabled();
    };
    let Ok((_client, server)) = open_loopback_pair(&listener) else {
        return KtlsSupport::disabled();
    };
    let fd = server.as_raw_fd();
    if set_tcp_ulp_tls(fd).is_err() {
        return KtlsSupport::disabled();
    }

    // Probe AES 128 GCM on the already opened socket, plus its rekey support.
    let aes128_a = KtlsCryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128::new_tls13(
        [1u8; 8], [2u8; 16], [3u8; 4], [0u8; 8],
    ));
    let aes128_b = KtlsCryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128::new_tls13(
        [4u8; 8], [5u8; 16], [6u8; 4], [0u8; 8],
    ));
    let aes_128_gcm = set_tls_crypto(fd, TlsDirection::Tx, &aes128_a).is_ok()
        && set_tls_crypto(fd, TlsDirection::Rx, &aes128_a).is_ok();
    let aes128_rekey = aes_128_gcm
        && set_tls_crypto(fd, TlsDirection::Tx, &aes128_b).is_ok()
        && set_tls_crypto(fd, TlsDirection::Rx, &aes128_b).is_ok();
    drop(server);
    drop(_client);

    // Probe AES 256 GCM and its rekey support on a fresh loopback pair.
    let aes256_a = KtlsCryptoInfo::AesGcm256(Tls12CryptoInfoAesGcm256::new_tls13(
        [1u8; 8], [2u8; 32], [3u8; 4], [0u8; 8],
    ));
    let aes256_b = KtlsCryptoInfo::AesGcm256(Tls12CryptoInfoAesGcm256::new_tls13(
        [4u8; 8], [5u8; 32], [6u8; 4], [0u8; 8],
    ));
    let (aes_256_gcm, aes256_rekey) = probe_cipher_and_rekey(&listener, &aes256_a, &aes256_b);

    // Probe ChaCha20 Poly1305 and its rekey support on a fresh loopback pair.
    let chacha_a = KtlsCryptoInfo::ChaCha20Poly1305(Tls12CryptoInfoChaCha20Poly1305::new_tls13(
        [1u8; 12], [2u8; 32], [0u8; 8],
    ));
    let chacha_b = KtlsCryptoInfo::ChaCha20Poly1305(Tls12CryptoInfoChaCha20Poly1305::new_tls13(
        [4u8; 12], [5u8; 32], [0u8; 8],
    ));
    let (chacha20_poly1305, chacha20_rekey) =
        probe_cipher_and_rekey(&listener, &chacha_a, &chacha_b);

    let enabled = aes_128_gcm || aes_256_gcm || chacha20_poly1305;
    let supports_rekey = enabled && (aes128_rekey || aes256_rekey || chacha20_rekey);
    KtlsSupport {
        enabled,
        aes_128_gcm,
        aes_256_gcm,
        chacha20_poly1305,
        aes128_rekey,
        aes256_rekey,
        chacha20_rekey,
        supports_rekey,
    }
}

/// Probes Linux kTLS kernel support once and caches the result process wide.
pub fn probe_ktls_support() -> KtlsSupport {
    static SUPPORT: OnceLock<KtlsSupport> = OnceLock::new();
    *SUPPORT.get_or_init(probe_ktls_support_uncached)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        mem::{ManuallyDrop, align_of, offset_of, size_of},
        net::{TcpListener, TcpStream},
        os::fd::AsRawFd,
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn ktls_abi_constants_and_struct_layouts() {
        assert_eq!(SOL_TLS, 282);
        assert_eq!(IPPROTO_TCP, 6);
        assert_eq!(TCP_ULP, 31);
        assert_eq!(TLS_TX, 1);
        assert_eq!(TLS_RX, 2);
        assert_eq!(TLS_SET_RECORD_TYPE, 1);
        assert_eq!(TLS_GET_RECORD_TYPE, 2);
        assert_eq!(TLS_1_2_VERSION, 0x0303);
        assert_eq!(TLS_1_3_VERSION, 0x0304);
        assert_eq!(TLS_CIPHER_AES_GCM_128, 51);
        assert_eq!(TLS_CIPHER_AES_GCM_256, 52);
        assert_eq!(TLS_CIPHER_CHACHA20_POLY1305, 54);
        assert_eq!(MSG_CTRUNC, 0x08);
        assert_eq!(MSG_DONTWAIT, 0x40);
        assert_eq!(MSG_EOR, 0x80);
        assert_eq!(MSG_NOSIGNAL, 0x4000);
        assert_eq!(TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC, 20);
        assert_eq!(TLS_RECORD_TYPE_ALERT, 21);
        assert_eq!(TLS_RECORD_TYPE_HANDSHAKE, 22);
        assert_eq!(TLS_RECORD_TYPE_DATA, 23);

        // struct tls_crypto_info: 4 B, align 2
        assert_eq!(size_of::<TlsCryptoInfo>(), 4);
        assert_eq!(align_of::<TlsCryptoInfo>(), 2);
        assert_eq!(offset_of!(TlsCryptoInfo, version), 0);
        assert_eq!(offset_of!(TlsCryptoInfo, cipher_type), 2);

        // struct tls12_crypto_info_aes_gcm_128: 40 B, align 2
        assert_eq!(size_of::<Tls12CryptoInfoAesGcm128>(), 40);
        assert_eq!(align_of::<Tls12CryptoInfoAesGcm128>(), 2);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, info), 0);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, iv), 4);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, key), 12);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, salt), 28);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, rec_seq), 32);

        // struct tls12_crypto_info_aes_gcm_256: 56 B, align 2
        assert_eq!(size_of::<Tls12CryptoInfoAesGcm256>(), 56);
        assert_eq!(align_of::<Tls12CryptoInfoAesGcm256>(), 2);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, info), 0);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, iv), 4);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, key), 12);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, salt), 44);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, rec_seq), 48);

        // struct tls12_crypto_info_chacha20_poly1305: 56 B, align 2
        assert_eq!(size_of::<Tls12CryptoInfoChaCha20Poly1305>(), 56);
        assert_eq!(align_of::<Tls12CryptoInfoChaCha20Poly1305>(), 2);
        assert_eq!(offset_of!(Tls12CryptoInfoChaCha20Poly1305, info), 0);
        assert_eq!(offset_of!(Tls12CryptoInfoChaCha20Poly1305, iv), 4);
        assert_eq!(offset_of!(Tls12CryptoInfoChaCha20Poly1305, key), 16);
        assert_eq!(offset_of!(Tls12CryptoInfoChaCha20Poly1305, salt), 48);
        assert_eq!(offset_of!(Tls12CryptoInfoChaCha20Poly1305, rec_seq), 48);

        // LP64 msghdr, iovec, cmsghdr, and TLS record type cmsg
        assert_eq!(size_of::<Iovec>(), 16);
        assert_eq!(align_of::<Iovec>(), 8);
        assert_eq!(offset_of!(Iovec, iov_base), 0);
        assert_eq!(offset_of!(Iovec, iov_len), 8);

        assert_eq!(size_of::<Msghdr>(), 56);
        assert_eq!(align_of::<Msghdr>(), 8);
        assert_eq!(offset_of!(Msghdr, msg_name), 0);
        assert_eq!(offset_of!(Msghdr, msg_namelen), 8);
        assert_eq!(offset_of!(Msghdr, msg_iov), 16);
        assert_eq!(offset_of!(Msghdr, msg_iovlen), 24);
        assert_eq!(offset_of!(Msghdr, msg_control), 32);
        assert_eq!(offset_of!(Msghdr, msg_controllen), 40);
        assert_eq!(offset_of!(Msghdr, msg_flags), 48);

        assert_eq!(size_of::<Cmsghdr>(), 16);
        assert_eq!(align_of::<Cmsghdr>(), 8);
        assert_eq!(offset_of!(Cmsghdr, cmsg_len), 0);
        assert_eq!(offset_of!(Cmsghdr, cmsg_level), 8);
        assert_eq!(offset_of!(Cmsghdr, cmsg_type), 12);

        assert_eq!(cmsg_align(1), 8);
        assert_eq!(cmsg_align(8), 8);
        assert_eq!(cmsg_align(17), 24);
        assert_eq!(cmsg_len(1), 17);
        assert_eq!(cmsg_space(1), 24);

        assert_eq!(size_of::<TlsRecordTypeCmsg>(), 24);
        assert_eq!(align_of::<TlsRecordTypeCmsg>(), 8);
        assert_eq!(offset_of!(TlsRecordTypeCmsg, hdr), 0);
        assert_eq!(offset_of!(TlsRecordTypeCmsg, record_type), 16);
    }

    #[test]
    fn crypto_info_drop_zeroizes_secret_bytes_and_redacts_debug() {
        let mut aes128 = ManuallyDrop::new(Tls12CryptoInfoAesGcm128::new_tls13(
            [0x11; 8], [0x22; 16], [0x33; 4], [0x44; 8],
        ));
        assert!(format!("{:?}", *aes128).contains("redacted"));
        // SAFETY: `aes128` is live and dropped exactly once here; reading the
        // plain byte fields immediately afterwards inspects the zeroized bytes
        // still inside the live `ManuallyDrop` stack slot.
        unsafe {
            ManuallyDrop::drop(&mut aes128);
            assert_eq!(std::ptr::read_volatile(&aes128.iv), [0u8; 8]);
            assert_eq!(std::ptr::read_volatile(&aes128.key), [0u8; 16]);
            assert_eq!(std::ptr::read_volatile(&aes128.salt), [0u8; 4]);
            assert_eq!(std::ptr::read_volatile(&aes128.rec_seq), [0u8; 8]);
        }

        let mut aes256 = ManuallyDrop::new(Tls12CryptoInfoAesGcm256::new_tls13(
            [0x55; 8], [0x66; 32], [0x77; 4], [0x88; 8],
        ));
        assert!(format!("{:?}", *aes256).contains("redacted"));
        // SAFETY: same as above for `Tls12CryptoInfoAesGcm256`.
        unsafe {
            ManuallyDrop::drop(&mut aes256);
            assert_eq!(std::ptr::read_volatile(&aes256.iv), [0u8; 8]);
            assert_eq!(std::ptr::read_volatile(&aes256.key), [0u8; 32]);
            assert_eq!(std::ptr::read_volatile(&aes256.salt), [0u8; 4]);
            assert_eq!(std::ptr::read_volatile(&aes256.rec_seq), [0u8; 8]);
        }

        let mut chacha = ManuallyDrop::new(Tls12CryptoInfoChaCha20Poly1305::new_tls13(
            [0x99; 12], [0xAA; 32], [0xBB; 8],
        ));
        assert!(format!("{:?}", *chacha).contains("redacted"));
        // SAFETY: same as above for `Tls12CryptoInfoChaCha20Poly1305`.
        unsafe {
            ManuallyDrop::drop(&mut chacha);
            assert_eq!(std::ptr::read_volatile(&chacha.iv), [0u8; 12]);
            assert_eq!(std::ptr::read_volatile(&chacha.key), [0u8; 32]);
            assert_eq!(std::ptr::read_volatile(&chacha.rec_seq), [0u8; 8]);
        }
    }

    #[test]
    fn parse_tls_record_type_handles_cmsg_layouts_and_malformed_inputs() {
        assert_eq!(parse_tls_record_type(&[]), None);

        let build_cmsg = |level: c_int, typ: c_int, payload: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; cmsg_space(payload.len())];
            out[0..8].copy_from_slice(&cmsg_len(payload.len()).to_ne_bytes());
            out[8..12].copy_from_slice(&level.to_ne_bytes());
            out[12..16].copy_from_slice(&typ.to_ne_bytes());
            out[16..16 + payload.len()].copy_from_slice(payload);
            out
        };

        for expected in [
            TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC,
            TLS_RECORD_TYPE_ALERT,
            TLS_RECORD_TYPE_HANDSHAKE,
            TLS_RECORD_TYPE_DATA,
        ] {
            let raw = build_cmsg(SOL_TLS, TLS_GET_RECORD_TYPE, &[expected]);
            assert_eq!(parse_tls_record_type(&raw), Some(expected));
            // Exact CMSG_LEN without trailing alignment padding also parses.
            assert_eq!(parse_tls_record_type(&raw[..cmsg_len(1)]), Some(expected));
        }

        // Unrelated leading cmsg followed by SOL_TLS / TLS_GET_RECORD_TYPE.
        let mut combined = build_cmsg(1, 99, &[0xDE, 0xAD, 0xBE, 0xEF]);
        combined.extend_from_slice(&build_cmsg(
            SOL_TLS,
            TLS_GET_RECORD_TYPE,
            &[TLS_RECORD_TYPE_ALERT],
        ));
        assert_eq!(
            parse_tls_record_type(&combined),
            Some(TLS_RECORD_TYPE_ALERT)
        );

        // Truncated or zero cmsg_len terminates safely and returns None.
        let zeroed = vec![0u8; 24];
        assert_eq!(parse_tls_record_type(&zeroed), None);
        let mut oversized = build_cmsg(SOL_TLS, TLS_GET_RECORD_TYPE, &[TLS_RECORD_TYPE_ALERT]);
        oversized[0..8].copy_from_slice(&999usize.to_ne_bytes());
        assert_eq!(parse_tls_record_type(&oversized), None);
    }

    #[test]
    fn send_vectored_and_recv_record_work_over_tcp_without_sigpipe() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();

        // Empty slice list does not touch the socket.
        assert_eq!(
            send_vectored_nonblocking(server.as_raw_fd(), &[]).unwrap(),
            0
        );
        assert_eq!(
            send_vectored_nonblocking(server.as_raw_fd(), &[IoSlice::new(b"")]).unwrap(),
            0
        );

        let slices = [
            IoSlice::new(b""),
            IoSlice::new(b"hello "),
            IoSlice::new(b"ktls "),
            IoSlice::new(b"vectored"),
        ];
        let sent = send_vectored_nonblocking(server.as_raw_fd(), &slices).unwrap();
        assert_eq!(sent, 19);

        let mut got = [0u8; 19];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello ktls vectored");

        // recv_tls_record on plain TCP returns WouldBlock when empty and
        // defaults record_type to TLS_RECORD_TYPE_DATA when bytes arrive.
        let mut rx = [0u8; 32];
        assert_eq!(
            recv_tls_record(server.as_raw_fd(), &mut rx)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        client.write_all(b"ping-ktls").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let rec = loop {
            match recv_tls_record(server.as_raw_fd(), &mut rx) {
                Ok(rec) => break rec,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected recv_tls_record error: {e}"),
            }
        };
        assert_eq!(&rx[..rec.len], b"ping-ktls");
        assert_eq!(rec.record_type, TLS_RECORD_TYPE_DATA);
        assert!(!rec.has_record_type_cmsg);
        assert!(!rec.ctrunc);

        // Closing peer yields 0 bytes on recv and BrokenPipe/ConnectionReset
        // (never SIGPIPE) on send_vectored_nonblocking.
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_err = false;
        while Instant::now() < deadline {
            match send_vectored_nonblocking(server.as_raw_fd(), &[IoSlice::new(b"after-close")]) {
                Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => {
                    assert!(matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ));
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err);

        assert!(set_tcp_ulp_tls(-1).is_err());
        let dummy = KtlsCryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128::new_tls13(
            [0; 8], [0; 16], [0; 4], [0; 8],
        ));
        assert!(set_tls_crypto(-1, TlsDirection::Tx, &dummy).is_err());
        assert!(send_tls_record(-1, TLS_RECORD_TYPE_ALERT, &[1, 0]).is_err());
        assert!(recv_tls_record(-1, &mut rx).is_err());
        assert!(send_vectored_nonblocking(-1, &[IoSlice::new(b"x")]).is_err());
    }

    #[test]
    fn probe_ktls_support_is_cached_and_error_helpers_match_linux_errno() {
        let first = probe_ktls_support();
        let second = probe_ktls_support();
        assert_eq!(first, second);
        if !first.enabled {
            assert_eq!(first, KtlsSupport::disabled());
        } else {
            assert!(first.aes_128_gcm || first.aes_256_gcm || first.chacha20_poly1305);
            assert_eq!(
                first.supports_rekey,
                first.aes128_rekey || first.aes256_rekey || first.chacha20_rekey
            );
            if first.aes128_rekey {
                assert!(first.aes_128_gcm);
            }
            if first.aes256_rekey {
                assert!(first.aes_256_gcm);
            }
            if first.chacha20_rekey {
                assert!(first.chacha20_poly1305);
            }
        }

        assert!(is_ebusy(&io::Error::from_raw_os_error(EBUSY)));
        assert!(!is_ebusy(&io::Error::from_raw_os_error(EIO)));
        assert!(is_eio(&io::Error::from_raw_os_error(EIO)));
        assert!(!is_eio(&io::Error::from_raw_os_error(EBUSY)));
        assert!(is_ebadmsg(&io::Error::from_raw_os_error(EBADMSG)));
        assert!(!is_ebadmsg(&io::Error::from_raw_os_error(EIO)));
        assert!(is_emsgsize(&io::Error::from_raw_os_error(EMSGSIZE)));
        assert!(!is_emsgsize(&io::Error::from_raw_os_error(EBADMSG)));
        assert_eq!(EBADMSG, 74);
        assert_eq!(EMSGSIZE, 90);
        assert!(is_ulp_unavailable_err(&io::Error::from_raw_os_error(
            ENOENT
        )));
        assert!(is_ulp_unavailable_err(&io::Error::from_raw_os_error(
            ENOPROTOOPT
        )));
        assert!(is_ulp_unavailable_err(&io::Error::from_raw_os_error(
            EPROTONOSUPPORT
        )));
        assert!(!is_ulp_unavailable_err(&io::Error::from_raw_os_error(
            EBUSY
        )));
    }

    #[test]
    fn send_vectored_single_fast_path_and_multi_slice_uninit_iovec() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();

        // Direct single slice fast path (`slices.len() == 1`).
        let n1 =
            send_vectored_nonblocking(server.as_raw_fd(), &[IoSlice::new(b"single-fast")]).unwrap();
        assert_eq!(n1, 11);
        let mut got1 = [0u8; 11];
        client.read_exact(&mut got1).unwrap();
        assert_eq!(&got1, b"single-fast");

        // Single non empty slice surrounded by empty slices also hits `count == 1`.
        let n2 = send_vectored_nonblocking(
            server.as_raw_fd(),
            &[
                IoSlice::new(b""),
                IoSlice::new(b"padded"),
                IoSlice::new(b""),
            ],
        )
        .unwrap();
        assert_eq!(n2, 6);
        let mut got2 = [0u8; 6];
        client.read_exact(&mut got2).unwrap();
        assert_eq!(&got2, b"padded");

        // More than `MAX_SEND_IOV` non empty slices cap cleanly at `MAX_SEND_IOV`.
        let chunks: Vec<[u8; 2]> = (0..MAX_SEND_IOV + 8)
            .map(|i| [b'a' + (i % 26) as u8, b'0' + (i % 10) as u8])
            .collect();
        let io_slices: Vec<IoSlice<'_>> = chunks.iter().map(|c| IoSlice::new(c)).collect();
        let sent = send_vectored_nonblocking(server.as_raw_fd(), &io_slices).unwrap();
        assert_eq!(sent, MAX_SEND_IOV * 2);
        let mut got_many = vec![0u8; sent];
        client.read_exact(&mut got_many).unwrap();
        let expected: Vec<u8> = chunks[..MAX_SEND_IOV]
            .iter()
            .flat_map(|c| c.iter().copied())
            .collect();
        assert_eq!(got_many, expected);
    }

    #[test]
    fn recv_tls_record_uninit_and_spare_handle_data_eof_and_ktls_control_records() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();

        // `recv_tls_record_uninit`: WouldBlock on empty socket, then reads into
        // uninitialized stack storage without zero fill.
        let mut uninit_buf = [MaybeUninit::<u8>::uninit(); 32];
        assert_eq!(
            recv_tls_record_uninit(server.as_raw_fd(), &mut uninit_buf)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        client.write_all(b"uninit-ok").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let rec = loop {
            match recv_tls_record_uninit(server.as_raw_fd(), &mut uninit_buf) {
                Ok(rec) => break rec,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected recv_tls_record_uninit error: {e}"),
            }
        };
        assert_eq!(rec.len, 9);
        assert_eq!(rec.record_type, TLS_RECORD_TYPE_DATA);
        assert!(!rec.has_record_type_cmsg);
        // SAFETY: `recv_tls_record_uninit` initialized `uninit_buf[..rec.len]`.
        let got_uninit: Vec<u8> = uninit_buf[..rec.len]
            .iter()
            .map(|b| unsafe { b.assume_init() })
            .collect();
        assert_eq!(got_uninit, b"uninit-ok");

        // `recv_tls_record_spare`: preserves existing prefix and appends into spare capacity.
        let mut vec_buf = Vec::with_capacity(64);
        vec_buf.extend_from_slice(b"keep:");
        let mut ctrl = [0xEEu8; 16];
        assert_eq!(
            recv_tls_record_spare(server.as_raw_fd(), &mut vec_buf, &mut ctrl)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(vec_buf, b"keep:");
        client.write_all(b"spare-data").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let rec2 = loop {
            match recv_tls_record_spare(server.as_raw_fd(), &mut vec_buf, &mut ctrl) {
                Ok(rec) => break rec,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected recv_tls_record_spare error: {e}"),
            }
        };
        assert_eq!(rec2.len, 10);
        assert_eq!(vec_buf, b"keep:spare-data");
        assert_eq!(ctrl, [0xEEu8; 16]);

        // Zero spare capacity reads 0 bytes safely without growing or corrupting `vec_buf`.
        let mut full_buf = b"exact".to_vec();
        full_buf.shrink_to_fit();
        if full_buf.len() == full_buf.capacity() {
            match recv_tls_record_spare(server.as_raw_fd(), &mut full_buf, &mut ctrl) {
                Ok(z) => assert_eq!(z.len, 0),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
            }
            assert_eq!(full_buf, b"exact");
        }

        // Peer close yields 0 bytes without altering `vec_buf`.
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(2);
        let eof = loop {
            match recv_tls_record_spare(server.as_raw_fd(), &mut vec_buf, &mut ctrl) {
                Ok(rec) => break rec,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected EOF recv error: {e}"),
            }
        };
        assert_eq!(eof.len, 0);
        assert!(!eof.has_record_type_cmsg);
        assert_eq!(vec_buf, b"keep:spare-data");

        assert!(recv_tls_record_uninit(-1, &mut uninit_buf).is_err());
        assert!(recv_tls_record_spare(-1, &mut vec_buf, &mut ctrl).is_err());

        // On Linux kernels with AES 128 GCM kTLS enabled, exercise real kernel
        // control records through `recv_tls_record_spare`, including an
        // oversized control record larger than `ctrl_buf`.
        if probe_ktls_support().aes_128_gcm {
            let (tx_sock, rx_sock) = open_loopback_pair(&listener).unwrap();
            set_tcp_ulp_tls(tx_sock.as_raw_fd()).unwrap();
            set_tcp_ulp_tls(rx_sock.as_raw_fd()).unwrap();
            let crypto = KtlsCryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128::new_tls13(
                [0x11; 8], [0x22; 16], [0x33; 4], [0; 8],
            ));
            set_tls_crypto(tx_sock.as_raw_fd(), TlsDirection::Tx, &crypto).unwrap();
            set_tls_crypto(rx_sock.as_raw_fd(), TlsDirection::Rx, &crypto).unwrap();

            let mut rx_vec = Vec::with_capacity(256);
            rx_vec.extend_from_slice(b"pfx:");
            let mut ctrl64 = [0u8; 64];

            // 1. Application data record advances `rx_vec.len()`.
            assert_eq!(
                send_vectored_nonblocking(tx_sock.as_raw_fd(), &[IoSlice::new(b"app-ok")]).unwrap(),
                6
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            let app = loop {
                match recv_tls_record_spare(rx_sock.as_raw_fd(), &mut rx_vec, &mut ctrl64) {
                    Ok(rec) => break rec,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("kTLS app recv failed: {e}"),
                }
            };
            assert_eq!(app.record_type, TLS_RECORD_TYPE_DATA);
            assert_eq!(app.len, 6);
            assert_eq!(rx_vec, b"pfx:app-ok");

            // 2. Alert control record leaves `rx_vec` untouched and copies bytes into `ctrl64`.
            assert_eq!(
                send_tls_record(tx_sock.as_raw_fd(), TLS_RECORD_TYPE_ALERT, &[1, 90]).unwrap(),
                2
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            let alert = loop {
                match recv_tls_record_spare(rx_sock.as_raw_fd(), &mut rx_vec, &mut ctrl64) {
                    Ok(rec) => break rec,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("kTLS alert recv failed: {e}"),
                }
            };
            assert_eq!(alert.record_type, TLS_RECORD_TYPE_ALERT);
            assert!(alert.has_record_type_cmsg);
            assert_eq!(alert.len, 2);
            assert_eq!(&ctrl64[..2], &[1, 90]);
            assert_eq!(rx_vec, b"pfx:app-ok");

            // 3. Oversized 100 byte Handshake control record (> 64 B `ctrl64`):
            // leaves `rx_vec` untouched, copies first 64 bytes into `ctrl64`,
            // and still reports full `rec.len == 100`.
            let big_hs: Vec<u8> = (0u8..100).collect();
            assert_eq!(
                send_tls_record(tx_sock.as_raw_fd(), TLS_RECORD_TYPE_HANDSHAKE, &big_hs).unwrap(),
                100
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            let hs = loop {
                match recv_tls_record_spare(rx_sock.as_raw_fd(), &mut rx_vec, &mut ctrl64) {
                    Ok(rec) => break rec,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("kTLS handshake recv failed: {e}"),
                }
            };
            assert_eq!(hs.record_type, TLS_RECORD_TYPE_HANDSHAKE);
            assert!(hs.has_record_type_cmsg);
            assert_eq!(hs.len, 100);
            assert_eq!(&ctrl64[..], &big_hs[..64]);
            assert_eq!(rx_vec, b"pfx:app-ok");
        }
    }
}
