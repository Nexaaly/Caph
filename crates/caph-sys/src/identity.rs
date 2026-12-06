//! Process and Unix-socket peer identity used for CLI setup and admin socket checks.

use std::{
    ffi::{c_int, c_uint, c_void},
    io,
    os::fd::RawFd,
};

const SOL_SOCKET: c_int = 1;
const SO_PEERCRED: c_int = 17;

/// Linux `struct ucred` (`uapi/linux/socket.h`): `pid_t`, `uid_t`, `gid_t`.
#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

unsafe extern "C" {
    fn geteuid() -> c_uint;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
}

pub fn effective_user_id() -> u32 {
    // SAFETY: Linux geteuid takes no arguments, cannot fail, and returns uid_t,
    // an unsigned 32-bit integer on both supported architectures.
    unsafe { geteuid() }
}

/// Returns the kernel-verified UID of the peer connected to a Unix domain socket
/// via `SO_PEERCRED` (`unix(7)`).
pub fn peer_user_id(fd: RawFd) -> io::Result<u32> {
    let mut cred = Ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<Ucred>() as u32;
    // SAFETY: `cred` is a valid writable `struct ucred` and `len` holds its
    // exact byte size; getsockopt writes at most `len` bytes.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut Ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<Ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected SO_PEERCRED length",
        ));
    }
    Ok(cred.uid)
}

#[cfg(test)]
mod tests {
    use std::os::{fd::AsRawFd, unix::net::UnixStream};

    #[test]
    fn identity_matches_the_kernel_effective_uid() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let effective: u32 = status
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .unwrap()
            .split_whitespace()
            .nth(2)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(super::effective_user_id(), effective);
    }

    #[test]
    fn peer_user_id_reads_so_peercred_from_unix_socket() {
        assert_eq!(super::SO_PEERCRED, 17, "Linux SO_PEERCRED");
        assert_eq!(
            std::mem::size_of::<super::Ucred>(),
            12,
            "Linux struct ucred"
        );
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(
            super::peer_user_id(a.as_raw_fd()).unwrap(),
            super::effective_user_id()
        );
    }
}
