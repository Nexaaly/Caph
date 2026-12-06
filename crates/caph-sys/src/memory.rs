//! Returning free allocator pages after a connection burst. Live
//! allocations are never touched; this is best effort, not a cache purge.
//! GNU libc can trim all its arenas, including worker-thread heaps.
//! Other Linux C libraries have no equivalent and simply do nothing.
//! Transparent huge pages are disabled for this process before worker
//! threads start: sparse live buffers must not pin or re-promote 2 MiB of
//! anonymous memory after free pages have been trimmed.

use std::{
    ffi::{c_int, c_ulong},
    io,
};

// Linux UAPI, include/uapi/linux/prctl.h; available since Linux 3.15.
const PR_SET_THP_DISABLE: c_int = 41;

unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
}

#[cfg(target_env = "gnu")]
unsafe extern "C" {
    fn malloc_trim(pad: usize) -> std::ffi::c_int;
}

/// Disables transparent huge pages for this process and its future
/// threads. prctl(2) PR_SET_THP_DISABLE is inherited across fork and exec;
/// it does not change the host's global huge-page policy. Call at startup,
/// before request handling, so new allocator arenas use ordinary pages.
pub fn disable_transparent_huge_pages() -> io::Result<()> {
    // SAFETY: PR_SET_THP_DISABLE takes an integer flag and no pointers.
    // Variadic arguments use unsigned long, as prctl(2) requires; unused
    // arguments are explicitly zero. This changes only our address space.
    if unsafe {
        prctl(
            PR_SET_THP_DISABLE,
            1 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Asks GNU libc to return whole free pages to the OS. Run on a blocking
/// thread, away from request handling: malloc_trim(3) takes arena locks.
/// Returns whether any pages were released, not how many bytes were freed.
pub fn trim_allocator() -> bool {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: malloc_trim(3) is thread-safe, accepts any size_t pad,
        // and releases only free pages, never storage of live allocations.
        unsafe { malloc_trim(0) != 0 }
    }
    #[cfg(not(target_env = "gnu"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn transparent_huge_pages_can_be_disabled_for_the_process() {
        // Keep this process-wide setting out of other tests. The child
        // exercises the real kernel call and checks its per-process flag.
        const CHILD: &str = "CAPH_SYS_THP_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            super::disable_transparent_huge_pages().unwrap();
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            assert_eq!(
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("THP_enabled:"))
                    .map(str::trim),
                Some("0")
            );
            return;
        }
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "memory::tests::transparent_huge_pages_can_be_disabled_for_the_process",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
