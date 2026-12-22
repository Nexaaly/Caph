//! Experiment-only process-wide requested allocation sizes. This counts live
//! Rust allocations (including Tokio), not glibc arenas, C/kernel allocations, or RSS.
//! Exact requested sizes through 32 KiB have individual counters; larger sizes
//! use power-of-two buckets. Static counters allocate no heap memory.
//! Snapshots are approximate during work and exact once workers are quiet.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{self, Write},
    sync::atomic::{AtomicIsize, AtomicUsize, Ordering},
    time::Duration,
};

const EXACT: usize = 32 * 1024;
const BUCKETS: usize = EXACT + usize::BITS as usize + 1;
static BYTES: [AtomicIsize; BUCKETS] = [const { AtomicIsize::new(0) }; BUCKETS];
static OBJECTS: [AtomicIsize; BUCKETS] = [const { AtomicIsize::new(0) }; BUCKETS];
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

fn bucket(size: usize) -> usize {
    if size <= EXACT {
        size
    } else {
        EXACT + usize::BITS as usize - (size - 1).leading_zeros() as usize
    }
}

fn adjust(size: usize, count: isize) {
    let slot = bucket(size);
    BYTES[slot].fetch_add((size as isize) * count, Ordering::Relaxed);
    OBJECTS[slot].fetch_add(count, Ordering::Relaxed);
}

pub struct Counted;

// SAFETY: All pointer and layout operations are delegated unchanged to System;
// counters are lock-free, allocate nothing, and do not inspect allocation data.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller provides a valid layout, forwarded unchanged.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            adjust(layout.size(), 1);
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        adjust(layout.size(), -1);
        // SAFETY: The caller provides the matching pointer and original layout.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, old: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: The caller provides the original layout and requested new size.
        let next = unsafe { System.realloc(pointer, old, new_size) };
        if !next.is_null() {
            adjust(old.size(), -1);
            adjust(new_size, 1);
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        next
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller provides a valid layout, forwarded unchanged.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            adjust(layout.size(), 1);
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        pointer
    }
}

pub fn snapshot() {
    let mut total = 0isize;
    let mut out = io::stdout().lock();
    let _ = writeln!(
        out,
        "idle-profile begin alloc_ops={}",
        ALLOCS.load(Ordering::Relaxed)
    );
    for (index, (bytes, objects)) in BYTES.iter().zip(OBJECTS.iter()).enumerate() {
        let bytes = bytes.load(Ordering::Relaxed);
        let objects = objects.load(Ordering::Relaxed);
        total += bytes;
        if objects != 0 {
            let _ = writeln!(
                out,
                "idle-profile class={index} objects={objects} bytes={bytes}"
            );
        }
    }
    let _ = writeln!(out, "idle-profile end live_requested_bytes={total}");
    let _ = out.flush();
}

pub fn start() {
    // Read env before spawning so startup env mutations remain single-threaded.
    let trim_at = std::env::var("CAPH_PROFILE_TRIM_AT")
        .ok()
        .and_then(|s| s.parse::<u64>().ok());
    std::thread::Builder::new()
        .name("idle-profile sampler".into())
        .spawn(move || {
            for tick in 1u64..=u64::MAX {
                std::thread::sleep(Duration::from_secs(2));
                if trim_at == Some(tick * 2) {
                    let mut out = io::stdout().lock();
                    let _ = writeln!(out, "idle-profile malloc_trim={}", caph_sys::trim_heap());
                    let _ = out.flush();
                }
                snapshot();
            }
        })
        .expect("profile sampler thread");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_boundary_zeroed_allocation_and_release() {
        assert_eq!(bucket(EXACT), EXACT);
        assert_eq!(bucket(EXACT + 1), EXACT + 16);
        assert_eq!(bucket(65536), EXACT + 16);
        assert_eq!(bucket(65537), EXACT + 17);
        let layout = Layout::from_size_align(EXACT + 1, 8).unwrap();
        let slot = bucket(layout.size());
        let bytes = BYTES[slot].load(Ordering::Relaxed);
        let objects = OBJECTS[slot].load(Ordering::Relaxed);
        // SAFETY: The successful allocation is read within its layout and
        // returned to the same allocator with that unchanged layout.
        unsafe {
            let pointer = Counted.alloc_zeroed(layout);
            assert!(!pointer.is_null());
            assert!(
                std::slice::from_raw_parts(pointer, layout.size())
                    .iter()
                    .all(|b| *b == 0)
            );
            assert_eq!(
                BYTES[slot].load(Ordering::Relaxed),
                bytes + layout.size() as isize
            );
            assert_eq!(OBJECTS[slot].load(Ordering::Relaxed), objects + 1);
            Counted.dealloc(pointer, layout);
        }
        assert_eq!(BYTES[slot].load(Ordering::Relaxed), bytes);
        assert_eq!(OBJECTS[slot].load(Ordering::Relaxed), objects);
    }

    #[test]
    fn allocation_reallocation_and_release_track_live_sizes() {
        let first = Layout::from_size_align(128, 8).unwrap();
        let a = bucket(128);
        let b = bucket(256);
        let before_a = BYTES[a].load(Ordering::Relaxed);
        let before_b = BYTES[b].load(Ordering::Relaxed);
        // SAFETY: The same allocator and matching layouts own this pointer.
        unsafe {
            let p = Counted.alloc(first);
            assert!(!p.is_null());
            assert_eq!(BYTES[a].load(Ordering::Relaxed), before_a + 128);
            let p = Counted.realloc(p, first, 256);
            assert!(!p.is_null());
            assert_eq!(BYTES[a].load(Ordering::Relaxed), before_a);
            assert_eq!(BYTES[b].load(Ordering::Relaxed), before_b + 256);
            Counted.dealloc(p, Layout::from_size_align(256, 8).unwrap());
        }
        assert_eq!(BYTES[b].load(Ordering::Relaxed), before_b);
    }
}
