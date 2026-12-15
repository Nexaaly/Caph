//! A fresh cache hit allocates nothing: not the key, not Vary matching, not
//! Cache-Control parsing, not the conditional check, not the response fields.
//! Its own test binary, because it installs a counting global allocator.

use caph_cache::{Cache, Encoding, Lookup, Request, ResponseHead};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::Arc,
    time::{Duration, SystemTime},
};

struct Counting;

thread_local! {
    // Const-initialized and without Drop: using it allocates nothing.
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: forwards every call to the system allocator unchanged and only
// counts allocations on the calling thread.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocations() -> u64 {
    ALLOCATIONS.with(Cell::get)
}

fn at(s: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + s)
}

const BROWSER: &[(&[u8], &[u8])] = &[
    (
        b"user-agent",
        b"Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
    ),
    (b"accept", b"text/html,application/xhtml+xml"),
    (b"accept-encoding", b"gzip, deflate, br, zstd"),
    (b"cache-control", b"max-age=300"),
];
const REVALIDATING: &[(&[u8], &[u8])] = &[
    (b"accept-encoding", b"gzip, deflate, br, zstd"),
    (b"if-none-match", b"W/\"v1\", \"v2\""),
];
const ORIGIN: &[(&[u8], &[u8])] = &[
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-length", b"1"),
    (b"cache-control", b"public, max-age=600"),
    (b"etag", b"\"v2\""),
    (b"last-modified", b"Wed, 21 Oct 2015 07:28:00 GMT"),
    (b"vary", b"Accept-Encoding"),
    (b"cache-status", b"Origin; hit"),
];

fn request<'a>(target: &'a [u8], headers: &'a [(&'a [u8], &'a [u8])]) -> Request<'a> {
    Request {
        method: b"GET",
        scheme: b"https",
        authority: b"Example.TEST",
        target,
        headers,
        now: at(1),
    }
}

#[test]
fn a_fresh_hit_allocates_nothing() {
    let cache = Cache::new(1 << 24, 1 << 16, 4);
    let targets: Vec<Vec<u8>> = (0..100)
        .map(|i| format!("/assets/item-{i}.js?v=3").into_bytes())
        .collect();
    let head = ResponseHead {
        status: 200,
        headers: ORIGIN,
        request_time: at(0),
        response_time: at(0),
    };
    for target in &targets {
        let req = request(target, BROWSER);
        let Lookup::Fill(fill) = cache.lookup(&req) else {
            panic!("expected a fill");
        };
        let mut writer = fill.begin(&req, &head).expect("storable");
        assert!(writer.push(b"x"));
        assert!(writer.finish());
    }

    let before = allocations();
    let mut bytes = 0;
    let mut not_modified = 0;
    for (i, target) in targets.iter().cycle().take(1000).enumerate() {
        let headers = if i % 2 == 0 { BROWSER } else { REVALIDATING };
        let Lookup::Hit(served) = cache.lookup(&request(target, headers)) else {
            panic!("expected a hit");
        };
        let computed = served.computed();
        for (name, value) in served.fields(&computed) {
            bytes += name.len() + value.len();
        }
        not_modified += usize::from(served.status_code() == 304);
    }
    let allocated = allocations() - before;
    assert_eq!(not_modified, 500);
    assert!(bytes > 0);
    assert_eq!(allocated, 0, "{allocated} allocations in 1000 hits");
}

#[test]
fn a_fresh_hit_with_cached_encoded_derivative_allocates_nothing() {
    let cache = Cache::new(1 << 24, 1 << 16, 4);
    let head = ResponseHead {
        status: 200,
        headers: ORIGIN,
        request_time: at(0),
        response_time: at(0),
    };
    let target = b"/assets/bundle.js";
    let req = request(target, BROWSER);
    let Lookup::Fill(fill) = cache.lookup(&req) else {
        panic!("expected a fill");
    };
    let mut writer = fill.begin(&req, &head).expect("storable");
    assert!(writer.push(b"x"));
    assert!(writer.finish());

    let Lookup::Hit(warm) = cache.lookup(&req) else {
        panic!("expected a hit");
    };
    assert!(cache.store_encoded(
        &warm.entry,
        Encoding::Zstd,
        Arc::from(b"zstd-bytes".as_slice())
    ));

    let before = allocations();
    let mut bytes = 0usize;
    for _ in 0..1000 {
        let Lookup::Hit(served) = cache.lookup(&request(target, BROWSER)) else {
            panic!("expected a hit");
        };
        let encoded = served
            .entry
            .encoded(Encoding::Zstd)
            .expect("cached derivative");
        bytes += encoded.len();
        let computed = served.computed();
        for (name, value) in served.fields(&computed) {
            bytes += name.len() + value.len();
        }
    }
    let allocated = allocations() - before;
    assert!(bytes > 0);
    assert_eq!(
        allocated, 0,
        "{allocated} allocations in 1000 compressed derivative hits"
    );
}
