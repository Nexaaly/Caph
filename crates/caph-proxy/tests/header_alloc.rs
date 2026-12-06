//! The common forwarding field path allocates nothing. This test has its
//! own binary and allocator, and a sink that consumes fields without
//! allocating; chain extension and adversarial fields have semantic tests
//! next to headers.rs.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use caph_config::RequestVars;
use caph_http::h1::Framing;
use caph_proxy::{
    downstream::FieldSink,
    headers::{RequestSink, Rules, UpstreamRequest, response_fields, write_upstream_request},
};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: delegates every operation to System with the original arguments;
// the thread-local counter retains no allocation pointers.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        // SAFETY: the caller supplies a valid allocation layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: this pointer and layout came from System through alloc.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[derive(Default)]
struct Sink {
    bytes: usize,
}

impl FieldSink for Sink {
    fn field(&mut self, name: &[u8], value: &[u8]) {
        self.bytes += name.len() + value.len();
    }
}

impl RequestSink for Sink {
    fn request_line(&mut self, method: &[u8], target: &[u8]) {
        self.bytes += method.len() + target.len();
    }
    fn framing(&mut self, _: Framing) {}
    fn websocket(&mut self) {}
    fn end(&mut self) {}
}

#[test]
fn ordinary_forwarding_fields_allocate_nothing() {
    let vars = RequestVars {
        path: "/",
        query: None,
        host: "a.test",
        scheme: "https",
        remote_host: "203.0.113.9",
    };
    let headers: &[(&[u8], &[u8])] = &[(b"Host", b"a.test"), (b"Accept", b"*/*")];
    let response: &[(&[u8], &[u8])] = &[(b"Content-Type", b"text/plain")];
    let rules = Rules::new(&[], &[]);
    let mut sink = Sink::default();
    let before = ALLOCATIONS.with(Cell::get);
    for trusted in [false, true] {
        for _ in 0..1000 {
            write_upstream_request(
                &mut sink,
                &UpstreamRequest {
                    method: b"GET",
                    target: "/",
                    host: b"a.test",
                    client_ip: "203.0.113.9",
                    scheme: "https",
                    trusted,
                    framing: Framing::None,
                    websocket: false,
                    websocket_key: None,
                },
                headers.iter().copied(),
                |_| false,
                &rules,
                &vars,
            );
            response_fields(
                &mut sink,
                true,
                response.iter().copied(),
                |_| false,
                &rules,
                &vars,
            );
        }
    }
    let allocated = ALLOCATIONS.with(Cell::get) - before;
    assert!(sink.bytes > 0);
    assert_eq!(
        allocated, 0,
        "allocations in 2000 request/response field pairs"
    );
}
