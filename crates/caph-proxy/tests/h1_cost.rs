//! Compare a warmed plain burst against the unchanged non-parking H1 loop.
//! Routing/local responses already allocate; the idle design must add none.
//! Count only on the proxy runtime thread, not in the blocking load client.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    io::{Read, Write},
    sync::{Arc, mpsc},
    time::Duration,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counted;
fn allocated() {
    let _ = COUNTING.try_with(|enabled| {
        if enabled.get() {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
    });
}
// SAFETY: Pointers and layouts are forwarded unchanged to System. Counters
// are thread-local cells and allocate nothing or inspect no allocation data.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller's valid layout is passed unchanged to System.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            allocated();
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller's valid layout is passed unchanged to System.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            allocated();
        }
        p
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: Matching pointer/layout and requested size come from caller.
        let p = unsafe { System.realloc(p, layout, size) };
        if !p.is_null() {
            allocated();
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: Matching pointer and layout come from the allocator caller.
        unsafe { System.dealloc(p, layout) };
    }
}
#[global_allocator]
static ALLOCATOR: Counted = Counted;

struct CountingGuard;
impl Drop for CountingGuard {
    fn drop(&mut self) {
        COUNTING.with(|enabled| enabled.set(false));
    }
}

fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOCATIONS.with(|count| count.set(0));
    COUNTING.with(|enabled| enabled.set(true));
    let _guard = CountingGuard;
    let result = f();
    COUNTING.with(|enabled| enabled.set(false));
    let allocations = ALLOCATIONS.with(Cell::get);
    (result, allocations)
}

/// Requests in the measured phase: 32 pipelined heads, 32 times over. They are
/// queued before the proxy runs again (36 KB fits the socket buffers), so a
/// scheduling pause of the client thread cannot open a quiet boundary and park
/// the connection in the middle of the count.
const MEASURED: usize = 1024;
/// Smaller pipeline count for longer request targets so total queued bytes stay
/// well within loopback socket buffers while the server thread waits to start.
const MEASURED_CLEAN: usize = 512;

fn batch(stream: &mut std::net::TcpStream, request: &[u8], count: usize) {
    stream.write_all(request).unwrap();
    responses(stream, count);
}

fn responses(stream: &mut std::net::TcpStream, count: usize) {
    let mut buffer = [0u8; 8192];
    let mut received = Vec::new();
    let (mut bodies, mut heads) = (0, 0);
    // Scan only windows that end in new bytes, so each marker counts once and
    // reading stays linear: a slow reader would let the connection park.
    while bodies < count {
        let n = stream.read(&mut buffer).unwrap();
        assert!(n > 0, "premature close");
        let from = received.len();
        received.extend_from_slice(&buffer[..n]);
        bodies += received[from.saturating_sub(5)..]
            .windows(6)
            .filter(|s| *s == b"\r\n\r\nok")
            .count();
        heads += received[from.saturating_sub(11)..]
            .windows(12)
            .filter(|s| *s == b"HTTP/1.1 200")
            .count();
    }
    assert_eq!(heads, count);
}

fn measured_burst(parking: bool) -> usize {
    measured_burst_for(parking, "/", MEASURED)
}

fn measured_burst_for(parking: bool, target: &str, measured: usize) -> usize {
    assert_eq!(measured % 32, 0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let config = caph_config::load_str(
            "Caphfile",
            "{\n access_log off\n}\nhttp://localhost:8080 {\n respond \"ok\"\n}\n",
            &|_| None,
        )
        .unwrap();
        let shared = caph_proxy::Shared::new(config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        if parking {
            tokio::spawn(caph_proxy::accept_loop(
                Arc::clone(&shared),
                listener,
                8080,
                false,
                stopped,
            ));
        } else {
            // The unchanged non-parking H1 loop is also the TLS H1 path.
            // Handshake/accept setup is outside the measured warmed burst.
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                stream.set_nodelay(true).unwrap();
                caph_proxy::serve_connection(shared, stream, peer, 8080, false, None).await;
            });
        }
        let (warmed_tx, warmed_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        // A rendezvous channel does not allocate a queue on its first send.
        let (start_tx, start_rx) = mpsc::sync_channel(0);
        let (queued_tx, queued_rx) = mpsc::sync_channel(0);
        let raw_request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").into_bytes();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let request = raw_request.repeat(32);
            for _ in 0..8 {
                batch(&mut stream, &request, 32);
            }
            warmed_tx.send(()).unwrap();
            start_rx.recv().unwrap();
            stream.write_all(&request.repeat(measured / 32)).unwrap();
            queued_tx.send(()).unwrap();
            responses(&mut stream, measured);
            done_tx.send(()).unwrap();
            // Keep the fd alive until allocation collection has stopped.
            start_rx.recv().unwrap();
        });
        warmed_rx.await.unwrap();
        // Blocking this runtime thread keeps the proxy from reading while the
        // client queues the whole measured pipeline.
        start_tx.send(()).unwrap();
        queued_rx.recv().unwrap();
        ALLOCATIONS.with(|count| count.set(0));
        COUNTING.with(|enabled| enabled.set(true));
        done_rx.await.unwrap();
        COUNTING.with(|enabled| enabled.set(false));
        let allocations = ALLOCATIONS.with(Cell::get);
        start_tx.send(()).unwrap();
        client.join().unwrap();
        let _ = stop.send(true);
        allocations
    })
}

#[test]
fn warmed_plain_burst_adds_no_allocations_to_the_nonparking_loop() {
    let reference = measured_burst(false);
    let parked = measured_burst(true);
    eprintln!(
        "h1-cost: {MEASURED} requests; nonparking={reference}, parking={parked} proxy-thread allocation operations"
    );
    // Local::send still allocates the Date header string in both paths; URI
    // parsing and routing stay zero-alloc on warmed canonical bursts. One park
    // and wake at a phase boundary is a fixed ~12 allocations (the resumed
    // task, its registration and ConnInfo), measured the same at 1,024 and
    // 2,048 requests; a cost per request would add at least MEASURED.
    assert!(
        parked >= reference && parked - reference <= 16,
        "parking added warmed request allocations: {parked} vs {reference}"
    );
}

#[test]
fn canonical_uri_fast_path_eliminates_intermediate_allocations() {
    use caph_http::uri::{parse_target, parse_target_ref};
    use std::hint::black_box;

    // Borrowed canonical fast path: 0 allocations vs the old 6/7/8 allocs.
    for raw in [&b"/"[..], b"/api/v1/items", b"/api/v1/items?a=b"] {
        let (fwd_len, allocs) = count_allocs(|| {
            let parsed = parse_target_ref(black_box(raw)).unwrap();
            assert!(parsed.is_canonical());
            let fwd = parsed.forward_target();
            black_box(parsed.route_path().len() + fwd.len())
        });
        assert!(fwd_len > 0);
        assert_eq!(
            allocs,
            0,
            "parse_target_ref allocated {allocs} times for {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    // Owned `Target` compatibility path: bypasses decoder/normalizer Vecs
    // (3 allocs without query, 4 with query vs the old 6/7/8 allocs).
    for (raw, expected_max) in [
        (&b"/"[..], 3usize),
        (b"/api/v1/items", 3),
        (b"/api/v1/items?a=b", 4),
    ] {
        let (target, allocs) = count_allocs(|| parse_target(black_box(raw)).unwrap());
        assert_eq!(target.forward_target().as_bytes(), raw);
        assert!(
            allocs <= expected_max,
            "parse_target allocated {allocs} times for {:?} (expected <= {expected_max})",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn clean_keep_alive_requests_stay_within_bounded_allocations() {
    let (_, date_allocs) = count_allocs(|| {
        std::hint::black_box(caph_codec::time::http_date(std::time::SystemTime::now()))
    });
    // Local::send currently formats Date via `caph_codec::time::http_date`
    // (`format!` -> 3 allocs/req), while URI parsing and routing in
    // `serve_request` must add 0 per-request allocations on clean canonical
    // requests (down from 11/12/13 allocs/req before the fast path).
    let per_req_budget = date_allocs.min(3);
    for target in ["/", "/api/v1/items", "/api/v1/items?a=b"] {
        let nonparking = measured_burst_for(false, target, MEASURED_CLEAN);
        let parking = measured_burst_for(true, target, MEASURED_CLEAN);
        eprintln!(
            "h1-cost ({target}): {MEASURED_CLEAN} requests; nonparking={nonparking}, parking={parking} (http_date={date_allocs}/req)"
        );
        assert!(
            nonparking <= MEASURED_CLEAN * per_req_budget + 32,
            "nonparking {target} allocated {nonparking} for {MEASURED_CLEAN} requests (budget <= {})",
            MEASURED_CLEAN * per_req_budget + 32
        );
        assert!(
            parking <= nonparking + 16,
            "parking {target} added allocations: {parking} vs {nonparking}"
        );
    }
}
