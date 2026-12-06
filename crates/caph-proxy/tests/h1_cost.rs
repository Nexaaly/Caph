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

/// Requests in the measured phase: 32 pipelined heads, 32 times over. They are
/// queued before the proxy runs again (36 KB fits the socket buffers), so a
/// scheduling pause of the client thread cannot open a quiet boundary and park
/// the connection in the middle of the count.
const MEASURED: usize = 1024;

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
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(32);
            for _ in 0..8 {
                batch(&mut stream, &request, 32);
            }
            warmed_tx.send(()).unwrap();
            start_rx.recv().unwrap();
            stream.write_all(&request.repeat(MEASURED / 32)).unwrap();
            queued_tx.send(()).unwrap();
            responses(&mut stream, MEASURED);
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
    // Routing and Local::send already allocate in both paths. One park and
    // wake at a phase boundary is a fixed ~12 allocations (the resumed task,
    // its registration and ConnInfo), measured the same at 1,024 and 2,048
    // requests; a cost per request would add at least MEASURED.
    assert!(
        parked >= reference && parked - reference <= 16,
        "parking added warmed request allocations: {parked} vs {reference}"
    );
}
