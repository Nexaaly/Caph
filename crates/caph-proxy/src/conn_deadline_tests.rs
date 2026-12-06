//! Plain quiet boundaries: an empty wait parks at the boundary, bytes ready
//! when the task runs are served however late the poll, and the boundary never
//! closes a connection (stale readiness included).
use crate::{
    conn::{Client, HeadRead, Quiet},
    downstream::ConnInfo,
};
use caph_http::h1::Limits;

// Readiness may be stale: the read can still wait. A scripted stream
// makes that gap deterministic instead of depending on TCP timing.
struct DelayedRead {
    ready: std::pin::Pin<Box<tokio::time::Sleep>>,
    read: std::pin::Pin<Box<tokio::time::Sleep>>,
    bytes: &'static [u8],
    reads: usize,
    ready_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    read_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ready_polls: usize,
}

impl caph_http::io::ReadReady for DelayedRead {
    fn poll_read_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        self.ready_polls += 1;
        if let Some(gate) = &self.ready_gate {
            return if gate.load(std::sync::atomic::Ordering::Relaxed) {
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Pending
            };
        }
        self.ready.as_mut().poll(cx).map(|()| Ok(()))
    }
}

impl tokio::io::AsyncRead for DelayedRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        self.reads += 1;
        let pending = match &self.read_gate {
            Some(gate) => !gate.load(std::sync::atomic::Ordering::Relaxed),
            None => self.read.as_mut().poll(cx).is_pending(),
        };
        if pending || self.bytes.is_empty() {
            return std::task::Poll::Pending;
        }
        buf.put_slice(self.bytes);
        self.bytes = b"";
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for DelayedRead {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        unreachable!("head reading never writes")
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        unreachable!("head reading never flushes")
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        unreachable!("head reading never shuts down")
    }
}
impl crate::conn::Stream for DelayedRead {}

// Each quiet wait gets a fresh timer here; serve_plain re-arms one per task.
async fn park_read(
    client: &mut Client<DelayedRead>,
    timeouts: &caph_config::ServerTimeouts,
    limits: &Limits,
    quiet: std::time::Instant,
) -> HeadRead {
    let timer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    client
        .read_head_park(timeouts, limits, Quiet::Until(quiet, timer))
        .await
}

// Scripted with gates, not sleeps: on a loaded machine a delayed poll must
// not turn a wait into a race with the wall clock.
fn gated(ready: bool, read: bool, bytes: &'static [u8]) -> DelayedRead {
    use std::sync::{Arc, atomic::AtomicBool};
    DelayedRead {
        ready: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
        read: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
        bytes,
        reads: 0,
        ready_gate: Some(Arc::new(AtomicBool::new(ready))),
        read_gate: Some(Arc::new(AtomicBool::new(read))),
        ready_polls: 0,
    }
}

#[test]
fn plain_absolute_boundary_covers_readiness_read_and_expired_poll() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let limits = Limits::default();
        let timeouts = caph_config::ServerTimeouts::default();
        let info = || ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, false, None);
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        // Nothing ever arrives: only the boundary's own timer ends the wait.
        let mut client = Client::new(gated(false, false, request), info());
        let quiet_started = std::time::Instant::now();
        assert!(matches!(
            park_read(
                &mut client,
                &timeouts,
                &limits,
                std::time::Instant::now() + std::time::Duration::from_millis(20)
            )
            .await,
            HeadRead::Park
        ));
        assert_eq!(
            client.stream.reads, 0,
            "quiet readiness timeout must not read"
        );
        assert!(
            quiet_started.elapsed() >= std::time::Duration::from_millis(15),
            "must retain the active quiet window, not park immediately"
        );
        // Readiness that the read does not confirm is covered by late_poll:
        // the boundary is not restarted by it, and the socket parks.

        let mut client = Client::new(gated(true, true, request), info());
        assert!(matches!(
            park_read(
                &mut client,
                &timeouts,
                &limits,
                std::time::Instant::now() + std::time::Duration::from_millis(300)
            )
            .await,
            HeadRead::Ready
        ));
        assert!(client.buf.is_empty());

        // Once any bytes arrive the quiet limit is irrelevant: a partial
        // head owns its full header deadline and must not park.
        let mut client = Client::new(gated(true, true, b"GET / HTTP/1.1\r\nHost:"), info());
        let timeouts = caph_config::ServerTimeouts {
            read_header: std::time::Duration::from_millis(200),
            ..timeouts
        };
        let start = std::time::Instant::now();
        assert!(matches!(
            park_read(
                &mut client,
                &timeouts,
                &limits,
                start + std::time::Duration::from_millis(20)
            )
            .await,
            HeadRead::Timeout
        ));
        assert!(start.elapsed() >= std::time::Duration::from_millis(180));
    });
}

// Poll by hand: bytes become available while the task is not polled, so the
// next poll is late. Ready bytes are served (parking would only wake the
// socket again, closing would drop the request); an empty late wait parks.
fn late_poll(readiness_pending: bool, bytes_arrive: bool) {
    use std::{
        future::Future,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, Waker},
        time::{Duration, Instant},
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let ready_gate = Arc::new(AtomicBool::new(!readiness_pending));
    let read_gate = Arc::new(AtomicBool::new(false));
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut client = Client::new(
        DelayedRead {
            ready: Box::pin(tokio::time::sleep(Duration::ZERO)),
            read: Box::pin(tokio::time::sleep(Duration::ZERO)),
            bytes: request,
            reads: 0,
            ready_polls: 0,
            ready_gate: Some(ready_gate.clone()),
            read_gate: Some(read_gate.clone()),
        },
        ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, false, None),
    );
    let timeouts = caph_config::ServerTimeouts::default();
    let limits = Limits::default();
    let boundary = Instant::now() + Duration::from_millis(100);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let timer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
        let quiet = Quiet::Until(boundary, timer);
        let mut head = std::pin::pin!(client.read_head_park(&timeouts, &limits, quiet));
        assert!(
            head.as_mut().poll(&mut cx).is_pending(),
            "must first suspend before expiry"
        );
        std::thread::sleep(
            boundary.saturating_duration_since(Instant::now()) + Duration::from_millis(5),
        );
        if bytes_arrive {
            ready_gate.store(true, Ordering::Relaxed);
            read_gate.store(true, Ordering::Relaxed);
        }
        let result = head.as_mut().poll(&mut cx);
        if bytes_arrive {
            assert!(
                matches!(result, Poll::Ready(HeadRead::Ready)),
                "bytes ready at a late poll are served"
            );
        } else {
            assert!(
                matches!(result, Poll::Ready(HeadRead::Park)),
                "an empty late wait parks, never closes"
            );
        }
    }
    let (consumed, left): (&[u8], &[u8]) = if bytes_arrive {
        (request, b"")
    } else {
        (b"", request)
    };
    assert_eq!(client.stream.bytes, left, "consumed {consumed:?}");
    assert!(client.buf.is_empty());
}

#[test]
fn plain_quiet_boundary_serves_readiness_ready_at_a_late_poll() {
    late_poll(true, true);
}

#[test]
fn plain_quiet_boundary_serves_a_read_ready_at_a_late_poll() {
    late_poll(false, true);
}

#[test]
fn plain_quiet_boundary_parks_an_empty_late_wait() {
    late_poll(true, false);
    // Readiness was reported but the read is still empty: spurious, park.
    late_poll(false, false);
}

// A slow rhythm parks at once: nothing waits, but bytes already here are
// served, and spurious readiness (nothing to read) parks rather than waits.
#[test]
fn plain_quiet_now_serves_what_is_here_and_otherwise_parks_at_once() {
    use std::sync::{Arc, atomic::AtomicBool};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let timeouts = caph_config::ServerTimeouts::default();
        let limits = Limits::default();
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        // (readiness reported, read has bytes, head expected)
        for (ready, readable, served) in [
            (true, true, true),
            (false, false, false),
            (true, false, false),
        ] {
            let mut client = Client::new(
                DelayedRead {
                    ready: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
                    read: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
                    bytes: request,
                    reads: 0,
                    ready_polls: 0,
                    ready_gate: Some(Arc::new(AtomicBool::new(ready))),
                    read_gate: Some(Arc::new(AtomicBool::new(readable))),
                },
                ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, false, None),
            );
            let started = std::time::Instant::now();
            let head = client.read_head_park(&timeouts, &limits, Quiet::Now).await;
            assert!(
                started.elapsed() < std::time::Duration::from_millis(50),
                "no wait"
            );
            if served {
                assert!(
                    matches!(head, HeadRead::Ready),
                    "bytes already here are served"
                );
                assert!(client.stream.bytes.is_empty());
            } else {
                assert!(matches!(head, HeadRead::Park), "nothing here: park at once");
                assert_eq!(client.stream.bytes, request, "nothing consumed");
            }
        }
    });
}

// A resumed socket, or one honoring its promised keep-alive during shutdown,
// waits for a request only until the idle deadline it already had.
#[test]
fn a_resumed_wait_ends_at_the_earlier_idle_deadline() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let timeouts = caph_config::ServerTimeouts::default();
        let limits = Limits::default();
        let info = || ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, false, None);
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let now = std::time::Instant::now;
        // Bytes already here are served even at an expired deadline.
        let mut client = Client::new(gated(true, true, request), info());
        let head = client.read_head_until(&timeouts, &limits, now()).await;
        assert!(matches!(head, HeadRead::Ready));
        // Nothing here: the old deadline, not a fresh idle timeout.
        let mut client = Client::new(gated(false, false, request), info());
        let started = now();
        let until = started + std::time::Duration::from_millis(100);
        let head = client.read_head_until(&timeouts, &limits, until).await;
        assert!(matches!(head, HeadRead::Closed));
        assert!(started.elapsed() >= std::time::Duration::from_millis(90));
        assert!(
            started.elapsed() < timeouts.idle,
            "the idle timeout ({:?}) restarted",
            timeouts.idle
        );
    });
}
