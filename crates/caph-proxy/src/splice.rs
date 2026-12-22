//! Zero-copy relay of a response body: upstream socket → pipe → client
//! socket with splice(2), so the bytes never enter user space. Used when the
//! client is plain HTTP/1.x and the body has a known length and is not
//! re-encoded; a TLS client needs the bytes in user space to encrypt them.
//!
//! Readiness stays exact: the pipe is only filled when it is empty, so a
//! splice from the upstream that would block means the socket is empty
//! (tokio clears its readiness), never that the pipe is full; and it is only
//! drained into the client while it holds bytes, so a blocked splice there
//! means the client's send buffer is full.

use std::{
    cell::RefCell,
    io,
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

use caph_http::io::{Either, race};
use caph_sys::Pipe;
use tokio::{io::Interest, net::TcpStream};

use crate::slow::{RateWatch, SLOW_WRITE_MSG};

/// Bodies shorter than this are copied as usual: a pipe round trip costs
/// more than it saves.
pub const MIN_BODY: u64 = 64 * 1024;
/// The pipe size we ask for: large moves, few system calls.
const PIPE_SIZE: usize = 1 << 20;
/// Empty pipes kept per thread for the next relay.
const PIPES_PER_THREAD: usize = 8;
/// Bytes moved without hitting `WouldBlock` before yielding to peer tasks on
/// the same single-threaded worker runtime.
const YIELD_AFTER: usize = 4 << 20;
/// Cap consecutive non-blocking splice cycles even when the pipe is small.
const YIELD_ITERS: usize = 64;

thread_local! {
    static PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
}

/// Which side failed.
#[derive(Debug)]
pub enum Failure {
    Upstream(&'static str),
    Client(&'static str),
    /// The client stalled below `minBodyRate` while accepting spliced bytes.
    ClientSlow(&'static str),
}

trait SpliceIo {
    fn try_read_into_pipe(&self, pipe_write: RawFd, want: usize) -> io::Result<usize>;
    fn wait_readable(&self) -> impl Future<Output = io::Result<()>>;
    fn try_write_from_pipe(&self, pipe_read: RawFd, len: usize, more: bool) -> io::Result<usize>;
    fn wait_writable(&self) -> impl Future<Output = io::Result<()>>;
}

impl SpliceIo for TcpStream {
    fn try_read_into_pipe(&self, pipe_write: RawFd, want: usize) -> io::Result<usize> {
        self.try_io(Interest::READABLE, || {
            splice_retry(self.as_raw_fd(), pipe_write, want, false)
        })
    }

    fn wait_readable(&self) -> impl Future<Output = io::Result<()>> {
        self.readable()
    }

    fn try_write_from_pipe(&self, pipe_read: RawFd, len: usize, more: bool) -> io::Result<usize> {
        self.try_io(Interest::WRITABLE, || {
            splice_retry(pipe_read, self.as_raw_fd(), len, more)
        })
    }

    fn wait_writable(&self) -> impl Future<Output = io::Result<()>> {
        self.writable()
    }
}

/// Moves exactly `len` bytes from `from` to `to`. Each wait for either side
/// may last at most `idle`.
pub async fn relay(
    from: &TcpStream,
    to: &TcpStream,
    len: u64,
    idle: Duration,
) -> Result<(), Failure> {
    relay_watched(from, to, len, idle, RateWatch::disabled()).await
}

/// Like [`relay`], enforcing `write_watch` on active client write backpressure
/// (`to.wait_writable()`), while never penalizing upstream read stalls.
pub async fn relay_watched(
    from: &TcpStream,
    to: &TcpStream,
    len: u64,
    idle: Duration,
    write_watch: RateWatch,
) -> Result<(), Failure> {
    let pipe = PIPES
        .with(|pipes| pipes.borrow_mut().pop())
        .map_or_else(|| Pipe::new(PIPE_SIZE), Ok)
        .map_err(|_| Failure::Upstream("cannot create a pipe"))?;
    relay_with(
        from,
        to,
        (pipe.read.as_raw_fd(), pipe.write.as_raw_fd()),
        pipe.capacity,
        len,
        idle,
        write_watch,
    )
    .await?;
    // Empty now: worth keeping for the next body on this thread.
    let _ = PIPES.try_with(|pipes| {
        let mut pipes = pipes.borrow_mut();
        if pipes.len() < PIPES_PER_THREAD {
            pipes.push(pipe);
        }
    });
    Ok(())
}

async fn relay_with<F: SpliceIo, T: SpliceIo>(
    from: &F,
    to: &T,
    (pipe_read, pipe_write): (RawFd, RawFd),
    pipe_capacity: usize,
    len: u64,
    idle: Duration,
    mut write_watch: RateWatch,
) -> Result<(), Failure> {
    let mut remaining = len;
    let mut in_pipe = 0usize;
    let mut since_yield = 0usize;
    let mut iters = 0usize;
    while remaining > 0 || in_pipe > 0 {
        if in_pipe == 0 {
            let want = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(pipe_capacity);
            match from.try_read_into_pipe(pipe_write, want) {
                Ok(0) => return Err(Failure::Upstream("upstream closed mid-body")),
                Ok(n) => {
                    in_pipe = n;
                    remaining -= n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    since_yield = 0;
                    iters = 0;
                    wait(
                        from.wait_readable(),
                        idle,
                        Failure::Upstream("upstream went idle"),
                    )
                    .await?;
                    continue;
                }
                Err(_) => return Err(Failure::Upstream("upstream read failed")),
            }
        }
        match to.try_write_from_pipe(pipe_read, in_pipe, remaining > 0) {
            Ok(0) => return Err(Failure::Client("client write failed")),
            Ok(n) => {
                write_watch.credit_bytes(n);
                in_pipe -= n;
                since_yield += n;
                iters += 1;
                if (since_yield >= YIELD_AFTER || iters >= YIELD_ITERS)
                    && (remaining > 0 || in_pipe > 0)
                {
                    since_yield = 0;
                    iters = 0;
                    tokio::task::yield_now().await;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                since_yield = 0;
                iters = 0;
                let wait_limit = write_watch.next_wait(idle);
                let started = write_watch.is_enabled().then(Instant::now);
                let timeout = if write_watch.is_enabled() {
                    Failure::ClientSlow(SLOW_WRITE_MSG)
                } else {
                    Failure::Client("client stopped reading")
                };
                wait(to.wait_writable(), wait_limit, timeout).await?;
                if let Some(started) = started
                    && !write_watch.charge(started.elapsed())
                {
                    return Err(Failure::ClientSlow(SLOW_WRITE_MSG));
                }
            }
            Err(_) => return Err(Failure::Client("client write failed")),
        }
    }
    Ok(())
}

fn splice_retry(from: RawFd, to: RawFd, len: usize, more: bool) -> io::Result<usize> {
    loop {
        match caph_sys::splice(from, to, len, more) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Waits for a readiness future, failing with `timeout` after `idle`.
async fn wait(
    ready: impl Future<Output = io::Result<()>>,
    idle: Duration,
    timeout: Failure,
) -> Result<(), Failure> {
    match race(ready, tokio::time::sleep(idle)).await {
        Either::Left(Ok(())) => Ok(()),
        Either::Left(Err(_)) => Err(match timeout {
            Failure::Upstream(_) => Failure::Upstream("upstream read failed"),
            Failure::Client(_) | Failure::ClientSlow(_) => Failure::Client("client write failed"),
        }),
        Either::Right(()) => Err(timeout),
    }
}

#[cfg(test)]
mod tests {
    use caph_http::io::{join, read_buf, write_all};
    use tokio::net::TcpListener;

    use super::*;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = join(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        )
        .await;
        (a.unwrap(), b.unwrap().0)
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn relays_exactly_the_body_and_leaves_what_follows() {
        block_on(async {
            let (mut origin, upstream) = pair().await;
            let (client, mut reader) = pair().await;
            let body: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 + i / 991) as u8).collect();
            let sent = body.clone();
            let writer = tokio::spawn(async move {
                write_all(&mut origin, &sent).await.unwrap();
                write_all(&mut origin, b"NEXT").await.unwrap(); // the next response
                origin
            });
            let receiver = tokio::spawn(async move {
                let mut got = Vec::new();
                while got.len() < 3_000_000 {
                    assert!(read_buf(&mut reader, &mut got).await.unwrap() > 0);
                }
                got
            });
            relay(&upstream, &client, 3_000_000, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(receiver.await.unwrap() == body, "every byte, in order");
            let _origin = writer.await.unwrap();
            // The bytes after the body are still in the upstream socket.
            let mut upstream = upstream;
            let mut rest = Vec::new();
            read_buf(&mut upstream, &mut rest).await.unwrap();
            assert_eq!(rest, b"NEXT");
        });
    }

    #[test]
    fn a_short_body_is_an_upstream_failure() {
        block_on(async {
            let (mut origin, upstream) = pair().await;
            let (client, _reader) = pair().await;
            write_all(&mut origin, &[1; 100_000]).await.unwrap();
            drop(origin);
            match relay(&upstream, &client, 200_000, Duration::from_secs(5)).await {
                Err(Failure::Upstream(_)) => {}
                other => panic!("{other:?}"),
            }
        });
    }

    #[test]
    fn large_loopback_splice_yields_to_a_concurrent_task() {
        use std::{
            io::{Read, Write},
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
        };
        const SIZE: usize = 32 << 20;
        block_on(async {
            let (origin, upstream) = pair().await;
            let (client, reader) = pair().await;
            let mut origin = origin.into_std().unwrap();
            origin.set_nonblocking(false).unwrap();
            let mut reader = reader.into_std().unwrap();
            reader.set_nonblocking(false).unwrap();
            // Feed and drain on separate OS threads so loopback sockets stay
            // continuously ready on the single-threaded runtime under test.
            let feeder = std::thread::spawn(move || {
                let chunk = vec![0x5au8; 256 * 1024];
                let mut left = SIZE;
                while left > 0 {
                    let n = left.min(chunk.len());
                    origin.write_all(&chunk[..n]).unwrap();
                    left -= n;
                }
                origin
            });
            let drainer = std::thread::spawn(move || {
                let mut buf = vec![0u8; 256 * 1024];
                let mut got = 0usize;
                while got < SIZE {
                    let n = reader.read(&mut buf).unwrap();
                    assert!(n > 0);
                    got += n;
                }
                got
            });
            let ticks = Arc::new(AtomicUsize::new(0));
            let done = Arc::new(AtomicBool::new(false));
            let ticks_task = Arc::clone(&ticks);
            let done_task = Arc::clone(&done);
            let ticker = tokio::spawn(async move {
                while !done_task.load(Ordering::Relaxed) {
                    ticks_task.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            });
            tokio::task::yield_now().await;
            let before = ticks.load(Ordering::Relaxed);
            relay(&upstream, &client, SIZE as u64, Duration::from_secs(10))
                .await
                .unwrap();
            let during = ticks.load(Ordering::Relaxed) - before;
            done.store(true, Ordering::Relaxed);
            ticker.await.unwrap();
            assert_eq!(drainer.join().unwrap(), SIZE);
            let _origin = feeder.join().unwrap();
            assert!(
                during >= 4,
                "concurrent task was starved during 32 MiB splice (ticks={during})"
            );
        });
    }

    /// Mock splice endpoint that always makes synchronous progress without ever
    /// returning `WouldBlock`, isolating the cooperative yield budgets.
    struct AlwaysReadyIo {
        chunk: usize,
        zero_write: bool,
    }

    impl SpliceIo for AlwaysReadyIo {
        fn try_read_into_pipe(&self, _: RawFd, want: usize) -> io::Result<usize> {
            Ok(want.min(self.chunk))
        }

        async fn wait_readable(&self) -> io::Result<()> {
            unreachable!("always-ready mock never hits WouldBlock on read")
        }

        fn try_write_from_pipe(&self, _: RawFd, len: usize, _: bool) -> io::Result<usize> {
            if self.zero_write {
                return Ok(0);
            }
            Ok(len.min(self.chunk))
        }

        async fn wait_writable(&self) -> io::Result<()> {
            unreachable!("always-ready mock never hits WouldBlock on write")
        }
    }

    #[test]
    fn yield_budgets_trigger_on_always_ready_progress_and_zero_write_fails() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        block_on(async {
            // 1. Byte budget: 16 MiB moved in 1 MiB always-ready chunks must
            //    yield at 4, 8, and 12 MiB (3 yields) without any WouldBlock.
            let measure = |chunk: usize, total: u64| async move {
                let ticks = Arc::new(AtomicUsize::new(0));
                let stop = Arc::new(AtomicBool::new(false));
                let t = Arc::clone(&ticks);
                let s = Arc::clone(&stop);
                let ticker = tokio::spawn(async move {
                    while !s.load(Ordering::Relaxed) {
                        t.fetch_add(1, Ordering::Relaxed);
                        tokio::task::yield_now().await;
                    }
                });
                tokio::task::yield_now().await;
                let before = ticks.load(Ordering::Relaxed);
                let io = AlwaysReadyIo {
                    chunk,
                    zero_write: false,
                };
                relay_with(
                    &io,
                    &io,
                    (-1, -1),
                    PIPE_SIZE,
                    total,
                    Duration::from_secs(5),
                    RateWatch::disabled(),
                )
                .await
                .unwrap();
                let during = ticks.load(Ordering::Relaxed) - before;
                stop.store(true, Ordering::Relaxed);
                ticker.await.unwrap();
                during
            };

            let byte_ticks = measure(1 << 20, 16 << 20).await;
            assert_eq!(
                byte_ticks, 3,
                "16 MiB at 4 MiB yield budget must yield 3 times on always-ready I/O"
            );

            // 2. Iteration budget: 256 KiB in 1 KiB chunks is well under 4 MiB,
            //    so the 64-iteration cap must trigger 3 yields (at 64, 128, 192).
            let iter_ticks = measure(1024, 256 * 1024).await;
            assert_eq!(
                iter_ticks, 3,
                "256 x 1 KiB at 64-iter budget must yield 3 times on always-ready I/O"
            );

            // 3. `Ok(0)` from `to` splice fails with `Failure::Client` instead of spinning.
            let from = AlwaysReadyIo {
                chunk: 4096,
                zero_write: false,
            };
            let to = AlwaysReadyIo {
                chunk: 4096,
                zero_write: true,
            };
            match relay_with(
                &from,
                &to,
                (-1, -1),
                PIPE_SIZE,
                4096,
                Duration::from_secs(5),
                RateWatch::disabled(),
            )
            .await
            {
                Err(Failure::Client(_)) => {}
                other => panic!("expected Failure::Client on zero write, got {other:?}"),
            }
        });
    }
}
