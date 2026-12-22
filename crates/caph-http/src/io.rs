//! Async I/O helpers over tokio's `AsyncRead`/`AsyncWrite` traits.
//!
//! tokio's `io-util` feature (and its `bytes` dependency) is off by policy, so
//! the few combinators we need live here: buffer reads, full writes, a
//! left-biased `race` that replaces `select!`, and a bidirectional copy for
//! upgraded (WebSocket) connections.
//!
//! Cancellation: every function here is cancel-safe in the sense that dropping
//! its future loses no data already moved into the caller's buffers, except
//! `write_all*`, which may have written a prefix. Callers treat a cancelled
//! write as a dead connection.

use std::{
    future::{Future, poll_fn},
    io::{self, IoSlice},
    pin::{Pin, pin},
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Smallest spare capacity handed to one read; keeps syscalls meaningful.
pub(crate) const MIN_READ: usize = 8 * 1024;

/// Reads once into the spare capacity of `buf`, growing it by at least
/// [`MIN_READ`] bytes when needed. Returns the number of bytes read; 0 is EOF.
pub async fn read_buf<R>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<usize>
where
    R: AsyncRead + Unpin + ?Sized,
{
    if buf.capacity() - buf.len() < MIN_READ {
        buf.reserve(MIN_READ);
    }
    poll_fn(|cx| poll_read_buf(Pin::new(&mut *reader), cx, buf)).await
}

pub fn poll_read_buf<R>(
    reader: Pin<&mut R>,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
) -> Poll<io::Result<usize>>
where
    R: AsyncRead + ?Sized,
{
    let len = buf.len();
    let spare = buf.spare_capacity_mut();
    let spare_ptr = spare.as_ptr().cast::<u8>();
    let spare_len = spare.len();
    let mut read_buf = ReadBuf::uninit(spare);
    ready!(reader.poll_read(cx, &mut read_buf))?;
    let filled = read_buf.filled();
    let n = filled.len();
    // Guard against an `AsyncRead` implementation replacing `*read_buf` with a
    // different buffer before returning.
    assert!(
        filled.as_ptr() == spare_ptr && n <= spare_len,
        "AsyncRead replaced the ReadBuf passed to poll_read_buf"
    );
    // SAFETY: `filled` begins at `spare_ptr` (the start of `buf`'s spare
    // capacity) with length `n <= spare_len`, and `ReadBuf::filled` covers
    // only bytes initialized by `reader`, so `len + n <= buf.capacity()` and
    // every byte up to `len + n` is initialized.
    unsafe { buf.set_len(len + n) };
    Poll::Ready(Ok(n))
}

pub async fn write_all<W>(writer: &mut W, mut data: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    while !data.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *writer).poll_write(cx, data)).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[written..];
    }
    Ok(())
}

/// Writes every slice in order, using vectored writes so a head, a chunk
/// header and a body slice leave in one syscall where the writer supports it.
pub async fn write_all_vectored<W>(writer: &mut W, parts: &[&[u8]]) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut index = 0; // first part not yet fully written
    let mut offset = 0; // bytes of parts[index] already written
    while index < parts.len() {
        if parts[index].len() == offset {
            index += 1;
            offset = 0;
            continue;
        }
        let mut slices: [IoSlice<'_>; 8] = [IoSlice::new(&[]); 8];
        let mut count = 0;
        for (i, part) in parts[index..].iter().enumerate().take(slices.len()) {
            slices[count] = IoSlice::new(if i == 0 { &part[offset..] } else { part });
            count += 1;
        }
        let written =
            poll_fn(|cx| Pin::new(&mut *writer).poll_write_vectored(cx, &slices[..count])).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let mut remaining = written;
        while remaining > 0 {
            let left = parts[index].len() - offset;
            if remaining >= left {
                remaining -= left;
                index += 1;
                offset = 0;
            } else {
                offset += remaining;
                remaining = 0;
            }
        }
    }
    Ok(())
}

pub async fn flush<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *writer).poll_flush(cx)).await
}

pub async fn shutdown<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *writer).poll_shutdown(cx)).await
}

/// Waiting for a stream to become readable without holding a buffer, so an
/// idle connection costs no buffer memory while it waits.
pub trait ReadReady {
    /// Ready when a read would make progress (data, EOF or an error).
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl ReadReady for tokio::net::TcpStream {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::net::TcpStream::poll_read_ready(self, cx)
    }
}

/// Resolves once `stream` is readable.
pub async fn read_ready<S: ReadReady + ?Sized>(stream: &mut S) -> io::Result<()> {
    poll_fn(|cx| stream.poll_read_ready(cx)).await
}

pub enum Either<A, B> {
    Left(A),
    Right(B),
}

/// Runs both futures and returns whichever finishes first; `a` is polled first
/// so it wins ties. The loser is dropped, so both must be cancel-safe.
///
/// A hand-written future rather than an `async fn`: an `async fn` keeps its
/// arguments and the pinned copies it polls as separate fields, so every
/// `race` over a large future (a whole upstream exchange) would carry it
/// twice, in memory per connection and in bytes copied per request.
pub fn race<A: Future, B: Future>(a: A, b: B) -> Race<A, B> {
    Race { a, b }
}

/// The future [`race`] returns.
#[must_use = "futures do nothing unless awaited"]
pub struct Race<A, B> {
    a: A,
    b: B,
}

impl<A: Future, B: Future> Future for Race<A, B> {
    type Output = Either<A::Output, B::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: structural pinning. `a` and `b` are never moved out of a
        // pinned `Race` (no method hands them out by value, and `Race` has no
        // `Drop` impl that could), so pinning `self` pins both fields.
        let this = unsafe { self.get_unchecked_mut() };
        // SAFETY: see above; `this.a` stays in place until `Race` drops.
        if let Poll::Ready(value) = unsafe { Pin::new_unchecked(&mut this.a) }.poll(cx) {
            return Poll::Ready(Either::Left(value));
        }
        // SAFETY: as for `a`.
        if let Poll::Ready(value) = unsafe { Pin::new_unchecked(&mut this.b) }.poll(cx) {
            return Poll::Ready(Either::Right(value));
        }
        Poll::Pending
    }
}

/// Runs both futures to completion concurrently and returns both outputs.
pub async fn join<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let mut a_out = None;
    let mut b_out = None;
    poll_fn(|cx| {
        if a_out.is_none()
            && let Poll::Ready(value) = a.as_mut().poll(cx)
        {
            a_out = Some(value);
        }
        if b_out.is_none()
            && let Poll::Ready(value) = b.as_mut().poll(cx)
        {
            b_out = Some(value);
        }
        if a_out.is_some() && b_out.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (
        a_out.take().expect("polled to completion"),
        b_out.take().expect("polled to completion"),
    )
}

/// Awaits `future`, failing with `TimedOut` once `limit` elapses.
pub async fn timeout<F: Future>(limit: Duration, future: F) -> io::Result<F::Output> {
    tokio::time::timeout(limit, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out"))
}

/// Per-poll byte budget for one direction of [`copy_bidirectional`], so a
/// constantly ready stream (including non-coop streams) cannot starve the
/// reverse direction or the idle timer.
const MAX_COPY_PER_POLL: usize = 64 * 1024;
/// Per-poll read/write step cap for small trickle writes on non-coop streams.
const MAX_COPY_STEPS: usize = 32;

/// One direction of a bidirectional copy.
struct Pipe {
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    read_done: bool,
    need_flush: bool,
    shut_down: bool,
    /// True when the latest `poll_copy` returned `Pending` specifically while
    /// blocked on `poll_write`, `poll_flush`, or `poll_shutdown` (never when
    /// idle in `poll_read` or yielding on the per-poll byte/step budget).
    write_stalled: bool,
    total: u64,
}

impl Pipe {
    fn new() -> Self {
        Pipe {
            buf: vec![0; 16 * 1024].into_boxed_slice(),
            start: 0,
            end: 0,
            read_done: false,
            need_flush: false,
            shut_down: false,
            write_stalled: false,
            total: 0,
        }
    }

    /// Moves bytes from `from` to `to`. Returns Ready once this direction is
    /// fully drained and the writer has been shut down (propagating half-close).
    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut from: Pin<&mut R>,
        mut to: Pin<&mut W>,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        self.write_stalled = false;
        let mut moved = 0usize;
        let mut steps = 0usize;
        loop {
            if self.start == self.end && !self.read_done {
                // Resume a buffered write flush (such as TlsStream ciphertext)
                // before blocking on the next read.
                if self.need_flush {
                    match to.as_mut().poll_flush(cx) {
                        Poll::Ready(res) => {
                            res?;
                            self.need_flush = false;
                        }
                        Poll::Pending => {
                            self.write_stalled = true;
                            return Poll::Pending;
                        }
                    }
                }
                if moved >= MAX_COPY_PER_POLL || steps >= MAX_COPY_STEPS {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let mut read_buf = ReadBuf::new(&mut self.buf);
                steps += 1;
                match ready!(from.as_mut().poll_read(cx, &mut read_buf)) {
                    Ok(()) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.start = 0;
                            self.end = n;
                        }
                    }
                    Err(_) => {
                        // Reading failed (the source is gone): end this
                        // direction like EOF so the destination still hears it.
                        self.read_done = true;
                    }
                }
            }
            while self.start < self.end {
                if moved >= MAX_COPY_PER_POLL || steps >= MAX_COPY_STEPS {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                steps += 1;
                let n = match to.as_mut().poll_write(cx, &self.buf[self.start..self.end]) {
                    Poll::Ready(res) => res?,
                    Poll::Pending => {
                        self.write_stalled = true;
                        return Poll::Pending;
                    }
                };
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.start += n;
                self.total += n as u64;
                moved += n;
                self.need_flush = true;
            }
            if self.read_done {
                if !self.shut_down {
                    match to.as_mut().poll_shutdown(cx) {
                        Poll::Ready(res) => {
                            res?;
                            self.shut_down = true;
                            self.need_flush = false;
                        }
                        Poll::Pending => {
                            self.write_stalled = true;
                            return Poll::Pending;
                        }
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if self.need_flush {
                match to.as_mut().poll_flush(cx) {
                    Poll::Ready(res) => {
                        res?;
                        self.need_flush = false;
                    }
                    Poll::Pending => {
                        self.write_stalled = true;
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

/// Outcome of relaying a bidirectional tunnel until both directions end or
/// neither moves a byte for the idle timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bidirectional {
    pub a_to_b: u64,
    pub b_to_a: u64,
    pub timed_out: bool,
}

/// Copies both directions until each has ended, or until neither side moves a
/// byte for `idle` or either side remains write-stalled (blocked in
/// `poll_write`/`poll_flush`/`poll_shutdown` with zero write progress) for
/// `idle`, preserving transferred byte counts on timeout too.
///
/// Traffic in one direction resets the shared idle deadline, but never masks a
/// permanently stalled writer on the opposite direction's socket (asymmetric
/// `win=0` slow-read attack). Quiet or unidirectional tunnels with nothing
/// buffered to write are never marked write-stalled.
///
/// A direction ends on its own: at EOF (the other side is shut down, so the
/// half-close propagates), when its source fails (treated like EOF), or when
/// writing fails. The other direction carries on until it ends too, so bytes
/// a peer sent just before it went away still arrive: a WebSocket server
/// that echoes a message and then drops the connection must have its echo
/// delivered even though our next write to it fails (Autobahn 4.1.5).
pub async fn copy_bidirectional_until_idle<A, B>(
    a: &mut A,
    b: &mut B,
    idle: Duration,
) -> Bidirectional
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_bidirectional_until_idle_with_write_timeout(a, b, idle, idle).await
}

/// Like [`copy_bidirectional_until_idle`], with an independent `write_timeout`
/// bounding how long either direction may remain actively write-stalled
/// (blocked on `poll_write`, `poll_flush`, or `poll_shutdown` with buffered
/// data and no write progress) while leaving quiet idle periods governed by
/// `idle`.
pub async fn copy_bidirectional_until_idle_with_write_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    idle: Duration,
    write_timeout: Duration,
) -> Bidirectional
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let write_limit = write_timeout.min(idle);
    let mut a_to_b = Pipe::new();
    let mut b_to_a = Pipe::new();
    let mut a_done = false;
    let mut b_done = false;
    let mut last_activity = tokio::time::Instant::now();
    let mut a_to_b_stall: Option<tokio::time::Instant> = None;
    let mut b_to_a_stall: Option<tokio::time::Instant> = None;
    // One pinned timer reused across the tunnel lifetime; reset lazily when it
    // fires or when an active write stall produces an earlier deadline.
    let mut deadline = pin!(tokio::time::sleep(idle));
    poll_fn(|cx| {
        let before = (a_to_b.total, b_to_a.total);
        if !a_done
            && let Poll::Ready(_ended) = a_to_b.poll_copy(cx, Pin::new(&mut *a), Pin::new(&mut *b))
        {
            a_done = true;
            a_to_b_stall = None;
        }
        if !b_done
            && let Poll::Ready(_ended) = b_to_a.poll_copy(cx, Pin::new(&mut *b), Pin::new(&mut *a))
        {
            b_done = true;
            b_to_a_stall = None;
        }
        if a_done && b_done {
            return Poll::Ready(Bidirectional {
                a_to_b: a_to_b.total,
                b_to_a: b_to_a.total,
                timed_out: false,
            });
        }
        let a_moved = a_to_b.total != before.0;
        let b_moved = b_to_a.total != before.1;
        let need_now = a_moved
            || b_moved
            || (!a_done && a_to_b.write_stalled && a_to_b_stall.is_none())
            || (!b_done && b_to_a.write_stalled && b_to_a_stall.is_none());
        let mut cached_now = need_now.then(tokio::time::Instant::now);
        if a_moved || b_moved {
            last_activity = *cached_now.get_or_insert_with(tokio::time::Instant::now);
        }
        // Track each direction's active write stall independently so reverse
        // traffic never resets a stuck writer's deadline.
        if !a_done {
            if !a_to_b.write_stalled {
                a_to_b_stall = None;
            } else if a_moved || a_to_b_stall.is_none() {
                a_to_b_stall = Some(*cached_now.get_or_insert_with(tokio::time::Instant::now));
            }
        }
        if !b_done {
            if !b_to_a.write_stalled {
                b_to_a_stall = None;
            } else if b_moved || b_to_a_stall.is_none() {
                b_to_a_stall = Some(*cached_now.get_or_insert_with(tokio::time::Instant::now));
            }
        }

        let earliest = [
            last_activity.checked_add(idle),
            a_to_b_stall.and_then(|at| at.checked_add(write_limit)),
            b_to_a_stall.and_then(|at| at.checked_add(write_limit)),
        ]
        .into_iter()
        .flatten()
        .min();

        if let Some(target) = earliest {
            if target < deadline.as_ref().deadline() {
                deadline.as_mut().reset(target);
            }
            if deadline.as_mut().poll(cx).is_ready() {
                let now = *cached_now.get_or_insert_with(tokio::time::Instant::now);
                if now >= target {
                    return Poll::Ready(Bidirectional {
                        a_to_b: a_to_b.total,
                        b_to_a: b_to_a.total,
                        timed_out: true,
                    });
                }
                deadline.as_mut().reset(target);
                if deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Bidirectional {
                        a_to_b: a_to_b.total,
                        b_to_a: b_to_a.total,
                        timed_out: true,
                    });
                }
            }
        }
        Poll::Pending
    })
    .await
}

/// Copies both directions until each has ended, or fails with `TimedOut` once
/// neither side moves a byte for `idle`. Returns bytes copied (a to b, b to a).
pub async fn copy_bidirectional<A, B>(
    a: &mut A,
    b: &mut B,
    idle: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let done = copy_bidirectional_until_idle(a, b, idle).await;
    if done.timed_out {
        Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"))
    } else {
        Ok((done.a_to_b, done.b_to_a))
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::future::Future;

    /// Runs a future on a fresh current-thread runtime (no `#[tokio::test]`).
    pub fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }
}

#[cfg(test)]
mod tests {
    use super::{test_util::block_on, *};
    use tokio::net::{TcpListener, TcpStream};

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[test]
    fn vectored_write_delivers_every_part_in_order() {
        block_on(async {
            let (mut client, mut server) = pair().await;
            let big = vec![7u8; 300_000]; // larger than one socket write
            let parts: Vec<&[u8]> = vec![b"head\r\n", &big, b"", b"\r\ntail"];
            let writer = async move {
                write_all_vectored(&mut client, &parts).await.unwrap();
                shutdown(&mut client).await.unwrap();
            };
            let reader = async {
                let mut got = Vec::new();
                while read_buf(&mut server, &mut got).await.unwrap() > 0 {}
                got
            };
            let (_, got) = join(writer, reader).await;
            assert_eq!(got.len(), 6 + 300_000 + 6);
            assert!(got.starts_with(b"head\r\n") && got.ends_with(b"\r\ntail"));
        });
    }

    #[test]
    fn race_prefers_the_first_ready_future() {
        block_on(async {
            match race(async { 1 }, async { 2 }).await {
                Either::Left(v) => assert_eq!(v, 1),
                Either::Right(_) => panic!("right won a tie"),
            }
            let slow = tokio::time::sleep(Duration::from_secs(5));
            match race(slow, async { 2 }).await {
                Either::Right(v) => assert_eq!(v, 2),
                Either::Left(_) => panic!("sleep finished first"),
            }
        });
    }

    #[test]
    fn race_stores_each_future_once() {
        // An `async fn` race held its arguments and their pinned copies,
        // doubling a large future (a whole upstream exchange) per connection.
        let big = async {
            let buffer = [0u8; 2048];
            std::future::ready(()).await;
            buffer.len()
        };
        let small = std::future::ready(1);
        let (big_size, small_size) = (size_of_val(&big), size_of_val(&small));
        let raced = race(big, small);
        assert!(
            size_of_val(&raced) <= big_size + small_size + 16,
            "{} for {big_size} + {small_size}",
            size_of_val(&raced)
        );
    }

    #[test]
    fn a_peer_that_resets_still_gets_its_last_bytes_delivered() {
        block_on(async {
            let (mut c1, mut s1) = pair().await; // client side
            let (mut c2, s2) = pair().await; // upstream side
            // The upstream answers, then goes away with bytes it never read:
            // its kernel resets the connection (RST) instead of a FIN.
            let mut s2 = s2;
            write_all(&mut c2, b"unread").await.unwrap();
            write_all(&mut s2, b"echo").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(s2);
            // The client has more to say, waiting in the proxy's socket.
            write_all(&mut c1, b"hello").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            // Only now does the relay start: its first act is writing the
            // client's "hello" to the reset upstream, which fails.
            let relay = tokio::spawn(async move {
                copy_bidirectional(&mut s1, &mut c2, Duration::from_secs(5)).await
            });
            let mut got = Vec::new();
            loop {
                match read_buf(&mut c1, &mut got).await {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
            }
            assert_eq!(got, b"echo", "the upstream's last bytes reached the client");
            relay.await.unwrap().unwrap();
        });
    }

    #[test]
    fn copies_both_directions_and_propagates_half_close() {
        block_on(async {
            let (mut c1, mut s1) = pair().await; // client side
            let (mut c2, mut s2) = pair().await; // upstream side
            let proxy = tokio::spawn(async move {
                copy_bidirectional(&mut s1, &mut c2, Duration::from_secs(5)).await
            });
            write_all(&mut c1, b"ping").await.unwrap();
            shutdown(&mut c1).await.unwrap();
            let mut got = Vec::new();
            while read_buf(&mut s2, &mut got).await.unwrap() > 0 {}
            assert_eq!(got, b"ping");
            write_all(&mut s2, b"pong").await.unwrap();
            shutdown(&mut s2).await.unwrap();
            let mut back = Vec::new();
            while read_buf(&mut c1, &mut back).await.unwrap() > 0 {}
            assert_eq!(back, b"pong");
            assert_eq!(proxy.await.unwrap().unwrap(), (4, 4));
        });
    }

    #[test]
    fn copy_bidirectional_completes_pending_flush_before_blocking_on_read() {
        // Simulates TlsStream::poll_write accepting plaintext while poll_flush
        // returns Pending once before draining to the underlying socket.
        struct DeferredFlush {
            rx: tokio::net::TcpStream,
            pending_flushes: usize,
            buffered: Vec<u8>,
            flushed: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        }

        impl AsyncRead for DeferredFlush {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.rx).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for DeferredFlush {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.buffered.extend_from_slice(buf);
                self.pending_flushes = 1;
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.pending_flushes > 0 {
                    this.pending_flushes -= 1;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let mut dst = this.flushed.lock().unwrap();
                dst.extend_from_slice(&this.buffered);
                this.buffered.clear();
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        block_on(async {
            let (mut a_peer, mut a_side) = pair().await;
            let (b_tx, b_rx) = pair().await;
            // Close reverse direction so b_to_a finishes and cannot rescue a_to_b's flush.
            drop(b_tx);
            let flushed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut b_side = DeferredFlush {
                rx: b_rx,
                pending_flushes: 0,
                buffered: Vec::new(),
                flushed: std::sync::Arc::clone(&flushed),
            };
            let relay = tokio::spawn(async move {
                copy_bidirectional(&mut a_side, &mut b_side, Duration::from_secs(2)).await
            });
            write_all(&mut a_peer, b"hello").await.unwrap();
            // Do NOT close a_peer yet: the buffered write must still flush while
            // a_peer stays open waiting for a reply.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            loop {
                if flushed.lock().unwrap().as_slice() == b"hello" {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "pending flush was dropped and never retried"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            drop(a_peer);
            relay.await.unwrap().unwrap();
        });
    }

    #[test]
    #[should_panic(expected = "AsyncRead replaced the ReadBuf")]
    fn poll_read_buf_rejects_replaced_read_buf() {
        struct SwappingReader;

        impl AsyncRead for SwappingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                // `&mut []` is a distinct `&'static mut [u8]` slice (dangling
                // non-null pointer), avoiding any heap leak in the test.
                *buf = ReadBuf::new(&mut []);
                Poll::Ready(Ok(()))
            }
        }

        let mut reader = SwappingReader;
        let mut out = Vec::with_capacity(8);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = poll_read_buf(Pin::new(&mut reader), &mut cx, &mut out);
    }

    #[test]
    fn copy_bidirectional_yields_between_directions_on_non_coop_streams() {
        // Both sides are always immediately ready (no Tokio coop), so without a
        // per-poll budget `a_to_b` would drain its entire payload before
        // `b_to_a` ever runs once.
        struct AlwaysReady<'a> {
            to_read: usize,
            written: &'a std::cell::Cell<usize>,
        }

        impl AsyncRead for AlwaysReady<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let n = self.to_read.min(buf.remaining());
                if n > 0 {
                    buf.initialize_unfilled_to(n).fill(b'x');
                    buf.advance(n);
                    self.to_read -= n;
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for AlwaysReady<'_> {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.written.set(self.written.get() + buf.len());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _enter = rt.enter();
        let a_written = std::cell::Cell::new(0);
        let b_written = std::cell::Cell::new(0);
        let mut a = AlwaysReady {
            to_read: MAX_COPY_PER_POLL * 4,
            written: &a_written,
        };
        let mut b = AlwaysReady {
            to_read: MAX_COPY_PER_POLL * 2,
            written: &b_written,
        };
        struct CountWake(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for CountWake {
            fn wake(self: std::sync::Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }

        let mut fut = pin!(copy_bidirectional(&mut a, &mut b, Duration::from_secs(5)));
        let counter = std::sync::Arc::new(CountWake(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(std::sync::Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        // First poll must stop at the per-poll budget, service BOTH sides,
        // and self-wake via `cx.waker().wake_by_ref()` so the task is re-polled.
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(b_written.get(), MAX_COPY_PER_POLL);
        assert_eq!(a_written.get(), MAX_COPY_PER_POLL);
        assert!(
            counter.0.load(std::sync::atomic::Ordering::Relaxed) >= 2,
            "both budgeted directions must register a self-wakeup"
        );

        // Subsequent polls finish cleanly with exact totals.
        loop {
            if let Poll::Ready(result) = fut.as_mut().poll(&mut cx) {
                assert_eq!(
                    result.unwrap(),
                    (
                        (MAX_COPY_PER_POLL * 4) as u64,
                        (MAX_COPY_PER_POLL * 2) as u64
                    )
                );
                break;
            }
        }
    }

    #[test]
    fn copy_bidirectional_reused_timer_extends_on_activity_and_times_out_when_idle() {
        block_on(async {
            let (mut c1, mut s1) = pair().await;
            let (mut c2, mut s2) = pair().await;
            let relay = tokio::spawn(async move {
                copy_bidirectional(&mut s1, &mut c2, Duration::from_millis(120)).await
            });
            // Keep traffic moving past the initial 120 ms window; the reused
            // timer must reset lazily and not fire early.
            let mut got = Vec::new();
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(45)).await;
                write_all(&mut c1, b"x").await.unwrap();
                let before = got.len();
                while got.len() == before {
                    assert!(read_buf(&mut s2, &mut got).await.unwrap() > 0);
                }
            }
            assert_eq!(got, b"xxxx");
            // Now stop sending: idle timeout must fire promptly.
            let started = tokio::time::Instant::now();
            let err = relay.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn copy_bidirectional_until_idle_preserves_byte_counts_on_timeout() {
        block_on(async {
            let (mut c1, mut s1) = pair().await;
            let (mut c2, mut s2) = pair().await;
            let relay = tokio::spawn(async move {
                copy_bidirectional_until_idle(&mut s1, &mut c2, Duration::from_millis(80)).await
            });
            write_all(&mut c1, b"hello").await.unwrap();
            let mut to_up = Vec::new();
            while to_up.len() < 5 {
                assert!(read_buf(&mut s2, &mut to_up).await.unwrap() > 0);
            }
            assert_eq!(to_up, b"hello");

            write_all(&mut s2, b"welcome").await.unwrap();
            let mut to_client = Vec::new();
            while to_client.len() < 7 {
                assert!(read_buf(&mut c1, &mut to_client).await.unwrap() > 0);
            }
            assert_eq!(to_client, b"welcome");

            let done = relay.await.unwrap();
            assert_eq!(
                done,
                Bidirectional {
                    a_to_b: 5,
                    b_to_a: 7,
                    timed_out: true,
                }
            );
        });
    }

    /// Wraps a readable socket whose `poll_write` or `poll_flush` stalls
    /// forever (simulating TCP `win=0` or a TLS ciphertext write stall).
    struct StalledWriter {
        rx: TcpStream,
        stall_on_flush: bool,
    }

    impl AsyncRead for StalledWriter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.rx).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stall_on_flush {
                Poll::Ready(Ok(buf.len()))
            } else {
                Poll::Pending
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.stall_on_flush {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn copy_bidirectional_asymmetric_write_stall_times_out_despite_reverse_traffic() {
        for stall_on_flush in [false, true] {
            block_on(async move {
                let (mut a_peer, a_rx) = pair().await;
                let (mut b_side, mut b_peer) = pair().await;
                let mut a_side = StalledWriter {
                    rx: a_rx,
                    stall_on_flush,
                };
                let started = tokio::time::Instant::now();
                let relay = tokio::spawn(async move {
                    copy_bidirectional_until_idle(
                        &mut a_side,
                        &mut b_side,
                        Duration::from_millis(120),
                    )
                    .await
                });

                // Feed data from `b` toward stalled `a` so `b_to_a` hits write stall.
                write_all(&mut b_peer, b"response-data").await.unwrap();

                // Continuously send reverse traffic `a -> b` every 30ms (far
                // inside `idle = 120ms`). Previously this kept the tunnel alive
                // forever; it must now time out at ~120ms.
                let sender = tokio::spawn(async move {
                    let mut drain = Vec::new();
                    for _ in 0..20 {
                        if write_all(&mut a_peer, b"k").await.is_err() {
                            break;
                        }
                        let _ = tokio::time::timeout(
                            Duration::from_millis(20),
                            read_buf(&mut b_peer, &mut drain),
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    }
                });

                let done = relay.await.unwrap();
                let elapsed = started.elapsed();
                sender.abort();
                assert!(
                    done.timed_out,
                    "stall_on_flush={stall_on_flush} must time out despite reverse traffic"
                );
                assert!(
                    done.a_to_b > 0,
                    "reverse traffic must have flowed during the write stall"
                );
                assert!(
                    elapsed >= Duration::from_millis(100) && elapsed < Duration::from_millis(600),
                    "expected ~120ms write-stall timeout, got {elapsed:?}"
                );
            });
        }
    }

    #[test]
    fn copy_bidirectional_with_shorter_write_timeout_preserves_quiet_websocket() {
        block_on(async {
            // 1. Quiet bidirectional tunnel stays alive past `write_timeout` (80ms)
            //    as long as nothing is write-stalled, and still ends on `idle` (250ms).
            let (mut c1, mut s1) = pair().await;
            let (mut c2, mut s2) = pair().await;
            let relay = tokio::spawn(async move {
                copy_bidirectional_until_idle_with_write_timeout(
                    &mut s1,
                    &mut c2,
                    Duration::from_millis(250),
                    Duration::from_millis(80),
                )
                .await
            });
            // Stay silent for 140ms (> write_timeout = 80ms, < idle = 250ms),
            // then send one unidirectional message (b remains silent in poll_read).
            tokio::time::sleep(Duration::from_millis(140)).await;
            write_all(&mut c1, b"quiet-ok").await.unwrap();
            let mut got = Vec::new();
            while got.len() < 8 {
                assert!(read_buf(&mut s2, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, b"quiet-ok");
            drop(c1);
            drop(s2);
            let done = relay.await.unwrap();
            assert!(!done.timed_out, "quiet WebSocket must not false-positive");
            assert_eq!(done.a_to_b, 8);

            // 2. Stalled writer fires at `write_timeout` (80ms), NOT `idle` (5s).
            let (_a_peer, a_rx) = pair().await;
            let (mut b_side, mut b_peer) = pair().await;
            let mut a_side = StalledWriter {
                rx: a_rx,
                stall_on_flush: false,
            };
            let started = tokio::time::Instant::now();
            let relay = tokio::spawn(async move {
                copy_bidirectional_until_idle_with_write_timeout(
                    &mut a_side,
                    &mut b_side,
                    Duration::from_secs(5),
                    Duration::from_millis(80),
                )
                .await
            });
            write_all(&mut b_peer, b"blocked").await.unwrap();
            let done = relay.await.unwrap();
            assert!(done.timed_out);
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "must expire at write_timeout (80ms), not idle (5s): {:?}",
                started.elapsed()
            );
        });
    }
}
