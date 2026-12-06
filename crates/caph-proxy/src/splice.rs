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

use std::{cell::RefCell, io, os::fd::AsRawFd, time::Duration};

use caph_http::io::{Either, race};
use caph_sys::Pipe;
use tokio::{io::Interest, net::TcpStream};

/// Bodies shorter than this are copied as usual: a pipe round trip costs
/// more than it saves.
pub const MIN_BODY: u64 = 64 * 1024;
/// The pipe size we ask for: large moves, few system calls.
const PIPE_SIZE: usize = 1 << 20;
/// Empty pipes kept per thread for the next relay.
const PIPES_PER_THREAD: usize = 8;

thread_local! {
    static PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
}

/// Which side failed.
#[derive(Debug)]
pub enum Failure {
    Upstream(&'static str),
    Client(&'static str),
}

/// Moves exactly `len` bytes from `from` to `to`. Each wait for either side
/// may last at most `idle`.
pub async fn relay(
    from: &TcpStream,
    to: &TcpStream,
    len: u64,
    idle: Duration,
) -> Result<(), Failure> {
    let pipe = PIPES
        .with(|pipes| pipes.borrow_mut().pop())
        .map_or_else(|| Pipe::new(PIPE_SIZE), Ok)
        .map_err(|_| Failure::Upstream("cannot create a pipe"))?;
    let mut remaining = len;
    let mut in_pipe = 0usize;
    while remaining > 0 || in_pipe > 0 {
        if in_pipe == 0 {
            let want = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(pipe.capacity);
            match from.try_io(Interest::READABLE, || {
                caph_sys::splice(from.as_raw_fd(), pipe.write.as_raw_fd(), want, false)
            }) {
                Ok(0) => return Err(Failure::Upstream("upstream closed mid-body")),
                Ok(n) => {
                    in_pipe = n;
                    remaining -= n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(
                        from.readable(),
                        idle,
                        Failure::Upstream("upstream went idle"),
                    )
                    .await?;
                    continue;
                }
                Err(_) => return Err(Failure::Upstream("upstream read failed")),
            }
        }
        match to.try_io(Interest::WRITABLE, || {
            caph_sys::splice(
                pipe.read.as_raw_fd(),
                to.as_raw_fd(),
                in_pipe,
                remaining > 0,
            )
        }) {
            Ok(n) => in_pipe -= n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(
                    to.writable(),
                    idle,
                    Failure::Client("client stopped reading"),
                )
                .await?;
            }
            Err(_) => return Err(Failure::Client("client write failed")),
        }
    }
    // Empty now: worth keeping for the next body on this thread.
    let _ = PIPES.try_with(|pipes| {
        let mut pipes = pipes.borrow_mut();
        if pipes.len() < PIPES_PER_THREAD {
            pipes.push(pipe);
        }
    });
    Ok(())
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
            Failure::Client(_) => Failure::Client("client write failed"),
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
}
