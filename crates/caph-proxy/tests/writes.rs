//! System calls per request are the cost that decides proxy throughput. A
//! small relayed response whose body arrived with the upstream's head must
//! leave in one write, not head and body separately (it did: three sends per
//! proxied request where nginx makes two).

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use caph_http::io::{ReadReady, read_buf, write_all};
use caph_proxy::{Shared, serve_connection};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

/// A client-side stream that counts the writes made to it.
struct Counted {
    inner: TcpStream,
    writes: Arc<AtomicUsize>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ReadReady for Counted {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }
}

// Not spliceable (no `as_tcp`): every byte goes through the counted writes.
impl caph_proxy::conn::Stream for Counted {}

#[test]
fn a_small_relayed_response_leaves_in_one_write() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // An origin that answers head and body in one write.
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = origin.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        while read_buf(&mut stream, &mut buf).await.unwrap_or(0) > 0 {
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                buf.clear();
                                let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                                if write_all(&mut stream, reply).await.is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
            });
            let caphfile = format!(":8080 {{\n  proxy {origin_addr}\n}}\n");
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let shared = Shared::new(config).unwrap();

            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_addr = front.local_addr().unwrap();
            let mut client = TcpStream::connect(front_addr).await.unwrap();
            let (server_side, peer) = front.accept().await.unwrap();
            let writes = Arc::new(AtomicUsize::new(0));
            let counted = Counted {
                inner: server_side,
                writes: Arc::clone(&writes),
            };
            tokio::spawn(serve_connection(shared, counted, peer, 8080, false, None));

            for round in 1..=3 {
                write_all(&mut client, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                    .await
                    .unwrap();
                let mut reply = Vec::new();
                while !reply.ends_with(b"\r\n\r\nok") {
                    let n = tokio::time::timeout(
                        Duration::from_secs(5),
                        read_buf(&mut client, &mut reply),
                    )
                    .await
                    .expect("a reply")
                    .unwrap();
                    assert!(n > 0, "closed: {}", String::from_utf8_lossy(&reply));
                }
                assert_eq!(
                    writes.load(Ordering::SeqCst),
                    round,
                    "request {round}: one write per response"
                );
            }
        });
}
