//! TLS adapter tests over real loopback sockets, including a wrapper that
//! moves one byte per read and write to exercise every partial-I/O path.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use caph_http::io::{join, read_buf, shutdown, write_all};
use caph_tls::{CertStore, Certs, config, selfsigned, store::certified_key};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

struct Setup {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

fn setup() -> Setup {
    let store = Arc::new(CertStore::new());
    let mut certs = Certs::default();
    let mut roots = RootCertStore::empty();
    for names in [&["a.test", "b.test"][..], &["*.wild.test"]] {
        let issued = selfsigned::generate(names, Duration::from_secs(3600), &[]).unwrap();
        let cert = CertificateDer::from(issued.cert_der.clone());
        roots.add(cert.clone()).unwrap();
        let key = certified_key(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap();
        for name in names {
            certs.insert(name, Arc::clone(&key));
        }
    }
    store.replace_files(certs);
    Setup {
        server: config::server_config(store, &[b"http/1.1"]).unwrap(),
        client: config::client_config(roots, &[b"http/1.1"]).unwrap(),
    }
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

async fn read_to_end<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while read_buf(stream, &mut out).await? > 0 {}
    Ok(out)
}

/// Moves at most one byte per read or write.
struct Trickle<T>(T);

impl<T: AsyncRead + Unpin> AsyncRead for Trickle<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut one = [0u8; 1];
        let mut small = ReadBuf::new(&mut one);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut small))?;
        buf.put_slice(small.filled());
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Trickle<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, &buf[..buf.len().min(1)])
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Sends `request` from client to server and `response` back, then both
/// sides close cleanly. Returns what each side received.
async fn exchange<S, C>(
    server_io: S,
    client_io: C,
    sni: &'static str,
    request: Vec<u8>,
    response: Vec<u8>,
) -> (Vec<u8>, Vec<u8>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Setup { server, client } = setup();
    let request_len = request.len();
    let server_side = async move {
        let mut tls = caph_tls::accept(server_io, server).await.unwrap();
        assert_eq!(tls.server_name(), Some(sni));
        assert_eq!(tls.alpn_protocol(), Some(&b"http/1.1"[..]));
        let mut got = Vec::new();
        while got.len() < request_len {
            assert!(
                read_buf(&mut tls, &mut got).await.unwrap() > 0,
                "request truncated"
            );
        }
        write_all(&mut tls, &response).await.unwrap();
        shutdown(&mut tls).await.unwrap();
        got
    };
    let client_side = async move {
        let mut tls = caph_tls::connect(client_io, client, ServerName::try_from(sni).unwrap())
            .await
            .unwrap();
        write_all(&mut tls, &request).await.unwrap();
        let got = read_to_end(&mut tls)
            .await
            .expect("clean close_notify reads as EOF");
        shutdown(&mut tls).await.unwrap();
        got
    };
    join(server_side, client_side).await
}

#[test]
fn handshake_and_echo_with_alpn_and_sni() {
    block_on(async {
        let (c, s) = pair().await;
        let (at_server, at_client) = exchange(
            s,
            c,
            "a.test",
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        )
        .await;
        assert_eq!(at_server, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(at_client, b"HTTP/1.1 200 OK\r\n\r\n");
    });
}

#[test]
fn megabytes_cross_many_records_in_both_directions() {
    block_on(async {
        let (c, s) = pair().await;
        let (up, down) = (pattern(1 << 20, 1), pattern(1 << 20, 7));
        let (at_server, at_client) = exchange(s, c, "b.test", up.clone(), down.clone()).await;
        assert!(at_server == up && at_client == down);
    });
}

#[test]
fn one_byte_at_a_time_io_still_works() {
    block_on(async {
        let (c, s) = pair().await;
        let (up, down) = (pattern(40_000, 3), pattern(40_000, 9));
        let (at_server, at_client) = exchange(
            Trickle(s),
            Trickle(c),
            "x.wild.test",
            up.clone(),
            down.clone(),
        )
        .await;
        assert!(at_server == up && at_client == down);
    });
}

#[test]
fn closing_without_close_notify_is_truncation() {
    block_on(async {
        let Setup { server, client } = setup();
        let (c, s) = pair().await;
        let server_side = async move {
            let mut tls = caph_tls::accept(s, server).await.unwrap();
            write_all(&mut tls, b"partial").await.unwrap();
            caph_http::io::flush(&mut tls).await.unwrap();
            drop(tls); // TCP closes, no close_notify
        };
        let client_side = async move {
            let mut tls = caph_tls::connect(c, client, ServerName::try_from("a.test").unwrap())
                .await
                .unwrap();
            let mut got = Vec::new();
            loop {
                match read_buf(&mut tls, &mut got).await {
                    Ok(0) => panic!("truncation must not look like a clean end"),
                    Ok(_) => {}
                    Err(e) => return (got, e.kind()),
                }
            }
        };
        let ((), (got, kind)) = join(server_side, client_side).await;
        assert_eq!(got, b"partial");
        assert_eq!(kind, io::ErrorKind::UnexpectedEof);
    });
}

#[test]
fn unknown_sni_fails_the_handshake() {
    block_on(async {
        let Setup { server, client } = setup();
        let (c, s) = pair().await;
        let server_side = async move { caph_tls::accept(s, server).await.map(|_| ()) };
        let client_side = async move {
            caph_tls::connect(c, client, ServerName::try_from("unknown.test").unwrap())
                .await
                .map(|_| ())
        };
        let (server_result, client_result) = join(server_side, client_side).await;
        assert!(server_result.is_err() && client_result.is_err());
    });
}

#[test]
fn simultaneous_shutdown_completes_on_both_sides() {
    block_on(async {
        let Setup { server, client } = setup();
        let (c, s) = pair().await;
        let (mut server_tls, mut client_tls) = join(
            caph_tls::accept(s, server),
            caph_tls::connect(c, client, ServerName::try_from("a.test").unwrap()),
        )
        .await;
        let (server_tls, client_tls) = (server_tls.as_mut().unwrap(), client_tls.as_mut().unwrap());
        let (a, b) = join(shutdown(server_tls), shutdown(client_tls)).await;
        a.unwrap();
        b.unwrap();
        let (a, b) = join(read_to_end(server_tls), read_to_end(client_tls)).await;
        assert!(
            a.unwrap().is_empty() && b.unwrap().is_empty(),
            "each side sees the other's close_notify as EOF"
        );
    });
}
