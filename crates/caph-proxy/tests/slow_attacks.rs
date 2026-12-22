//! Adversarial end-to-end tests for slow-attack defenses across HTTP/1.1,
//! TLS, HTTP/2, HTTP/3, static `files`, and `cache`:
//!
//! 1. Slowloris (silent pre-request H1, partial header drip H1, slow TLS
//!    handshake drip).
//! 2. R.U.D.Y. / Slow POST (H1 `Content-Length` 1-byte drip, H1 chunked 1-byte
//!    drip, H1 chunk-extension drip with 0 payload bytes, burst-then-drip
//!    credit cap, H2 1-byte `DATA` frame drip) -> RFC 9110 `408 Request Timeout`.
//! 3. Slow Read / Slow Drain (H1 proxied zero-copy `splice(2)`, H1 proxied
//!    buffered `pump`, static `files`, cached response -> `SO_LINGER(1, 0)` RST
//!    well before `bodyIdle`; H2 zero-window + 1-byte `WINDOW_UPDATE` drip ->
//!    `GOAWAY(ENHANCE_YOUR_CALM)`; H3 zero-window + QUIC `PING`s over real UDP
//!    -> `CONNECTION_CLOSE(H3_EXCESSIVE_LOAD)`).
//! 4. Sockstress (`TCP_USER_TIMEOUT` active and inherited on Linux sockets +
//!    `max_connections_per_ip` cap).
//! 5. Zero false positives (SSE / LLM token streams pausing longer than `grace`
//!    over H1 and H2, slow upstream header think time, fast 4 MiB upload and
//!    download).

mod common;

use std::{
    collections::{HashMap, VecDeque},
    ffi::{c_int, c_void},
    io,
    net::{SocketAddr, TcpListener as StdListener},
    os::fd::{AsRawFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use caph_codec::base64::pem;
use caph_http::{
    h2::{ErrorCode, PREFACE, frame as h2frame, setting as h2setting},
    h3::{code as h3code, frame as h3frame, setting as h3setting, stream_type as h3stream_type},
    hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder, FieldList},
    io::{flush, read_buf, write_all},
    qpack,
};
use caph_proxy::{
    Listeners, Shared, accept_loop,
    h3::{RetryPolicy, endpoint_with_retry},
};
use caph_quic::{
    cid,
    conn::MIN_DATAGRAM_SIZE,
    crypto::{self, OneRttKeys, TAG_LEN},
    frame::{self as qframe, Frame as QFrame},
    packet::{self as qpacket, ConnectionId, Kind as QKind, Parsed as QParsed},
    params::TransportParams,
    ranges::RangeSet,
    streams::Reassembly,
    varint::Reader as VarintReader,
};
use caph_tls::selfsigned;
use common::{block_on, site};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName},
    quic::{self as tls_quic, KeyChange, Keys, Version as QuicVersion},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::watch,
};

async fn read_slice<R: AsyncRead + Unpin>(reader: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut buf = ReadBuf::new(dst);
        std::task::ready!(std::pin::Pin::new(&mut *reader).poll_read(cx, &mut buf))?;
        std::task::Poll::Ready(Ok(buf.filled().len()))
    })
    .await
}

const IPPROTO_TCP: c_int = 6;
const TCP_USER_TIMEOUT: c_int = 18;
const TCP_NOTSENT_LOWAT: c_int = 25;

unsafe extern "C" {
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
}

fn get_tcp_user_timeout_ms(fd: RawFd) -> io::Result<u32> {
    let mut val: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: `val` and `len` are valid, aligned stack storage matching the
    // Linux `getsockopt(IPPROTO_TCP, TCP_USER_TIMEOUT)` u32 ABI.
    let rc = unsafe {
        getsockopt(
            fd,
            IPPROTO_TCP,
            TCP_USER_TIMEOUT,
            (&mut val as *mut u32).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(val)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn get_tcp_notsent_lowat_bytes(fd: RawFd) -> io::Result<u32> {
    let mut val: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: `val` and `len` are valid, aligned stack storage matching the
    // Linux `getsockopt(IPPROTO_TCP, TCP_NOTSENT_LOWAT)` u32 ABI.
    let rc = unsafe {
        getsockopt(
            fd,
            IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&mut val as *mut u32).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(val)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn load(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

async fn start_plain(caphfile: &str) -> (Arc<Shared>, SocketAddr, watch::Sender<bool>) {
    let shared = Shared::new(load(caphfile)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8080,
        false,
        stopped,
    ));
    (shared, addr, stop)
}

async fn start_tls(
    caphfile: &str,
) -> (
    Arc<Shared>,
    SocketAddr,
    watch::Sender<bool>,
    Arc<rustls::ClientConfig>,
) {
    let shared = Shared::new(load(caphfile)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8443,
        true,
        stopped,
    ));
    // Extract cert from config path by caller when needed; helper below creates cert.
    let roots = RootCertStore::empty();
    let dummy = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();
    (shared, addr, stop, dummy)
}

struct TlsFixture {
    _site: common::Site,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    h2_client: Arc<rustls::ClientConfig>,
    h3_client: Arc<rustls::ClientConfig>,
}

fn tls_fixture(name: &str) -> TlsFixture {
    let s = site(name);
    let issued = selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    let cert_path = s.0.join("cert.pem");
    let key_path = s.0.join("key.pem");
    std::fs::write(&cert_path, pem("CERTIFICATE", &issued.cert_der)).unwrap();
    std::fs::write(&key_path, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issued.cert_der)).unwrap();
    let h2_client = caph_tls::config::client_config(roots.clone(), &[b"h2"]).unwrap();
    let h3_client = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();
    TlsFixture {
        _site: s,
        cert_path,
        key_path,
        h2_client,
        h3_client,
    }
}

async fn settle_open(shared: &Shared, expected: usize, limit: Duration) {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if shared.admission.open() == expected
            && shared.connections.load(Ordering::Relaxed) == expected
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out settling to {expected}: admission.open()={}, connections={}",
        shared.admission.open(),
        shared.connections.load(Ordering::Relaxed)
    );
}

fn parse_h2_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut out = Vec::new();
    while bytes.len() >= h2frame::HEADER_LEN {
        let header = h2frame::FrameHeader::parse(bytes[..h2frame::HEADER_LEN].try_into().unwrap());
        let end = h2frame::HEADER_LEN + header.length as usize;
        if end > bytes.len() {
            break;
        }
        out.push((
            header.kind,
            header.flags,
            header.stream,
            bytes[h2frame::HEADER_LEN..end].to_vec(),
        ));
        bytes = &bytes[end..];
    }
    out
}

fn encode_h2_headers(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = HpackEncoder::new();
    let mut block = Vec::new();
    enc.encode(fields.iter().copied(), &mut block);
    block
}

fn decode_h2_status(payload: &[u8]) -> Option<u16> {
    let mut dec = HpackDecoder::new(4096);
    let mut list = FieldList::default();
    dec.decode(payload, 64 * 1024, &mut list).ok()?;
    list.iter()
        .find(|(n, _)| *n == b":status")
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
        .and_then(|s| s.parse().ok())
}

// =============================================================================
// 1. Slowloris: silent H1, partial header drip H1, slow TLS handshake drip
// =============================================================================

#[test]
fn slowloris_silent_h1_partial_header_drip_and_slow_tls_handshake_close_at_read_header() {
    block_on(async {
        let fx = tls_fixture("slow-loris");
        let cfg_plain = "{\n  access_log off\n  timeouts {\n    readHeader 150ms\n    idle 10s\n  }\n}\n\
            http://localhost:8080 {\n  respond \"ok\"\n}\n";
        let (shared, addr, _stop) = start_plain(cfg_plain).await;

        // (a) Brand-new silent H1 socket closes at `readHeader` (150ms), NOT `idle` (10s).
        let started = Instant::now();
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        let res = tokio::time::timeout(Duration::from_secs(2), read_buf(&mut silent, &mut buf))
            .await
            .expect("silent H1 socket must close at readHeader, not idle");
        assert!(
            matches!(res, Ok(0) | Err(_))
                || String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 408"),
            "unexpected reply to silent socket: res={res:?} buf={}",
            String::from_utf8_lossy(&buf)
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "silent socket took {:?} (must be near readHeader=150ms)",
            started.elapsed()
        );
        drop(silent);
        settle_open(&shared, 0, Duration::from_secs(1)).await;

        // (b) Slowloris partial header drip (1 header line every 40ms) returns 408 at readHeader.
        let started = Instant::now();
        let mut drip = TcpStream::connect(addr).await.unwrap();
        write_all(&mut drip, b"GET / HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        let mut i = 0u32;
        loop {
            let line = format!("X-Drip-{i}: v\r\n");
            i += 1;
            let _ = write_all(&mut drip, line.as_bytes()).await;
            match tokio::time::timeout(Duration::from_millis(40), read_buf(&mut drip, &mut reply))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {
                    if reply.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => {}
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "Slowloris header drip was not aborted at readHeader"
            );
        }
        let text = String::from_utf8_lossy(&reply);
        assert!(
            text.starts_with("HTTP/1.1 408"),
            "expected 408 Request Timeout on Slowloris header drip, got: {text}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(drip);
        settle_open(&shared, 0, Duration::from_secs(1)).await;

        // (c) Slow TLS handshake drip aborts at readHeader and frees connection/admission slots.
        let cfg_tls = format!(
            "{{\n  access_log off\n  https_port 8443\n  timeouts {{\n    readHeader 150ms\n    idle 10s\n  }}\n}}\n\
             localhost {{\n  tls {} {}\n  respond \"ok\"\n}}\n",
            fx.cert_path.display(),
            fx.key_path.display(),
        );
        let (tls_shared, tls_addr, _tls_stop, _) = start_tls(&cfg_tls).await;
        let started = Instant::now();
        let mut slow_tls = TcpStream::connect(tls_addr).await.unwrap();
        // Incomplete TLS ClientHello record header claiming 64 bytes.
        write_all(&mut slow_tls, &[0x16, 0x03, 0x01, 0x00, 0x40])
            .await
            .unwrap();
        let mut tls_reply = [0u8; 64];
        loop {
            let _ = write_all(&mut slow_tls, &[0x01]).await;
            match tokio::time::timeout(
                Duration::from_millis(40),
                read_slice(&mut slow_tls, &mut tls_reply),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {}
                Err(_) => {}
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "slow TLS handshake drip was not aborted at readHeader"
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "slow TLS abort took {:?}",
            started.elapsed()
        );
        drop(slow_tls);
        settle_open(&tls_shared, 0, Duration::from_secs(1)).await;
    });
}

// =============================================================================
// 2. R.U.D.Y. / Slow POST across H1 (CL, chunked, chunk-ext, burst-drip) & H2
// =============================================================================

async fn slow_upload_sink_upstream() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let completed = Arc::new(AtomicUsize::new(0));
    let saw_eof = Arc::new(AtomicBool::new(false));
    let (c2, e2) = (Arc::clone(&completed), Arc::clone(&saw_eof));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (c, e) = (Arc::clone(&c2), Arc::clone(&e2));
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    match read_buf(&mut sock, &mut buf).await {
                        Ok(0) | Err(_) => {
                            e.store(true, Ordering::SeqCst);
                            return;
                        }
                        Ok(_) => {
                            if buf.ends_with(b"0\r\n\r\n") {
                                c.fetch_add(1, Ordering::SeqCst);
                                let _ = write_all(
                                    &mut sock,
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, completed, saw_eof)
}

async fn drip_post_expect_408(
    addr: SocketAddr,
    head: &[u8],
    burst: &[u8],
    drip_piece: &[u8],
    interval: Duration,
    max_elapsed: Duration,
) {
    let started = Instant::now();
    let mut sock = TcpStream::connect(addr).await.unwrap();
    write_all(&mut sock, head).await.unwrap();
    if !burst.is_empty() {
        write_all(&mut sock, burst).await.unwrap();
    }
    let mut reply = Vec::new();
    loop {
        let _ = write_all(&mut sock, drip_piece).await;
        match tokio::time::timeout(interval, read_buf(&mut sock, &mut reply)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(_)) => {
                if reply.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => {}
        }
        assert!(
            started.elapsed() < max_elapsed,
            "R.U.D.Y. upload did not fail with 408 within {max_elapsed:?} (got so far: {})",
            String::from_utf8_lossy(&reply)
        );
    }
    let text = String::from_utf8_lossy(&reply);
    assert!(
        text.starts_with("HTTP/1.1 408"),
        "expected 408 Request Timeout on R.U.D.Y. upload, got: {text}"
    );
    assert!(
        started.elapsed() < max_elapsed,
        "408 took {:?}, expected < {max_elapsed:?}",
        started.elapsed()
    );
}

#[test]
fn rudy_slow_post_cl_chunked_chunk_ext_burst_drip_and_h2_return_408() {
    block_on(async {
        let (up_addr, completed, saw_eof) = slow_upload_sink_upstream().await;
        // bodyIdle = 1200ms -> grace = 600ms; minBodyRate = 4KiB/s.
        // Every R.U.D.Y. drip MUST abort with 408 around ~600ms (strictly < 1100ms < bodyIdle).
        let cfg = format!(
            "{{\n  access_log off\n  timeouts {{\n    readHeader 2s\n    bodyIdle 1200ms\n    idle 10s\n    minBodyRate 4KiB/s\n  }}\n}}\n\
             http://localhost:8080 {{\n  proxy {up_addr}\n}}\n"
        );
        let (_shared, addr, _stop) = start_plain(&cfg).await;
        let bound = Duration::from_millis(1100);

        // (a) Content-Length 1-byte drip (~25 B/s << 4 KiB/s).
        drip_post_expect_408(
            addr,
            b"POST /cl HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\n\r\n",
            b"",
            b"a",
            Duration::from_millis(40),
            bound,
        )
        .await;

        // (b) Chunked 1-byte drip (`1\r\na\r\n` every 40ms).
        drip_post_expect_408(
            addr,
            b"POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"",
            b"1\r\na\r\n",
            Duration::from_millis(40),
            bound,
        )
        .await;

        // (c) Chunk-extension drip (0 payload bytes while trickling `;x=1` extensions).
        drip_post_expect_408(
            addr,
            b"POST /chunk-ext HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n1",
            b"",
            b";k=v",
            Duration::from_millis(40),
            bound,
        )
        .await;

        // (d) Burst-then-drip: bursting 64 KiB upfront cannot bank extra credit past grace.
        let burst = vec![b'z'; 64 * 1024];
        let head = format!(
            "POST /burst HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            burst.len() + 4096
        );
        drip_post_expect_408(
            addr,
            head.as_bytes(),
            &burst,
            b"q",
            Duration::from_millis(40),
            bound,
        )
        .await;

        assert_eq!(
            completed.load(Ordering::SeqCst),
            0,
            "none of the R.U.D.Y. uploads should ever finish at upstream"
        );
        // Wait briefly for upstream EOF visibility.
        for _ in 0..50 {
            if saw_eof.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            saw_eof.load(Ordering::SeqCst),
            "upstream must observe EOF when R.U.D.Y. upload is aborted"
        );

        // (e) HTTP/2 slow POST: 1-byte DATA frame drip every 40ms over TLS+ALPN h2 -> :status 408.
        let fx = tls_fixture("rudy-h2");
        let cfg_h2 = format!(
            "{{\n  access_log off\n  https_port 8443\n  timeouts {{\n    readHeader 2s\n    bodyIdle 1200ms\n    idle 10s\n    minBodyRate 4KiB/s\n  }}\n}}\n\
             localhost {{\n  tls {} {}\n  proxy {up_addr}\n}}\n",
            fx.cert_path.display(),
            fx.key_path.display(),
        );
        let (_, tls_addr, _tls_stop, _) = start_tls(&cfg_h2).await;
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let mut tls = caph_tls::stream::connect(
            tcp,
            Arc::clone(&fx.h2_client),
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(PREFACE);
        h2frame::settings(&mut wire, &[]);
        let block = encode_h2_headers(&[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/h2-rudy"),
        ]);
        h2frame::headers(&mut wire, 1, &block, false, 16_384);
        write_all(&mut tls, &wire).await.unwrap();
        flush(&mut tls).await.unwrap();

        let started = Instant::now();
        let mut received = Vec::new();
        let mut status = None;
        let mut data_frame = Vec::new();
        h2frame::data(&mut data_frame, 1, b"a", false);
        while started.elapsed() < Duration::from_millis(1150) {
            let _ = write_all(&mut tls, &data_frame).await;
            let _ = flush(&mut tls).await;
            match tokio::time::timeout(Duration::from_millis(40), read_buf(&mut tls, &mut received))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {
                    for (kind, _, stream, payload) in parse_h2_frames(&received) {
                        if kind == h2frame::HEADERS && stream == 1 {
                            status = decode_h2_status(&payload);
                        }
                    }
                    if status.is_some() {
                        break;
                    }
                }
                Err(_) => {}
            }
        }
        assert_eq!(
            status,
            Some(408),
            "expected HTTP/2 :status 408 on R.U.D.Y. DATA drip (elapsed={:?})",
            started.elapsed()
        );
    });
}

// =============================================================================
// 3. Slow Read / Slow Drain: H1 splice, H1 pump, files, cache, H2, H3
// =============================================================================

async fn slow_read_upstream(payload_len: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let chunk = Arc::new(vec![b'M'; 64 * 1024]);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let chunk = Arc::clone(&chunk);
            tokio::spawn(async move {
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    if read_buf(&mut sock, &mut req).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let text = String::from_utf8_lossy(&req);
                let first_line = text.lines().next().unwrap_or("");
                if first_line.contains("/chunked") {
                    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if write_all(&mut sock, head).await.is_err() {
                        return;
                    }
                    let mut left = payload_len;
                    while left > 0 {
                        let n = left.min(chunk.len());
                        let prefix = format!("{n:x}\r\n");
                        if write_all(&mut sock, prefix.as_bytes()).await.is_err()
                            || write_all(&mut sock, &chunk[..n]).await.is_err()
                            || write_all(&mut sock, b"\r\n").await.is_err()
                        {
                            return;
                        }
                        left -= n;
                    }
                    let _ = write_all(&mut sock, b"0\r\n\r\n").await;
                } else {
                    let cache_hdr = if first_line.contains("/cached") {
                        "Cache-Control: public, max-age=60\r\n"
                    } else {
                        ""
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\n{cache_hdr}Content-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                    );
                    if write_all(&mut sock, head.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut left = payload_len;
                    while left > 0 {
                        let n = left.min(chunk.len());
                        if write_all(&mut sock, &chunk[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                }
            });
        }
    });
    addr
}

/// Connects with a tiny `SO_RCVBUF` (4 KiB), requests `path`, reads 1 byte
/// every 50ms, and asserts the proxy aborts strictly before `max_elapsed` and
/// delivers TCP RST (`SO_LINGER(1, 0)`), never finishing the full body.
async fn assert_slow_read_aborts_with_rst(
    shared: &Shared,
    addr: SocketAddr,
    path: &str,
    payload_len: usize,
    max_elapsed: Duration,
) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut stream = socket.connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    write_all(&mut stream, req.as_bytes()).await.unwrap();

    let started = Instant::now();
    // Drip 1 byte every 50ms until the server drops the connection.
    let mut one = [0u8; 1];
    let mut total_read = 0usize;
    let mut saw_rst = false;
    loop {
        match tokio::time::timeout(Duration::from_millis(50), read_slice(&mut stream, &mut one))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                total_read += n;
                // Wait 50ms between 1-byte reads (~20 B/s << 16 KiB/s) so kernel
                // send/recv buffers fill and stay backpressured.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(Err(e)) => {
                if e.kind() == io::ErrorKind::ConnectionReset {
                    saw_rst = true;
                }
                break;
            }
            Err(_) => {}
        }
        if shared.admission.open() == 0 {
            break;
        }
        assert!(
            started.elapsed() < max_elapsed,
            "slow read on {path} was not aborted within {max_elapsed:?} (open={}, read={total_read})",
            shared.admission.open()
        );
    }
    let abort_elapsed = started.elapsed();
    // Wait briefly for server task teardown and verify admission slot released.
    settle_open(shared, 0, Duration::from_millis(400)).await;
    assert!(
        abort_elapsed < max_elapsed,
        "slow read on {path} aborted in {abort_elapsed:?}, expected < {max_elapsed:?}"
    );
    // Drain whatever remains in the kernel receive buffer to observe the RST
    // sent by `SO_LINGER(1, 0)` (and verify the body was truncated).
    let mut drain = vec![0u8; 64 * 1024];
    while !saw_rst {
        match tokio::time::timeout(
            Duration::from_millis(200),
            read_slice(&mut stream, &mut drain),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => total_read += n,
            Ok(Err(e)) => {
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ) {
                    saw_rst = true;
                }
                break;
            }
            Err(_) => break,
        }
    }
    assert!(
        total_read < payload_len,
        "slow read on {path} must be aborted before full body ({total_read} vs {payload_len})"
    );
    assert!(
        saw_rst,
        "slow read abort on {path} must send TCP RST via SO_LINGER(1, 0)"
    );
}

#[test]
fn slow_read_h1_splice_pump_files_and_cache_abort_with_rst_before_body_idle() {
    block_on(async {
        // 8 MiB exceeds loopback TCP send+recv buffers so the proxy blocks on
        // client write backpressure within milliseconds.
        const PAYLOAD_LEN: usize = 8 * 1024 * 1024;
        let up_addr = slow_read_upstream(PAYLOAD_LEN).await;

        let dir = std::env::temp_dir().join(format!("caph-slow-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("files")).unwrap();
        std::fs::write(dir.join("files/big.bin"), vec![b'F'; PAYLOAD_LEN]).unwrap();
        const CACHED_STATIC_LEN: usize = 300 * 1024;
        std::fs::write(dir.join("files/vendor.js"), vec![b'J'; CACHED_STATIC_LEN]).unwrap();

        // bodyIdle = 1600ms -> grace = 800ms; minBodyRate = 16KiB/s.
        // Every slow-read path MUST abort around ~800ms, strictly < 1500ms (< bodyIdle).
        let cfg = format!(
            "{{\n  access_log off\n  timeouts {{\n    readHeader 2s\n    bodyIdle 1600ms\n    idle 10s\n    minBodyRate 16KiB/s\n  }}\n}}\n\
             http://localhost:8080 {{\n\
               cache 32MiB {{\n\
                 maxEntrySize 16MiB\n\
               }}\n\
               proxy /splice {up_addr}\n\
               proxy /chunked {up_addr}\n\
               proxy /cached {up_addr}\n\
               serveFiles /files/* {}\n\
             }}\n",
            dir.display()
        );
        let (shared, addr, _stop) = start_plain(&cfg).await;
        let bound = Duration::from_millis(1500);

        // Pre-warm `/cached` with a fast client so the slow client hits the cache.
        {
            let mut fast = TcpStream::connect(addr).await.unwrap();
            write_all(
                &mut fast,
                b"GET /cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut sink = vec![0u8; 64 * 1024];
            let mut total = 0usize;
            loop {
                let n = read_slice(&mut fast, &mut sink).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            assert!(total > PAYLOAD_LEN, "cache warm-up failed ({total} bytes)");
        }
        settle_open(&shared, 0, Duration::from_secs(1)).await;

        // Pre-warm `/files/vendor.js` (300 KiB cached static file) so the slow
        // reader exercises the HTTP/1.1 fast-static 32 KiB chunked path.
        {
            let mut fast = TcpStream::connect(addr).await.unwrap();
            write_all(
                &mut fast,
                b"GET /files/vendor.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut sink = vec![0u8; 64 * 1024];
            let mut total = 0usize;
            loop {
                let n = read_slice(&mut fast, &mut sink).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            assert!(
                total > CACHED_STATIC_LEN,
                "static cache warm-up failed ({total} bytes)"
            );
        }
        settle_open(&shared, 0, Duration::from_secs(1)).await;

        // (a) H1 proxied zero-copy splice(2).
        assert_slow_read_aborts_with_rst(&shared, addr, "/splice", PAYLOAD_LEN, bound).await;
        // (b) H1 proxied buffered pump (`Transfer-Encoding: chunked`).
        assert_slow_read_aborts_with_rst(&shared, addr, "/chunked", PAYLOAD_LEN, bound).await;
        // (c) Static `files` handler (uncached 8 MiB streaming).
        assert_slow_read_aborts_with_rst(&shared, addr, "/files/big.bin", PAYLOAD_LEN, bound).await;
        // (d) Cached response streaming.
        assert_slow_read_aborts_with_rst(&shared, addr, "/cached", PAYLOAD_LEN, bound).await;
        // (e) Static `files` cached 300 KiB fast-static body with TCP_NOTSENT_LOWAT.
        assert_slow_read_aborts_with_rst(
            &shared,
            addr,
            "/files/vendor.js",
            CACHED_STATIC_LEN,
            bound,
        )
        .await;

        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn slow_read_h2_zero_window_drip_and_h3_zero_window_with_pings_abort() {
    block_on(async {
        let fx = tls_fixture("slow-read-h2-h3");
        let body = "R".repeat(64 * 1024);
        let cfg = format!(
            "{{\n  access_log off\n  https_port 8443\n  timeouts {{\n    readHeader 2s\n    bodyIdle 600ms\n    idle 10s\n    minBodyRate 4KiB/s\n  }}\n}}\n\
             localhost {{\n  tls {} {}\n  respond /big \"{body}\"\n}}\n",
            fx.cert_path.display(),
            fx.key_path.display(),
        );
        let shared = Shared::new(load(&cfg)).unwrap();

        // (a) HTTP/2 over real TLS+ALPN `h2`: INITIAL_WINDOW_SIZE=0 + 1-byte WINDOW_UPDATE
        // + PINGs every 40ms -> GOAWAY(ENHANCE_YOUR_CALM) around ~300ms (<< 10s idle).
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tcp_listener.local_addr().unwrap();
        let (stop_h2, stopped_h2) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            tcp_listener,
            8443,
            true,
            stopped_h2,
        ));

        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let mut tls = caph_tls::stream::connect(
            tcp,
            Arc::clone(&fx.h2_client),
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .unwrap();
        let mut init = Vec::new();
        init.extend_from_slice(PREFACE);
        h2frame::settings(&mut init, &[(h2setting::INITIAL_WINDOW_SIZE, 0)]);
        let block = encode_h2_headers(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/big"),
        ]);
        h2frame::headers(&mut init, 1, &block, true, 16_384);
        write_all(&mut tls, &init).await.unwrap();
        flush(&mut tls).await.unwrap();

        let started = Instant::now();
        let mut received = Vec::new();
        let mut goaway_code = None;
        let mut drip = Vec::new();
        h2frame::window_update(&mut drip, 1, 1);
        h2frame::ping(&mut drip, *b"keepaliv", false);
        while started.elapsed() < Duration::from_secs(2) {
            let _ = write_all(&mut tls, &drip).await;
            let _ = flush(&mut tls).await;
            match tokio::time::timeout(Duration::from_millis(40), read_buf(&mut tls, &mut received))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {
                    for (kind, _, _, payload) in parse_h2_frames(&received) {
                        if kind == h2frame::GOAWAY && payload.len() >= 8 {
                            goaway_code =
                                Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                        }
                    }
                    if goaway_code.is_some() {
                        break;
                    }
                }
                Err(_) => {}
            }
        }
        assert_eq!(
            goaway_code,
            Some(ErrorCode::EnhanceYourCalm.to_u32()),
            "expected H2 GOAWAY(ENHANCE_YOUR_CALM) on slow-read drip"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "H2 slow-read took {:?}",
            started.elapsed()
        );
        drop(tls);
        let _ = stop_h2.send(true);
        settle_open(&shared, 0, Duration::from_secs(1)).await;

        // (b) HTTP/3 over real loopback UDP: `initial_max_stream_data_bidi_local = 0`
        // + periodic QUIC PINGs -> CONNECTION_CLOSE(H3_EXCESSIVE_LOAD) near ~300ms.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let h3_addr = udp_srv.local_addr().unwrap();
        let (stop_h3, stopped_h3) = watch::channel(false);
        tokio::spawn(endpoint_with_retry(
            Arc::clone(&shared),
            udp_srv,
            8443,
            stopped_h3,
            RetryPolicy::Never,
        ));

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.connect(h3_addr).await.unwrap();
        let mut h3_client = ZeroWindowH3Client::new(Arc::clone(&fx.h3_client));

        // Complete QUIC handshake over real UDP.
        let hs_deadline = Instant::now() + Duration::from_secs(2);
        let mut pkt_buf = vec![0u8; 4096];
        while h3_client.tls.is_handshaking() && Instant::now() < hs_deadline {
            while let Some(dgram) = h3_client.next_datagram() {
                client_udp.send(&dgram).await.unwrap();
            }
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(30), client_udp.recv(&mut pkt_buf)).await
            {
                h3_client.receive(pkt_buf[..n].to_vec());
            }
        }
        assert!(
            !h3_client.tls.is_handshaking(),
            "QUIC handshake must complete over loopback UDP"
        );

        // Open client control stream (SETTINGS) + send GET /big on bidi stream 0.
        let mut ctrl = vec![h3stream_type::CONTROL as u8];
        h3frame::write_settings(&mut ctrl, &[(h3setting::MAX_FIELD_SECTION_SIZE, 64 * 1024)]);
        h3_client.queue_stream(2, &ctrl, false);
        let mut section = Vec::new();
        qpack::encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", b"/big"),
            ],
            &mut section,
        );
        let mut req_frame = Vec::new();
        h3frame::write_headers(&mut req_frame, &section);
        h3_client.queue_stream(0, &req_frame, true);

        let started = Instant::now();
        while h3_client.closed.is_none() && started.elapsed() < Duration::from_secs(2) {
            h3_client.queue_ping();
            while let Some(dgram) = h3_client.next_datagram() {
                client_udp.send(&dgram).await.unwrap();
            }
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(35), client_udp.recv(&mut pkt_buf)).await
            {
                h3_client.receive(pkt_buf[..n].to_vec());
            }
        }
        assert_eq!(
            h3_client.closed,
            Some(h3code::EXCESSIVE_LOAD),
            "expected H3 CONNECTION_CLOSE(H3_EXCESSIVE_LOAD) on zero-window slow reader despite PINGs"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "H3 slow-read abort took {:?}",
            started.elapsed()
        );
        let _ = stop_h3.send(true);
    });
}

/// Minimal QUIC+H3 test client advertising `initial_max_stream_data_bidi_local = 0`
/// to exercise real UDP H3 slow-read defense end to end.
struct ZeroWindowH3Client {
    tls: tls_quic::ClientConnection,
    keys: [Option<Keys>; 2],
    one_rtt: Option<OneRttKeys>,
    level: usize,
    crypto_out: [Vec<u8>; 3],
    crypto_sent: [u64; 3],
    crypto_in: [Reassembly; 3],
    next_pn: [u64; 3],
    received: [RangeSet; 3],
    ack_owed: [bool; 3],
    scid: ConnectionId,
    dcid: ConnectionId,
    stream_offsets: HashMap<u64, u64>,
    queued: VecDeque<H3ClientOp>,
    closed: Option<u64>,
}

enum H3ClientOp {
    Stream(u64, u64, Vec<u8>, bool),
    Ping,
}

impl ZeroWindowH3Client {
    fn new(config: Arc<rustls::ClientConfig>) -> Self {
        let scid = cid::generate();
        let dcid = ConnectionId::new(&cid::random::<12>()).unwrap();
        let mut params = Vec::new();
        TransportParams {
            initial_source_connection_id: Some(scid),
            initial_max_data: 256 * 1024,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_uni: 64 * 1024,
            initial_max_streams_uni: 4,
            max_idle_timeout: 30_000,
            ..TransportParams::default()
        }
        .encode(&mut params);
        let name = ServerName::try_from("localhost").unwrap();
        let tls = tls_quic::ClientConnection::new(config, QuicVersion::V1, name, params).unwrap();
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        let mut c = Self {
            tls,
            keys: [
                Some(suite.keys(dcid.as_slice(), rustls::Side::Client, QuicVersion::V1)),
                None,
            ],
            one_rtt: None,
            level: 0,
            crypto_out: Default::default(),
            crypto_sent: [0; 3],
            crypto_in: Default::default(),
            next_pn: [0; 3],
            received: Default::default(),
            ack_owed: [false; 3],
            scid,
            dcid,
            stream_offsets: HashMap::new(),
            queued: VecDeque::new(),
            closed: None,
        };
        c.drive_tls();
        c
    }

    fn drive_tls(&mut self) {
        loop {
            let mut out = Vec::new();
            let change = self.tls.write_hs(&mut out);
            self.crypto_out[self.level].extend_from_slice(&out);
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.keys[1] = Some(keys);
                    self.level = 1;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.one_rtt = Some(OneRttKeys::new(keys, next));
                    self.level = 2;
                }
                None => break,
            }
        }
    }

    fn queue_stream(&mut self, id: u64, data: &[u8], fin: bool) {
        let off = *self.stream_offsets.entry(id).or_insert(0);
        self.queued
            .push_back(H3ClientOp::Stream(id, off, data.to_vec(), fin));
        *self.stream_offsets.get_mut(&id).unwrap() += data.len() as u64;
    }

    fn queue_ping(&mut self) {
        self.queued.push_back(H3ClientOp::Ping);
    }

    fn next_datagram(&mut self) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut initial = false;
        for level in 0..3 {
            let has_keys = if level == 2 {
                self.one_rtt.is_some() && !self.tls.is_handshaking()
            } else {
                self.keys[level].is_some()
            };
            let has_ops = level == 2 && !self.queued.is_empty();
            if !has_keys || (self.crypto_out[level].is_empty() && !self.ack_owed[level] && !has_ops)
            {
                continue;
            }
            let start = buf.len();
            let pn = self.next_pn[level];
            self.next_pn[level] += 1;
            let (length_at, pn_at) = if level == 2 {
                let phase = self.one_rtt.as_ref().unwrap().phase();
                (
                    None,
                    qpacket::write_short_header(&mut buf, &self.dcid, false, phase, pn, 2),
                )
            } else {
                let kind = if level == 0 {
                    QKind::Initial
                } else {
                    QKind::Handshake
                };
                let (l, p) =
                    qpacket::write_long_header(&mut buf, kind, &self.dcid, &self.scid, pn, 2);
                (Some(l), p)
            };
            let header_end = buf.len();
            if !self.received[level].is_empty() {
                qframe::write_ack(&mut buf, &self.received[level], 0);
                self.ack_owed[level] = false;
            }
            let room = (MIN_DATAGRAM_SIZE - TAG_LEN).saturating_sub(buf.len() + 8);
            let n = self.crypto_out[level].len().min(room);
            if n > 0 {
                let data: Vec<u8> = self.crypto_out[level].drain(..n).collect();
                qframe::write_crypto(&mut buf, self.crypto_sent[level], &data);
                self.crypto_sent[level] += n as u64;
                initial |= level == 0;
            }
            if level == 2
                && let Some(op) = self.queued.pop_front()
            {
                match op {
                    H3ClientOp::Stream(id, off, data, fin) => {
                        qframe::write_stream(&mut buf, id, off, &data, fin, true);
                    }
                    H3ClientOp::Ping => qframe::write_ping(&mut buf),
                }
            }
            if initial && level == 0 {
                let target = MIN_DATAGRAM_SIZE - TAG_LEN;
                buf.resize(target.max(buf.len()), 0);
            }
            if buf.len() < pn_at + 4 {
                buf.resize(pn_at + 4, 0);
            }
            if let Some(at) = length_at {
                let length = buf.len() - pn_at + TAG_LEN;
                qpacket::patch_length(&mut buf, at, length);
            }
            if level == 2 {
                self.one_rtt
                    .as_mut()
                    .unwrap()
                    .seal(&mut buf, start, pn_at, header_end, pn);
            } else {
                let keys = self.keys[level].as_ref().unwrap();
                crypto::seal(
                    &mut buf,
                    start,
                    pn_at,
                    header_end,
                    pn,
                    &*keys.local.packet,
                    &*keys.local.header,
                );
            }
        }
        (!buf.is_empty()).then_some(buf)
    }

    fn receive(&mut self, mut datagram: Vec<u8>) {
        let mut offset = 0;
        while offset < datagram.len() {
            let packet = &mut datagram[offset..];
            let Some(QParsed::Packet(header)) = qpacket::parse(packet, cid::LOCAL_CID_LEN) else {
                return;
            };
            let (kind, scid, pn_offset, end) =
                (header.kind, header.scid, header.pn_offset, header.end);
            offset += end;
            let packet = &mut packet[..end];
            let level = match kind {
                QKind::Initial => 0,
                QKind::Handshake => 1,
                _ => 2,
            };
            if level < 2 {
                self.dcid = scid;
            }
            let largest = self.received[level].max();
            let (unmasked, len) = if level == 2 {
                let Some(keys) = self.one_rtt.as_mut() else {
                    return;
                };
                let Some(u) = crypto::unmask(packet, pn_offset, largest, keys.header_remote())
                else {
                    return;
                };
                let Some((len, _)) = keys.open(packet, &u) else {
                    return;
                };
                (u, len)
            } else {
                let Some(keys) = self.keys[level].as_ref() else {
                    return;
                };
                let Some(u) = crypto::unmask(packet, pn_offset, largest, &*keys.remote.header)
                else {
                    return;
                };
                let Some(len) = crypto::open(packet, &u, &*keys.remote.packet) else {
                    return;
                };
                (u, len)
            };
            self.received[level].insert(unmasked.pn..unmasked.pn + 1);
            let payload = packet[unmasked.header_end..unmasked.header_end + len].to_vec();
            let mut r = VarintReader::new(&payload);
            while !r.is_empty() {
                let Ok(frame) = qframe::parse(&mut r) else {
                    return;
                };
                if frame.is_ack_eliciting() {
                    self.ack_owed[level] = true;
                }
                match frame {
                    QFrame::Crypto { offset, data } => {
                        self.crypto_in[level].insert(offset, data);
                        let n = self.crypto_in[level].readable();
                        if n > 0 {
                            self.tls.read_hs(self.crypto_in[level].peek()).unwrap();
                            self.crypto_in[level].consume(n);
                            self.drive_tls();
                        }
                    }
                    QFrame::ConnectionClose { error, .. } if self.closed.is_none() => {
                        self.closed = Some(error);
                    }
                    _ => {}
                }
            }
        }
    }
}

// =============================================================================
// 4. Sockstress: TCP_USER_TIMEOUT active + maxConnectionsPerClient cap
// =============================================================================

#[test]
fn sockstress_tcp_user_timeout_is_active_and_per_client_cap_enforced() {
    block_on(async {
        // Verify `caph_sys::set_tcp_user_timeout` sets RFC 5482 TCP_USER_TIMEOUT
        // on a listening socket AND Linux inherits it onto accepted child sockets.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        caph_sys::set_tcp_user_timeout(listener.as_raw_fd(), caph_sys::DEFAULT_TCP_USER_TIMEOUT)
            .unwrap();
        assert_eq!(
            get_tcp_user_timeout_ms(listener.as_raw_fd()).unwrap(),
            caph_sys::DEFAULT_TCP_USER_TIMEOUT.as_millis() as u32
        );
        let client_task = tokio::spawn(TcpStream::connect(addr));
        let (accepted, _) = listener.accept().await.unwrap();
        let _client = client_task.await.unwrap().unwrap();
        assert_eq!(
            get_tcp_user_timeout_ms(accepted.as_raw_fd()).unwrap(),
            caph_sys::DEFAULT_TCP_USER_TIMEOUT.as_millis() as u32,
            "accepted TCP socket must inherit TCP_USER_TIMEOUT"
        );

        // Verify `caph_proxy::listeners::bind` sets BOTH `TCP_USER_TIMEOUT` and
        // `TCP_NOTSENT_LOWAT` and accepted dual-stack sockets inherit both.
        let prod_listener = caph_proxy::listeners::bind(0).unwrap();
        let prod_port = prod_listener.local_addr().unwrap().port();
        assert_eq!(
            get_tcp_notsent_lowat_bytes(prod_listener.as_raw_fd()).unwrap(),
            caph_sys::DEFAULT_TCP_NOTSENT_LOWAT
        );
        let prod_client_task = tokio::spawn(TcpStream::connect(("127.0.0.1", prod_port)));
        let (prod_accepted, _) = prod_listener.accept().await.unwrap();
        let _prod_client = prod_client_task.await.unwrap().unwrap();
        assert_eq!(
            get_tcp_user_timeout_ms(prod_accepted.as_raw_fd()).unwrap(),
            caph_sys::DEFAULT_TCP_USER_TIMEOUT.as_millis() as u32,
            "dual-stack listener accepted socket must inherit TCP_USER_TIMEOUT"
        );
        assert_eq!(
            get_tcp_notsent_lowat_bytes(prod_accepted.as_raw_fd()).unwrap(),
            caph_sys::DEFAULT_TCP_NOTSENT_LOWAT,
            "dual-stack listener accepted socket must inherit TCP_NOTSENT_LOWAT"
        );

        // Verify `Listeners` + `maxConnectionsPerClient` (`max_connections_per_ip`) caps
        // concurrent Sockstress connections while keeping clean EOF admission refusal.
        let port = StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = format!(
            "{{\n  access_log off\n  max_connections_per_ip 3\n  timeouts {{\n    readHeader 10s\n    idle 10s\n  }}\n}}\n\
             http://localhost:{port} {{\n  respond \"ok\"\n}}\n"
        );
        let shared = Shared::new(load(&cfg)).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        settle_open(&shared, 3, Duration::from_secs(1)).await;

        let mut fourth = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 16];
        let refused = tokio::time::timeout(
            Duration::from_millis(500),
            read_slice(&mut fourth, &mut buf),
        )
        .await
        .expect("4th connection must be refused promptly");
        assert!(
            matches!(refused, Ok(0)),
            "admission refusal must be clean EOF (not RST), got {refused:?}"
        );
        assert_eq!(shared.admission.stats().refused_per_client, 1);

        // One existing socket still serves cleanly, freeing its slot.
        let mut first = held.remove(0);
        write_all(
            &mut first,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut reply = Vec::new();
        while read_buf(&mut first, &mut reply).await.unwrap() > 0 {}
        assert!(String::from_utf8_lossy(&reply).ends_with("ok"));
    });
}

// =============================================================================
// 5. Zero false positives: SSE pauses > grace, slow upstream, fast 4 MiB Xfer
// =============================================================================

#[test]
fn zero_false_positives_sse_pauses_slow_upstream_and_fast_large_transfers() {
    block_on(async {
        let fx = tls_fixture("slow-zero-fp");
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let big_payload = Arc::new(vec![b'K'; 4 * 1024 * 1024]);
        let big_clone = Arc::clone(&big_payload);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = up_listener.accept().await {
                let big = Arc::clone(&big_clone);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let head_end = loop {
                        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if read_buf(&mut sock, &mut req).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&req[..head_end]);
                    let line = head.lines().next().unwrap_or("");
                    if line.contains("/sse") {
                        let _ = write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                        // 4 events separated by 450ms (> 300ms grace!), total 1.35s >> grace.
                        for idx in 0..4 {
                            if idx > 0 {
                                tokio::time::sleep(Duration::from_millis(450)).await;
                            }
                            let ev = format!("data: event-{idx}\n\n");
                            let chunk = format!("{:x}\r\n{ev}\r\n", ev.len());
                            if write_all(&mut sock, chunk.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                        let _ = write_all(&mut sock, b"0\r\n\r\n").await;
                    } else if line.contains("/slow-think") {
                        // Upstream thinks for 450ms (> 300ms grace) before sending headers.
                        tokio::time::sleep(Duration::from_millis(450)).await;
                        let _ = write_all(
                            &mut sock,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nthought",
                        )
                        .await;
                    } else if line.contains("/download") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            big.len()
                        );
                        let _ = write_all(&mut sock, hdr.as_bytes()).await;
                        let _ = write_all(&mut sock, &big).await;
                    } else if line.contains("/upload") {
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (n, v) = l.split_once(':')?;
                                n.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut got = req.len() - head_end;
                        let mut tmp = vec![0u8; 64 * 1024];
                        while got < cl {
                            let n = read_slice(&mut sock, &mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            got += n;
                        }
                        let body = format!("up={got}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = write_all(&mut sock, resp.as_bytes()).await;
                    }
                });
            }
        });

        // bodyIdle = 600ms -> grace = 300ms, minBodyRate = 8KiB/s.
        let cfg_plain = format!(
            "{{\n  access_log off\n  timeouts {{\n    readHeader 2s\n    bodyIdle 600ms\n    idle 10s\n    minBodyRate 8KiB/s\n  }}\n}}\n\
             http://localhost:8080 {{\n  proxy {up_addr} {{\n    timeout {{\n      responseHeader 2s\n      idle 2s\n    }}\n  }}\n}}\n"
        );
        let (_, addr, _stop) = start_plain(&cfg_plain).await;

        // (a) SSE stream pausing 450ms (> 300ms grace) between 15-byte events over H1.
        let mut sse = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut sse,
            b"GET /sse HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut sse_reply = Vec::new();
        while read_buf(&mut sse, &mut sse_reply).await.unwrap() > 0 {}
        let sse_text = String::from_utf8_lossy(&sse_reply);
        assert!(sse_text.starts_with("HTTP/1.1 200"), "{sse_text}");
        for idx in 0..4 {
            assert!(
                sse_text.contains(&format!("data: event-{idx}\n\n")),
                "missing SSE event {idx}: {sse_text}"
            );
        }

        // (b) SSE stream pausing 450ms (> 300ms grace) over real TLS+ALPN HTTP/2.
        let cfg_tls = format!(
            "{{\n  access_log off\n  https_port 8443\n  timeouts {{\n    readHeader 2s\n    bodyIdle 600ms\n    idle 10s\n    minBodyRate 8KiB/s\n  }}\n}}\n\
             localhost {{\n  tls {} {}\n  proxy {up_addr} {{\n    timeout {{\n      responseHeader 2s\n      idle 2s\n    }}\n  }}\n}}\n",
            fx.cert_path.display(),
            fx.key_path.display(),
        );
        let (_, tls_addr, _tls_stop, _) = start_tls(&cfg_tls).await;
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let mut tls = caph_tls::stream::connect(
            tcp,
            Arc::clone(&fx.h2_client),
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(PREFACE);
        h2frame::settings(&mut wire, &[]);
        let block = encode_h2_headers(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/sse"),
        ]);
        h2frame::headers(&mut wire, 1, &block, true, 16_384);
        write_all(&mut tls, &wire).await.unwrap();
        flush(&mut tls).await.unwrap();

        let mut h2_raw = Vec::new();
        let mut h2_body = Vec::new();
        let mut h2_status = None;
        let mut h2_end = false;
        let deadline = Instant::now() + Duration::from_secs(4);
        while !h2_end && Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(2), read_buf(&mut tls, &mut h2_raw))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {
                    h2_body.clear();
                    for (kind, flags, stream, payload) in parse_h2_frames(&h2_raw) {
                        if stream != 1 {
                            continue;
                        }
                        if kind == h2frame::HEADERS {
                            h2_status = decode_h2_status(&payload);
                        } else if kind == h2frame::DATA {
                            h2_body.extend_from_slice(&payload);
                            if (flags & h2frame::END_STREAM) != 0 {
                                h2_end = true;
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
        assert_eq!(h2_status, Some(200));
        assert!(h2_end, "H2 SSE stream must finish with END_STREAM");
        let h2_text = String::from_utf8_lossy(&h2_body);
        for idx in 0..4 {
            assert!(
                h2_text.contains(&format!("data: event-{idx}\n\n")),
                "missing H2 SSE event {idx}: {h2_text}"
            );
        }

        // (c) Slow upstream header think time (450ms > 300ms grace).
        let mut think = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut think,
            b"GET /slow-think HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut think_reply = Vec::new();
        while read_buf(&mut think, &mut think_reply).await.unwrap() > 0 {}
        assert!(String::from_utf8_lossy(&think_reply).ends_with("thought"));

        // (d) Fast 4 MiB download completes intact.
        let mut dl = TcpStream::connect(addr).await.unwrap();
        write_all(
            &mut dl,
            b"GET /download HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut dl_reply = Vec::with_capacity(big_payload.len() + 256);
        while read_buf(&mut dl, &mut dl_reply).await.unwrap() > 0 {}
        let split = dl_reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(&dl_reply[split + 4..], big_payload.as_slice());

        // (e) Fast 4 MiB upload completes intact.
        let mut ul = TcpStream::connect(addr).await.unwrap();
        let ul_head = format!(
            "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            big_payload.len()
        );
        write_all(&mut ul, ul_head.as_bytes()).await.unwrap();
        write_all(&mut ul, &big_payload).await.unwrap();
        let mut ul_reply = Vec::new();
        while read_buf(&mut ul, &mut ul_reply).await.unwrap() > 0 {}
        assert!(
            String::from_utf8_lossy(&ul_reply).ends_with(&format!("up={}", big_payload.len())),
            "4 MiB upload failed: {}",
            String::from_utf8_lossy(&ul_reply)
        );
    });
}
