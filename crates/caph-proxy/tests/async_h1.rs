//! End-to-end regressions for HTTP/1.1 async hardening:
//! - TLS -> plain -> TLS mode switch stops and awaits the QUIC endpoint so the
//!   UDP port actually closes in plain mode and rebinds cleanly on return to
//!   TLS, serving real QUIC packets in both TLS phases.
//! - 103 Early Hints over TLS flushes immediately before the upstream sends
//!   the final response head.

mod common;

use std::{
    io,
    net::{Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use caph_codec::base64::pem;
use caph_http::io::{flush, read_buf, write_all};
use caph_proxy::{Listeners, Shared, accept_loop};
use caph_tls::selfsigned;
use common::{block_on, site};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{oneshot, watch},
};

/// Picks a port whose dual-stack `[::]:port` TCP and UDP sockets are both free
/// simultaneously, avoiding collisions with IPv4-only/IPv6-only sockets.
fn free_dual_stack_port(exclude: Option<u16>) -> u16 {
    for _ in 0..64 {
        let tcp = TcpSocket::new_v6().unwrap();
        caph_sys::set_ipv6_only(tcp.as_raw_fd(), false).unwrap();
        tcp.bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
            .unwrap();
        let port = tcp.local_addr().unwrap().port();
        if exclude == Some(port) {
            continue;
        }
        if let Ok(udp) = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port)) {
            drop(udp);
            drop(tcp);
            return port;
        }
    }
    panic!("could not find a free dual-stack TCP+UDP port");
}

/// Sends a padded QUIC long-header packet with an unsupported version to `port`
/// and verifies the endpoint replies with a RFC 9000 Version Negotiation
/// packet advertising QUIC v1 (`0x00000001`).
async fn probe_quic_endpoint(port: u16) {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut probe = vec![0u8; 1200];
    probe[0] = 0xc0; // long header form (bit 7 = 1, fixed bit = 1)
    probe[1..5].copy_from_slice(&0xbaad_f00du32.to_be_bytes()); // unsupported version
    probe[5] = 8; // DCID length
    probe[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    probe[14] = 8; // SCID length
    probe[15..23].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
    client.send_to(&probe, ("127.0.0.1", port)).await.unwrap();
    let mut reply = [0u8; 256];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut reply))
        .await
        .expect("QUIC endpoint must answer Version Negotiation probe")
        .unwrap();
    assert!(n >= 27, "short Version Negotiation packet: {n}");
    assert_ne!(reply[0] & 0x80, 0, "expected QUIC long header");
    assert_eq!(&reply[1..5], &[0, 0, 0, 0], "expected version 0 (VN)");
    // After header + DCID + SCID come 4-byte supported versions; v1 must appear.
    let dcid_len = usize::from(reply[5]);
    let dcid = &reply[6..6 + dcid_len];
    let scid_len = usize::from(reply[6 + dcid_len]);
    let scid = &reply[7 + dcid_len..7 + dcid_len + scid_len];
    assert_eq!(dcid, &[9, 10, 11, 12, 13, 14, 15, 16]);
    assert_eq!(scid, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let versions = &reply[7 + dcid_len + scid_len..n];
    assert!(
        versions
            .as_chunks::<4>()
            .0
            .iter()
            .any(|v| v == &[0, 0, 0, 1]),
        "QUIC v1 missing from Version Negotiation: {versions:02x?}"
    );
}

fn config(text: &str) -> caph_config::Config {
    caph_config::load_str("Caphfile", text, &|_| None).unwrap()
}

#[test]
fn tls_plain_tls_mode_switch_rebinds_quic_cleanly() {
    let site = site("async-h1-mode");
    let d = site.0.display();
    block_on(async {
        let main = free_dual_stack_port(None);
        let redirect = free_dual_stack_port(Some(main));
        let tls = format!(
            "{{\n  http_port {redirect}\n}}\nhttps://localhost:{main} {{\n  tls {d}/cert.pem {d}/key.pem\n  respond \"tls\"\n}}\n"
        );
        let plain = format!(
            "{{\n  http_port {redirect}\n}}\nhttp://localhost:{main} {{\n  respond \"plain\"\n}}\n"
        );
        let shared = Shared::new(config(&tls)).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        assert!(
            shared.alt_svc(main).is_some(),
            "TLS listener must bind QUIC and publish Alt-Svc"
        );
        assert_eq!(
            std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, main))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse,
            "UDP socket must be bound while in TLS mode"
        );
        probe_quic_endpoint(main).await;

        // Mode switch TLS -> plain must stop and await `active.quic` so the
        // UDP socket is already closed before `reload` returns.
        listeners.reload(&shared, config(&plain)).await.unwrap();
        assert!(
            shared.alt_svc(main).is_none(),
            "plain mode switch must clear Alt-Svc"
        );
        let probe_bind = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, main))
            .expect("UDP socket must be closed immediately after plain mode switch");
        drop(probe_bind);

        // Immediate mode switch plain -> TLS must rebind QUIC without EADDRINUSE
        // and serve QUIC packets again.
        listeners.reload(&shared, config(&tls)).await.unwrap();
        assert!(
            shared.alt_svc(main).is_some(),
            "returning to TLS must rebind QUIC cleanly"
        );
        assert_eq!(
            std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, main))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse,
            "UDP socket must be bound again after returning to TLS"
        );
        probe_quic_endpoint(main).await;
    });
}

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn tls_early_hints_flush_before_upstream_final_head() {
    block_on(async {
        let dir = TempDir(std::env::temp_dir().join(format!(
            "caph-async-h1-tls-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let issued = selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
        std::fs::write(dir.0.join("cert.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
        std::fs::write(dir.0.join("key.pem"), pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(issued.cert_der)).unwrap();

        let (release_tx, release_rx) = oneshot::channel::<()>();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                assert!(read_buf(&mut stream, &mut req).await.unwrap() > 0);
            }
            write_all(
                &mut stream,
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
            )
            .await
            .unwrap();
            flush(&mut stream).await.unwrap();
            // Hold the final response until the TLS client actually receives 103.
            release_rx.await.unwrap();
            write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone",
            )
            .await
            .unwrap();
            flush(&mut stream).await.unwrap();
        });

        let d = dir.0.display();
        let cfg = config(&format!(
            "{{\n  access_log off\n  https_port 8443\n}}\nhttps://localhost:8443 {{\n  tls {d}/cert.pem {d}/key.pem\n  proxy {up_addr}\n}}\n"
        ));
        let shared = Shared::new(cfg).unwrap();
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(accept_loop(Arc::clone(&shared), front, 8443, true, stopped));

        let client_cfg = caph_tls::config::client_config(roots, &[b"http/1.1"]).unwrap();
        let tcp = TcpStream::connect(front_addr).await.unwrap();
        let mut tls =
            caph_tls::connect(tcp, client_cfg, ServerName::try_from("localhost").unwrap())
                .await
                .unwrap();
        write_all(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        flush(&mut tls).await.unwrap();

        // 103 Early Hints must arrive while the upstream is still blocked.
        let mut early = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !early.windows(4).any(|w| w == b"\r\n\r\n") {
                assert!(read_buf(&mut tls, &mut early).await.unwrap() > 0);
            }
        })
        .await
        .expect("103 Early Hints must flush before final response head");
        let early_text = String::from_utf8_lossy(&early);
        assert!(
            early_text.starts_with("HTTP/1.1 103 Early Hints\r\n")
                && early_text.contains("Link: </style.css>; rel=preload\r\n"),
            "{early_text}"
        );

        // Now allow the upstream to finish the 200 OK response.
        release_tx.send(()).unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while read_buf(&mut tls, &mut rest).await.unwrap() > 0 {}
        })
        .await
        .expect("final response completes");
        let rest_text = String::from_utf8_lossy(&rest);
        assert!(
            rest_text.starts_with("HTTP/1.1 200 OK\r\n") && rest_text.ends_with("\r\n\r\ndone"),
            "{rest_text}"
        );

        drop(tls);
        drop(stop);
        for _ in 0..50 {
            if shared.connections.load(Ordering::Relaxed) == 0 && shared.admission.open() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
        assert_eq!(shared.admission.open(), 0);
    });
}
