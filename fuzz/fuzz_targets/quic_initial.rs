//! A client's Initial packets (RFC 9000 section 17.2.2), the part of QUIC
//! anyone on the internet can send before proving anything: frames from the
//! fuzzer, optionally after a real ClientHello, sealed with the Initial keys
//! every client derives from the destination connection ID, into a server
//! connection (caph-quic `conn`).
#![no_main]

use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use caph_fuzz::Bytes;
use caph_quic::{
    conn::{Config, Connection},
    crypto, frame,
    packet::{self, ConnectionId, Kind},
    params::TransportParams,
};
use caph_tls::{CertStore, Certs, selfsigned, store::certified_key};
use libfuzzer_sys::fuzz_target;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    quic::Version,
};

struct Setup {
    config: Arc<Config>,
    client_hello: Vec<u8>,
}

static SETUP: LazyLock<Setup> = LazyLock::new(|| {
    let store = Arc::new(CertStore::new());
    let issued = selfsigned::generate(&["quic.test"], Duration::from_secs(3600), &[]).unwrap();
    let key = certified_key(
        vec![CertificateDer::from(issued.cert_der)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
    )
    .unwrap();
    let mut certs = Certs::default();
    certs.insert("quic.test", key);
    store.replace_files(certs);
    let server = caph_tls::config::server_config(store, &[b"h3"]).unwrap();
    let client = caph_tls::config::client_config(RootCertStore::empty(), &[b"h3"]).unwrap();
    let mut params = Vec::new();
    TransportParams {
        initial_source_connection_id: Some(scid()),
        initial_max_data: 1 << 20,
        initial_max_stream_data_bidi_local: 1 << 20,
        initial_max_stream_data_uni: 1 << 16,
        initial_max_streams_uni: 3,
        max_idle_timeout: 10_000,
        ..TransportParams::default()
    }
    .encode(&mut params);
    let name = ServerName::try_from("quic.test").unwrap();
    let mut tls = rustls::quic::ClientConnection::new(client, Version::V1, name, params).unwrap();
    let mut client_hello = Vec::new();
    tls.write_hs(&mut client_hello);
    Setup {
        config: Arc::new(Config::new(server)),
        client_hello,
    }
});

fn dcid() -> ConnectionId {
    ConnectionId::new(&[0x11; 8]).unwrap()
}

fn scid() -> ConnectionId {
    ConnectionId::new(&[0x22; 8]).unwrap()
}

fuzz_target!(|data: &[u8]| {
    let setup = &*SETUP;
    let now = Instant::now();
    let remote: SocketAddr = "192.0.2.7:4433".parse().unwrap();
    let local = ConnectionId::new(&[0x33; 8]).unwrap();
    let Ok(mut conn) = Connection::new(
        Arc::clone(&setup.config),
        remote,
        dcid(),
        scid(),
        local,
        now,
    ) else {
        return;
    };
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .unwrap();
    let keys = suite.keys(dcid().as_slice(), rustls::Side::Client, Version::V1);
    let mut bytes = Bytes::new(data);
    let with_hello = bytes.u8().is_some_and(|b| b & 1 == 1);
    let mut pn = 0u64;
    let mut out = Vec::new();
    while let Some(frames) = bytes.chunk16() {
        let mut datagram = Vec::with_capacity(1300);
        let (length_at, pn_at) =
            packet::write_long_header(&mut datagram, Kind::Initial, &dcid(), &scid(), pn, 2);
        let header_end = datagram.len();
        if pn == 0 && with_hello {
            frame::write_crypto(&mut datagram, 0, &setup.client_hello);
        }
        datagram.extend_from_slice(frames);
        // Clients pad Initial datagrams to 1200 bytes (section 14.1).
        let padded = 1200 - crypto::TAG_LEN;
        if datagram.len() < padded {
            datagram.resize(padded, 0);
        }
        let length = datagram.len() - pn_at + crypto::TAG_LEN;
        if length >= 16_384 {
            break;
        }
        packet::patch_length(&mut datagram, length_at, length);
        crypto::seal(
            &mut datagram,
            0,
            pn_at,
            header_end,
            pn,
            keys.local.packet.as_ref(),
            keys.local.header.as_ref(),
        );
        conn.handle_datagram(remote, &mut datagram, now);
        for _ in 0..16 {
            out.clear();
            if conn.poll_transmit(now, &mut out).is_none() {
                break;
            }
        }
        pn += 1;
        if conn.is_closed() {
            break;
        }
    }
    conn.handle_timeout(now + Duration::from_secs(30));
    out.clear();
    let _ = conn.poll_transmit(now + Duration::from_secs(30), &mut out);
});
