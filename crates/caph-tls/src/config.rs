//! rustls configurations: the one server config the process shares, client
//! configs for outbound TLS, and the system root store.

use std::{path::Path, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, pem::PemObject},
    server::{ProducesTickets, ServerSessionMemoryCache},
};

use crate::store::CertStore;

/// Builds a session ticket generator that can be shared across multiple
/// [`ServerConfig`] instances so TLS clients keep resuming sessions smoothly.
pub fn shared_ticketer() -> Result<Arc<dyn ProducesTickets>, String> {
    aws_lc_rs::Ticketer::new().map_err(|e| e.to_string())
}

fn build_server_config(
    store: Arc<CertStore>,
    alpn: &[&[u8]],
    ticketer: Arc<dyn ProducesTickets>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(store);
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.ticketer = ticketer;
    config.session_storage = ServerSessionMemoryCache::new(32 * 1024);
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// TLS 1.3 and 1.2 with rustls's safe defaults on aws-lc-rs, which prefer
/// the X25519MLKEM768 post-quantum hybrid (RFC 10024). 0-RTT stays off
/// (RFC 8470), tickets rotate automatically, and certificates come from
/// `store`, which reloads swap without rebuilding this config.
pub fn server_config(
    store: Arc<CertStore>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, rustls::Error> {
    build_server_config(store, alpn, aws_lc_rs::Ticketer::new()?)
}

/// Same as [`server_config`], using a caller provided session ticketer
/// (typically from [`shared_ticketer`]) shared across listeners or reloads.
pub fn server_config_with_ticketer(
    certs: Arc<CertStore>,
    alpn: &[&[u8]],
    ticketer: Arc<dyn ProducesTickets>,
) -> Result<Arc<ServerConfig>, String> {
    build_server_config(certs, alpn, ticketer).map_err(|e| e.to_string())
}

fn build_quic_server_config(
    store: Arc<CertStore>,
    ticketer: Arc<dyn ProducesTickets>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(store);
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.ticketer = ticketer;
    config.session_storage = ServerSessionMemoryCache::new(32 * 1024);
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// The config for QUIC (RFC 9001): TLS 1.3 only (section 4.2), ALPN `h3`
/// only (RFC 9114 section 3.2), no early data, and the same certificate
/// store as TCP, so a reload or renewal reaches both at once.
pub fn quic_server_config(store: Arc<CertStore>) -> Result<Arc<ServerConfig>, rustls::Error> {
    build_quic_server_config(store, aws_lc_rs::Ticketer::new()?)
}

/// Same as [`quic_server_config`], using a caller provided session ticketer
/// (typically from [`shared_ticketer`]).
pub fn quic_server_config_with_ticketer(
    certs: Arc<CertStore>,
    ticketer: Arc<dyn ProducesTickets>,
) -> Result<Arc<ServerConfig>, String> {
    build_quic_server_config(certs, ticketer).map_err(|e| e.to_string())
}

pub fn client_config(
    roots: RootCertStore,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// The operating system's trusted CAs, read from the usual bundle locations
/// (`$SSL_CERT_FILE` first). An empty store is an error: every outbound TLS
/// connection would fail anyway, so failing early is clearer.
pub fn system_roots() -> Result<RootCertStore, String> {
    let candidates = std::env::var("SSL_CERT_FILE").into_iter().chain(
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ]
        .map(String::from),
    );
    for path in candidates {
        let Ok(pem) = std::fs::read(Path::new(&path)) else {
            continue;
        };
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
            .filter_map(Result::ok)
            .collect();
        let mut roots = RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(certs);
        if added > 0 {
            return Ok(roots);
        }
    }
    Err("no trusted CA bundle found; set SSL_CERT_FILE".into())
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, sync::Arc, time::Duration};

    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConnection,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };

    use super::{quic_server_config_with_ticketer, server_config_with_ticketer, shared_ticketer};
    use crate::{CertStore, Certs, selfsigned, store::certified_key};

    fn drive_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                server.read_tls(&mut Cursor::new(&buf)).unwrap();
                server.process_new_packets()?;
            }
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                client.read_tls(&mut Cursor::new(&buf)).unwrap();
                client.process_new_packets()?;
            }
        }
        Ok(())
    }

    #[test]
    fn shared_ticketer_builds_tcp_and_quic_server_configs() {
        let store = Arc::new(CertStore::new());
        let issued =
            selfsigned::generate(&["ticket.test"], Duration::from_secs(3600), &[]).unwrap();
        let cert_der = CertificateDer::from(issued.cert_der);
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let key = certified_key(
            vec![cert_der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap();
        let mut certs = Certs::default();
        certs.insert("ticket.test", Arc::clone(&key));
        certs.set_default(Arc::clone(&key));
        store.replace_files(certs);

        let ticketer = shared_ticketer().unwrap();
        let tcp = server_config_with_ticketer(
            Arc::clone(&store),
            &[b"h2", b"http/1.1"],
            Arc::clone(&ticketer),
        )
        .unwrap();
        assert_eq!(
            tcp.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(tcp.max_early_data_size, 0);

        let quic =
            quic_server_config_with_ticketer(Arc::clone(&store), Arc::clone(&ticketer)).unwrap();
        assert_eq!(quic.alpn_protocols, vec![b"h3".to_vec()]);
        assert_eq!(quic.max_early_data_size, 0);

        // Verify a real handshake with `enable_sni = false` fails when no
        // default cert is configured, and succeeds once a default cert is set.
        let store_no_default = Arc::new(CertStore::new());
        let mut no_default_certs = Certs::default();
        no_default_certs.insert("ticket.test", key);
        store_no_default.replace_files(no_default_certs);
        let tcp_no_default =
            server_config_with_ticketer(store_no_default, &[b"http/1.1"], ticketer).unwrap();

        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_cfg.enable_sni = false;
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client_cfg = Arc::new(client_cfg);

        let mut client_fail = ClientConnection::new(
            Arc::clone(&client_cfg),
            ServerName::try_from("ticket.test").unwrap(),
        )
        .unwrap();
        let mut server_fail = ServerConnection::new(tcp_no_default).unwrap();
        assert!(drive_handshake(&mut client_fail, &mut server_fail).is_err());

        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("ticket.test").unwrap())
                .unwrap();
        let mut server = ServerConnection::new(tcp).unwrap();
        drive_handshake(&mut client, &mut server).unwrap();
        assert_eq!(server.server_name(), None);
        assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));
    }
}
