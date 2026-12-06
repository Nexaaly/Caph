//! rustls configurations: the one server config the process shares, client
//! configs for outbound TLS, and the system root store.

use std::{path::Path, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, pem::PemObject},
    server::ServerSessionMemoryCache,
};

use crate::store::CertStore;

/// TLS 1.3 and 1.2 with rustls's safe defaults on aws-lc-rs, which prefer
/// the X25519MLKEM768 post-quantum hybrid (RFC 10024). 0-RTT stays off
/// (RFC 8470), tickets rotate automatically, and certificates come from
/// `store`, which reloads swap without rebuilding this config.
pub fn server_config(
    store: Arc<CertStore>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(store);
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.ticketer = aws_lc_rs::Ticketer::new()?;
    config.session_storage = ServerSessionMemoryCache::new(32 * 1024);
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// The config for QUIC (RFC 9001): TLS 1.3 only (section 4.2), ALPN `h3`
/// only (RFC 9114 section 3.2), no early data, and the same certificate
/// store as TCP, so a reload or renewal reaches both at once.
pub fn quic_server_config(store: Arc<CertStore>) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(store);
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.ticketer = aws_lc_rs::Ticketer::new()?;
    config.session_storage = ServerSessionMemoryCache::new(32 * 1024);
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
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
