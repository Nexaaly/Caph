//! TLS for Caph on rustls with aws-lc-rs.
//!
//! - [`stream`]: our async adapter (`TlsStream`, `accept`, `accept_with_prefix`, `connect`).
//! - [`ktls`]: Linux kTLS offload, unbuffered fallback, and `ServerTcpTls`.
//! - [`raw_rustls`]: nonblocking `rustls::ServerConnection` + gather sink for direct `epoll` reactors.
//! - [`store`]: certificates by SNI name, swapped atomically on reload.
//! - [`config`]: the shared server config, client configs, system roots.
//! - [`files`]: checks for certificates from `tls` files before they are served.
//! - [`selfsigned`]: self-signed certificates for tests.
//! - [`x509`]: validity window and DNS names of a certificate we hold.

pub mod config;
pub mod files;
pub mod ktls;
pub mod raw_rustls;
pub mod selfsigned;
pub mod store;
pub mod stream;
pub mod x509;

pub use ktls::{
    KEY_UPDATE_RECORD_LIMIT, KtlsStream, RawKtlsStream, ServerTcpTls, UnbufferedServerTls,
    accept_tcp, accept_tcp_with_prefix, ktls_opt_in,
};
pub use raw_rustls::{
    GatherSlab, GatherSocketSink, H2_TLS_CIPHER_SLAB, RawRustlsStream, TlsReadEvent,
};
pub use store::{CertStore, Certs};
pub use stream::{ClientTls, ServerTls, TlsStream, accept, accept_with_prefix, connect};
