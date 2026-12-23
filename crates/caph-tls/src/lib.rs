//! TLS for Caph on rustls with aws-lc-rs.
//!
//! - [`stream`]: our async adapter (`TlsStream`, `accept`, `accept_with_prefix`, `connect`).
//! - [`store`]: certificates by SNI name, swapped atomically on reload.
//! - [`config`]: the shared server config, client configs, system roots.
//! - [`files`]: checks for certificates from `tls` files before they are served.
//! - [`selfsigned`]: self-signed certificates for tests.
//! - [`x509`]: validity window and DNS names of a certificate we hold.

pub mod config;
pub mod files;
pub mod selfsigned;
pub mod store;
pub mod stream;
pub mod x509;

pub use store::{CertStore, Certs};
pub use stream::{ClientTls, ServerTls, TlsStream, accept, accept_with_prefix, connect};
