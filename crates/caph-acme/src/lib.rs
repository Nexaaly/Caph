//! Automatic certificates over ACME (RFC 8555) with HTTP-01 validation and
//! renewal information (RFC 9773).
//!
//! - [`manager`]: the background task that issues, stores and renews
//!   certificates and installs them into the shared certificate store.
//! - `schedule`: when to renew, check and retry for one name.
//! - [`ari`]: when the CA wants a certificate renewed.
//! - [`protocol`]: one ACME session: account, order, challenges, finalize.
//! - [`challenge`]: key authorizations the HTTP listener serves for HTTP-01.
//! - [`jws`]: the account key and ES256 JWS signing (RFC 7515, 7518, 7638).
//! - [`csr`]: PKCS #10 certificate signing requests (RFC 2986).
//! - [`storage`]: account keys and certificates on disk, atomic and locked.
//! - [`client`]: the minimal HTTPS client ACME needs.

pub mod ari;
pub mod caa;
pub mod challenge;
pub mod client;
pub mod csr;
pub mod dns01;
pub mod jws;
pub mod manager;
pub mod protocol;
mod schedule;
mod state;
pub mod storage;
mod units;

pub use challenge::Challenges;
pub use manager::{CertStatus, DnsSettings, Manager, Readiness, Settings};
pub use storage::Storage;
pub use units::{bases as dns_bases, wildcard_bases as dns_wildcard_bases};
