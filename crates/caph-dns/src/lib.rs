//! Authoritative DNS for a delegated ACME zone and a bounded stub resolver.
//! All names and messages are validated in `wire` before they reach policy.

pub mod answer;
pub mod resolve;
pub mod rrl;
pub mod server;
#[cfg(feature = "testing")]
pub mod testing;
pub mod wire;
