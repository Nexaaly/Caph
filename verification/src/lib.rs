//! Development-only Kani proofs over Caph's actual source modules.
//! The path attributes include production files without copying or changing
//! their implementations. No async runtime, cryptographic backend or OS
//! behavior is modeled. Each harness states its own input and loop bounds.

#![allow(dead_code)]

#[path = "../../crates/caph-quic/src/buf.rs"]
pub mod buf;
#[path = "../../crates/caph-codec/src/der.rs"]
pub mod der;
#[path = "../../crates/caph-http/src/h1/mod.rs"]
pub mod h1;
#[path = "../../crates/caph-http/src/hpack/mod.rs"]
pub mod hpack;
#[path = "../../crates/caph-http/src/status.rs"]
pub mod status;
#[path = "../../crates/caph-codec/src/time.rs"]
pub mod time;
#[path = "../../crates/caph-http/src/uri.rs"]
pub mod uri;
#[path = "../../crates/caph-quic/src/varint.rs"]
pub mod varint;

#[cfg(kani)]
mod proofs;
