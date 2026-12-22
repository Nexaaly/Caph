//! Static files for the `files` directive, on std only.
//!
//! - [`resolve`]: request path to an open file: `try` candidates, index files,
//!   Caddy's canonical-URI redirects, precompressed sidecars, and symlink
//!   containment under the root.
//! - [`conditional`]: validators, the RFC 9110 precondition order, byte ranges.
//! - [`mime`]: content types by extension.
//!
//! Serving the bytes (streaming, HEAD, header rules) lives in
//! `caph-proxy/src/files.rs`; this crate decides *what* to serve.

pub mod conditional;
pub mod mime;
pub mod resolve;

pub use conditional::{Conditions, Outcome, Validators};
pub use resolve::{FileIdentity, OpenFile, Options, Resolution, ResolvedWithSidecar};
