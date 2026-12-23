//! Static files for the `files` directive, on std only.
//!
//! - [`resolve`]: request path to an open file: `try` candidates, index files,
//!   Caddy's canonical-URI redirects, precompressed sidecars, and symlink
//!   containment under the root.
//! - [`conditional`]: validators, the RFC 9110 precondition order, byte ranges.
//! - [`front`]: zero lock per worker static front cache and bounded
//!   `Accept-Encoding` memoizer.
//! - [`mime`]: content types by extension.
//!
//! Serving the bytes (streaming, HEAD, header rules) lives in
//! `caph-proxy/src/files/`; this crate decides *what* to serve.

pub mod conditional;
pub mod front;
pub mod mime;
pub mod resolve;

pub use conditional::{Conditions, Outcome, Validators};
pub use front::{
    ACCEPT_ENCODING_MEMO_SLOTS, AcceptEncodingMemo, CacheEpoch, Coding, CodingKey, CodingWeights,
    DEFAULT_MAX_STALE_AGE, DEFAULT_REVALIDATE_INTERVAL, FRONT_CACHE_SETS, FRONT_CACHE_SLOTS,
    FRONT_CACHE_WAYS, FrontKey, Lease, MAX_ACCEPT_ENCODING_MEMO_LEN, MAX_FRONT_CACHE_PATH,
    StaticFrontCache, hash_path,
};
pub use resolve::{FileIdentity, OpenFile, Options, Resolution, ResolvedWithSidecar};
