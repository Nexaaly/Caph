//! HTTP protocol code: everything about bytes on the wire, nothing about routing.
//!
//! - [`buf`]: the per-connection receive buffer with a read cursor.
//! - [`h1`]: HTTP/1.1 heads, bodies and serialization (RFC 9112).
//! - [`h2`]: HTTP/2 framing, streams and flow control, sans-IO (RFC 9113).
//! - [`h3`]: HTTP/3 frames, control streams and requests over QUIC stream
//!   bytes, sans-IO (RFC 9114).
//! - [`hpack`]: HTTP/2 header compression (RFC 7541).
//! - [`qpack`]: HTTP/3 field compression with a zero-capacity table (RFC 9204).
//! - [`fields`]: request field-section rules shared by HTTP/2 and HTTP/3.
//! - [`uri`]: request-target parsing and fail-closed path canonicalization (RFC 3986).
//! - [`io`]: async read/write helpers and combinators (tokio without macros or io-util).
//! - `limit`: token buckets for what a peer may spend (resets, junk frames).
//! - [`status`]: reason phrases.
//!

pub mod buf;
pub mod fields;
pub mod h1;
pub mod h2;
pub mod h3;
pub mod hpack;
pub mod io;
mod limit;
pub mod qpack;
pub mod status;
pub mod uri;
