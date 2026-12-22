//! QUIC transport, server side (RFC 9000, 9001, 9002), sans-IO.
//!
//! This crate never touches a socket or a clock: the endpoint is fed
//! datagrams with their arrival time and asked for datagrams to send and the
//! next deadline. `caph-proxy` owns the UDP socket and timers. TLS 1.3 comes
//! from `rustls::quic`, which hands us handshake bytes and packet keys.
//!
//! Layout, bottom up:
//! - `varint`, `packet`, `frame`: wire formats (RFC 9000 sections 16, 17, 19).
//! - `ranges`: sorted range sets for ACKs and stream reassembly.
//! - `error`: transport error codes (section 20).
//! - `params`: transport parameters (sections 7.4 and 18).
//! - `crypto`: packet protection and key updates (RFC 9001 sections 5, 6).
//! - `recovery`, `cc`: loss detection, RTT, NewReno and pacing (RFC 9002).
//! - `streams`: stream state, stream limits and flow control (sections 2-4).
//! - `cid`: our connection IDs and stateless reset tokens (section 5.1).
//! - `retry`: stateless Retry packets, integrity tags, and single-use tokens
//!   (sections 8.1.2, 8.1.4, 17.2.5; RFC 9001 section 5.8).
//! - `conn`: one connection's state machine, tying all of the above together.
//! - `endpoint`: routing datagrams to connections, Version Negotiation,
//!   stateless Retry, and stateless resets (sections 5.2, 6, 8.1.2, 10.3).

// Ranges of packet numbers and stream offsets are the domain here, so a
// one-element list of ranges is exactly what is meant.
#![allow(clippy::single_range_in_vec_init)]

pub(crate) mod buf;
pub mod cc;
pub mod cid;
pub mod conn;
pub mod crypto;
pub mod endpoint;
pub mod error;
pub mod frame;
pub mod packet;
pub mod params;
pub mod ranges;
pub mod recovery;
pub mod retry;
pub mod streams;
pub mod varint;
