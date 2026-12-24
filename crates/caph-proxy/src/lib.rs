//! The proxy engine: accept connections, route requests, forward them.
//!
//! - [`listeners`]: the bound sockets per port, reconciled on reload.
//! - [`local`]: responses we generate (`respond`, `redirect`, errors).
//! - [`module`]: in-process Rust request handler modules (`module`).
//! - [`server`]: accept loops, the per-connection keep-alive loop, routing.
//! - [`admission`]: caps on open client connections, in total and per client.
//! - [`tls_admission`]: per-worker two-stage admission control for TLS handshakes.
//! - [`ratelimit`]: per-visitor HTTP request rate limiting (`rateLimit`).
//! - [`slow`]: zero-allocation sustained body rate watch (`RateWatch`) and slow-attack defense.
//! - [`forward`]: the `proxy` handler (upstream exchange, pooling).
//! - [`acquire`]: choosing and connecting to an upstream for one request, retries.
//! - [`pump`]: streaming one body between client and upstream (framing, compression, splice).
//! - [`splice`]: zero-copy body relay (splice(2)) for plain HTTP/1.x clients.
//! - [`encode`]: `encode` negotiation, header changes and compressed streams.
//! - [`files`]: the `files` handler (static files, conditional and range requests).
//! - [`upstream`]: resolution and connection pools.
//! - [`balance`]: choosing an upstream (round robin, weighted, hashing, p2c-EWMA...).
//! - [`upconn`]: one upstream connection, plain or TLS, and its TLS settings.
//! - [`health`]: passive upstream health (a circuit breaker on connect and gateway failures).
//! - [`checks`]: active health checks (`health /path`), per upstream and settings.
//! - [`runtime`]: the live config snapshot and reload.
//! - [`headers`]: which fields cross the proxy and how.
//! - [`local`]: responses we generate (`respond`, `redirect`, errors).
//! - [`downstream`]: the protocol-neutral client side handlers write to.
//! - [`conn`]: HTTP/1.x client connections (head reading, `Downstream`).
//! - [`h2`]: HTTP/2 client connections (the driver).
//! - [`h2up`]: HTTP/2 to upstreams (gRPC): pooled multiplexed connections, full-duplex streams.
//! - [`h3`]: HTTP/3 over QUIC (the UDP endpoint and connection drivers).
//! - [`mux`]: one stream of an HTTP/2 or HTTP/3 connection as a `Downstream`.
//! - [`supervise`]: restarts long-lived background tasks that panic.
//! - [`workers`]: thread-per-core runtimes that own their connections.
//! - [`websocket`]: the handshake key the proxy makes for HTTP/2 and HTTP/3 WebSocket clients.
//!
//! The request lifecycle is described step by step in ARCHITECTURE.md.

pub mod acquire;
pub mod admission;
pub mod balance;
mod cache;
pub mod checks;
pub mod conn;
pub mod dns;
pub mod downstream;
pub mod encode;
pub mod files;
pub mod forward;
mod h1_reactor;
mod h1_turn;
mod h1up;
pub mod h2;
pub mod h2up;
pub mod h3;
pub mod headers;
pub mod health;
mod idle;
pub mod listeners;
pub mod local;
pub mod module;
pub mod mux;
mod mux_io;
pub mod pump;
pub mod ratelimit;
pub mod runtime;
pub mod server;
pub mod slow;
pub mod splice;
pub mod supervise;
pub mod tls_admission;
pub mod upconn;
pub mod upstream;
pub mod websocket;
pub mod workers;

pub use idle::parked;
pub use listeners::{Listeners, bind};
pub use module::{Module, ModuleHeaders, ModuleRegistry, ModuleRequest, ModuleResponse};
pub use runtime::{PortTls, Shared, watch_tls_files};
pub use server::{accept_loop, serve_connection};
