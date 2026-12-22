//! HTTP/3 (RFC 9114), server side, sans-IO over QUIC stream bytes: the
//! caller feeds what each stream received and applies the [`Action`]s this
//! returns (stream writes and aborts); requests come out as [`Event`]s. The
//! QUIC transport lives in `caph-quic`, the async driver in `caph-proxy`.
//!
//! - [`frame`]: frame layout, an incremental per-stream frame reader, and
//!   writers.
//! - [`server`]: the connection: control and QPACK streams, SETTINGS,
//!   GOAWAY, and each request stream's state machine. Field sections go
//!   through `crate::qpack` and `crate::fields`, the same request rules as
//!   HTTP/2.

pub mod fast;
pub mod frame;
pub mod server;

pub use fast::{FastH3Method, FastH3Request, validate_fast_h3_request};
pub use frame::{
    encode_data_frame_prefix, encode_headers_frame_prefix, write_stateless_headers,
    write_stateless_response,
};
pub use server::{Action, Config, Connection, Event};

/// Section 8.1 error codes.
pub mod code {
    pub const NO_ERROR: u64 = 0x100;
    pub const GENERAL_PROTOCOL_ERROR: u64 = 0x101;
    pub const INTERNAL_ERROR: u64 = 0x102;
    pub const STREAM_CREATION_ERROR: u64 = 0x103;
    pub const CLOSED_CRITICAL_STREAM: u64 = 0x104;
    pub const FRAME_UNEXPECTED: u64 = 0x105;
    pub const FRAME_ERROR: u64 = 0x106;
    pub const EXCESSIVE_LOAD: u64 = 0x107;
    pub const ID_ERROR: u64 = 0x108;
    pub const SETTINGS_ERROR: u64 = 0x109;
    pub const MISSING_SETTINGS: u64 = 0x10a;
    pub const REQUEST_REJECTED: u64 = 0x10b;
    pub const REQUEST_CANCELLED: u64 = 0x10c;
    pub const REQUEST_INCOMPLETE: u64 = 0x10d;
    pub const MESSAGE_ERROR: u64 = 0x10e;
    pub const CONNECT_ERROR: u64 = 0x10f;
    pub const VERSION_FALLBACK: u64 = 0x110;
}

/// The name of an HTTP/3 or QPACK error code, for logs.
pub fn code_name(value: u64) -> &'static str {
    match value {
        code::NO_ERROR => "H3_NO_ERROR",
        code::GENERAL_PROTOCOL_ERROR => "H3_GENERAL_PROTOCOL_ERROR",
        code::INTERNAL_ERROR => "H3_INTERNAL_ERROR",
        code::STREAM_CREATION_ERROR => "H3_STREAM_CREATION_ERROR",
        code::CLOSED_CRITICAL_STREAM => "H3_CLOSED_CRITICAL_STREAM",
        code::FRAME_UNEXPECTED => "H3_FRAME_UNEXPECTED",
        code::FRAME_ERROR => "H3_FRAME_ERROR",
        code::EXCESSIVE_LOAD => "H3_EXCESSIVE_LOAD",
        code::ID_ERROR => "H3_ID_ERROR",
        code::SETTINGS_ERROR => "H3_SETTINGS_ERROR",
        code::MISSING_SETTINGS => "H3_MISSING_SETTINGS",
        code::REQUEST_REJECTED => "H3_REQUEST_REJECTED",
        code::REQUEST_CANCELLED => "H3_REQUEST_CANCELLED",
        code::REQUEST_INCOMPLETE => "H3_REQUEST_INCOMPLETE",
        code::MESSAGE_ERROR => "H3_MESSAGE_ERROR",
        code::CONNECT_ERROR => "H3_CONNECT_ERROR",
        code::VERSION_FALLBACK => "H3_VERSION_FALLBACK",
        crate::qpack::code::DECOMPRESSION_FAILED => "QPACK_DECOMPRESSION_FAILED",
        crate::qpack::code::ENCODER_STREAM_ERROR => "QPACK_ENCODER_STREAM_ERROR",
        crate::qpack::code::DECODER_STREAM_ERROR => "QPACK_DECODER_STREAM_ERROR",
        v if is_reserved(v) => "reserved (treated as H3_NO_ERROR)",
        _ => "unknown",
    }
}

/// Codes a peer only sends when it believes we broke HTTP/3 or QPACK: seen
/// in a peer's CONNECTION_CLOSE, they point at a bug of ours.
pub fn blames_sender(value: u64) -> bool {
    matches!(
        value,
        code::GENERAL_PROTOCOL_ERROR
            | code::STREAM_CREATION_ERROR
            | code::CLOSED_CRITICAL_STREAM
            | code::FRAME_UNEXPECTED
            | code::FRAME_ERROR
            | code::ID_ERROR
            | code::SETTINGS_ERROR
            | code::MISSING_SETTINGS
            | code::MESSAGE_ERROR
    ) || (crate::qpack::code::DECOMPRESSION_FAILED..=crate::qpack::code::DECODER_STREAM_ERROR)
        .contains(&value)
}

/// Section 6.2 and RFC 9204 section 4.2 unidirectional stream types.
pub mod stream_type {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
}

/// Section 7.2.4.1 and RFC 9204 section 5 settings.
pub mod setting {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    /// RFC 9220 section 3: extended CONNECT (WebSockets over HTTP/3).
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
    /// Identifiers HTTP/2 used that HTTP/3 reserves: receiving one is
    /// H3_SETTINGS_ERROR (section 11.2.2).
    pub const RESERVED_FROM_HTTP2: [u64; 5] = [0x00, 0x02, 0x03, 0x04, 0x05];
}

/// Sections 6.2.3, 7.2.4.1, 7.2.8 and 8.1: types, settings and codes of the
/// form 0x1f * N + 0x21 exist only to be ignored.
pub fn is_reserved(value: u64) -> bool {
    value >= 0x21 && (value - 0x21).is_multiple_of(0x1f)
}

/// A connection error: CONNECTION_CLOSE with this application code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H3Error {
    pub code: u64,
    pub reason: &'static str,
}

impl H3Error {
    pub const fn new(code: u64, reason: &'static str) -> H3Error {
        H3Error { code, reason }
    }
}

impl std::fmt::Display for H3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP/3 error 0x{:x}: {}", self.code, self.reason)
    }
}

impl std::error::Error for H3Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_values_follow_the_formula() {
        assert!(is_reserved(0x21) && is_reserved(0x40) && is_reserved(0x21 + 0x1f * 1000));
        assert!(!is_reserved(0x20) && !is_reserved(0x22) && !is_reserved(0));
    }
}
