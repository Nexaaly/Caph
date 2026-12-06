//! HTTP/2 (RFC 9113), sans-IO: bytes and application commands in, events
//! and bytes out. The async driver lives in `caph-proxy`; everything that
//! decides what is legal on the wire lives here, so it is unit-tested with
//! crafted frames.
//!
//! - [`frame`]: the frame header, frame types and flags, and writers.
//! - `crate::fields`: validating a request's field section (sections 8.2
//!   and 8.3) and rebuilding it as an HTTP/1.1 head, shared with HTTP/3.
//! - [`server`]: the server connection: preface, settings, stream states,
//!   flow control, HPACK, and the abuse limits.
//! - [`client`]: the upstream client connection: request streams, response
//!   validation, flow control, HPACK, and the abuse limits.

pub mod client;
pub mod frame;
pub mod server;

pub use server::{Config, Connection, Event};

/// Section 3.4: the client connection preface.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Section 6.9.1: no flow-control window may exceed 2^31-1.
pub const MAX_WINDOW: i64 = (1 << 31) - 1;
/// Section 6.9.2: the initial window of streams and the connection.
pub const DEFAULT_WINDOW: u32 = 65_535;
/// Section 4.2: the smallest SETTINGS_MAX_FRAME_SIZE, and the largest.
pub const MIN_FRAME_SIZE: u32 = 1 << 14;
pub const MAX_FRAME_SIZE: u32 = (1 << 24) - 1;

/// Section 7 error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    NoError,
    Protocol,
    Internal,
    FlowControl,
    SettingsTimeout,
    StreamClosed,
    FrameSize,
    RefusedStream,
    Cancel,
    Compression,
    Connect,
    EnhanceYourCalm,
    InadequateSecurity,
    Http11Required,
    /// Unknown codes carry no special meaning (section 7).
    Other(u32),
}

impl ErrorCode {
    pub fn from_u32(code: u32) -> ErrorCode {
        match code {
            0x0 => ErrorCode::NoError,
            0x1 => ErrorCode::Protocol,
            0x2 => ErrorCode::Internal,
            0x3 => ErrorCode::FlowControl,
            0x4 => ErrorCode::SettingsTimeout,
            0x5 => ErrorCode::StreamClosed,
            0x6 => ErrorCode::FrameSize,
            0x7 => ErrorCode::RefusedStream,
            0x8 => ErrorCode::Cancel,
            0x9 => ErrorCode::Compression,
            0xa => ErrorCode::Connect,
            0xb => ErrorCode::EnhanceYourCalm,
            0xc => ErrorCode::InadequateSecurity,
            0xd => ErrorCode::Http11Required,
            other => ErrorCode::Other(other),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            ErrorCode::NoError => 0x0,
            ErrorCode::Protocol => 0x1,
            ErrorCode::Internal => 0x2,
            ErrorCode::FlowControl => 0x3,
            ErrorCode::SettingsTimeout => 0x4,
            ErrorCode::StreamClosed => 0x5,
            ErrorCode::FrameSize => 0x6,
            ErrorCode::RefusedStream => 0x7,
            ErrorCode::Cancel => 0x8,
            ErrorCode::Compression => 0x9,
            ErrorCode::Connect => 0xa,
            ErrorCode::EnhanceYourCalm => 0xb,
            ErrorCode::InadequateSecurity => 0xc,
            ErrorCode::Http11Required => 0xd,
            ErrorCode::Other(code) => code,
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorCode::Other(code) => write!(f, "error 0x{code:x}"),
            known => write!(f, "{known:?}"),
        }
    }
}

/// Section 6.5.2 setting identifiers.
pub mod setting {
    pub const HEADER_TABLE_SIZE: u16 = 0x1;
    pub const ENABLE_PUSH: u16 = 0x2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub const MAX_FRAME_SIZE: u16 = 0x5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 0x6;
    /// RFC 8441 section 3: extended CONNECT (WebSockets over HTTP/2).
    pub const ENABLE_CONNECT_PROTOCOL: u16 = 0x8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_round_trip() {
        for code in 0..=0xe {
            assert_eq!(ErrorCode::from_u32(code).to_u32(), code);
        }
        assert_eq!(ErrorCode::from_u32(0x77), ErrorCode::Other(0x77));
    }
}
