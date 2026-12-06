//! QUIC transport errors (RFC 9000 section 20.1): what a CONNECTION_CLOSE
//! frame of type 0x1c carries.

/// Section 20.1 transport error codes.
pub mod code {
    pub const NO_ERROR: u64 = 0x00;
    pub const INTERNAL_ERROR: u64 = 0x01;
    pub const CONNECTION_REFUSED: u64 = 0x02;
    pub const FLOW_CONTROL_ERROR: u64 = 0x03;
    pub const STREAM_LIMIT_ERROR: u64 = 0x04;
    pub const STREAM_STATE_ERROR: u64 = 0x05;
    pub const FINAL_SIZE_ERROR: u64 = 0x06;
    pub const FRAME_ENCODING_ERROR: u64 = 0x07;
    pub const TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
    pub const CONNECTION_ID_LIMIT_ERROR: u64 = 0x09;
    pub const PROTOCOL_VIOLATION: u64 = 0x0a;
    pub const INVALID_TOKEN: u64 = 0x0b;
    pub const APPLICATION_ERROR: u64 = 0x0c;
    pub const CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;
    pub const KEY_UPDATE_ERROR: u64 = 0x0e;
    pub const AEAD_LIMIT_REACHED: u64 = 0x0f;
    pub const NO_VIABLE_PATH: u64 = 0x10;
    /// 0x0100 + a TLS alert (RFC 9001 section 4.8).
    pub const CRYPTO_ERROR: u64 = 0x0100;
}

/// The name of a transport error code, for logs (`CRYPTO_ERROR` carries a
/// TLS alert in its low byte).
pub fn code_name(code: u64) -> &'static str {
    match code {
        code::NO_ERROR => "NO_ERROR",
        code::INTERNAL_ERROR => "INTERNAL_ERROR",
        code::CONNECTION_REFUSED => "CONNECTION_REFUSED",
        code::FLOW_CONTROL_ERROR => "FLOW_CONTROL_ERROR",
        code::STREAM_LIMIT_ERROR => "STREAM_LIMIT_ERROR",
        code::STREAM_STATE_ERROR => "STREAM_STATE_ERROR",
        code::FINAL_SIZE_ERROR => "FINAL_SIZE_ERROR",
        code::FRAME_ENCODING_ERROR => "FRAME_ENCODING_ERROR",
        code::TRANSPORT_PARAMETER_ERROR => "TRANSPORT_PARAMETER_ERROR",
        code::CONNECTION_ID_LIMIT_ERROR => "CONNECTION_ID_LIMIT_ERROR",
        code::PROTOCOL_VIOLATION => "PROTOCOL_VIOLATION",
        code::INVALID_TOKEN => "INVALID_TOKEN",
        code::APPLICATION_ERROR => "APPLICATION_ERROR",
        code::CRYPTO_BUFFER_EXCEEDED => "CRYPTO_BUFFER_EXCEEDED",
        code::KEY_UPDATE_ERROR => "KEY_UPDATE_ERROR",
        code::AEAD_LIMIT_REACHED => "AEAD_LIMIT_REACHED",
        code::NO_VIABLE_PATH => "NO_VIABLE_PATH",
        0x0100..=0x01ff => "CRYPTO_ERROR",
        _ => "unknown",
    }
}

/// A connection error: the code, the frame type that caused it (0 when
/// unknown), and a reason for the log and the reason phrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportError {
    pub code: u64,
    pub frame_type: u64,
    pub reason: &'static str,
}

impl TransportError {
    pub const fn new(code: u64, reason: &'static str) -> TransportError {
        TransportError {
            code,
            frame_type: 0,
            reason,
        }
    }

    pub const fn frame_encoding(reason: &'static str) -> TransportError {
        TransportError::new(code::FRAME_ENCODING_ERROR, reason)
    }

    pub const fn protocol(reason: &'static str) -> TransportError {
        TransportError::new(code::PROTOCOL_VIOLATION, reason)
    }

    pub const fn with_frame(mut self, frame_type: u64) -> TransportError {
        self.frame_type = frame_type;
        self
    }
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transport error 0x{:x}: {}", self.code, self.reason)
    }
}

impl std::error::Error for TransportError {}
