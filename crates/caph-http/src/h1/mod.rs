//! HTTP/1.1 (RFC 9112): message heads, body framing, and serialization.
//!
//! - [`head`]: strict parsing of request and response heads into reusable structs.
//! - [`body`]: the chunked / length / read-until-close decoder.
//! - [`write`]: serializing heads and chunk framing.

pub mod body;
pub mod head;
pub mod write;

pub use body::{BodyError, Decoder, Step, decode_complete_buffered_chunked};
pub use head::{
    BORROWED_MAX_HEADERS, BorrowedHeader, Framing, LastFastHost, Limits, ParsedBorrowed,
    RequestHead, RequestHeadRef, ResponseHead, Version, parse_request_head_borrowed,
};

/// A head we refuse, with the status code to answer (400, 414, 417, 431, 501, 505).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadError {
    pub status: u16,
    pub reason: &'static str,
}

impl HeadError {
    pub const fn new(status: u16, reason: &'static str) -> HeadError {
        HeadError { status, reason }
    }

    pub const fn bad(reason: &'static str) -> HeadError {
        HeadError {
            status: 400,
            reason,
        }
    }
}

impl std::fmt::Display for HeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status, self.reason)
    }
}

impl std::error::Error for HeadError {}
