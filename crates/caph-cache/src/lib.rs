//! Opt-in, bounded shared HTTP response cache (RFC 9111).
//!
//! The caller supplies an already-canonical target and a clock at each operation.
//! This crate never forwards traffic: it returns decisions and immutable body chunks.
//! Vary matching trims surrounding OWS and joins repeated field lines in order; it
//! does not fold internal whitespace or case because those transformations are not
//! valid for arbitrary fields (RFC 9111 section 4.1).

mod directives;
mod entry;
mod fields;
mod key;
mod served;
mod store;

pub use entry::{Conditional, ENCODED_PROMOTE_THRESHOLD, Encoding, Entry, Promote};
pub use fields::StoredFields;
pub use served::{Computed, Served, Stale, Status, Text};
pub use store::{Cache, Fill, Lookup, Stats, Wait, Writer};

use std::time::SystemTime;

#[cfg(test)]
type Header = (Vec<u8>, Vec<u8>);

/// All URI components are supplied by the proxy after routing and canonicalization.
/// `scheme` is `http` or `https`; `authority` includes any non-default port.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a [u8],
    pub scheme: &'a [u8],
    pub authority: &'a [u8],
    pub target: &'a [u8],
    pub headers: directives::Fields<'a>,
    pub now: SystemTime,
}

pub struct ResponseHead<'a> {
    pub status: u16,
    pub headers: directives::Fields<'a>,
    /// When the origin request began, for the RFC 9111 section 4.2.3 age formula.
    pub request_time: SystemTime,
    /// When its final response header section arrived.
    pub response_time: SystemTime,
}

#[cfg(test)]
mod tests;
