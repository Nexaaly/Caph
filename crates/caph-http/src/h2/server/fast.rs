//! Zero-allocation RFC 9113 sections 8.2 and 8.3 inline request fast path for
//! HTTP/2 server connections.
//!
//! Right after HPACK decoding a new stream's `HEADERS` block with
//! `END_STREAM`, [`validate_fast_request`] performs a single zero-allocation
//! pass enforcing every RFC 9113 §8.2/§8.3 and `RequestHead` validity rule
//! (pseudo-header order/uniqueness, lowercase token names, valid field values,
//! no connection-specific fields, `te` only `trailers`, valid and matching
//! `host`/`:authority`, `content-length` absent or `0`, no conditional/range/
//! expectation headers, and at most one `accept-encoding`).
//!
//! Any ineligible or malformed request returns `None` and falls seamlessly
//! through to `fields::to_http1`, which emits the exact RFC stream error or
//! normal [`Event::Request`](super::Event::Request). When the caller's inline
//! hook accepts the request via [`FastH2Responder::send_preencoded`], headers
//! and body are written directly (or queued zero-copy with `app_done = true`
//! when flow-controlled), skipping HTTP/1.1 reconstruction and task spawning.

use std::{collections::VecDeque, sync::Arc};

use super::{ClosedBy, Connection, OUTPUT_HIGH_WATER, Stream};
use crate::{h2::frame, hpack::FieldList};

/// Request methods eligible for the inline HTTP/2 static fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastH2Method {
    Get,
    Head,
}

impl FastH2Method {
    /// Wire bytes of the method (`b"GET"` or `b"HEAD"`).
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            FastH2Method::Get => b"GET",
            FastH2Method::Head => b"HEAD",
        }
    }

    /// True when the method is `HEAD` (responses carry no body).
    #[inline]
    pub const fn is_head(self) -> bool {
        matches!(self, FastH2Method::Head)
    }
}

/// Borrowed view of a validated RFC 9113 `GET`/`HEAD` request with
/// `END_STREAM`, sliced directly from the connection's reusable HPACK
/// [`FieldList`] with zero allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastH2Request<'a> {
    pub stream_id: u32,
    pub method: FastH2Method,
    pub path: &'a [u8],
    pub authority: &'a [u8],
    pub scheme: &'a [u8],
    pub accept_encoding: Option<&'a [u8]>,
}

/// Inline responder passed to the [`Connection::recv_with_fast_path`] callback.
///
/// Calling [`FastH2Responder::send_preencoded`] answers the stream inline
/// without allocating a `Request` or emitting [`Event::Request`](super::Event::Request).
/// Returning from the callback without calling `send_preencoded` declines the
/// fast path and falls through seamlessly to the normal request pipeline.
pub struct FastH2Responder<'a> {
    conn: &'a mut Connection,
    stream_id: u32,
    method: FastH2Method,
    handled: bool,
}

impl<'a> FastH2Responder<'a> {
    pub(super) fn new(conn: &'a mut Connection, stream_id: u32, method: FastH2Method) -> Self {
        Self {
            conn,
            stream_id,
            method,
            handled: false,
        }
    }

    /// Whether [`FastH2Responder::send_preencoded`] has already answered this stream.
    #[inline]
    pub fn is_handled(&self) -> bool {
        self.handled
    }

    /// Answers the stream inline with pre-encoded stateless HPACK header
    /// `blocks` and an optional shared body.
    ///
    /// - Always flushes pending encoder dynamic table size updates at byte 0
    ///   of the `HEADERS` field block (RFC 7541 sections 4.2 and 6.3).
    /// - For `HEAD` requests (or `None` / empty `body` on `GET`), sets
    ///   `END_STREAM` on `HEADERS` and emits no `DATA` frames.
    /// - For non-empty `GET` bodies that fit inside the peer's stream window,
    ///   connection send window, and output budget with no other streams
    ///   queued, writes `HEADERS` + `DATA(END_STREAM)` straight to the output
    ///   buffer without allocating a `Stream` map entry.
    /// - Otherwise inserts a stream with `app_done = true` and queues `body`
    ///   zero-copy so [`Connection::flush`] drains it under flow control and
    ///   automatically removes the stream on completion or reset (no
    ///   `MAX_CONCURRENT_STREAMS` leak).
    pub fn send_preencoded(&mut self, blocks: &[&[u8]], body: Option<Arc<[u8]>>) -> bool {
        if self.handled {
            return false;
        }
        self.handled = true;

        let body = match self.method {
            FastH2Method::Head => None,
            FastH2Method::Get => body.filter(|b| !b.is_empty()),
        };

        let Some(bytes) = body else {
            self.conn
                .write_preencoded_headers(self.stream_id, blocks, true);
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        };

        let body_len = bytes.len() as i64;
        let max_frame = self.conn.peer_max_frame.max(1);
        // Up to 6 bytes for two 5-bit HPACK dynamic table size updates (<= 4096).
        let header_bytes = blocks
            .iter()
            .fold(6usize, |acc, b| acc.saturating_add(b.len()));
        let header_frames = header_bytes.max(1).div_ceil(max_frame);
        let headers_wire =
            header_bytes.saturating_add(header_frames.saturating_mul(frame::HEADER_LEN));
        let data_frames = bytes.len().div_ceil(max_frame);
        let data_wire = bytes
            .len()
            .saturating_add(data_frames.saturating_mul(frame::HEADER_LEN));
        let total_wire = headers_wire.saturating_add(data_wire);

        if self.conn.ready.is_empty()
            && body_len <= self.conn.peer_window
            && body_len <= self.conn.send_window
            && self.conn.pending_output_len().saturating_add(total_wire) <= OUTPUT_HIGH_WATER
        {
            self.conn
                .write_preencoded_headers(self.stream_id, blocks, false);
            let mut chunks = bytes.chunks(max_frame).peekable();
            while let Some(chunk) = chunks.next() {
                frame::data(
                    &mut self.conn.out,
                    self.stream_id,
                    chunk,
                    chunks.peek().is_none(),
                );
            }
            self.conn.send_window -= body_len;
            self.conn.remember_closed(self.stream_id, ClosedBy::Other);
            return true;
        }

        // Flow-controlled, output-budgeted, or other streams already queued:
        // hand the stream to `Connection::flush` with `app_done = true` so no
        // handler task is needed and `after_close` reclaims the slot as soon as
        // `END_STREAM` finishes or the peer resets.
        self.conn.streams.insert(
            self.stream_id,
            Stream {
                recv_open: false,
                send_open: true,
                closed_by: None,
                app_done: true,
                responded: false,
                send_window: self.conn.peer_window,
                recv_window: i64::from(self.conn.config.stream_window),
                recv_credit: 0,
                unreleased: 0,
                content_length: None,
                received: 0,
                pending: VecDeque::new(),
                offset: 0,
                end: None,
                scheduled: false,
            },
        );
        let ok = self
            .conn
            .send_preencoded_response(self.stream_id, blocks, false)
            && self.conn.queue_data_shared(self.stream_id, bytes, 0)
            && self.conn.queue_end(self.stream_id, std::iter::empty());
        debug_assert!(ok);
        ok
    }
}

pub(super) trait FastHook {
    const ENABLED: bool;
    fn call(&mut self, req: &FastH2Request<'_>, resp: &mut FastH2Responder<'_>);
}

pub(super) struct NoFastPath;

impl FastHook for NoFastPath {
    const ENABLED: bool = false;

    #[inline]
    fn call(&mut self, _req: &FastH2Request<'_>, _resp: &mut FastH2Responder<'_>) {}
}

pub(super) struct WithFastPath<F>(pub(super) F);

impl<F> FastHook for WithFastPath<F>
where
    F: FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>),
{
    const ENABLED: bool = true;

    #[inline]
    fn call(&mut self, req: &FastH2Request<'_>, resp: &mut FastH2Responder<'_>) {
        (self.0)(req, resp);
    }
}

/// Mirror of `crate::h1::Limits::default()` so requests that `RequestHead::parse`
/// would reject (414 / 431 -> `Protocol`) always bail to the slow path.
const MAX_FAST_TARGET_BYTES: usize = 8 * 1024;
const MAX_FAST_HEADERS: usize = 128;
const MAX_FAST_HEAD_BYTES: usize = 64 * 1024;

/// Lookup table equal to `crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase()`.
const LOWER_TCHAR: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        i += 1;
    }
    table
};

#[inline]
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| LOWER_TCHAR[usize::from(b)])
}

#[inline]
fn valid_value(value: &[u8]) -> bool {
    // RFC 9110 section 5.5 + RFC 9113 section 8.2.1: VCHAR, obs-text, SP and
    // HTAB (no NUL/CR/LF/controls), and never beginning or ending with SP/HTAB.
    value
        .iter()
        .all(|&b| (b >= 0x20 && b != 0x7f) || b == b'\t')
        && !value.first().is_some_and(|&b| b == b' ' || b == b'\t')
        && !value.last().is_some_and(|&b| b == b' ' || b == b'\t')
}

/// Validates a decoded request `FieldList` (with `end_stream == true`) in one
/// zero-allocation pass under RFC 9113 sections 8.2 and 8.3.
///
/// Returns `None` on any invalid header or any feature that must go through
/// the normal slow path (non-`GET`/`HEAD`, non-`http`/`https`, `:protocol`,
/// non-zero `content-length`, conditional/range/expectation headers, repeated
/// `accept-encoding`, or HTTP/1.1 head limits).
pub(super) fn validate_fast_request<'a>(
    stream_id: u32,
    fields: &'a FieldList,
) -> Option<FastH2Request<'a>> {
    let mut method: Option<FastH2Method> = None;
    let mut scheme: Option<&'a [u8]> = None;
    let mut authority: Option<&'a [u8]> = None;
    let mut path: Option<&'a [u8]> = None;
    let mut host: Option<&'a [u8]> = None;
    let mut accept_encoding: Option<&'a [u8]> = None;
    let mut regular = false;
    let mut saw_cookie = false;
    let mut saw_cl = false;
    let mut h1_headers = 1usize; // synthesized `host` header line
    let mut regular_bytes = 0usize;

    for (name, value) in fields.iter() {
        if let Some(pseudo) = name.strip_prefix(b":") {
            // RFC 9113 section 8.3: pseudo-headers must precede regular fields.
            if regular || !valid_value(value) {
                return None;
            }
            match pseudo {
                b"method" => {
                    let parsed = match value {
                        b"GET" => FastH2Method::Get,
                        b"HEAD" => FastH2Method::Head,
                        _ => return None,
                    };
                    if method.replace(parsed).is_some() {
                        return None;
                    }
                }
                b"scheme" => {
                    if !matches!(value, b"http" | b"https") {
                        return None;
                    }
                    if scheme.replace(value).is_some() {
                        return None;
                    }
                }
                b"authority" => {
                    if !crate::h1::head::valid_host(value) {
                        return None;
                    }
                    if authority.replace(value).is_some() {
                        return None;
                    }
                }
                b"path" => {
                    // RFC 9113 section 8.3.1: non-empty origin-form `:path`.
                    if value.is_empty()
                        || value.len() > MAX_FAST_TARGET_BYTES
                        || !value.starts_with(b"/")
                        || !value.iter().all(|&b| (0x21..=0x7e).contains(&b))
                    {
                        return None;
                    }
                    if path.replace(value).is_some() {
                        return None;
                    }
                }
                // `:protocol` and unknown pseudo-headers bail to `to_http1`.
                _ => return None,
            }
            continue;
        }

        regular = true;
        if !valid_name(name) || !valid_value(value) {
            return None;
        }

        match name.len() {
            2 if name == b"te" => {
                // RFC 9113 section 8.2.2: `te` is only legal with `trailers`.
                if !value.eq_ignore_ascii_case(b"trailers") {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(2 + 4 + value.len());
            }
            4 if name == b"host" => {
                if !crate::h1::head::valid_host(value) || host.replace(value).is_some() {
                    return None;
                }
            }
            5 if name == b"range" => return None,
            6 if name == b"expect" => return None,
            6 if name == b"cookie" => {
                if !saw_cookie {
                    saw_cookie = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(6 + 4 + value.len());
                } else {
                    regular_bytes = regular_bytes.saturating_add(2 + value.len());
                }
            }
            7 if name == b"upgrade" => return None,
            8 if name == b"if-match" || name == b"if-range" => return None,
            10 if name == b"connection" || name == b"keep-alive" => return None,
            13 if name == b"if-none-match" => return None,
            14 if name == b"content-length" => {
                // `end_stream` is true: bail on invalid or non-zero length so
                // `to_http1` sends the exact RFC `Protocol` stream error.
                let n = crate::h1::head::parse_decimal(value)?;
                if n != 0 {
                    return None;
                }
                if !saw_cl {
                    saw_cl = true;
                    h1_headers += 1;
                    regular_bytes = regular_bytes.saturating_add(14 + 4 + value.len());
                }
            }
            15 if name == b"accept-encoding" => {
                // Repeated list-valued `accept-encoding` falls back cleanly.
                if accept_encoding.replace(value).is_some() {
                    return None;
                }
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(15 + 4 + value.len());
            }
            16 if name == b"proxy-connection" => return None,
            17 if name == b"transfer-encoding" || name == b"if-modified-since" => return None,
            19 if name == b"if-unmodified-since" => return None,
            _ => {
                h1_headers += 1;
                regular_bytes = regular_bytes.saturating_add(name.len() + 4 + value.len());
            }
        }
    }

    let method = method?;
    let scheme = scheme?;
    let path = path?;
    let authority = match (authority, host) {
        (Some(auth), Some(h)) => {
            if !crate::h1::head::same_authority(h, auth, Some(scheme)) {
                return None;
            }
            auth
        }
        (Some(auth), None) => auth,
        (None, Some(h)) => h,
        (None, None) => return None,
    };

    if h1_headers > MAX_FAST_HEADERS {
        return None;
    }
    let head_bytes = method
        .as_bytes()
        .len()
        .saturating_add(1)
        .saturating_add(path.len())
        .saturating_add(11)
        .saturating_add(8)
        .saturating_add(authority.len())
        .saturating_add(regular_bytes)
        .saturating_add(2);
    if head_bytes >= MAX_FAST_HEAD_BYTES {
        return None;
    }

    Some(FastH2Request {
        stream_id,
        method,
        path,
        authority,
        scheme,
        accept_encoding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn char_class_helpers_match_h1_head_for_every_byte() {
        for b in 0..=255u8 {
            assert_eq!(
                LOWER_TCHAR[usize::from(b)],
                crate::h1::head::is_tchar(b) && !b.is_ascii_uppercase(),
                "LOWER_TCHAR mismatch at byte 0x{b:02x}"
            );
            let single = [b];
            let expected_vchar = crate::h1::head::is_field_vchar(b) && b != b' ' && b != b'\t';
            assert_eq!(
                valid_value(&single),
                expected_vchar,
                "valid_value single-byte mismatch at 0x{b:02x}"
            );
            let interior = [b'a', b, b'z'];
            assert_eq!(
                valid_value(&interior),
                crate::h1::head::is_field_vchar(b),
                "valid_value interior mismatch at 0x{b:02x}"
            );
        }
    }
}
