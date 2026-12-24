//! Shared transactional synchronous HTTP/1.1 request turn engine (`h1_turn`)
//! and worker-owned scratch buffers (`TurnScratch`).
//!
//! Both the compact Tokio active driver (`server.rs`) and the dedicated
//! per-worker epoll reactor (`h1_reactor.rs`) execute complete buffered
//! HTTP/1.1 requests through [`run_sync_h1_turn`] without constructing async
//! write state machines on the fast path.
//!
//! Strict invariants:
//! - Zero references to [`TurnScratch`] ever cross an `.await` point.
//! - Pre-execution failures/fallbacks return [`SyncTurnOutcome::NeedOwnedInput`]
//!   or [`SyncTurnOutcome::ProtocolError`] with ZERO application side effects.
//! - Post-execution outcomes (`Complete`, `PendingWrite`, `PreparedResponse`,
//!   `ModulePanicked`, `WriteError`) guarantee [`Module::handle`] ran at most
//!   once and partial writes hand off ONLY the unsent suffix (never
//!   retransmitting already-written prefixes).

use std::{
    cell::{Cell, RefCell},
    io,
    net::SocketAddr,
    sync::Arc,
    time::Instant,
};

use caph_config::{Handler, HeaderOp};
use caph_http::h1::{
    Decoder, Framing, HeadError, LastFastHost, Limits, ParsedBorrowed, RequestHead, Step, Version,
    decode_complete_buffered_chunked, parse_request_head_borrowed,
};

use crate::{
    conn::{authority_port, host_without_port},
    files,
    module::{self, ModuleHeaders, ModuleRequest, ModuleResponse, ModuleScratch},
    runtime::Runtime,
};

/// Initial and retained RX staging capacity per worker (`16 KiB`).
pub(crate) const TURN_RX_CAP: usize = 16 * 1024;
/// Upper RX capacity bound retained on a worker between turns (`64 KiB`).
const TURN_RX_MAX_RETAIN: usize = 64 * 1024;
/// Upper `RequestHead` backing capacity retained on `TurnWork::owned_head`
/// between turns (`4 KiB` raw bytes, 64 headers, 16 connection tokens).
const TURN_HEAD_MAX_RETAIN_BYTES: usize = 4096;
const TURN_HEAD_MAX_RETAIN_HEADERS: usize = 64;
const TURN_HEAD_MAX_RETAIN_TOKENS: usize = 16;

/// Cap on decoded payload bytes for synchronous buffered chunked request bodies.
const SYNC_BUFFERED_CHUNKED_LIMIT: usize = 4 * 1024;

/// Maximum effective module or static response body size coalesced directly onto
/// `scratch.module.wire` for a single contiguous non-blocking write.
pub(crate) const H1_COALESCE_BODY_MAX: usize = 1024;
/// Maximum total coalesced HTTP/1.1 wire size (head + body).
pub(crate) const H1_COALESCE_WIRE_MAX: usize = 4096;

/// Precomputed static HTTP/1.1 `200 OK` response head prefixes ending right
/// before the decimal `Content-Length` digits.
const H1_200_NO_CT_CL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: ";
const H1_200_TEXT_PLAIN_CL: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ";
const H1_200_TEXT_PLAIN_UTF8_CL: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ";
const H1_200_JSON_CL: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ";
const H1_200_OCTET_STREAM_CL: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: ";
const H1_200_HTML_UTF8_CL: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ";

/// Converts `SystemTime::now()` to signed Unix epoch seconds.
#[inline]
pub(crate) fn unix_seconds_now() -> i64 {
    caph_codec::time::unix_seconds_now()
}

/// Inline 1-second RFC 9110 `Date` header line cache storing both the 37-byte
/// `date: <IMF-fixdate>\r\n` header line and the 39-byte head-terminating
/// `date: <IMF-fixdate>\r\n\r\n` suffix so hot HTTP/1.1 responses emit `Date`
/// and end the header section in a single `copy_from_slice` with zero
/// `SystemTime::now()` syscalls when supplied a batch-captured `epoch_secs`.
pub(crate) struct BatchDateCache {
    seconds: i64,
    line_crlf: [u8; 39],
}

impl Default for BatchDateCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchDateCache {
    pub(crate) const fn new() -> Self {
        Self {
            seconds: 0,
            line_crlf: *b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
        }
    }

    #[cold]
    #[inline(never)]
    fn refresh_slow(&mut self, epoch_secs: i64) {
        let line = caph_codec::time::http_date_header_line_for_epoch(epoch_secs);
        self.line_crlf[6..35].copy_from_slice(&line[6..35]);
        self.seconds = epoch_secs;
    }

    #[inline]
    fn ensure_epoch(&mut self, epoch_secs: Option<i64>) {
        let secs = epoch_secs.unwrap_or_else(unix_seconds_now);
        if self.seconds != secs {
            self.refresh_slow(secs);
        }
    }

    /// Returns the 37-byte `date: <IMF-fixdate>\r\n` header line.
    #[inline]
    pub(crate) fn line_37(&mut self, epoch_secs: Option<i64>) -> &[u8] {
        self.ensure_epoch(epoch_secs);
        &self.line_crlf[..37]
    }

    /// Returns the 39-byte `date: <IMF-fixdate>\r\n\r\n` header line plus empty
    /// head-terminating CRLF.
    #[inline]
    pub(crate) fn line_39_end_head(&mut self, epoch_secs: Option<i64>) -> &[u8; 39] {
        self.ensure_epoch(epoch_secs);
        &self.line_crlf
    }
}

/// Direct-mapped per-worker cache of validated static `Content-Type` slices
/// keyed by `(ptr, len)` (sound because `&'static [u8]` bytes are immutable for
/// the process lifetime) paired with precomputed `200 OK` head prefixes.
const STATIC_CT_CACHE_SLOTS: usize = 16;

#[derive(Clone, Copy)]
struct StaticCtEntry {
    ptr: usize,
    len: usize,
    validated: Option<&'static [u8]>,
    precomputed_200_cl: Option<&'static [u8]>,
}

impl StaticCtEntry {
    const EMPTY: Self = Self {
        ptr: 0,
        len: 0,
        validated: None,
        precomputed_200_cl: None,
    };
}

thread_local! {
    static STATIC_CT_CACHE: [Cell<StaticCtEntry>; STATIC_CT_CACHE_SLOTS] =
        const { [const { Cell::new(StaticCtEntry::EMPTY) }; STATIC_CT_CACHE_SLOTS] };
}

#[inline]
fn static_ct_slot(ptr: usize, len: usize) -> usize {
    ((ptr >> 3) ^ (ptr >> 7) ^ len) & (STATIC_CT_CACHE_SLOTS - 1)
}

#[cold]
#[inline(never)]
fn precomputed_200_prefix_for_ct(ct: &'static [u8]) -> Option<&'static [u8]> {
    match ct {
        b"text/plain" => Some(H1_200_TEXT_PLAIN_CL),
        b"text/plain; charset=utf-8" => Some(H1_200_TEXT_PLAIN_UTF8_CL),
        b"application/json" => Some(H1_200_JSON_CL),
        b"application/octet-stream" => Some(H1_200_OCTET_STREAM_CL),
        b"text/html; charset=utf-8" => Some(H1_200_HTML_UTF8_CL),
        _ => None,
    }
}

#[inline]
fn cached_static_ct(ct: Option<&'static [u8]>) -> (Option<&'static [u8]>, Option<&'static [u8]>) {
    let Some(ct) = ct else {
        return (None, Some(H1_200_NO_CT_CL));
    };
    let ptr = ct.as_ptr() as usize;
    let len = ct.len();
    let idx = static_ct_slot(ptr, len);
    STATIC_CT_CACHE.with(|table| {
        let entry = table[idx].get();
        if entry.ptr == ptr && entry.len == len {
            return (entry.validated, entry.precomputed_200_cl);
        }
        validate_and_cache_static_ct(table, idx, ct, ptr, len)
    })
}

/// Validates and caches a static `Content-Type` slice for the current thread.
#[inline]
pub(crate) fn cached_valid_content_type(ct: Option<&'static [u8]>) -> Option<&'static [u8]> {
    cached_static_ct(ct).0
}

#[cold]
#[inline(never)]
fn validate_and_cache_static_ct(
    table: &[Cell<StaticCtEntry>; STATIC_CT_CACHE_SLOTS],
    idx: usize,
    ct: &'static [u8],
    ptr: usize,
    len: usize,
) -> (Option<&'static [u8]>, Option<&'static [u8]>) {
    let validated = module::valid_content_type(Some(ct));
    let precomputed_200_cl = match validated {
        Some(v) => precomputed_200_prefix_for_ct(v),
        None => Some(H1_200_NO_CT_CL),
    };
    table[idx].set(StaticCtEntry {
        ptr,
        len,
        validated,
        precomputed_200_cl,
    });
    (validated, precomputed_200_cl)
}

#[inline]
fn push_decimal_crlf(out: &mut Vec<u8>, n: usize) {
    if n < 10 {
        out.extend_from_slice(&[b'0' + n as u8, b'\r', b'\n']);
        return;
    }
    if n < 100 {
        out.extend_from_slice(&[b'0' + (n / 10) as u8, b'0' + (n % 10) as u8, b'\r', b'\n']);
        return;
    }
    push_decimal_crlf_multi(out, n as u64);
}

#[inline(never)]
fn push_decimal_crlf_multi(out: &mut Vec<u8>, mut n: u64) {
    let mut buf = [0u8; 22];
    let mut i = 20;
    buf[20] = b'\r';
    buf[21] = b'\n';
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

#[cold]
#[inline(never)]
fn format_h1_module_extra_headers(
    out: &mut Vec<u8>,
    content_type: Option<(&[u8], &[u8])>,
    resp: &ModuleResponse,
    site_headers: &[HeaderOp],
) {
    let extra = resp
        .extra_headers
        .iter()
        .filter(|(name, value)| module::is_valid_module_header(name, value))
        .map(|(name, value)| (name.as_slice(), crate::headers::trim_ows(value)));
    crate::headers::apply_static_response_rules(
        content_type.into_iter().chain(extra),
        site_headers,
        |name, value| caph_http::h1::write::header(out, name, value),
    );
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn format_h1_module_head_cold(
    out: &mut Vec<u8>,
    status: u16,
    resp: &ModuleResponse,
    body_len: usize,
    no_content_status: bool,
    site_headers: &[HeaderOp],
    alt_svc_h1: &[u8],
    keep_alive: bool,
    date_line_37: &[u8],
) {
    out.clear();
    if status == 200 {
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    } else {
        caph_http::h1::write::status_line(out, status, b"");
    }
    out.extend_from_slice(date_line_37);

    let content_type = cached_valid_content_type(resp.content_type);
    if site_headers.is_empty() && resp.extra_headers.is_empty() {
        if let Some(ct) = content_type {
            caph_http::h1::write::header(out, b"Content-Type", ct);
        }
    } else {
        format_h1_module_extra_headers(
            out,
            content_type.map(|ct| (&b"Content-Type"[..], ct)),
            resp,
            site_headers,
        );
    }

    if !alt_svc_h1.is_empty() {
        out.extend_from_slice(alt_svc_h1);
    }
    if !keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    // RFC 9110 section 8.6: 204 and 304 must never carry Content-Length.
    // RFC 9110 section 15.3.6: 205 emits Content-Length: 0 (`body_len == 0`).
    if !no_content_status {
        caph_http::h1::write::content_length(out, body_len as u64);
    }
    caph_http::h1::write::end_head(out);
}

/// Formats an HTTP/1.1 module response head into `out` using precomputed static
/// head fragments on the common `200 OK` keep-alive path and an inline
/// [`BatchDateCache`] (avoiding per-request `SystemTime::now()` when
/// `epoch_secs` is supplied).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_h1_module_head_with_cache(
    out: &mut Vec<u8>,
    status: u16,
    resp: &ModuleResponse,
    body_len: usize,
    no_content_status: bool,
    site_headers: &[HeaderOp],
    alt_svc_h1: &[u8],
    keep_alive: bool,
    date_cache: &mut BatchDateCache,
    epoch_secs: Option<i64>,
) {
    if status == 200
        && !no_content_status
        && site_headers.is_empty()
        && resp.extra_headers.is_empty()
        && alt_svc_h1.is_empty()
        && keep_alive
    {
        out.clear();
        let (validated_ct, precomputed) = cached_static_ct(resp.content_type);
        if let Some(prefix) = precomputed {
            out.extend_from_slice(prefix);
        } else if let Some(ct) = validated_ct {
            out.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Type: ");
            out.extend_from_slice(ct);
            out.extend_from_slice(b"\r\nContent-Length: ");
        } else {
            out.extend_from_slice(H1_200_NO_CT_CL);
        }
        push_decimal_crlf(out, body_len);
        out.extend_from_slice(date_cache.line_39_end_head(epoch_secs));
        return;
    }

    let date_line = date_cache.line_37(epoch_secs);
    format_h1_module_head_cold(
        out,
        status,
        resp,
        body_len,
        no_content_status,
        site_headers,
        alt_svc_h1,
        keep_alive,
        date_line,
    );
}

/// Convenience entry point used by TLS/slow paths that do not hold a
/// [`TurnScratch`] [`BatchDateCache`].
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_h1_module_head(
    out: &mut Vec<u8>,
    status: u16,
    resp: &ModuleResponse,
    body_len: usize,
    no_content_status: bool,
    site_headers: &[HeaderOp],
    alt_svc_h1: &[u8],
    keep_alive: bool,
) {
    if status == 200
        && !no_content_status
        && site_headers.is_empty()
        && resp.extra_headers.is_empty()
        && alt_svc_h1.is_empty()
        && keep_alive
    {
        out.clear();
        let (validated_ct, precomputed) = cached_static_ct(resp.content_type);
        if let Some(prefix) = precomputed {
            out.extend_from_slice(prefix);
        } else if let Some(ct) = validated_ct {
            out.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Type: ");
            out.extend_from_slice(ct);
            out.extend_from_slice(b"\r\nContent-Length: ");
        } else {
            out.extend_from_slice(H1_200_NO_CT_CL);
        }
        push_decimal_crlf(out, body_len);
        caph_codec::time::append_http_date_header_line(out);
        out.extend_from_slice(b"\r\n");
        return;
    }

    let date_line = caph_codec::time::http_date_header_line();
    format_h1_module_head_cold(
        out,
        status,
        resp,
        body_len,
        no_content_status,
        site_headers,
        alt_svc_h1,
        keep_alive,
        &date_line,
    );
}

/// Compact per-connection cache of the last validated plain HTTP/1.1 `Host`
/// header for a config generation (72 bytes, `Copy`, zero heap allocation) so
/// [`crate::h1_reactor::HotSlot`] embeds it directly inside its 128-byte cache
/// footprint with zero per-request copying.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastHostCache {
    generation: u64,
    site_index: u16,
    len: u8,
    bytes: [u8; 61],
}

const _: () = assert!(std::mem::size_of::<FastHostCache>() == 72);

impl Default for FastHostCache {
    fn default() -> Self {
        Self::empty()
    }
}

impl FastHostCache {
    #[inline]
    pub(crate) const fn empty() -> Self {
        Self {
            generation: 0,
            site_index: u16::MAX,
            len: 0,
            bytes: [0; 61],
        }
    }

    #[inline]
    pub(crate) fn lookup(&self, generation: u64, raw_host: &[u8]) -> Option<usize> {
        if self.generation == generation
            && self.site_index != u16::MAX
            && self.len as usize == raw_host.len()
            && &self.bytes[..self.len as usize] == raw_host
        {
            Some(usize::from(self.site_index))
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn record(&mut self, generation: u64, raw_host: &[u8], site_index: usize) {
        if raw_host.len() <= self.bytes.len()
            && let Ok(idx) = u16::try_from(site_index)
            && idx != u16::MAX
        {
            self.generation = generation;
            self.site_index = idx;
            self.len = raw_host.len() as u8;
            self.bytes[..raw_host.len()].copy_from_slice(raw_host);
        }
    }
}

/// Reusable non-RX working buffers inside [`TurnScratch`], kept in a disjoint
/// field from `rx` so callers can pass `&scratch.rx[pos..]` alongside
/// `&mut scratch.work` with zero copying.
pub(crate) struct TurnWork {
    pub(crate) body_decoder: Decoder,
    pub(crate) last_valid_host: LastFastHost,
    pub(crate) owned_head: RequestHead,
    pub(crate) module: ModuleScratch,
    pub(crate) date_cache: BatchDateCache,
}

impl TurnWork {
    pub(crate) fn new() -> Self {
        Self {
            body_decoder: Decoder::new(Framing::None),
            last_valid_host: LastFastHost::empty(),
            owned_head: RequestHead::new(),
            module: ModuleScratch::new_for_h1_turn(),
            date_cache: BatchDateCache::new(),
        }
    }

    #[inline]
    fn trim_owned_head(&mut self) {
        let (buf_cap, hdr_cap, tok_cap) = self.owned_head.capacities();
        if buf_cap > TURN_HEAD_MAX_RETAIN_BYTES
            || hdr_cap > TURN_HEAD_MAX_RETAIN_HEADERS
            || tok_cap > TURN_HEAD_MAX_RETAIN_TOKENS
        {
            self.owned_head.shrink_to(TURN_HEAD_MAX_RETAIN_BYTES);
        }
    }
}

/// Worker-owned synchronous turn scratch: `16 KiB` RX staging, `4 KiB` wire TX,
/// reusable [`Decoder`], cached validated [`LastFastHost`], reusable
/// [`ModuleScratch`], and inline 1-second [`BatchDateCache`].
///
/// STRICT INVARIANT: ZERO references to `TurnScratch` EVER cross an `.await`.
pub(crate) struct TurnScratch {
    pub(crate) rx: Vec<u8>,
    pub(crate) work: TurnWork,
}

impl TurnScratch {
    pub(crate) fn new() -> Self {
        Self {
            rx: Vec::with_capacity(TURN_RX_CAP),
            work: TurnWork::new(),
        }
    }

    /// Clears RX staging and shrinks back to `TURN_RX_CAP` if a transient read
    /// grew it past `TURN_RX_MAX_RETAIN`.
    #[inline]
    pub(crate) fn clear_rx(&mut self) {
        self.rx.clear();
        if self.rx.capacity() > TURN_RX_MAX_RETAIN {
            self.rx.shrink_to(TURN_RX_CAP);
        }
    }
}

thread_local! {
    static WORKER_TURN_SCRATCH: RefCell<TurnScratch> = RefCell::new(TurnScratch::new());
}

/// Borrows the current worker thread's [`TurnScratch`] for the duration of one
/// strictly synchronous closure `f`. Because `f` is non-async, Rust's borrow
/// checker prevents any reference into `TurnScratch` from crossing an `.await`.
#[inline]
pub(crate) fn with_turn_scratch<R>(f: impl FnOnce(&mut TurnScratch) -> R) -> R {
    WORKER_TURN_SCRATCH.with(|cell| f(&mut cell.borrow_mut()))
}

/// Per-request read-only metadata passed to [`run_sync_h1_turn`].
pub(crate) struct SyncTurnCtx<'a> {
    pub(crate) runtime: &'a Arc<Runtime>,
    pub(crate) limits: &'a Limits,
    pub(crate) peer: SocketAddr,
    pub(crate) port: u16,
    pub(crate) local_port: u16,
    pub(crate) shutting_down: bool,
    pub(crate) shed_keep_alive: bool,
    /// Batch-captured Unix epoch seconds (`None` reads `SystemTime::now()`).
    pub(crate) epoch_secs: Option<i64>,
    /// Batch-captured monotonic timestamp for static cache TTL checks.
    pub(crate) now_instant: Option<Instant>,
}

/// Explicit transactional outcome of [`run_sync_h1_turn`].
pub(crate) enum SyncTurnOutcome {
    /// Request parsed, executed, formatted, and written completely on the wire.
    /// Caller MUST consume `consumed` bytes from the RX buffer.
    Complete {
        consumed: usize,
        keep_alive: bool,
        ran_module: bool,
    },
    /// Pre-execution bailout requiring owned async I/O to complete the request
    /// head or body (incomplete head, incomplete body, or `400`/`413` body
    /// error). ZERO side effects ran and `try_fast_static_hit` was not claimed.
    NeedOwnedInput,
    /// Pre-execution bailout for a complete head that is ineligible for the
    /// sync fast path (including static cache miss/revalidation, `proxy`,
    /// `respond`, `redirect`, `rewrite`, `access_log on`, `rateLimit`,
    /// `encode`, `Expect: 100-continue`, `HTTP/1.0`, `CONNECT`). Caller MUST
    /// dispatch this request straight to `serve_request` without re-calling
    /// `try_h1_fast` (preserving `try_fast_static_hit`'s single-flight
    /// revalidation lease).
    NeedSlowRequest,
    /// Post-execution partial or `WouldBlock` write: the handler ALREADY ran
    /// once and `consumed` RX bytes belong to this request. Caller MUST consume
    /// `consumed` RX bytes and finish writing ONLY `suffix` under `RateWatch`
    /// (crediting `already_sent` bytes) without re-running the handler or
    /// retransmitting prefixes!
    PendingWrite {
        consumed: usize,
        already_sent: usize,
        suffix: Vec<u8>,
        keep_alive: bool,
    },
    /// Post-execution large module response (`> 1 KiB` body or `> 4 KiB` wire):
    /// handler ALREADY ran once. Caller MUST consume `consumed` RX bytes and
    /// stream `(head, body)` via vectored `RateWatch` write without re-running
    /// the handler!
    PreparedResponse {
        consumed: usize,
        head: Vec<u8>,
        body: Vec<u8>,
        head_only: bool,
        keep_alive: bool,
    },
    /// Static file cache hit whose payload exceeds inline coalescing: caller
    /// consumes `consumed` RX bytes and streams via `send_h1_fast_static`.
    FastStatic {
        consumed: usize,
        hit: files::FastStaticHit,
        head_only: bool,
        keep_alive: bool,
    },
    /// Module panicked inside `catch_unwind`; tainted scratch was discarded.
    /// Caller MUST consume `consumed` RX bytes and send `500` with
    /// `runtime.config.sites[site_index].response_headers` (from the exact
    /// matched `runtime` snapshot) without re-running the handler.
    ModulePanicked {
        consumed: usize,
        runtime: Arc<Runtime>,
        site_index: usize,
        head_only: bool,
        keep_alive: bool,
    },
    /// RFC 9112 request head violation (`400`/`414`/`431`). Caller sends the
    /// rejection response and closes the connection.
    ProtocolError(HeadError),
    /// Hard socket write failure (`BrokenPipe`, `ConnectionReset`, `WriteZero`,
    /// etc.) after execution. Caller closes the connection.
    WriteError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncBody {
    Empty {
        consumed: usize,
    },
    Borrowed {
        start: usize,
        len: usize,
        consumed: usize,
    },
    Collected {
        consumed: usize,
    },
    NeedMore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncBodyError {
    TooLarge,
    Malformed,
}

fn decode_buffered_chunked_sync(
    input: &[u8],
    max_bytes: usize,
    body_decoder: &mut Decoder,
    out: &mut Vec<u8>,
) -> Result<SyncBody, SyncBodyError> {
    if input.is_empty() {
        return Ok(SyncBody::NeedMore);
    }
    let base_ptr = input.as_ptr() as usize;
    if let Some((payload, consumed)) = decode_complete_buffered_chunked(input) {
        if payload.len() > max_bytes {
            return Err(SyncBodyError::TooLarge);
        }
        if payload.is_empty() {
            return Ok(SyncBody::Empty { consumed });
        }
        if payload.len() <= SYNC_BUFFERED_CHUNKED_LIMIT {
            let start = payload.as_ptr() as usize - base_ptr;
            return Ok(SyncBody::Borrowed {
                start,
                len: payload.len(),
                consumed,
            });
        }
        return Ok(SyncBody::NeedMore);
    }

    body_decoder.reset(Framing::Chunked);
    let mut pos = 0usize;
    let mut total = 0usize;
    let mut first_chunk: Option<(usize, usize)> = None;
    let mut collected = false;
    loop {
        match body_decoder.decode(&input[pos..]) {
            Ok((consumed, Step::Data(slice))) => {
                debug_assert!(consumed > 0);
                let len = slice.len();
                let Some(new_total) = total.checked_add(len) else {
                    if collected {
                        out.clear();
                    }
                    return Err(SyncBodyError::TooLarge);
                };
                if new_total > max_bytes {
                    if collected {
                        out.clear();
                    }
                    return Err(SyncBodyError::TooLarge);
                }
                if new_total > SYNC_BUFFERED_CHUNKED_LIMIT {
                    if collected {
                        out.clear();
                    }
                    return Ok(SyncBody::NeedMore);
                }
                let start = slice.as_ptr() as usize - base_ptr;
                total = new_total;
                pos += consumed;
                if !collected {
                    if let Some((first_start, first_len)) = first_chunk {
                        out.clear();
                        out.extend_from_slice(&input[first_start..first_start + first_len]);
                        out.extend_from_slice(slice);
                        collected = true;
                    } else {
                        first_chunk = Some((start, len));
                    }
                } else {
                    out.extend_from_slice(slice);
                }
            }
            Ok((consumed, Step::End)) => {
                pos += consumed;
                debug_assert!(body_decoder.is_done());
                return Ok(if collected {
                    SyncBody::Collected { consumed: pos }
                } else if let Some((start, len)) = first_chunk {
                    SyncBody::Borrowed {
                        start,
                        len,
                        consumed: pos,
                    }
                } else {
                    SyncBody::Empty { consumed: pos }
                });
            }
            Ok((_, Step::NeedMore)) => {
                if collected {
                    out.clear();
                }
                return Ok(SyncBody::NeedMore);
            }
            Err(_) => {
                if collected {
                    out.clear();
                }
                return Err(SyncBodyError::Malformed);
            }
        }
    }
}

#[inline]
fn decode_buffered_body_sync(
    framing: Framing,
    body_input: &[u8],
    max_bytes: usize,
    body_decoder: &mut Decoder,
    out: &mut Vec<u8>,
) -> Result<SyncBody, SyncBodyError> {
    match framing {
        Framing::None | Framing::Length(0) => Ok(SyncBody::Empty { consumed: 0 }),
        Framing::Length(n) => {
            if n > max_bytes as u64 {
                return Err(SyncBodyError::TooLarge);
            }
            let n_usize = n as usize;
            if body_input.len() < n_usize {
                return Ok(SyncBody::NeedMore);
            }
            Ok(SyncBody::Borrowed {
                start: 0,
                len: n_usize,
                consumed: n_usize,
            })
        }
        Framing::Chunked => decode_buffered_chunked_sync(body_input, max_bytes, body_decoder, out),
        Framing::UntilClose => Ok(SyncBody::NeedMore),
    }
}

#[cold]
#[inline(never)]
fn resolve_fast_site_plain(
    config: &caph_config::Config,
    peer_ip: std::net::IpAddr,
    port: u16,
    local_port: u16,
    raw_host: &[u8],
) -> Option<usize> {
    if raw_host.is_empty() {
        return None;
    }
    let trusted = config.global.trusts(peer_ip);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != port
        && explicit_port != local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    config.listener(port)?.hosts.lookup(&host)
}

#[inline]
fn write_wire_nonblocking(
    wire: &[u8],
    consumed: usize,
    keep_alive: bool,
    ran_module: bool,
    mut try_write: impl FnMut(&[u8]) -> io::Result<usize>,
) -> SyncTurnOutcome {
    loop {
        match try_write(wire) {
            Ok(n) if n == wire.len() => {
                return SyncTurnOutcome::Complete {
                    consumed,
                    keep_alive,
                    ran_module,
                };
            }
            Ok(0) => {
                return SyncTurnOutcome::WriteError;
            }
            Ok(n) => {
                return SyncTurnOutcome::PendingWrite {
                    consumed,
                    already_sent: n,
                    suffix: wire[n..].to_vec(),
                    keep_alive,
                };
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return SyncTurnOutcome::PendingWrite {
                    consumed,
                    already_sent: 0,
                    suffix: wire.to_vec(),
                    keep_alive,
                };
            }
            Err(_) => {
                return SyncTurnOutcome::WriteError;
            }
        }
    }
}

/// Executes one complete buffered plain HTTP/1.1 request turn synchronously on
/// worker-owned scratch (`work`) and attempts one non-blocking write via
/// `try_write`.
///
/// Guarantees:
/// - Zero heap allocations in steady state on contiguous `Complete` turns.
/// - Zero side effects on `NeedOwnedInput` or `ProtocolError`.
/// - At-most-once handler execution and zero prefix retransmission on
///   `PendingWrite` / `PreparedResponse` / `ModulePanicked`.
pub(crate) fn run_sync_h1_turn(
    input: &[u8],
    work: &mut TurnWork,
    ctx: &SyncTurnCtx<'_>,
    last_host: &mut FastHostCache,
    try_write: impl FnMut(&[u8]) -> io::Result<usize>,
) -> SyncTurnOutcome {
    if input.is_empty() {
        return SyncTurnOutcome::NeedOwnedInput;
    }

    let head = match parse_request_head_borrowed(input, ctx.limits, &mut work.last_valid_host) {
        Ok(ParsedBorrowed::Complete(head)) => head,
        Ok(ParsedBorrowed::Incomplete) => return SyncTurnOutcome::NeedOwnedInput,
        Ok(ParsedBorrowed::FallbackOwned) => return SyncTurnOutcome::NeedSlowRequest,
        Err(e) => return SyncTurnOutcome::ProtocolError(e),
    };
    let head_consumed = head.consumed();

    if ctx.shutting_down || ctx.runtime.config.global.access_log {
        return SyncTurnOutcome::NeedSlowRequest;
    }
    if head.version() != Version::Http11 || head.expect_continue() || head.method() == b"CONNECT" {
        return SyncTurnOutcome::NeedSlowRequest;
    }
    let raw_target = head.target();
    let Some((path, _query)) = head.canonical_origin() else {
        return SyncTurnOutcome::NeedSlowRequest;
    };
    let Some(raw_host) = head.host() else {
        return SyncTurnOutcome::NeedSlowRequest;
    };

    let site_index = match last_host.lookup(ctx.runtime.generation, raw_host) {
        Some(index) => index,
        None => {
            let Some(index) = resolve_fast_site_plain(
                &ctx.runtime.config,
                ctx.peer.ip(),
                ctx.port,
                ctx.local_port,
                raw_host,
            ) else {
                return SyncTurnOutcome::NeedSlowRequest;
            };
            last_host.record(ctx.runtime.generation, raw_host, index);
            index
        }
    };

    let site = &ctx.runtime.config.sites[site_index];
    if !site.rate_limits.is_empty()
        || !crate::headers::is_static_response_rules(&site.response_headers)
    {
        return SyncTurnOutcome::NeedSlowRequest;
    }

    let path_len = path.len();
    let has_query = path_len < raw_target.len();
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(path) {
            continue;
        }
        match &route.handler {
            Handler::Module(_) => {
                if site.encode.is_some() {
                    return SyncTurnOutcome::NeedSlowRequest;
                }
                let Some(module) = ctx.runtime.module(site_index, route_index) else {
                    return SyncTurnOutcome::NeedSlowRequest;
                };
                let head_only = head.method() == b"HEAD";
                let framing = head.framing();
                let bodyful = match framing {
                    Framing::None | Framing::Length(0) => false,
                    Framing::Length(_) | Framing::Chunked => {
                        let Ok(accepts_body) = module::invoke_accepts_body(
                            module.as_ref(),
                            format_args!("h1 sync from {}", ctx.peer),
                            None,
                        ) else {
                            return SyncTurnOutcome::ModulePanicked {
                                consumed: head_consumed,
                                runtime: Arc::clone(ctx.runtime),
                                site_index,
                                head_only,
                                keep_alive: false,
                            };
                        };
                        if !accepts_body {
                            return SyncTurnOutcome::NeedSlowRequest;
                        }
                        true
                    }
                    Framing::UntilClose => return SyncTurnOutcome::NeedSlowRequest,
                };

                work.module.reset_inline();
                let body_input = &input[head_consumed..];
                let body_decoded = if bodyful {
                    let Ok(max_bytes) = module::invoke_max_body_bytes(
                        module.as_ref(),
                        format_args!("h1 sync from {}", ctx.peer),
                        None,
                    ) else {
                        return SyncTurnOutcome::ModulePanicked {
                            consumed: head_consumed,
                            runtime: Arc::clone(ctx.runtime),
                            site_index,
                            head_only,
                            keep_alive: false,
                        };
                    };
                    match decode_buffered_body_sync(
                        framing,
                        body_input,
                        max_bytes,
                        &mut work.body_decoder,
                        &mut work.module.req_body,
                    ) {
                        Ok(SyncBody::NeedMore)
                        | Err(SyncBodyError::TooLarge | SyncBodyError::Malformed) => {
                            // Zero side effects so far: hand untouched input to
                            // owned async path for streaming body or exact 400/413
                            // error response with site headers.
                            return SyncTurnOutcome::NeedOwnedInput;
                        }
                        Ok(decoded) => decoded,
                    }
                } else {
                    SyncBody::Empty { consumed: 0 }
                };

                let (body_slice, body_consumed): (&[u8], usize) = match body_decoded {
                    SyncBody::Empty { consumed } => (&[], consumed),
                    SyncBody::Borrowed {
                        start,
                        len,
                        consumed,
                    } => (&body_input[start..start + len], consumed),
                    SyncBody::Collected { consumed } => (&work.module.req_body, consumed),
                    SyncBody::NeedMore => unreachable!("handled above"),
                };
                let total_consumed = head_consumed + body_consumed;
                let keep_alive = head.keep_alive() && !ctx.shed_keep_alive;

                let Ok(accepts_empty_headers) = module::invoke_accepts_empty_headers(
                    module.as_ref(),
                    format_args!("h1 sync from {}", ctx.peer),
                    None,
                ) else {
                    work.module = ModuleScratch::new_for_h1_turn();
                    return SyncTurnOutcome::ModulePanicked {
                        consumed: total_consumed,
                        runtime: Arc::clone(ctx.runtime),
                        site_index,
                        head_only,
                        keep_alive: false,
                    };
                };

                // --- TRANSACTIONAL COMMIT POINT: Module::handle runs at most once ---
                let invoke_res = {
                    let query = if has_query {
                        &raw_target[path_len + 1..]
                    } else {
                        b""
                    };
                    let headers = if accepts_empty_headers {
                        ModuleHeaders::Empty
                    } else {
                        work.owned_head.copy_from_borrowed(&head);
                        ModuleHeaders::Head(&work.owned_head)
                    };
                    let req = ModuleRequest {
                        method: head.method(),
                        path,
                        query,
                        headers,
                        body: body_slice,
                        scheme: "http",
                        port: ctx.port,
                        remote: ctx.peer.ip(),
                    };
                    module::invoke_module(
                        module.as_ref(),
                        &req,
                        &mut work.module.resp,
                        format_args!("h1 sync from {}", ctx.peer),
                        None,
                    )
                };
                if !accepts_empty_headers {
                    work.trim_owned_head();
                }

                if invoke_res.is_err() {
                    // Discard tainted module scratch so dirty state never leaks.
                    work.module = ModuleScratch::new_for_h1_turn();
                    return SyncTurnOutcome::ModulePanicked {
                        consumed: total_consumed,
                        runtime: Arc::clone(ctx.runtime),
                        site_index,
                        head_only,
                        keep_alive,
                    };
                }

                if !work.module.req_body.is_empty() {
                    work.module.req_body.clear();
                    if work.module.req_body.capacity() > module::MAX_RETAINED_CAPACITY {
                        work.module
                            .req_body
                            .shrink_to(module::MAX_RETAINED_CAPACITY);
                    }
                }

                let status = module::sanitize_status(work.module.resp.status);
                let no_content_status = matches!(status, 204 | 304);
                let suppress_body = no_content_status || status == 205;
                let content_len = if suppress_body {
                    0
                } else {
                    work.module.resp.body.len()
                };

                format_h1_module_head_with_cache(
                    &mut work.module.wire,
                    status,
                    &work.module.resp,
                    content_len,
                    no_content_status,
                    &site.response_headers,
                    b"",
                    keep_alive,
                    &mut work.date_cache,
                    ctx.epoch_secs,
                );

                let effective_body: &[u8] = if head_only || suppress_body {
                    &[]
                } else {
                    &work.module.resp.body
                };
                if effective_body.len() <= H1_COALESCE_BODY_MAX
                    && work.module.wire.len().saturating_add(effective_body.len())
                        <= H1_COALESCE_WIRE_MAX
                {
                    if !effective_body.is_empty() {
                        work.module.wire.extend_from_slice(effective_body);
                    }
                    return write_wire_nonblocking(
                        &work.module.wire,
                        total_consumed,
                        keep_alive,
                        true,
                        try_write,
                    );
                }

                let head = work.module.wire.clone();
                let body = if head_only || suppress_body {
                    Vec::new()
                } else {
                    std::mem::take(&mut work.module.resp.body)
                };
                return SyncTurnOutcome::PreparedResponse {
                    consumed: total_consumed,
                    head,
                    body,
                    head_only: head_only || suppress_body,
                    keep_alive,
                };
            }
            Handler::Files(_) => {
                if has_query || !matches!(head.framing(), Framing::None | Framing::Length(0)) {
                    return SyncTurnOutcome::NeedSlowRequest;
                }
                let head_only = match head.method() {
                    b"GET" => false,
                    b"HEAD" => true,
                    _ => return SyncTurnOutcome::NeedSlowRequest,
                };
                let mut accept_encoding: Option<&[u8]> = None;
                let mut seen_range = false;
                for (name, value) in head.headers() {
                    match name.len() {
                        5 if name.eq_ignore_ascii_case(b"range") => {
                            if seen_range || !value.contains(&b',') {
                                return SyncTurnOutcome::NeedSlowRequest;
                            }
                            seen_range = true;
                        }
                        8 if name.eq_ignore_ascii_case(b"if-match")
                            || name.eq_ignore_ascii_case(b"if-range") =>
                        {
                            return SyncTurnOutcome::NeedSlowRequest;
                        }
                        13 if name.eq_ignore_ascii_case(b"if-none-match") => {
                            return SyncTurnOutcome::NeedSlowRequest;
                        }
                        15 if name.eq_ignore_ascii_case(b"accept-encoding") => {
                            if accept_encoding.replace(value).is_some() {
                                return SyncTurnOutcome::NeedSlowRequest;
                            }
                        }
                        17 if name.eq_ignore_ascii_case(b"if-modified-since") => {
                            return SyncTurnOutcome::NeedSlowRequest;
                        }
                        19 if name.eq_ignore_ascii_case(b"if-unmodified-since") => {
                            return SyncTurnOutcome::NeedSlowRequest;
                        }
                        _ => {}
                    }
                }
                let cache_key = files::FileCacheKey {
                    instance: ctx.runtime.instance,
                    generation: ctx.runtime.generation,
                    site: site_index,
                    route: route_index,
                };
                let ts = ctx.now_instant.unwrap_or_else(Instant::now);
                let Some(hit) = files::try_fast_static_hit(
                    &files::FastStaticQuery {
                        key: cache_key,
                        path,
                        head_only,
                        can_stream: true,
                        accept_encoding,
                        encode: site.encode.as_ref(),
                        rules: &site.response_headers,
                    },
                    ts,
                ) else {
                    return SyncTurnOutcome::NeedSlowRequest;
                };
                let keep_alive = head.keep_alive() && !ctx.shed_keep_alive;
                let body = if head_only {
                    &[][..]
                } else {
                    hit.body.as_deref().unwrap_or(&[])
                };
                let head_part = hit.h1_head();
                let tail: &[u8] = if keep_alive {
                    b"\r\n"
                } else {
                    b"Connection: close\r\n\r\n"
                };
                let total_wire = head_part.len() + 37 + tail.len() + body.len();
                if body.len() <= H1_COALESCE_BODY_MAX && total_wire <= H1_COALESCE_WIRE_MAX {
                    work.module.wire.clear();
                    work.module.wire.reserve(total_wire);
                    work.module.wire.extend_from_slice(head_part);
                    work.module
                        .wire
                        .extend_from_slice(work.date_cache.line_37(ctx.epoch_secs));
                    work.module.wire.extend_from_slice(tail);
                    if !body.is_empty() {
                        work.module.wire.extend_from_slice(body);
                    }
                    return write_wire_nonblocking(
                        &work.module.wire,
                        head_consumed,
                        keep_alive,
                        false,
                        try_write,
                    );
                }
                return SyncTurnOutcome::FastStatic {
                    consumed: head_consumed,
                    hit,
                    head_only,
                    keep_alive,
                };
            }
            Handler::Rewrite { .. }
            | Handler::Proxy(_)
            | Handler::Respond { .. }
            | Handler::Redirect { .. } => return SyncTurnOutcome::NeedSlowRequest,
        }
    }

    SyncTurnOutcome::NeedSlowRequest
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use caph_http::h1::{Decoder, Framing, Limits, Step};

    use super::*;
    use crate::{
        module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
        runtime::Shared,
    };

    struct CountingEchoModule {
        calls: Arc<AtomicUsize>,
        large_body: Option<usize>,
        panic_on_path: Option<&'static [u8]>,
    }

    impl Module for CountingEchoModule {
        fn accepts_body(&self) -> bool {
            true
        }

        fn max_body_bytes(&self) -> usize {
            4096
        }

        fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.panic_on_path == Some(req.path) {
                resp.set_body(b"tainted");
                panic!("intentional module panic");
            }
            resp.set_status(200);
            resp.set_content_type(b"text/plain");
            if let Some(len) = self.large_body {
                resp.body_mut().resize(len, b'x');
            } else {
                resp.body_mut().extend_from_slice(req.method);
                resp.body_mut().push(b':');
                resp.body_mut().extend_from_slice(req.path);
                resp.body_mut().push(b':');
                resp.body_mut().extend_from_slice(req.body);
            }
        }
    }

    fn test_runtime(
        caphfile: &str,
        calls: Arc<AtomicUsize>,
        large_body: Option<usize>,
        panic_on_path: Option<&'static [u8]>,
    ) -> Arc<crate::runtime::Runtime> {
        let mut reg = ModuleRegistry::new();
        reg.register(
            "echo",
            Arc::new(CountingEchoModule {
                calls,
                large_body,
                panic_on_path,
            }),
        );
        let cfg = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
        let shared = Shared::new_with_modules(cfg, reg).unwrap();
        shared.current()
    }

    fn test_ctx<'a>(runtime: &'a Arc<Runtime>, limits: &'a Limits) -> SyncTurnCtx<'a> {
        SyncTurnCtx {
            runtime,
            limits,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43210),
            port: 8080,
            local_port: 8080,
            shutting_down: false,
            shed_keep_alive: false,
            epoch_secs: Some(784_111_777), // Sun, 06 Nov 1994 08:49:37 GMT
            now_instant: None,
        }
    }

    #[test]
    fn batch_date_cache_formats_known_epochs_rollover_and_backward_step() {
        let mut cache = BatchDateCache::new();
        assert_eq!(
            cache.line_37(Some(0)),
            b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
        );
        assert_eq!(
            cache.line_39_end_head(Some(784_111_777)),
            b"date: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n"
        );
        // Second rollover.
        assert_eq!(
            cache.line_37(Some(784_111_778)),
            b"date: Sun, 06 Nov 1994 08:49:38 GMT\r\n"
        );
        // Backward NTP adjustment refreshes cleanly.
        assert_eq!(
            cache.line_37(Some(784_111_777)),
            b"date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
        );

        // Fresh BatchDateCache called first with i64::MIN MUST refresh instead
        // of hitting a sentinel collision and returning cached epoch 0.
        let mut fresh_min = BatchDateCache::new();
        assert_eq!(
            fresh_min.line_37(Some(i64::MIN)),
            b"date: Sat, 01 Jan 0000 00:00:00 GMT\r\n"
        );
        let mut fresh_min_end = BatchDateCache::new();
        assert_eq!(
            fresh_min_end.line_39_end_head(Some(i64::MIN)),
            b"date: Sat, 01 Jan 0000 00:00:00 GMT\r\n\r\n"
        );
    }

    #[test]
    fn h1_turn_complete_get_post_cl_and_post_chunked() {
        let calls = Arc::new(AtomicUsize::new(0));
        let runtime = test_runtime(
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module /echo echo\n}\n",
            Arc::clone(&calls),
            None,
            None,
        );
        let limits = Limits::default();
        let ctx = test_ctx(&runtime, &limits);
        let mut work = TurnWork::new();
        let mut host = FastHostCache::empty();

        // 1. GET
        let get_req = b"GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut sent = Vec::new();
        let out = run_sync_h1_turn(get_req, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == get_req.len()
        ));
        assert_eq!(
            sent,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\nGET:/echo:"
        );

        // 2. POST Content-Length
        let post_cl = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello";
        sent.clear();
        let out = run_sync_h1_turn(post_cl, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == post_cl.len()
        ));
        assert!(sent.ends_with(b"\r\n\r\nPOST:/echo:hello"));

        // 3. POST single-chunk chunked + pipelined next request bytes left untouched
        let post_chunked =
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\n\r\nNEXT";
        sent.clear();
        let out = run_sync_h1_turn(post_chunked, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == post_chunked.len() - 4
        ));
        assert!(sent.ends_with(b"\r\n\r\nPOST:/echo:world"));

        // 4. POST multi-chunk chunked
        let post_multi =
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n";
        sent.clear();
        let out = run_sync_h1_turn(post_multi, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == post_multi.len()
        ));
        assert!(sent.ends_with(b"\r\n\r\nPOST:/echo:abcde"));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn h1_turn_need_owned_input_executes_zero_side_effects() {
        let calls = Arc::new(AtomicUsize::new(0));
        let runtime = test_runtime(
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module /echo echo\n  respond /hi \"hi\"\n}\n",
            Arc::clone(&calls),
            None,
            None,
        );
        let limits = Limits::default();
        let ctx = test_ctx(&runtime, &limits);
        let mut work = TurnWork::new();
        let mut host = FastHostCache::empty();

        let owned_cases: &[&[u8]] = &[
            b"GET /echo HTTP/1.1\r\nHost:", // partial head
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n1234", // partial CL body
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi", // partial chunk
        ];
        for req in owned_cases {
            let mut wrote = false;
            let out = run_sync_h1_turn(req, &mut work, &ctx, &mut host, |_| {
                wrote = true;
                Ok(0)
            });
            assert!(
                matches!(out, SyncTurnOutcome::NeedOwnedInput),
                "expected NeedOwnedInput for {:?}",
                String::from_utf8_lossy(req)
            );
            assert!(!wrote);
        }
        let slow_cases: &[&[u8]] = &[
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nok", // expect
            b"GET /echo HTTP/1.0\r\nHost: localhost\r\n\r\n", // HTTP/1.0
            b"GET /hi HTTP/1.1\r\nHost: localhost\r\n\r\n", // non-fast Respond route
        ];
        for req in slow_cases {
            let mut wrote = false;
            let out = run_sync_h1_turn(req, &mut work, &ctx, &mut host, |_| {
                wrote = true;
                Ok(0)
            });
            assert!(
                matches!(out, SyncTurnOutcome::NeedSlowRequest),
                "expected NeedSlowRequest for {:?}",
                String::from_utf8_lossy(req)
            );
            assert!(!wrote);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "NeedOwnedInput must never invoke module"
        );
    }

    #[test]
    fn h1_turn_pending_write_prepared_and_panic_enforce_at_most_once_execution() {
        let calls = Arc::new(AtomicUsize::new(0));
        let runtime = test_runtime(
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module echo\n}\n",
            Arc::clone(&calls),
            None,
            Some(b"/boom"),
        );
        let limits = Limits::default();
        let ctx = test_ctx(&runtime, &limits);
        let mut work = TurnWork::new();
        let mut host = FastHostCache::empty();

        let req = b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n";

        // 1. Partial write returns exact unsent suffix and runs handler ONCE.
        let mut prefix = Vec::new();
        let out = run_sync_h1_turn(req, &mut work, &ctx, &mut host, |wire| {
            let n = 19.min(wire.len());
            prefix.extend_from_slice(&wire[..n]);
            Ok(n)
        });
        match out {
            SyncTurnOutcome::PendingWrite {
                consumed,
                already_sent,
                suffix,
                keep_alive,
            } => {
                assert_eq!(consumed, req.len());
                assert_eq!(already_sent, 19);
                assert!(keep_alive);
                prefix.extend_from_slice(&suffix);
                assert_eq!(
                    prefix,
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\nGET:/ok:"
                );
            }
            _ => panic!("expected PendingWrite on partial write"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. WouldBlock returns full wire as suffix with already_sent == 0, handler ran ONCE.
        let out = run_sync_h1_turn(req, &mut work, &ctx, &mut host, |_| {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        });
        match out {
            SyncTurnOutcome::PendingWrite {
                consumed,
                already_sent,
                suffix,
                keep_alive,
            } => {
                assert_eq!(consumed, req.len());
                assert_eq!(already_sent, 0);
                assert!(keep_alive);
                assert_eq!(suffix, prefix);
            }
            _ => panic!("expected PendingWrite on WouldBlock"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 3. Module panic returns ModulePanicked, discards scratch, and runs ONCE.
        let panic_req = b"GET /boom HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let out = run_sync_h1_turn(panic_req, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                consumed,
                runtime: ref panicked_rt,
                site_index: 0,
                head_only: false,
                keep_alive: true,
            } if consumed == panic_req.len() && Arc::ptr_eq(panicked_rt, &runtime)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(work.module.is_clean(), "tainted scratch must be replaced");

        // 3b. HEAD module panic sets head_only: true so continuation suppresses 500 body.
        let panic_head_req = b"HEAD /boom HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let out = run_sync_h1_turn(panic_head_req, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                consumed,
                runtime: ref panicked_rt,
                site_index: 0,
                head_only: true,
                keep_alive: true,
            } if consumed == panic_head_req.len() && Arc::ptr_eq(panicked_rt, &runtime)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert!(work.module.is_clean(), "tainted scratch must be replaced");

        // 4. Large module body (> 1 KiB) returns PreparedResponse and runs ONCE.
        let large_calls = Arc::new(AtomicUsize::new(0));
        let large_rt = test_runtime(
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module /big echo\n}\n",
            Arc::clone(&large_calls),
            Some(2048),
            None,
        );
        let large_ctx = test_ctx(&large_rt, &limits);
        let big_req = b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let out = run_sync_h1_turn(big_req, &mut work, &large_ctx, &mut host, |_| Ok(0));
        match out {
            SyncTurnOutcome::PreparedResponse {
                consumed,
                head,
                body,
                head_only,
                keep_alive,
            } => {
                assert_eq!(consumed, big_req.len());
                assert!(!head_only);
                assert!(keep_alive);
                assert!(String::from_utf8_lossy(&head).contains("Content-Length: 2048\r\n"));
                assert_eq!(body.len(), 2048);
            }
            _ => panic!("expected PreparedResponse for >1 KiB module body"),
        }
        assert_eq!(large_calls.load(Ordering::SeqCst), 1);

        // 5. Malformed RFC 9112 head returns ProtocolError without calling handler.
        let bad_req = b"GET / HTTP/1.1\r\nBad Header: x\r\nHost: localhost\r\n\r\n";
        let out = run_sync_h1_turn(bad_req, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(out, SyncTurnOutcome::ProtocolError(e) if e.status == 400));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn single_chunk_fast_probe_matches_full_decoder_across_valid_and_adversarial_inputs() {
        let cases: &[&[u8]] = &[
            b"0\r\n\r\n",
            b"00\r\n\r\n",
            b"5\r\nhello\r\n0\r\n\r\n",
            b"5\r\nhello\r\n0\r\n\r\nEXTRA",
            b"0a\r\n0123456789\r\n0\r\n\r\n",
            b"0A\r\n0123456789\r\n0\r\n\r\n",
            b"5\r\nhel",                           // partial
            b"5\r\nhello\r\n0\r\n",                // missing final CRLF
            b"2\r\nhi\r\n3\r\nbye\r\n0\r\n\r\n",   // multi-chunk
            b"5;ext=1\r\nhello\r\n0\r\n\r\n",      // extension
            b"5\r\nhello\r\n0\r\nX-Tr: 1\r\n\r\n", // trailer
            b" 5\r\nhello\r\n0\r\n\r\n",           // leading space (malformed)
            b"+5\r\nhello\r\n0\r\n\r\n",           // leading plus (malformed)
            b"-5\r\nhello\r\n0\r\n\r\n",           // leading minus (malformed)
            b"5 \r\nhello\r\n0\r\n\r\n",           // trailing space without ; (malformed)
            b"5\nhello\r\n0\r\n\r\n",              // bare LF (malformed)
            b"5\r\nhello\n0\r\n\r\n",              // bare LF after data (malformed)
            b"10000000000000000\r\n",              // 17 hex digits (overflow)
            b"ffffffffffffffff\r\n",               // huge size > max_bytes
        ];

        let mut shared_decoder = Decoder::new(Framing::None);
        for input in cases {
            let mut fast_out = Vec::new();
            let fast_res =
                decode_buffered_chunked_sync(input, 256, &mut shared_decoder, &mut fast_out);

            // Reference: pure Decoder::new(Framing::Chunked).
            let mut dec = Decoder::new(Framing::Chunked);
            let mut pos = 0usize;
            let mut ref_body = Vec::new();
            let ref_res = loop {
                match dec.decode(&input[pos..]) {
                    Ok((c, Step::Data(s))) => {
                        pos += c;
                        if ref_body.len() + s.len() > 256 {
                            break Err(SyncBodyError::TooLarge);
                        }
                        ref_body.extend_from_slice(s);
                    }
                    Ok((c, Step::End)) => {
                        pos += c;
                        break Ok(Some((ref_body.clone(), pos)));
                    }
                    Ok((_, Step::NeedMore)) => break Ok(None),
                    Err(_) => break Err(SyncBodyError::Malformed),
                }
            };

            match (fast_res, ref_res) {
                (Ok(SyncBody::Empty { consumed }), Ok(Some((body, ref_pos)))) => {
                    assert!(body.is_empty());
                    assert_eq!(consumed, ref_pos);
                }
                (
                    Ok(SyncBody::Borrowed {
                        start,
                        len,
                        consumed,
                    }),
                    Ok(Some((body, ref_pos))),
                ) => {
                    assert_eq!(&input[start..start + len], body.as_slice());
                    assert_eq!(consumed, ref_pos);
                }
                (Ok(SyncBody::Collected { consumed }), Ok(Some((body, ref_pos)))) => {
                    assert_eq!(fast_out, body);
                    assert_eq!(consumed, ref_pos);
                }
                (Ok(SyncBody::NeedMore), Ok(None)) => {}
                (Err(a), Err(b)) => assert_eq!(a, b, "error mismatch for {:?}", input),
                (fast, reference) => {
                    panic!(
                        "mismatch for {:?}: fast={fast:?} ref={reference:?}",
                        String::from_utf8_lossy(input)
                    );
                }
            }
        }
    }

    #[test]
    fn h1_turn_respects_accepts_empty_headers_and_preserves_needs_headers_contract() {
        struct InspectHeadersModule {
            want_headers: bool,
            opt_in_empty: bool,
        }
        impl Module for InspectHeadersModule {
            fn needs_headers(&self) -> bool {
                self.want_headers
            }
            fn accepts_empty_headers(&self) -> bool {
                self.opt_in_empty
            }
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                let tag = match req.headers {
                    ModuleHeaders::Head(_) => "Head",
                    ModuleHeaders::Fields { .. } => "Fields",
                    ModuleHeaders::Slice(_) => "Slice",
                    ModuleHeaders::Empty => "Empty",
                };
                let custom = req.headers.get(b"x-probe").unwrap_or(b"none");
                let count = req.headers.iter().count();
                let out = format!("{tag}:{}:{count}", String::from_utf8_lossy(custom));
                resp.set_body(out.as_bytes());
            }
        }

        let mut reg = ModuleRegistry::new();
        reg.register(
            "opt_empty",
            Arc::new(InspectHeadersModule {
                want_headers: false,
                opt_in_empty: true,
            }),
        );
        reg.register(
            "no_hdr_default",
            Arc::new(InspectHeadersModule {
                want_headers: false,
                opt_in_empty: false,
            }),
        );
        reg.register(
            "with_hdr",
            Arc::new(InspectHeadersModule {
                want_headers: true,
                opt_in_empty: false,
            }),
        );
        let cfg = caph_config::load_str(
            "Caphfile",
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module /empty opt_empty\n  module /no no_hdr_default\n  module /yes with_hdr\n}\n",
            &|_| None,
        )
        .unwrap();
        let shared = Shared::new_with_modules(cfg, reg).unwrap();
        let runtime = shared.current();
        let limits = Limits::default();
        let ctx = test_ctx(&runtime, &limits);
        let mut work = TurnWork::new();
        let mut host = FastHostCache::empty();

        // 1. Explicit accepts_empty_headers() == true receives ModuleHeaders::Empty with zero RequestHead alloc.
        let req_empty = b"GET /empty HTTP/1.1\r\nHost: localhost\r\nX-Probe: alpha\r\n\r\n";
        let mut sent = Vec::new();
        let out = run_sync_h1_turn(req_empty, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == req_empty.len()
        ));
        assert!(
            sent.ends_with(b"\r\n\r\nEmpty:none:0"),
            "got {:?}",
            String::from_utf8_lossy(&sent)
        );
        assert!(
            !work.owned_head.has_capacity(),
            "accepts_empty_headers() == true must not allocate owned_head"
        );

        // 2. needs_headers() == false with default accepts_empty_headers() == false STILL receives ModuleHeaders::Head.
        let req_no = b"GET /no HTTP/1.1\r\nHost: localhost\r\nX-Probe: alpha\r\n\r\n";
        sent.clear();
        let out = run_sync_h1_turn(req_no, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == req_no.len()
        ));
        assert!(
            sent.ends_with(b"\r\n\r\nHead:alpha:2"),
            "needs_headers() == false must still receive Head when accepts_empty_headers() is default false: {:?}",
            String::from_utf8_lossy(&sent)
        );

        // 3. Default module populates work.owned_head via copy_from_borrowed and passes ModuleHeaders::Head.
        let req_yes =
            b"GET /yes HTTP/1.1\r\nHost: localhost\r\nX-Probe: beta\r\nX-Extra: 1\r\n\r\n";
        sent.clear();
        let out = run_sync_h1_turn(req_yes, &mut work, &ctx, &mut host, |b| {
            sent.extend_from_slice(b);
            Ok(b.len())
        });
        assert!(matches!(
            out,
            SyncTurnOutcome::Complete {
                consumed,
                keep_alive: true,
                ran_module: true,
            } if consumed == req_yes.len()
        ));
        assert!(
            sent.ends_with(b"\r\n\r\nHead:beta:3"),
            "got {:?}",
            String::from_utf8_lossy(&sent)
        );
    }

    #[test]
    fn h1_turn_catches_panics_in_accepts_body_max_body_bytes_and_accepts_empty_headers() {
        struct PanicAcceptsBody;
        impl Module for PanicAcceptsBody {
            fn accepts_body(&self) -> bool {
                panic!("boom-accepts-body");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct PanicMaxBodyBytes;
        impl Module for PanicMaxBodyBytes {
            fn accepts_body(&self) -> bool {
                true
            }
            fn max_body_bytes(&self) -> usize {
                panic!("boom-max-body-bytes");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct PanicAcceptsEmptyHeaders;
        impl Module for PanicAcceptsEmptyHeaders {
            fn accepts_empty_headers(&self) -> bool {
                panic!("boom-accepts-empty-headers");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        let mut reg = ModuleRegistry::new();
        reg.register("p_accepts", Arc::new(PanicAcceptsBody));
        reg.register("p_max", Arc::new(PanicMaxBodyBytes));
        reg.register("p_hdrs", Arc::new(PanicAcceptsEmptyHeaders));
        let cfg = caph_config::load_str(
            "Caphfile",
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module /pa p_accepts\n  module /pm p_max\n  module /ph p_hdrs\n}\n",
            &|_| None,
        )
        .unwrap();
        let shared = Shared::new_with_modules(cfg, reg).unwrap();
        let runtime = shared.current();
        let limits = Limits::default();
        let ctx = test_ctx(&runtime, &limits);
        let mut work = TurnWork::new();
        let mut host = FastHostCache::empty();

        let post_pa = b"POST /pa HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi";
        let out = run_sync_h1_turn(post_pa, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                runtime: ref rt,
                site_index: 0,
                head_only: false,
                keep_alive: false,
                ..
            } if Arc::ptr_eq(rt, &runtime)
        ));

        let head_pa = b"HEAD /pa HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi";
        let out = run_sync_h1_turn(head_pa, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                runtime: ref rt,
                site_index: 0,
                head_only: true,
                keep_alive: false,
                ..
            } if Arc::ptr_eq(rt, &runtime)
        ));

        let post_pm = b"POST /pm HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi";
        let out = run_sync_h1_turn(post_pm, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                runtime: ref rt,
                site_index: 0,
                head_only: false,
                keep_alive: false,
                ..
            } if Arc::ptr_eq(rt, &runtime)
        ));

        let head_pm = b"HEAD /pm HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi";
        let out = run_sync_h1_turn(head_pm, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                runtime: ref rt,
                site_index: 0,
                head_only: true,
                keep_alive: false,
                ..
            } if Arc::ptr_eq(rt, &runtime)
        ));

        let get_ph = b"GET /ph HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let out = run_sync_h1_turn(get_ph, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                consumed,
                runtime: ref rt,
                site_index: 0,
                head_only: false,
                keep_alive: false,
            } if consumed == get_ph.len() && Arc::ptr_eq(rt, &runtime)
        ));

        let head_ph = b"HEAD /ph HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let out = run_sync_h1_turn(head_ph, &mut work, &ctx, &mut host, |_| Ok(0));
        assert!(matches!(
            out,
            SyncTurnOutcome::ModulePanicked {
                consumed,
                runtime: ref rt,
                site_index: 0,
                head_only: true,
                keep_alive: false,
            } if consumed == head_ph.len() && Arc::ptr_eq(rt, &runtime)
        ));
    }
}
