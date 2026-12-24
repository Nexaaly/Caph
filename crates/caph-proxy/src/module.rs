//! In-process Rust request handler modules (`module [paths...] <name>`).
//!
//! Modules run synchronously inside worker threads on reusable per-thread
//! buffers ([`ModuleResponse`] / [`PooledModuleScratch`]) so common HTTP/1.1,
//! HTTP/2, and HTTP/3 requests answer inline with zero per-request heap
//! allocations while still enforcing Caph's full framing, header-safety,
//! slow-attack, and routing guarantees.

use std::{
    cell::RefCell,
    collections::HashMap,
    fmt,
    net::IpAddr,
    ops::{Deref, DerefMut},
    sync::Arc,
};

use caph_config::{HeaderAction, HeaderOp};
use caph_http::{h1::RequestHead, hpack::FieldList};

/// Maximum retained buffer capacity inside a recycled [`ModuleResponse`] or
/// worker scratch buffer (256 KiB). Buffers grown past this threshold shrink
/// back to this bound on reset so large transient payloads never pin RSS.
pub const MAX_RETAINED_CAPACITY: usize = 256 * 1024;

/// Maximum recycled `extra_headers` vector capacity kept across requests.
const MAX_RETAINED_HEADERS: usize = 64;

/// Maximum idle scratch buffers cached per worker thread.
const SCRATCH_POOL_PER_THREAD: usize = 8;

/// Maximum total retained heap bytes across all pooled scratch buffers on one
/// worker thread (2 MiB).
const MAX_POOL_BYTES_PER_THREAD: usize = 2 * 1024 * 1024;

/// Initial capacity of recycled body/wire scratch buffers.
const SCRATCH_INIT_CAP: usize = 512;

/// Zero-allocation borrow of incoming request headers passed to a [`Module`].
#[derive(Clone, Copy, Debug, Default)]
pub enum ModuleHeaders<'a> {
    /// Borrowed directly from Caph's parsed HTTP/1.x [`RequestHead`] (also used
    /// on the HTTP/2 and HTTP/3 body/slow paths).
    Head(&'a RequestHead),
    /// Borrowed directly from an HPACK/QPACK decoded [`FieldList`] on the
    /// HTTP/2 and HTTP/3 inline fast paths, synthesizing `(b"host", authority)`
    /// once and filtering pseudo-headers and duplicate `host`/`content-length`
    /// fields to match `fields::to_http1`.
    Fields {
        fields: &'a FieldList,
        authority: &'a [u8],
    },
    /// Borrowed from an explicit slice of `(name, value)` pairs.
    Slice(&'a [(&'a [u8], &'a [u8])]),
    /// Empty header view (for tests, synthetic requests, or HTTP/1.1 modules
    /// that explicitly opt in via [`Module::accepts_empty_headers`] returning `true`).
    #[default]
    Empty,
}

struct FieldsHeaderIter<'a, I> {
    host: Option<&'a [u8]>,
    inner: I,
    seen_cl: bool,
}

impl<'a, I> Iterator for FieldsHeaderIter<'a, I>
where
    I: Iterator<Item = (&'a [u8], &'a [u8])>,
{
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(auth) = self.host.take() {
            return Some((b"host", auth));
        }
        for (name, value) in self.inner.by_ref() {
            if name.starts_with(b":") || name == b"host" {
                continue;
            }
            if name == b"content-length" && std::mem::replace(&mut self.seen_cl, true) {
                continue;
            }
            return Some((name, value));
        }
        None
    }
}

enum HeaderIterInner<'a, A, B, C> {
    Head(A),
    Fields(FieldsHeaderIter<'a, B>),
    Slice(C),
    Empty,
}

impl<'a, A, B, C> Iterator for HeaderIterInner<'a, A, B, C>
where
    A: Iterator<Item = (&'a [u8], &'a [u8])>,
    B: Iterator<Item = (&'a [u8], &'a [u8])>,
    C: Iterator<Item = (&'a [u8], &'a [u8])>,
{
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            HeaderIterInner::Head(it) => it.next(),
            HeaderIterInner::Fields(it) => it.next(),
            HeaderIterInner::Slice(it) => it.next(),
            HeaderIterInner::Empty => None,
        }
    }
}

impl<'a> ModuleHeaders<'a> {
    /// Iterates every `(name, value)` header pair without allocating.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        match *self {
            ModuleHeaders::Head(head) => HeaderIterInner::Head(head.headers()),
            ModuleHeaders::Fields { fields, authority } => {
                HeaderIterInner::Fields(FieldsHeaderIter {
                    host: (!authority.is_empty()).then_some(authority),
                    inner: fields.iter(),
                    seen_cl: false,
                })
            }
            ModuleHeaders::Slice(slice) => HeaderIterInner::Slice(slice.iter().copied()),
            ModuleHeaders::Empty => HeaderIterInner::Empty,
        }
    }

    /// Returns the first header matching `name` (ASCII case-insensitive), if any.
    #[inline]
    pub fn get(&self, name: &[u8]) -> Option<&'a [u8]> {
        match *self {
            ModuleHeaders::Head(head) => head.header(name),
            ModuleHeaders::Fields { fields, authority } => {
                if name.eq_ignore_ascii_case(b"host") {
                    return (!authority.is_empty()).then_some(authority);
                }
                fields
                    .iter()
                    .find(|(n, _)| {
                        !n.starts_with(b":") && *n != b"host" && n.eq_ignore_ascii_case(name)
                    })
                    .map(|(_, v)| v)
            }
            ModuleHeaders::Slice(slice) => slice
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v),
            ModuleHeaders::Empty => None,
        }
    }
}

/// Borrowed view of an HTTP request handed to [`Module::handle`].
#[derive(Clone, Copy, Debug)]
pub struct ModuleRequest<'a> {
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub query: &'a [u8],
    pub headers: ModuleHeaders<'a>,
    pub body: &'a [u8],
    pub scheme: &'static str,
    pub port: u16,
    pub remote: IpAddr,
}

/// Reusable worker-local response buffer populated by [`Module::handle`].
#[derive(Clone, Debug)]
pub struct ModuleResponse {
    pub status: u16,
    pub content_type: Option<&'static [u8]>,
    pub extra_headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Default for ModuleResponse {
    fn default() -> Self {
        Self::new()
    }
}

impl ModuleResponse {
    pub fn new() -> Self {
        Self {
            status: 200,
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::with_capacity(SCRATCH_INIT_CAP),
        }
    }

    /// Clears the response for the next request, keeping allocated capacity up
    /// to [`MAX_RETAINED_CAPACITY`] (256 KiB) and shrinking if over.
    pub fn reset(&mut self) {
        self.status = 200;
        self.content_type = None;
        self.extra_headers.clear();
        if self.extra_headers.capacity() > MAX_RETAINED_HEADERS {
            self.extra_headers.shrink_to(MAX_RETAINED_HEADERS);
        }
        self.body.clear();
        if self.body.capacity() > MAX_RETAINED_CAPACITY {
            self.body.shrink_to(MAX_RETAINED_CAPACITY);
        }
    }

    #[inline]
    pub fn set_status(&mut self, status: u16) {
        self.status = status;
    }

    #[inline]
    pub fn set_content_type(&mut self, content_type: &'static [u8]) {
        self.content_type = Some(content_type);
    }

    #[inline]
    pub fn push_header(&mut self, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let name = name.as_ref();
        let value = value.as_ref();
        if is_valid_module_header(name, value) {
            self.extra_headers.push((name.to_vec(), value.to_vec()));
        }
    }

    #[inline]
    pub fn set_body(&mut self, body: impl AsRef<[u8]>) {
        self.body.clear();
        self.body.extend_from_slice(body.as_ref());
    }

    #[inline]
    pub fn body_mut(&mut self) -> &mut Vec<u8> {
        &mut self.body
    }
}

/// An in-process request handler registered in [`ModuleRegistry`] and selected
/// via `module [paths...] <name>` in a Caphfile.
pub trait Module: Send + Sync + 'static {
    /// Whether this module reads request bodies. When `false`, request bodies
    /// are drained (or declined on large uploads) and `req.body` is empty.
    fn accepts_body(&self) -> bool {
        false
    }

    /// Maximum request body bytes accepted before Caph answers `413`.
    fn max_body_bytes(&self) -> usize {
        64 * 1024
    }

    /// Whether this module inspects `req.headers`. Defaults to `true`.
    ///
    /// HTTP/1.1, HTTP/2, and HTTP/3 all supply zero copy incoming headers
    /// directly on their inline fast paths (`ModuleHeaders::Head` on HTTP/1.1
    /// and `ModuleHeaders::Fields` on HTTP/2 and HTTP/3). When `true`, requests
    /// carrying multiple `cookie` fields over HTTP/2 or HTTP/3 fall through to
    /// the normal path so `cookie` lines are joined with `"; "` per RFC 9113
    /// section 8.2.3. Returning `false` keeps even multi cookie requests on
    /// the inline fast path.
    fn needs_headers(&self) -> bool {
        true
    }

    /// Returns `true` if this module never reads `req.headers` and explicitly
    /// opts in to receiving `ModuleHeaders::Empty` on HTTP/1.1 paths.
    /// Defaults to `false` so existing modules always receive `ModuleHeaders::Head`.
    fn accepts_empty_headers(&self) -> bool {
        false
    }

    /// Handles one request, writing status, optional headers, and body into `resp`.
    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse);
}

/// Named registry of [`Module`] implementations bound into [`crate::Shared`].
#[derive(Clone, Default)]
pub struct ModuleRegistry {
    modules: HashMap<String, Arc<dyn Module>>,
}

impl fmt::Debug for ModuleRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&str> = self.modules.keys().map(String::as_str).collect();
        names.sort_unstable();
        f.debug_struct("ModuleRegistry")
            .field("modules", &names)
            .finish()
    }
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, name: impl Into<String>, module: Arc<dyn Module>) {
        self.modules.insert(name.into(), module);
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Module>> {
        self.modules.get(name).cloned()
    }
}

/// Worker-pooled reusable scratch buffers for module execution and response
/// serialization across HTTP/1.1, HTTP/2, and HTTP/3.
pub(crate) struct ModuleScratch {
    pub(crate) resp: ModuleResponse,
    pub(crate) req_body: Vec<u8>,
    pub(crate) wire: Vec<u8>,
    pub(crate) wire_headers: Vec<u8>,
}

impl ModuleScratch {
    pub(crate) fn new() -> Self {
        Self {
            resp: ModuleResponse::new(),
            req_body: Vec::new(),
            wire: Vec::with_capacity(SCRATCH_INIT_CAP),
            wire_headers: Vec::with_capacity(256),
        }
    }

    /// Allocates a worker-owned scratch buffer pre-sized with a 4 KiB wire TX
    /// buffer for synchronous HTTP/1.1 turns ([`crate::h1_turn::TurnScratch`]).
    pub(crate) fn new_for_h1_turn() -> Self {
        Self {
            resp: ModuleResponse::new(),
            req_body: Vec::new(),
            wire: Vec::with_capacity(4096),
            wire_headers: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.resp.reset();
        self.req_body.clear();
        if self.req_body.capacity() > MAX_RETAINED_CAPACITY {
            self.req_body.shrink_to(MAX_RETAINED_CAPACITY);
        }
        self.wire.clear();
        if self.wire.capacity() > MAX_RETAINED_CAPACITY {
            self.wire.shrink_to(MAX_RETAINED_CAPACITY);
        }
        self.wire_headers.clear();
        if self.wire_headers.capacity() > MAX_RETAINED_CAPACITY {
            self.wire_headers.shrink_to(MAX_RETAINED_CAPACITY);
        }
    }

    /// True when every response and scratch buffer is in its clean initial
    /// state (rely-on-clean-on-acquire invariant for [`PooledModuleScratch`]).
    #[inline]
    pub(crate) fn is_clean(&self) -> bool {
        self.resp.status == 200
            && self.resp.content_type.is_none()
            && self.resp.extra_headers.is_empty()
            && self.resp.body.is_empty()
            && self.req_body.is_empty()
            && self.wire.is_empty()
            && self.wire_headers.is_empty()
    }

    /// Resets response, request body, and wire buffers between consecutive
    /// inline requests sharing a hoisted [`PooledModuleScratch`] within one
    /// reactor tick or pipelined burst.
    #[inline]
    pub(crate) fn reset_inline(&mut self) {
        self.resp.reset();
        if !self.req_body.is_empty() {
            self.req_body.clear();
        }
        if self.req_body.capacity() > MAX_RETAINED_CAPACITY {
            self.req_body.shrink_to(MAX_RETAINED_CAPACITY);
        }
        self.wire.clear();
        if self.wire.capacity() > MAX_RETAINED_CAPACITY {
            self.wire.shrink_to(MAX_RETAINED_CAPACITY);
        }
    }

    fn retained_bytes(&self) -> usize {
        self.resp
            .body
            .capacity()
            .saturating_add(
                self.resp
                    .extra_headers
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(Vec<u8>, Vec<u8>)>()),
            )
            .saturating_add(self.req_body.capacity())
            .saturating_add(self.wire.capacity())
            .saturating_add(self.wire_headers.capacity())
    }
}

struct ScratchPool {
    // Entries stay boxed so PooledModuleScratch moves a single 8 byte pointer
    // into and out of async state machines without reallocating on reuse.
    #[allow(clippy::vec_box)]
    entries: Vec<Box<ModuleScratch>>,
    bytes: usize,
}

impl ScratchPool {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            bytes: 0,
        }
    }
}

thread_local! {
    static MODULE_SCRATCH_POOL: RefCell<ScratchPool> = const { RefCell::new(ScratchPool::new()) };
}

/// RAII handle to a [`ModuleScratch`] borrowed from the current worker thread's
/// pool. `Send` so HTTP/1.1 async tasks can hold it across `.await` points
/// (reading request bodies and writing responses) without holding a `RefCell`
/// borrow across yields. Stores a boxed pointer (`8` bytes) so moving guards
/// in and out of the pool or async state machines copies one pointer instead
/// of the full 144-byte struct.
pub(crate) struct PooledModuleScratch {
    inner: Option<Box<ModuleScratch>>,
}

impl PooledModuleScratch {
    #[inline]
    pub(crate) fn take() -> Self {
        let scratch = MODULE_SCRATCH_POOL
            .with(|pool| {
                let mut pool = pool.borrow_mut();
                let entry = pool.entries.pop()?;
                pool.bytes = pool.bytes.saturating_sub(entry.retained_bytes());
                Some(entry)
            })
            .unwrap_or_else(|| Box::new(ModuleScratch::new()));
        debug_assert!(
            scratch.is_clean(),
            "pooled ModuleScratch must be clean on acquire"
        );
        Self {
            inner: Some(scratch),
        }
    }

    /// Drops this scratch buffer immediately without returning it to
    /// [`MODULE_SCRATCH_POOL`], used after catching a handler panic so tainted
    /// buffers are never recycled.
    #[inline]
    pub(crate) fn discard(mut self) {
        let _ = self.inner.take();
    }
}

impl Deref for PooledModuleScratch {
    type Target = ModuleScratch;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.inner.as_deref().expect("scratch alive until drop")
    }
}

impl DerefMut for PooledModuleScratch {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner.as_deref_mut().expect("scratch alive until drop")
    }
}

impl Drop for PooledModuleScratch {
    fn drop(&mut self) {
        let Some(mut scratch) = self.inner.take() else {
            return;
        };
        if std::thread::panicking() {
            return;
        }
        #[cfg(feature = "idle-profile")]
        if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
            return;
        }
        scratch.reset();
        let bytes = scratch.retained_bytes();
        let _ = MODULE_SCRATCH_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.entries.len() < SCRATCH_POOL_PER_THREAD
                && pool.bytes.saturating_add(bytes) <= MAX_POOL_BYTES_PER_THREAD
            {
                pool.bytes = pool.bytes.saturating_add(bytes);
                pool.entries.push(scratch);
            }
        });
    }
}

/// Normalizes a module's status code to a valid final HTTP status (`200..=599`).
#[inline]
pub(crate) fn sanitize_status(status: u16) -> u16 {
    if (200..=599).contains(&status) {
        status
    } else {
        500
    }
}

/// Validates and trims a module `content_type` value (non-empty after OWS
/// trimming, valid RFC 9110 field-vchar, no CR/LF/NUL/controls).
#[inline]
pub(crate) fn valid_content_type(ct: Option<&'static [u8]>) -> Option<&'static [u8]> {
    ct.map(crate::headers::trim_ows)
        .filter(|v| !v.is_empty() && caph_http::h1::head::all_field_vchar(v))
}

/// Returns `true` when `(name, value)` is a valid RFC 9110 response header
/// field that a module is permitted to emit (token name, valid field-vchar
/// value without CR/LF/NUL/controls, and never a framing, hop-by-hop, or
/// single-value transport/media field owned by Caph or [`ModuleResponse::set_content_type`]).
#[inline]
pub(crate) fn is_valid_module_header(name: &[u8], value: &[u8]) -> bool {
    if name.is_empty()
        || !caph_http::h1::head::all_tchar(name)
        || !caph_http::h1::head::all_field_vchar(value)
    {
        return false;
    }
    !crate::headers::is_h2_connection_specific(name)
        && !name.eq_ignore_ascii_case(b"content-length")
        && !name.eq_ignore_ascii_case(b"date")
        && !name.eq_ignore_ascii_case(b"content-type")
}

/// Computes effective `content_type` and `Default` (`?Name`) presence bitmask
/// across `Date`, `Content-Type`, and validated module `extra_headers` against
/// static `site_headers`.
fn prepare_static_module_headers(
    resp: &ModuleResponse,
    site_headers: &[HeaderOp],
) -> (Option<&'static [u8]>, u64) {
    let ct = valid_content_type(resp.content_type);
    if site_headers.is_empty() {
        return (ct, 0);
    }
    let ct_overridden = ct.is_some()
        && site_headers.iter().any(|op| {
            matches!(op.action, HeaderAction::Set | HeaderAction::Remove)
                && op.name.eq_ignore_ascii_case("content-type")
        });
    let pass_ct = if ct_overridden { None } else { ct };
    let mut present: u64 = 0;
    crate::headers::mark_default_present(site_headers, b"date", &mut present);
    if pass_ct.is_some() {
        crate::headers::mark_default_present(site_headers, b"content-type", &mut present);
    }
    for (name, value) in &resp.extra_headers {
        if is_valid_module_header(name, value)
            && !crate::headers::site_overrides(site_headers, name)
        {
            crate::headers::mark_default_present(site_headers, name, &mut present);
        }
    }
    (pass_ct, present)
}

/// Encodes a module's HTTP/2 stateless HPACK response header block into `out`
/// with zero heap allocation (when `out` has capacity), applying validated
/// `extra_headers` and static `site_headers`.
pub(crate) fn encode_h2_module_headers(
    status: u16,
    resp: &ModuleResponse,
    content_length: Option<usize>,
    site_headers: &[HeaderOp],
    out: &mut Vec<u8>,
) {
    let (pass_ct, present) = prepare_static_module_headers(resp, site_headers);
    let mod_extra = resp
        .extra_headers
        .iter()
        .filter(|(name, value)| {
            is_valid_module_header(name, value)
                && (site_headers.is_empty() || !crate::headers::site_overrides(site_headers, name))
        })
        .map(|(name, value)| (name.as_slice(), value.as_slice()));
    let site_extra = crate::headers::iter_static_site_rules(site_headers, present);
    caph_http::hpack::encode_stateless_response_block(
        status,
        pass_ct,
        content_length,
        mod_extra.chain(site_extra),
        out,
    );
}

#[inline]
fn decimal_digits(mut value: usize) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

/// Encodes ONLY the HTTP/3 `HEADERS` frame for a module response into `out`
/// with zero heap allocation (when `out` has capacity) and without touching
/// `resp.body`, returning the RFC 9114 section 4.2.2 decoded field-section size.
///
/// Uses direct zero-hashing RFC 9204 QPACK static-table encoders so common
/// `:status`, `content-type` (`text/plain` -> `0xf5`, `application/json` ->
/// `0xee`), and `content-length: 0` (`0xc4`) emit 1-byte static indices, while
/// non-zero `content-length` and `date` format from stack/thread-local buffers
/// with zero heap allocation.
pub(crate) fn encode_h3_module_headers(
    out: &mut Vec<u8>,
    status: u16,
    resp: &ModuleResponse,
    body_len: usize,
    site_headers: &[HeaderOp],
) -> usize {
    // RFC 9114 section 4.2.2 per-field overhead in bytes.
    const FIELD_OVERHEAD: usize = 32;
    // 2 bytes covers the common < 64-byte stateless QPACK response block with
    // zero shift; larger blocks shift once in place with zero allocation.
    const PLACEHOLDER: usize = 2;

    let base = out.len();
    out.extend_from_slice(&[0; PLACEHOLDER]);
    let payload_start = base + PLACEHOLDER;

    out.extend_from_slice(&caph_http::qpack::STATELESS_PREFIX);
    caph_http::qpack::encode_stateless_status(status, out);
    let status_len = if (100..=999).contains(&status) {
        3
    } else {
        decimal_digits(usize::from(status))
    };
    let mut decoded_size = 7usize + status_len + FIELD_OVERHEAD; // ":status"

    let (pass_ct, present) = prepare_static_module_headers(resp, site_headers);
    if let Some(ct) = pass_ct {
        caph_http::qpack::encode_stateless_content_type(ct, out);
        decoded_size = decoded_size.saturating_add(12 + ct.len() + FIELD_OVERHEAD);
    }

    // RFC 9110 section 8.6: 1xx, 204, and 304 omit Content-Length and body.
    // RFC 9110 section 15.3.6: 205 suppresses any body and reports length 0.
    let no_content = status < 200 || matches!(status, 204 | 304);
    if !no_content {
        let effective_len = if status == 205 { 0 } else { body_len };
        let len_digits = caph_http::qpack::encode_stateless_content_length(effective_len, out);
        decoded_size = decoded_size.saturating_add(14 + len_digits + FIELD_OVERHEAD);
    }

    if !resp.extra_headers.is_empty() {
        for (name, value) in &resp.extra_headers {
            if is_valid_module_header(name, value)
                && (site_headers.is_empty() || !crate::headers::site_overrides(site_headers, name))
            {
                let value = crate::headers::trim_ows(value);
                caph_http::qpack::encode_stateless_field(name, value, false, out);
                decoded_size =
                    decoded_size.saturating_add(name.len() + value.len() + FIELD_OVERHEAD);
            }
        }
    }
    if !site_headers.is_empty() {
        for (name, value) in crate::headers::iter_static_site_rules(site_headers, present) {
            if crate::headers::is_h2_connection_specific(name) {
                continue;
            }
            let value = crate::headers::trim_ows(value);
            caph_http::qpack::encode_stateless_field(name, value, false, out);
            decoded_size = decoded_size.saturating_add(name.len() + value.len() + FIELD_OVERHEAD);
        }
    }

    let (date_buf, date_len) = caph_http::qpack::http_date_qpack_field();
    out.extend_from_slice(&date_buf[..date_len]);
    // "date" (4) + 29-byte IMF-fixdate + 32 = 65.
    decoded_size = decoded_size.saturating_add(4 + 29 + FIELD_OVERHEAD);

    let section_len = out.len() - payload_start;
    let (hdr_buf, hdr_len) = caph_http::h3::encode_headers_frame_prefix(section_len);
    if hdr_len == PLACEHOLDER {
        out[base..base + PLACEHOLDER].copy_from_slice(&hdr_buf[..PLACEHOLDER]);
    } else {
        let extra_bytes = hdr_len - PLACEHOLDER;
        let end = out.len();
        out.resize(end + extra_bytes, 0);
        out.copy_within(payload_start..end, base + hdr_len);
        out[base..base + hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
    }
    decoded_size
}

/// Extracts a readable message from a caught panic payload for anomaly reports.
#[cold]
#[inline(never)]
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    }
}

#[cold]
#[inline(never)]
fn record_module_panic(
    payload: Box<dyn std::any::Any + Send>,
    context: fmt::Arguments<'_>,
    trace: Option<&caph_obs::trace::Trace>,
) {
    let msg = panic_payload_message(&*payload);
    caph_obs::trace::anomaly(
        caph_obs::trace::Blame::Ours,
        "module: handler panicked",
        &format!("{context}: {msg}"),
        trace,
    );
    if let Err(nested) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        drop(payload);
    })) {
        std::mem::forget(nested);
    }
}

/// Invokes [`Module::accepts_body`] inside `catch_unwind` so a panicking
/// metadata method never unwinds across a reactor or worker root.
#[inline]
pub(crate) fn invoke_accepts_body(
    module: &dyn Module,
    context: fmt::Arguments<'_>,
    trace: Option<&caph_obs::trace::Trace>,
) -> Result<bool, ()> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| module.accepts_body())) {
        Ok(v) => Ok(v),
        Err(payload) => {
            record_module_panic(payload, context, trace);
            Err(())
        }
    }
}

/// Invokes [`Module::max_body_bytes`] inside `catch_unwind` so a panicking
/// metadata method never unwinds across a reactor or worker root.
#[inline]
pub(crate) fn invoke_max_body_bytes(
    module: &dyn Module,
    context: fmt::Arguments<'_>,
    trace: Option<&caph_obs::trace::Trace>,
) -> Result<usize, ()> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| module.max_body_bytes())) {
        Ok(v) => Ok(v),
        Err(payload) => {
            record_module_panic(payload, context, trace);
            Err(())
        }
    }
}

/// Invokes [`Module::needs_headers`] inside `catch_unwind` so a panicking
/// metadata method never unwinds across a reactor or worker root.
#[allow(dead_code)]
#[inline]
pub(crate) fn invoke_needs_headers(
    module: &dyn Module,
    context: fmt::Arguments<'_>,
    trace: Option<&caph_obs::trace::Trace>,
) -> Result<bool, ()> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| module.needs_headers())) {
        Ok(v) => Ok(v),
        Err(payload) => {
            record_module_panic(payload, context, trace);
            Err(())
        }
    }
}

/// Invokes [`Module::accepts_empty_headers`] inside `catch_unwind` so a
/// panicking metadata method never unwinds across a reactor or worker root.
#[inline]
pub(crate) fn invoke_accepts_empty_headers(
    module: &dyn Module,
    context: fmt::Arguments<'_>,
    trace: Option<&caph_obs::trace::Trace>,
) -> Result<bool, ()> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        module.accepts_empty_headers()
    })) {
        Ok(v) => Ok(v),
        Err(payload) => {
            record_module_panic(payload, context, trace);
            Err(())
        }
    }
}

/// Invokes [`Module::handle`] inside `catch_unwind` across all HTTP/1.1,
/// HTTP/2, and HTTP/3 call sites so a panicking handler never tears down a
/// connection task, HTTP/2 driver, or worker QUIC reactor.
///
/// On panic, records a `Blame::Ours` anomaly under `"module: handler panicked"`,
/// drops the caught payload inside a nested `catch_unwind` (guarding against
/// payloads whose `Drop` also panics), and returns `Err(())`. Callers must
/// discard the tainted [`PooledModuleScratch`] and emit a `500` response.
pub(crate) fn invoke_module(
    module: &dyn Module,
    req: &ModuleRequest<'_>,
    resp: &mut ModuleResponse,
    context: fmt::Arguments<'_>,
    trace: Option<&caph_obs::trace::Trace>,
) -> Result<(), ()> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        module.handle(req, resp);
    })) {
        Ok(()) => Ok(()),
        Err(payload) => {
            record_module_panic(payload, context, trace);
            Err(())
        }
    }
}

#[cfg(test)]
mod tests {
    use caph_http::h1::{Limits, RequestHead};

    use super::*;

    #[test]
    fn module_headers_borrows_head_slice_and_empty_without_alloc() {
        let mut head = RequestHead::new();
        head.parse(
            b"GET /x HTTP/1.1\r\nHost: a.test\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n",
            &Limits::default(),
        )
        .unwrap();
        let h = ModuleHeaders::Head(&head);
        assert_eq!(h.get(b"x-one"), Some(&b"alpha"[..]));
        assert_eq!(h.get(b"X-TWO"), Some(&b"beta"[..]));
        assert_eq!(h.get(b"missing"), None);
        let pairs: Vec<(&[u8], &[u8])> = h.iter().collect();
        assert_eq!(
            pairs,
            [
                (&b"Host"[..], &b"a.test"[..]),
                (b"X-One", b"alpha"),
                (b"X-Two", b"beta"),
            ]
        );

        let raw: [(&[u8], &[u8]); 2] = [(b"X-A", b"1"), (b"X-B", b"2")];
        let s = ModuleHeaders::Slice(&raw);
        assert_eq!(s.get(b"x-a"), Some(&b"1"[..]));
        assert_eq!(s.get(b"x-c"), None);
        assert_eq!(s.iter().collect::<Vec<_>>(), raw);

        let e = ModuleHeaders::Empty;
        assert_eq!(e.get(b"host"), None);
        assert!(e.iter().next().is_none());

        // Exhaustive match preserves public SemVer compatibility with `main`
        // (no extra variants such as `Borrowed`).
        let kind = match h {
            ModuleHeaders::Head(_) => "head",
            ModuleHeaders::Fields { .. } => "fields",
            ModuleHeaders::Slice(_) => "slice",
            ModuleHeaders::Empty => "empty",
        };
        assert_eq!(kind, "head");
    }

    #[test]
    fn module_response_reset_retains_capacity_up_to_256k_and_shrinks_over() {
        let mut resp = ModuleResponse::new();
        resp.set_status(201);
        resp.set_content_type(b"application/json");
        resp.push_header(b"X-Test", b"ok");
        resp.set_body(b"small");
        let small_cap = resp.body.capacity();
        resp.reset();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, None);
        assert!(resp.extra_headers.is_empty());
        assert!(resp.body.is_empty());
        assert_eq!(resp.body.capacity(), small_cap);

        resp.body_mut()
            .resize(MAX_RETAINED_CAPACITY + 64 * 1024, b'x');
        assert!(resp.body.capacity() > MAX_RETAINED_CAPACITY);
        resp.reset();
        assert!(resp.body.is_empty());
        assert!(resp.body.capacity() <= MAX_RETAINED_CAPACITY);
    }

    #[test]
    fn module_header_validation_rejects_crlf_invalid_bytes_and_framing_overrides() {
        assert!(is_valid_module_header(b"X-Custom", b"hello world"));
        assert!(!is_valid_module_header(b"", b"val"));
        assert!(!is_valid_module_header(b"Bad Name", b"val"));
        assert!(!is_valid_module_header(b":status", b"200"));
        assert!(!is_valid_module_header(b"X-Inject", b"a\r\nEvil: 1"));
        assert!(!is_valid_module_header(b"X-Inject", b"a\nb"));
        assert!(!is_valid_module_header(b"X-Inject", b"a\0b"));
        assert!(!is_valid_module_header(b"Content-Length", b"0"));
        assert!(!is_valid_module_header(
            b"Date",
            b"Tue, 22 Dec 2026 00:00:00 GMT"
        ));
        assert!(!is_valid_module_header(b"Content-Type", b"text/html"));
        assert!(!is_valid_module_header(b"Transfer-Encoding", b"chunked"));
        assert!(!is_valid_module_header(b"Connection", b"close"));
        assert!(!is_valid_module_header(b"Keep-Alive", b"timeout=5"));
        assert!(!is_valid_module_header(b"Upgrade", b"h2c"));
        assert!(!is_valid_module_header(b"TE", b"trailers"));

        // push_header must also drop Date and Content-Type (and unsafe headers).
        let mut resp = ModuleResponse::new();
        resp.push_header(b"Date", b"Tue, 22 Dec 2026 00:00:00 GMT");
        resp.push_header(b"Content-Type", b"text/html");
        resp.push_header(b"X-Ok", b"yes");
        assert_eq!(
            resp.extra_headers,
            vec![(b"X-Ok".to_vec(), b"yes".to_vec())]
        );

        assert_eq!(
            valid_content_type(Some(b"application/json")),
            Some(&b"application/json"[..])
        );
        assert_eq!(
            valid_content_type(Some(b"  text/plain \t")),
            Some(&b"text/plain"[..])
        );
        assert_eq!(valid_content_type(Some(b"   \t  ")), None);
        assert_eq!(valid_content_type(Some(b"text/plain\r\nX: 1")), None);
        assert_eq!(valid_content_type(Some(b"")), None);
        assert_eq!(sanitize_status(200), 200);
        assert_eq!(sanitize_status(404), 404);
        assert_eq!(sanitize_status(100), 500);
        assert_eq!(sanitize_status(999), 500);
    }

    #[test]
    fn scratch_pool_enforces_entry_and_byte_caps_and_discard_skips_pool() {
        // Clear any leftover pool entries on this thread first.
        MODULE_SCRATCH_POOL.with(|p| {
            let mut p = p.borrow_mut();
            p.entries.clear();
            p.bytes = 0;
        });

        // Default `needs_headers` is `true` and default `accepts_empty_headers` is `false`.
        struct DefaultMod;
        impl Module for DefaultMod {
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }
        assert!(DefaultMod.needs_headers());
        assert!(!DefaultMod.accepts_empty_headers());
        assert_eq!(
            invoke_needs_headers(&DefaultMod, format_args!("unit test"), None),
            Ok(true)
        );
        assert_eq!(
            invoke_accepts_empty_headers(&DefaultMod, format_args!("unit test"), None),
            Ok(false)
        );

        // `discard()` drops the scratch without returning it to the pool.
        let mut tainted = PooledModuleScratch::take();
        tainted.resp.body.extend_from_slice(b"poison");
        tainted.discard();
        MODULE_SCRATCH_POOL.with(|p| {
            assert_eq!(p.borrow().entries.len(), 0);
            assert_eq!(p.borrow().bytes, 0);
        });

        // Entry cap: 12 concurrent small buffers only retain SCRATCH_POOL_PER_THREAD (8).
        let guards: Vec<PooledModuleScratch> =
            (0..12).map(|_| PooledModuleScratch::take()).collect();
        drop(guards);
        MODULE_SCRATCH_POOL.with(|p| {
            assert_eq!(p.borrow().entries.len(), SCRATCH_POOL_PER_THREAD);
            assert!(p.borrow().bytes <= MAX_POOL_BYTES_PER_THREAD);
        });

        // Byte cap: large buffers (~1 MiB retained each after reset) cap at <= 2 MiB.
        MODULE_SCRATCH_POOL.with(|p| {
            let mut p = p.borrow_mut();
            p.entries.clear();
            p.bytes = 0;
        });
        let mut big_guards: Vec<PooledModuleScratch> =
            (0..6).map(|_| PooledModuleScratch::take()).collect();
        for g in &mut big_guards {
            g.resp.body.resize(MAX_RETAINED_CAPACITY, b'a');
            g.req_body.resize(MAX_RETAINED_CAPACITY, b'b');
            g.wire.resize(MAX_RETAINED_CAPACITY, b'c');
            g.wire_headers.resize(MAX_RETAINED_CAPACITY, b'd');
        }
        drop(big_guards);
        MODULE_SCRATCH_POOL.with(|p| {
            let pool = p.borrow();
            assert!(
                pool.bytes <= MAX_POOL_BYTES_PER_THREAD,
                "pooled bytes {} exceeded cap {}",
                pool.bytes,
                MAX_POOL_BYTES_PER_THREAD
            );
            assert!(
                pool.entries.len() < 6,
                "byte cap must prevent caching all 6 large entries"
            );
        });
    }

    #[test]
    fn module_headers_fields_matches_h1_semantics() {
        let mut fields = FieldList::default();
        fields.push(b":method", b"GET");
        fields.push(b":scheme", b"https");
        fields.push(b":authority", b"localhost:8443");
        fields.push(b":path", b"/spec/headers");
        fields.push(b"host", b"localhost:8443");
        fields.push(b"x-probe", b"alpha");
        fields.push(b"content-length", b"0");
        fields.push(b"content-length", b"0");
        fields.push(b"x-probe", b"beta");

        let headers = ModuleHeaders::Fields {
            fields: &fields,
            authority: b"localhost:8443",
        };
        let collected: Vec<(&[u8], &[u8])> = headers.iter().collect();
        assert_eq!(
            collected,
            vec![
                (&b"host"[..], &b"localhost:8443"[..]),
                (&b"x-probe"[..], &b"alpha"[..]),
                (&b"content-length"[..], &b"0"[..]),
                (&b"x-probe"[..], &b"beta"[..]),
            ]
        );
        assert_eq!(headers.get(b"Host"), Some(&b"localhost:8443"[..]));
        assert_eq!(headers.get(b"X-Probe"), Some(&b"alpha"[..]));
        assert_eq!(headers.get(b":method"), None);
        assert_eq!(headers.get(b"x-missing"), None);
    }

    #[test]
    fn module_registry_registers_and_clones() {
        struct Ping;
        impl Module for Ping {
            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_body(b"pong");
            }
        }
        let mut reg = ModuleRegistry::new();
        reg.register("ping", Arc::new(Ping));
        let cloned = reg.clone();
        assert!(cloned.get("ping").is_some());
        assert!(cloned.get("missing").is_none());
    }

    #[test]
    fn invoke_module_catches_panics_including_panicking_payload_destructors() {
        struct PanicOnDrop;
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("drop-also-panicked");
            }
        }
        struct DoublePanicMod;
        impl Module for DoublePanicMod {
            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_body(b"tainted");
                std::panic::panic_any(PanicOnDrop);
            }
        }
        let req = ModuleRequest {
            method: b"GET",
            path: b"/boom",
            query: b"",
            headers: ModuleHeaders::Empty,
            body: b"",
            scheme: "http",
            port: 8080,
            remote: "127.0.0.1".parse().unwrap(),
        };
        let mut resp = ModuleResponse::new();
        assert_eq!(
            invoke_module(
                &DoublePanicMod,
                &req,
                &mut resp,
                format_args!("unit test"),
                None,
            ),
            Err(())
        );
        assert!(
            caph_obs::trace::anomalies()
                .iter()
                .any(|a| a.signature == "module: handler panicked")
        );
    }

    #[test]
    fn encode_h3_module_headers_uses_static_qpack_indices_without_alloc() {
        use caph_http::{
            h3::frame::{FrameReader, Item, kind},
            qpack,
        };
        use caph_quic::streams::{INLINE_SEND_CAP, SendStream};

        let mut out = Vec::with_capacity(256);
        let cap = out.capacity();

        // 1. text/plain + content-length: 0 -> 1-byte static indices (25, 53, 4).
        let mut resp = ModuleResponse::new();
        resp.set_content_type(b"text/plain");
        let size_empty = encode_h3_module_headers(&mut out, 200, &resp, 0, &[]);
        assert_eq!(out.capacity(), cap, "zero heap reallocation");
        assert!(out.len() <= 35, "compact H3 HEADERS len={}", out.len());
        let mut reader = FrameReader::default();
        reader.push(&out);
        let limit = caph_http::h3::H3Error::new(caph_http::h3::code::EXCESSIVE_LOAD, "");
        let Item::Frame {
            ty: kind::HEADERS,
            payload,
        } = reader.next(1024, limit).unwrap().unwrap()
        else {
            panic!("expected HEADERS frame");
        };
        assert!(reader.at_boundary());
        assert_eq!(
            &payload[..6],
            &[0x00, 0x00, 0xc0 | 25, 0xc0 | 53, 0xc0 | 4, 0x50 | 6],
            "expected STATELESS_PREFIX + static :status 200 + text/plain + cl:0 + date name ref"
        );
        assert!(
            !payload.windows(10).any(|w| w == b"text/plain"),
            "text/plain must encode as 1-byte static index 53, not literal"
        );
        let mut fields = FieldList::default();
        qpack::decode(&payload, size_empty, &mut fields).expect("exact decoded size matches");
        assert_eq!(
            qpack::decode(&payload, size_empty - 1, &mut FieldList::default()),
            Err(qpack::QpackError::TooLarge)
        );
        let pairs: Vec<(&[u8], &[u8])> = fields.iter().collect();
        assert_eq!(
            pairs[..3],
            [
                (&b":status"[..], &b"200"[..]),
                (b"content-type", b"text/plain"),
                (b"content-length", b"0"),
            ]
        );
        assert_eq!(pairs[3].0, b"date");

        // 2. baseline-h3 text/plain + small body fits cleanly inside SendBuf::Inline (<= 128 B).
        out.clear();
        let body = b"55";
        let _ = encode_h3_module_headers(&mut out, 200, &resp, body.len(), &[]);
        let (data_hdr, data_hdr_len) = caph_http::h3::encode_data_frame_prefix(body.len());
        out.extend_from_slice(&data_hdr[..data_hdr_len]);
        out.extend_from_slice(body);
        assert_eq!(out.capacity(), cap);
        assert!(
            out.len() <= INLINE_SEND_CAP,
            "baseline-h3 wire len {} must fit INLINE_SEND_CAP ({INLINE_SEND_CAP})",
            out.len()
        );
        let mut send = SendStream::new(1 << 16);
        send.write(&out);
        send.finish();
        assert!(
            send.is_inline(),
            "baseline-h3 response must stay SendBuf::Inline"
        );

        // 3. application/json -> 1-byte static index 46 (0xee).
        out.clear();
        resp.set_content_type(b"application/json");
        let json_body = br#"{"sum":55}"#;
        let size_json = encode_h3_module_headers(&mut out, 200, &resp, json_body.len(), &[]);
        assert_eq!(out.capacity(), cap);
        let mut json_reader = FrameReader::default();
        json_reader.push(&out);
        let Item::Frame {
            ty: kind::HEADERS,
            payload: json_payload,
        } = json_reader.next(1024, limit).unwrap().unwrap()
        else {
            panic!("expected HEADERS frame");
        };
        assert_eq!(
            &json_payload[..4],
            &[0x00, 0x00, 0xc0 | 25, 0xc0 | 46],
            "application/json must use 1-byte static index 46"
        );
        assert!(
            !json_payload.windows(16).any(|w| w == b"application/json"),
            "application/json must not encode as literal"
        );
        qpack::decode(&json_payload, size_json, &mut fields).unwrap();

        // 4. 204/304 omit content-length; 205 emits static content-length: 0; >= 64 B shifts cleanly.
        for status in [204u16, 304u16] {
            out.clear();
            let mut r = ModuleResponse::new();
            r.set_status(status);
            let _ = encode_h3_module_headers(&mut out, status, &r, 99, &[]);
            let mut fr = FrameReader::default();
            fr.push(&out);
            let Item::Frame {
                ty: kind::HEADERS,
                payload,
            } = fr.next(1024, limit).unwrap().unwrap()
            else {
                panic!("expected HEADERS");
            };
            qpack::decode(&payload, 4096, &mut fields).unwrap();
            assert!(!fields.iter().any(|(n, _)| n == b"content-length"));
        }

        out.clear();
        let mut r205 = ModuleResponse::new();
        r205.set_status(205);
        r205.push_header(b"X-Large", vec![b'a'; 80]);
        let size_205 = encode_h3_module_headers(&mut out, 205, &r205, 99, &[]);
        let mut fr205 = FrameReader::default();
        fr205.push(&out);
        let Item::Frame {
            ty: kind::HEADERS,
            payload: p205,
        } = fr205.next(4096, limit).unwrap().unwrap()
        else {
            panic!("expected HEADERS");
        };
        assert!(p205.len() >= 64, "exercises >= 64 B frame prefix shift");
        qpack::decode(&p205, size_205, &mut fields).unwrap();
        assert!(
            fields
                .iter()
                .any(|(n, v)| n == b"content-length" && v == b"0")
        );
        assert!(fields.iter().any(|(n, v)| n == b"x-large" && v.len() == 80));
    }

    #[test]
    fn pooled_module_scratch_is_clean_on_acquire_and_after_reset_inline() {
        let mut s = PooledModuleScratch::take();
        assert!(s.is_clean());
        s.resp.set_status(418);
        s.resp.set_content_type(b"text/plain");
        s.resp.push_header(b"X-Dirty", b"1");
        s.resp.set_body(b"dirty-body");
        s.req_body.extend_from_slice(b"dirty-req");
        s.wire.extend_from_slice(b"dirty-wire");
        s.wire_headers.extend_from_slice(b"dirty-hdr");
        assert!(!s.is_clean());

        // Dropping resets and returns it to the pool cleanly.
        drop(s);
        let mut reused = PooledModuleScratch::take();
        assert!(reused.is_clean());

        // `reset_inline` restores cleanliness for hoisted pipelined bursts.
        reused.resp.set_status(201);
        reused.resp.set_content_type(b"application/json");
        reused.resp.set_body(b"{}");
        reused.req_body.extend_from_slice(b"in");
        reused.wire.extend_from_slice(b"HTTP/1.1 201");
        assert!(!reused.is_clean());
        reused.reset_inline();
        assert!(reused.is_clean());
    }
}
