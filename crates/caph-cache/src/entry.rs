//! Immutable stored responses: what may be stored, freshness, Vary, conditional
//! checks, and 304 metadata updates. Answering from one is `served.rs`.

use crate::{
    Request, ResponseHead, StoredFields,
    directives::{Control, Fields, field, has},
    key::Key,
};
use caph_codec::time::parse_http_date;
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

/// Content codings eligible for lazily cached compressed body derivatives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    Zstd,
    Br,
    Gzip,
    Deflate,
}

impl Encoding {
    pub const COUNT: usize = 4;

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Zstd => 0,
            Self::Br => 1,
            Self::Gzip => 2,
            Self::Deflate => 3,
        }
    }
}

/// Minimum negotiated hits for an `(entry, encoding)` pair before caching its
/// compressed derivative, so one-hit entries waste zero extra memory.
pub const ENCODED_PROMOTE_THRESHOLD: u32 = 2;

const PROMOTE_CLAIMING: u8 = ENCODED_PROMOTE_THRESHOLD as u8;
const PROMOTE_STORED: u8 = PROMOTE_CLAIMING + 1;
const PROMOTE_REJECTED: u8 = PROMOTE_CLAIMING + 2;

/// Outcome of recording a negotiated compressed hit when no cached derivative
/// is stored yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Promote {
    /// Reuse threshold not yet reached, another request is already compressing,
    /// or promotion was rejected (e.g. budget or `max_entry`): stream on the fly.
    Skip,
    /// This caller won the one-shot claim to compress and attempt
    /// [`crate::Cache::store_encoded`].
    Claimed,
}

/// Per-entry lazy compressed body derivatives and promotion state machine.
///
/// Each coding slot in `states` progresses monotonically:
/// `0 .. PROMOTE_CLAIMING` (hit count) -> `PROMOTE_CLAIMING` (one-shot claim)
/// -> `PROMOTE_STORED` (published in `bodies`) or `PROMOTE_REJECTED` (settled
/// refusal; later hits skip without buffering or locking the shard). If a
/// caller cancels before storing (e.g. stale reload generation),
/// [`Entry::release_encoded_promotion`] steps `PROMOTE_CLAIMING` back to
/// `PROMOTE_CLAIMING - 1` so a live generation can still promote later.
///
/// `bodies` and `bytes` are mutated only while holding the owning shard's
/// mutex (`store.rs`), and read lock-free on hits. Cloning produces empty
/// slots so a refreshed or replaced entry never inherits stale derivatives
/// or accounting.
#[derive(Default)]
pub(crate) struct EncodedVariants {
    pub(crate) states: [AtomicU8; Encoding::COUNT],
    pub(crate) bytes: AtomicUsize,
    pub(crate) bodies: [OnceLock<Arc<[u8]>>; Encoding::COUNT],
}

impl Clone for EncodedVariants {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// CLOCK's reference bit (`store.rs`): set by a hit, cleared by the eviction
/// hand, which spares a referenced entry once. A clone is a new entry, so it
/// starts unreferenced.
#[derive(Debug, Default)]
pub(crate) struct Referenced(AtomicBool);

impl Referenced {
    /// A hit. Written only when it changes, so hot entries shared by many
    /// threads do not bounce a cache line on every hit.
    pub(crate) fn mark(&self) {
        if !self.0.load(Ordering::Relaxed) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Clears the bit; returns whether it was set.
    pub(crate) fn take(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
}

impl Clone for Referenced {
    fn clone(&self) -> Self {
        Referenced::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conditional {
    pub if_none_match: Option<Vec<u8>>,
    pub if_modified_since: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct Entry {
    pub status: u16,
    pub headers: StoredFields,
    pub body: Arc<[Arc<[u8]>]>,
    pub(crate) vary: VaryKey,
    pub(crate) stored_at: SystemTime,
    /// The response's Date, or when it arrived (RFC 9110 section 6.6.1),
    /// which picks the most recent of several matching variants.
    pub(crate) date: SystemTime,
    pub(crate) initial_age: u64,
    pub(crate) lifetime: u64,
    pub(crate) control: Control,
    pub(crate) bytes: usize,
    pub(crate) id: u64,
    pub(crate) shard: usize,
    pub(crate) key: Option<Key>,
    pub(crate) head_only: bool,
    pub(crate) no_transform: bool,
    pub(crate) has_content_encoding: bool,
    pub(crate) referenced: Referenced,
    pub(crate) encoded: EncodedVariants,
}

impl Entry {
    /// Whether the stored response carries `Cache-Control: no-transform`
    /// (RFC 9111 section 5.2.2.6) on any `Cache-Control` header line.
    pub fn no_transform(&self) -> bool {
        self.no_transform
    }

    /// Whether the stored response already carries a non-identity
    /// `Content-Encoding` header.
    pub fn has_content_encoding(&self) -> bool {
        self.has_content_encoding
    }

    /// Total uncompressed body length in bytes.
    pub fn body_len(&self) -> u64 {
        self.body.iter().map(|c| c.len() as u64).sum()
    }

    /// Whether this stored entry may attach lazily cached compressed body
    /// derivatives: must be stored (`id != 0`), have a body (not `HEAD`-only),
    /// have no existing `Content-Encoding`, and not forbid transforms.
    pub fn encoded_eligible(&self) -> bool {
        self.id != 0 && !self.head_only && !self.no_transform && !self.has_content_encoding
    }

    /// Lock-free lookup of a lazily cached compressed body for `encoding`.
    pub fn encoded(&self, encoding: Encoding) -> Option<Arc<[u8]>> {
        self.encoded.bodies[encoding.index()].get().cloned()
    }

    /// Bytes of compressed derivatives currently attached to this entry.
    pub fn encoded_bytes(&self) -> usize {
        self.encoded.bytes.load(Ordering::Acquire)
    }

    /// Total bytes accounted in the shard for this entry (base + derivatives).
    pub(crate) fn total_bytes(&self) -> usize {
        self.bytes.saturating_add(self.encoded_bytes())
    }

    /// Records a negotiated compressed hit for `encoding` and atomically claims
    /// the one-shot right to compress and store the derivative once
    /// [`ENCODED_PROMOTE_THRESHOLD`] is reached.
    ///
    /// Once claimed, stored, or rejected, later hits only load atomically and
    /// return [`Promote::Skip`] without dirtying the cache line or duplicating
    /// compression work.
    pub fn try_claim_encoded_promotion(&self, encoding: Encoding) -> Promote {
        let slot = &self.encoded.states[encoding.index()];
        let mut cur = slot.load(Ordering::Relaxed);
        while cur < PROMOTE_CLAIMING {
            let next = cur + 1;
            match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return if next == PROMOTE_CLAIMING {
                        Promote::Claimed
                    } else {
                        Promote::Skip
                    };
                }
                Err(actual) => cur = actual,
            }
        }
        Promote::Skip
    }

    /// Marks an in-flight promotion claim as stored (called by `store.rs` after
    /// committing under the shard lock).
    pub(crate) fn mark_encoded_stored(&self, encoding: Encoding) {
        self.encoded.states[encoding.index()].store(PROMOTE_STORED, Ordering::Release);
    }

    /// Settles an in-flight promotion claim as rejected so later hits stay on
    /// streaming compression without re-buffering or locking the shard.
    pub(crate) fn mark_encoded_rejected(&self, encoding: Encoding) {
        let _ = self.encoded.states[encoding.index()].compare_exchange(
            PROMOTE_CLAIMING,
            PROMOTE_REJECTED,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }

    /// Releases an uncommitted promotion claim (for example when a stale reload
    /// generation aborts before storing) so a live generation can still promote
    /// the entry on a later hit.
    pub fn release_encoded_promotion(&self, encoding: Encoding) {
        let _ = self.encoded.states[encoding.index()].compare_exchange(
            PROMOTE_CLAIMING,
            PROMOTE_CLAIMING - 1,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
    /// Whether a request with `Authorization` or `Cookie` may be served this
    /// entry (RFC 9111 section 3.5, and our Cookie policy).
    pub(crate) fn serves_credentialed(&self, req: Fields<'_>) -> bool {
        (!has(req, b"authorization")
            || self.control.public
            || self.control.s_maxage.is_some()
            || self.control.must_revalidate)
            && (!has(req, b"cookie") || self.control.explicitly_shared())
    }

    pub fn age(&self, now: SystemTime) -> u64 {
        self.initial_age
            .saturating_add(seconds(now, self.stored_at))
    }
    pub fn ttl(&self, now: SystemTime) -> i64 {
        let lifetime = i64::try_from(self.lifetime).unwrap_or(i64::MAX);
        let age = i64::try_from(self.age(now)).unwrap_or(i64::MAX);
        lifetime.saturating_sub(age)
    }
    pub fn conditional(&self) -> Conditional {
        // RFC 9111 section 4.3.1: send the ETag and, for a complete response,
        // SHOULD send Last-Modified as well.
        Conditional {
            if_none_match: self.headers.get(b"etag").map(<[u8]>::to_vec),
            if_modified_since: self.headers.get(b"last-modified").map(<[u8]>::to_vec),
        }
    }
    pub(crate) fn matches(&self, fields: Fields<'_>) -> bool {
        self.vary
            .iter()
            .all(|(name, stored)| vary_matches(fields, name, stored.as_deref()))
    }
    pub(crate) fn allows_stale(&self) -> bool {
        // RFC 9111 sections 4.2.4, 5.2.2.2, 5.2.2.8, 5.2.2.10.
        !self.control.no_cache
            && !self.control.must_revalidate
            && !self.control.proxy_revalidate
            && self.control.s_maxage.is_none()
    }
    pub fn stale_if_error(&self, now: SystemTime, request: &Request<'_>) -> bool {
        if !self.allows_stale() {
            return false;
        }
        let Ok(req) = Control::parse(request.headers).ok_or(()) else {
            return false;
        };
        if req.no_cache || req.no_store {
            return false;
        }
        // RFC 5861 section 4 permits the extension on the request, response,
        // or both. When both set limits, honor the smaller one.
        let window = match (self.control.sie, req.sie) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return false,
        };
        self.age(now).saturating_sub(self.lifetime) <= window
    }
    /// A 304 is sent only when the client's validator matches this selected representation.
    /// RFC 9111 section 4.3.2: If-None-Match takes precedence over If-Modified-Since.
    pub fn client_not_modified(&self, req: &Request<'_>) -> bool {
        if self.status != 200 {
            return false;
        }
        if let Some(raw) = field(req.headers, b"if-none-match") {
            let etag = self.headers.get(b"etag");
            return raw.split(|&b| b == b',').any(|v| {
                let v = trim(v);
                v == b"*" || etag.is_some_and(|tag| weak_eq(v, tag))
            });
        }
        let Some(raw) = field(req.headers, b"if-modified-since") else {
            return false;
        };
        let Some(since) = parse_date(raw) else {
            return false;
        };
        let last = self
            .headers
            .get(b"last-modified")
            .or_else(|| self.headers.get(b"date"));
        last.and_then(parse_date).unwrap_or(self.stored_at) <= since
    }

    pub(crate) fn from_head(
        req: &Request<'_>,
        head: &ResponseHead<'_>,
        head_only: bool,
    ) -> Option<Self> {
        let rq = Control::parse(req.headers)?;
        let cc = Control::parse(head.headers)?;
        // RFC 9111 section 3 and 3.5. No 206/incomplete response support in v1.
        if rq.no_store
            || cc.no_store
            || cc.private
            || has(head.headers, b"set-cookie")
            || has(req.headers, b"range")
            || has(req.headers, b"if-range")
            || (has(req.headers, b"authorization")
                && !(cc.public || cc.s_maxage.is_some() || cc.must_revalidate))
            // Caph's policy, stricter than RFC 9111 (as Varnish's default):
            // a response to a request with Cookie may be personal even when
            // the origin forgot to say `private`, so it is shared only when
            // the origin said it may be (`public` or `s-maxage`).
            || (has(req.headers, b"cookie") && !cc.explicitly_shared())
            || !(200..=599).contains(&head.status)
            || head.status == 206
            || head.status == 304
        {
            return None;
        }
        let heuristic = heuristic_status(head.status);
        if !(cc.public
            || cc.max_age.is_some()
            || cc.s_maxage.is_some()
            || has(head.headers, b"expires")
            || heuristic)
        {
            return None;
        }
        let vary = parse_vary(req.headers, head.headers)?;
        let age = initial_age(head)?;
        let expires_count = head
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"expires"))
            .count();
        let lifetime = if let Some(s) = cc.s_maxage {
            s
        } else if let Some(s) = cc.max_age {
            s
        } else if let Some(raw) = field(head.headers, b"expires") {
            // RFC 9111 section 5.3: invalid Expires is already expired.
            let expires = if expires_count > 1 {
                None
            } else {
                parse_date(raw)
            };
            expires
                .and_then(|e| e.duration_since(response_date(head)).ok())
                .map_or(0, |d| d.as_secs())
        } else if heuristic {
            // RFC 9111 section 4.2.2: an explicit expiration suppresses heuristics.
            field(head.headers, b"last-modified")
                .and_then(parse_date)
                .and_then(|lm| response_date(head).duration_since(lm).ok())
                .map_or(0, |d| (d.as_secs() / 10).min(86_400))
        } else {
            0
        };
        let no_transform = has_no_transform(head.headers);
        let has_content_encoding = has_content_encoding(head.headers);
        let headers = StoredFields::new(&storable(head.headers))?;
        Some(Self {
            status: head.status,
            headers,
            body: Vec::new().into(),
            vary,
            stored_at: head.response_time,
            date: response_date(head),
            initial_age: age,
            lifetime,
            control: cc,
            bytes: 0,
            id: 0,
            shard: 0,
            key: None,
            head_only,
            no_transform,
            has_content_encoding,
            referenced: Referenced::default(),
            encoded: EncodedVariants::default(),
        })
    }

    fn validator_matches(&self, head: &ResponseHead<'_>) -> bool {
        // RFC 9111 section 4.3.4: a 304's validator must select this representation.
        if let Some(tag) = field(head.headers, b"etag") {
            if self.headers.get(b"etag") != Some(tag) {
                return false;
            }
        } else if let Some(lm) = field(head.headers, b"last-modified") {
            if self.headers.get(b"last-modified") != Some(lm) {
                return false;
            }
        } else if self.headers.get(b"etag").is_some()
            || self.headers.get(b"last-modified").is_some()
        {
            return false;
        }
        // Check all Vary lines (not just the first): a changed or `*` Vary
        // does not match this stored variant.
        if has(head.headers, b"vary") {
            let Some(incoming_vary) = parse_vary_names(head.headers) else {
                return false;
            };
            if incoming_vary.len() != self.vary.len()
                || incoming_vary
                    .iter()
                    .zip(self.vary.iter())
                    .any(|(a, (b, _))| a != b)
            {
                return false;
            }
        }
        true
    }

    fn merge_headers<'a>(&'a self, head: &'a ResponseHead<'a>) -> Vec<(&'a [u8], &'a [u8])> {
        // The 304 is a new validation event. Absent Date/Age on that response
        // means reception time/zero, not the old response's Date/Age.
        let incoming: Vec<(&[u8], &[u8])> = storable(head.headers)
            .into_iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case(b"content-length"))
            .collect();
        // RFC 9111 section 3.2: replace every stored field whose name appears
        // in the 304, preserving all lines of multi-line incoming headers
        // (such as multiple Cache-Control or Vary lines).
        let mut merged: Vec<(&[u8], &[u8])> = self
            .headers
            .iter()
            .filter(|(n, _)| {
                !n.eq_ignore_ascii_case(b"date")
                    && !n.eq_ignore_ascii_case(b"age")
                    && !incoming
                        .iter()
                        .any(|(in_n, _)| n.eq_ignore_ascii_case(in_n))
            })
            .collect();
        merged.extend(incoming);
        merged
    }

    pub(crate) fn refreshed(&self, head: &ResponseHead<'_>) -> Option<Self> {
        if has(head.headers, b"set-cookie") || !self.validator_matches(head) {
            return None;
        }
        let borrowed = self.merge_headers(head);
        let req = Request {
            method: b"GET",
            scheme: b"http",
            authority: b"x",
            target: b"/",
            headers: &[],
            now: head.response_time,
        };
        let merged = ResponseHead {
            status: self.status,
            headers: &borrowed,
            request_time: head.request_time,
            response_time: head.response_time,
        };
        let mut updated = Self::from_head(&req, &merged, self.head_only)?;
        updated.vary = self.vary.clone();
        updated.body = self.body.clone();
        updated.bytes = self.bytes;
        Some(updated)
    }

    /// Builds a non-stored response for the current client when a 304
    /// validates this representation but withdrew storage permission
    /// (`private`, `no-store`, `Set-Cookie`) or could not be retained
    /// (RFC 9111 section 4.3.4).
    pub fn merged_for_304(
        &self,
        req: &Request<'_>,
        head: &ResponseHead<'_>,
    ) -> Option<crate::Served> {
        if head.status != 304 || !self.validator_matches(head) {
            return None;
        }
        let borrowed = self.merge_headers(head);
        let no_transform = has_no_transform(&borrowed);
        let has_content_encoding = has_content_encoding(&borrowed);
        let headers = StoredFields::new(&borrowed)?;
        let merged = Entry {
            status: self.status,
            headers,
            body: self.body.clone(),
            vary: self.vary.clone(),
            stored_at: head.response_time,
            date: response_date(head),
            initial_age: initial_age(head).unwrap_or(0),
            lifetime: 0,
            control: Control::default(),
            bytes: self.bytes,
            id: 0,
            shard: 0,
            key: None,
            head_only: self.head_only,
            no_transform,
            has_content_encoding,
            referenced: Referenced::default(),
            encoded: EncodedVariants::default(),
        };
        let not_modified = merged.client_not_modified(req);
        Some(crate::Served {
            entry: Arc::new(merged),
            status: crate::Status::ForwardStale,
            now: head.response_time,
            not_modified,
        })
    }
}

fn seconds(later: SystemTime, earlier: SystemTime) -> u64 {
    later
        .duration_since(earlier)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}
fn parse_date(raw: &[u8]) -> Option<SystemTime> {
    parse_http_date(std::str::from_utf8(trim(raw)).ok()?)
}
fn response_date(head: &ResponseHead<'_>) -> SystemTime {
    field(head.headers, b"date")
        .and_then(parse_date)
        .unwrap_or(head.response_time)
}
fn initial_age(head: &ResponseHead<'_>) -> Option<u64> {
    // RFC 9111 section 4.2.3: apparent_age, corrected_age_value and resident time.
    let ages: Vec<_> = head
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"age"))
        .collect();
    if ages.len() > 1 {
        return None;
    }
    let age = if let Some((_, value)) = ages.first() {
        let digits = trim(value);
        // RFC 9111 section 5.1 / section 1.2.2: `Age = 1*DIGIT` (no leading `+`).
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse::<u64>().ok()?
    } else {
        0
    };
    Some(
        seconds(head.response_time, response_date(head))
            .max(age.saturating_add(seconds(head.response_time, head.request_time))),
    )
}
fn heuristic_status(status: u16) -> bool {
    matches!(
        status,
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    )
}
pub(crate) fn trim(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
        b = &b[1..];
    }
    while b.last().is_some_and(|c| *c == b' ' || *c == b'\t') {
        b = &b[..b.len() - 1];
    }
    b
}
/// Whether the request's `name` lines, trimmed and joined with ", " (as
/// `vary_value` stores them), equal `stored`; compared piecewise, so a lookup
/// allocates nothing.
fn vary_matches(fields: Fields<'_>, name: &[u8], stored: Option<&[u8]>) -> bool {
    let mut lines = fields.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
    let Some(mut rest) = stored else {
        return lines.next().is_none();
    };
    let full = rest.len();
    let mut any = false;
    for (_, value) in lines {
        // `vary_value` adds the separator only after a non-empty prefix.
        if rest.len() < full {
            let Some(after) = rest.strip_prefix(b", ") else {
                return false;
            };
            rest = after;
        }
        any = true;
        let Some(after) = rest.strip_prefix(trim(value)) else {
            return false;
        };
        rest = after;
    }
    any && rest.is_empty()
}
fn vary_value(fields: Fields<'_>, name: &[u8]) -> Option<Vec<u8>> {
    let mut out = None::<Vec<u8>>;
    for (_, value) in fields.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)) {
        let v = out.get_or_insert_with(Vec::new);
        if !v.is_empty() {
            v.extend_from_slice(b", ");
        }
        v.extend_from_slice(trim(value));
    }
    out
}
type VaryKey = Vec<(Vec<u8>, Option<Vec<u8>>)>;
fn parse_vary_names(resp: Fields<'_>) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for (_, raw) in resp.iter().filter(|(n, _)| n.eq_ignore_ascii_case(b"vary")) {
        for name in raw.split(|&b| b == b',') {
            let name = trim(name).to_ascii_lowercase();
            if name.is_empty()
                || name == b"*"
                || !name
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
            {
                return None;
            }
            if !out.iter().any(|n| n == &name) {
                out.push(name);
            }
        }
    }
    out.sort();
    Some(out)
}
fn parse_vary(req: Fields<'_>, resp: Fields<'_>) -> Option<VaryKey> {
    let names = parse_vary_names(resp)?;
    Some(
        names
            .into_iter()
            .map(|name| {
                let value = vary_value(req, &name);
                (name, value)
            })
            .collect(),
    )
}
fn weak_eq(a: &[u8], b: &[u8]) -> bool {
    a.strip_prefix(b"W/").unwrap_or(a) == b.strip_prefix(b"W/").unwrap_or(b)
}

/// Checks every `Cache-Control` line for `no-transform` (RFC 9111 section
/// 5.2.2.6), splitting outside quoted strings so a quoted extension parameter
/// cannot trigger a false positive.
fn has_no_transform(fields: Fields<'_>) -> bool {
    for (_, value) in fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"cache-control"))
    {
        let mut start = 0;
        let mut quoted = false;
        let mut escaped = false;
        for (i, &b) in value
            .iter()
            .enumerate()
            .chain(std::iter::once((value.len(), &b',')))
        {
            if b == b',' && !quoted {
                let part = trim(&value[start..i]);
                let name = match part.iter().position(|&c| c == b'=') {
                    Some(pos) => trim(&part[..pos]),
                    None => part,
                };
                if name.eq_ignore_ascii_case(b"no-transform") {
                    return true;
                }
                start = i + 1;
            } else if b == b'"' && !escaped {
                quoted = !quoted;
            }
            escaped = b == b'\\' && quoted && !escaped;
        }
    }
    false
}

fn has_content_encoding(fields: Fields<'_>) -> bool {
    fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-encoding"))
        .any(|(_, v)| !trim(v).eq_ignore_ascii_case(b"identity"))
}
/// The fields a cache may store (RFC 9111 section 3.1).
fn storable<'a>(fields: Fields<'a>) -> Vec<(&'a [u8], &'a [u8])> {
    let mut connection = Vec::new();
    for (_, v) in fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"connection"))
    {
        for name in v.split(|&b| b == b',') {
            let name = trim(name);
            // RFC 9110 section 7.6.1: senders MUST NOT list end-to-end fields
            // in `Connection`; refuse to drop protected security, caching,
            // auth, CORS, representation, or forwarding identity fields.
            if !name.is_empty() && !caph_http::h1::head::is_protected_header(name) {
                connection.push(name);
            }
        }
    }
    fields
        .iter()
        .filter(|(n, _)| {
            // RFC 9111 section 3.1 and RFC 9110 section 7.6.1.
            !connection.iter().any(|c| c.eq_ignore_ascii_case(n))
                && ![
                    b"connection".as_slice(),
                    b"keep-alive",
                    b"proxy-authenticate",
                    b"proxy-authentication-info",
                    b"proxy-authorization",
                    b"te",
                    b"trailer",
                    b"transfer-encoding",
                    b"upgrade",
                    b"http2-settings",
                    b"proxy-connection",
                ]
                .iter()
                .any(|hop| n.eq_ignore_ascii_case(hop))
        })
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vary_matching_agrees_with_the_stored_join() {
        let requests: &[&[(&[u8], &[u8])]] = &[
            &[],
            &[(b"accept", b"a")],
            &[(b"Accept", b" a ")],
            &[(b"accept", b"")],
            &[(b"accept", b""), (b"accept", b"")],
            &[(b"accept", b"a"), (b"x", b"y"), (b"accept", b"b")],
            &[(b"accept", b"a, b")],
            &[(b"accept", b"a,b")],
            &[(b"accept", b"ab")],
            &[(b"accept", b"a"), (b"accept", b"")],
        ];
        for stored in requests {
            let value = vary_value(stored, b"accept");
            for asked in requests {
                // Joined lines equal exactly when their stored forms do.
                let expected = vary_value(asked, b"accept") == value;
                assert_eq!(
                    vary_matches(asked, b"accept", value.as_deref()),
                    expected,
                    "stored {stored:?}, asked {asked:?}"
                );
            }
        }
    }

    #[test]
    fn storable_strips_hop_by_hop_and_lone_http2_settings() {
        let fields: &[(&[u8], &[u8])] = &[
            (b"Content-Type", b"text/plain"),
            (b"HTTP2-Settings", b"AAMAAABkAAQCAAAAAAIAAAAA"),
            (b"Upgrade", b"h2c"),
            (b"Cache-Control", b"max-age=60"),
        ];
        let kept = storable(fields);
        assert_eq!(
            kept,
            vec![
                (&b"Content-Type"[..], &b"text/plain"[..]),
                (b"Cache-Control", b"max-age=60"),
            ]
        );
    }

    #[test]
    fn storable_refuses_to_strip_protected_headers_via_connection() {
        let fields: &[(&[u8], &[u8])] = &[
            (
                b"Connection",
                b"Cache-Control, Vary, Content-Security-Policy, Strict-Transport-Security, ETag, Origin, X-Drop-Me",
            ),
            (b"Cache-Control", b"public, max-age=60"),
            (b"Vary", b"Accept-Encoding"),
            (b"Content-Security-Policy", b"default-src 'self'"),
            (b"Strict-Transport-Security", b"max-age=31536000"),
            (b"ETag", b"\"v1\""),
            (b"Origin", b"https://app.test"),
            (b"Proxy-Authorization", b"Basic secret"),
            (b"X-Drop-Me", b"hop"),
        ];
        let kept = storable(fields);
        assert_eq!(
            kept,
            vec![
                (&b"Cache-Control"[..], &b"public, max-age=60"[..]),
                (b"Vary", b"Accept-Encoding"),
                (b"Content-Security-Policy", b"default-src 'self'"),
                (b"Strict-Transport-Security", b"max-age=31536000"),
                (b"ETag", b"\"v1\""),
                (b"Origin", b"https://app.test"),
            ]
        );
    }

    #[test]
    fn initial_age_requires_strict_ascii_digits() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let check = |raw: &[u8]| {
            initial_age(&ResponseHead {
                status: 200,
                headers: &[(b"Age", raw)],
                request_time: now,
                response_time: now,
            })
        };
        assert_eq!(check(b"0"), Some(0));
        assert_eq!(check(b" 42 "), Some(42));
        assert_eq!(check(b"+5"), None);
        assert_eq!(check(b"-5"), None);
        assert_eq!(check(b""), None);
        assert_eq!(check(b"5s"), None);
    }
}
