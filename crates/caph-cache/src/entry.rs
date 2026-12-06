//! Immutable stored responses: what may be stored, freshness, Vary, conditional
//! checks, and 304 metadata updates. Answering from one is `served.rs`.

use crate::{
    Request, ResponseHead, StoredFields,
    directives::{Control, Fields, field, has},
};
use caph_codec::time::parse_http_date;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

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
    pub(crate) head_only: bool,
    pub(crate) referenced: Referenced,
}

impl Entry {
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
            head_only,
            referenced: Referenced::default(),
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
            head_only: self.head_only,
            referenced: Referenced::default(),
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
        std::str::from_utf8(trim(value)).ok()?.parse::<u64>().ok()?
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
/// The fields a cache may store (RFC 9111 section 3.1).
fn storable<'a>(fields: Fields<'a>) -> Vec<(&'a [u8], &'a [u8])> {
    let mut connection = Vec::new();
    for (_, v) in fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"connection"))
    {
        for name in v.split(|&b| b == b',') {
            connection.push(trim(name).to_ascii_lowercase());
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
}
