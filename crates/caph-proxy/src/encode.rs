//! `encode`: which coding a response gets, and the header changes that go
//! with it.
//!
//! The coding is negotiated from `Accept-Encoding` (RFC 9110 section
//! 12.5.3): the highest q-value among the site's codings wins, ties go to
//! the site's order, `*` stands for codings the client did not name, and
//! q=0 refuses. A response is then compressed when the request is not HEAD
//! and can take a body of unknown length, the status carries a full body
//! (not 1xx, 204, 206 or 304), the body is not already encoded,
//! `Cache-Control` does not say `no-transform`, the type is compressible
//! text-like data, and a known length is at least `minimum_length`.
//!
//! Compressed responses get `Content-Encoding`, `Vary: Accept-Encoding`,
//! lose `Content-Length` and `Accept-Ranges`, and a strong ETag becomes
//! `"...-<coding>"`; a 304 to a client that accepts one of the codings
//! varies too. These are Caddy 2.10's rules (`encode.go`), checked by
//! `tools/caddy_equivalence.py`. Files always vary, as Caddy's
//! `file_server` does; see `files.rs`.

use caph_codec::{
    brotli::BrotliEncoder, gzip::GzipEncoder, zlib::ZlibEncoder, zstd, zstd::ZstdEncoder,
};
use caph_config::{Coding, Encode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Identity { vary: bool },
    Encode(Coding),
}

impl Decision {
    pub fn coding(self) -> Option<Coding> {
        match self {
            Decision::Encode(coding) => Some(coding),
            Decision::Identity { .. } => None,
        }
    }
}

/// What the decision needs from the request.
#[derive(Clone, Copy)]
pub struct RequestInfo<'a> {
    pub method: &'a [u8],
    /// The client can take a body of unknown length (HTTP/1.1 chunked,
    /// HTTP/2, HTTP/3); HTTP/1.0 cannot.
    pub streams: bool,
    pub accept_encoding: Option<&'a [u8]>,
}

/// What the decision needs from the response.
#[derive(Clone, Copy)]
pub struct ResponseInfo<'a> {
    pub status: u16,
    pub content_type: Option<&'a [u8]>,
    pub content_encoding: Option<&'a [u8]>,
    pub cache_control: Option<&'a [u8]>,
    /// `None` when the length is unknown (chunked or until close).
    pub length: Option<u64>,
}

pub fn decide(
    settings: Option<&Encode>,
    request: RequestInfo<'_>,
    response: ResponseInfo<'_>,
) -> Decision {
    // Like Caddy, only a client that accepts one of our codings can get a
    // response that depends on Accept-Encoding, so only those name it in Vary.
    let Some(settings) = settings else {
        return Decision::Identity { vary: false };
    };
    let Some(coding) = negotiate(&settings.codings, request.accept_encoding) else {
        return Decision::Identity { vary: false };
    };
    if response.status == 304 {
        // The 200 it revalidates may have been compressed (RFC 9110 section 15.4.5).
        return Decision::Identity { vary: true };
    }
    let already_encoded = response
        .content_encoding
        .is_some_and(|e| !e.eq_ignore_ascii_case(b"identity"));
    let no_transform = response
        .cache_control
        .is_some_and(|c| contains_token(c, b"no-transform"));
    let full_body = response.status >= 200 && !matches!(response.status, 204 | 206);
    let long_enough = response.length.is_none_or(|n| n >= settings.minimum_length);
    if !already_encoded
        && !no_transform
        && full_body
        && long_enough
        && request.streams
        && request.method != b"HEAD"
        && response.content_type.is_some_and(compressible)
    {
        Decision::Encode(coding)
    } else {
        Decision::Identity { vary: false }
    }
}

/// Text-like types worth compressing; images, video, fonts in woff/woff2 and
/// archives are already compressed.
fn compressible(content_type: &[u8]) -> bool {
    let essence = content_type
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    let lower = essence.to_ascii_lowercase();
    lower.starts_with(b"text/")
        || lower.ends_with(b"+json")
        || lower.ends_with(b"+xml")
        || matches!(
            lower.as_slice(),
            b"application/json"
                | b"application/javascript"
                | b"application/xml"
                | b"application/wasm"
                | b"image/svg+xml"
                | b"image/x-icon"
                | b"font/ttf"
                | b"font/otf"
                | b"application/vnd.ms-fontobject"
        )
}

/// Parses `Accept-Encoding` (RFC 9110 section 12.5.3) into per-coding weights
/// in thousandths plus the wildcard `*` weight.
fn parse_weights(field: &[u8]) -> ([Option<u16>; Coding::ALL.len()], Option<u16>) {
    let mut named: [Option<u16>; Coding::ALL.len()] = [None; Coding::ALL.len()];
    let mut any = None;
    for item in field.split(|&b| b == b',') {
        let mut parts = item.split(|&b| b == b';');
        let token = parts.next().unwrap_or_default().trim_ascii();
        let mut weight = Some(1000);
        for param in parts {
            let param = param.trim_ascii();
            if let Some(q) = param
                .strip_prefix(b"q=")
                .or_else(|| param.strip_prefix(b"Q="))
            {
                weight = qvalue(q);
            }
        }
        // A malformed weight makes the element meaningless; skip it.
        let Some(weight) = weight else {
            continue;
        };
        if token == b"*" {
            any = Some(weight);
        } else if let Some(coding) = Coding::parse(token) {
            let slot = &mut named[index(coding)];
            // x-gzip and gzip name the same coding; the higher weight counts.
            *slot = Some(slot.map_or(weight, |w| w.max(weight)));
        }
    }
    (named, any)
}

/// The coding to use for `field` among `offered` (most preferred first), or
/// `None` if the client accepts none of them (RFC 9110 section 12.5.3).
pub fn negotiate(offered: &[Coding], field: Option<&[u8]>) -> Option<Coding> {
    let (named, any) = parse_weights(field?);
    let mut best: Option<(Coding, u16)> = None;
    for &coding in offered {
        let weight = named[index(coding)].or(any).unwrap_or(0);
        if weight > 0 && best.is_none_or(|(_, w)| weight > w) {
            best = Some((coding, weight));
        }
    }
    best.map(|(coding, _)| coding)
}

/// All codings from `offered` accepted by `field` (`q > 0`), sorted by
/// descending client q-value with `offered` order breaking ties. Returned on
/// the stack with no heap allocation, for ordered precompressed sidecar lookup.
pub fn negotiate_order(
    offered: &[Coding],
    field: Option<&[u8]>,
) -> ([Coding; Coding::ALL.len()], usize) {
    let mut out = [Coding::Gzip; Coding::ALL.len()];
    let Some(field) = field else {
        return (out, 0);
    };
    let (named, any) = parse_weights(field);
    let mut weighted: [(Coding, u16); Coding::ALL.len()] = [(Coding::Gzip, 0); Coding::ALL.len()];
    let mut count = 0usize;
    for &coding in offered {
        if count == Coding::ALL.len() || weighted[..count].iter().any(|(c, _)| *c == coding) {
            continue;
        }
        let weight = named[index(coding)].or(any).unwrap_or(0);
        if weight > 0 {
            // Stable insertion sort preserves `offered` order on equal weights.
            let mut pos = count;
            while pos > 0 && weighted[pos - 1].1 < weight {
                weighted[pos] = weighted[pos - 1];
                pos -= 1;
            }
            weighted[pos] = (coding, weight);
            count += 1;
        }
    }
    for i in 0..count {
        out[i] = weighted[i].0;
    }
    (out, count)
}

fn index(coding: Coding) -> usize {
    Coding::ALL
        .iter()
        .position(|&c| c == coding)
        .expect("in ALL")
}

/// RFC 9110 section 12.4.2: `0`, `0.` and up to three decimals, or `1` with
/// zero decimals, in thousandths.
fn qvalue(q: &[u8]) -> Option<u16> {
    let (int, frac) = match q.iter().position(|&b| b == b'.') {
        Some(dot) => (&q[..dot], &q[dot + 1..]),
        None => (q, &b""[..]),
    };
    if frac.len() > 3 || !frac.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut thousandths = 0u16;
    for i in 0..3 {
        thousandths = thousandths * 10 + frac.get(i).map_or(0, |d| u16::from(d - b'0'));
    }
    match int {
        b"0" => Some(thousandths),
        b"1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

fn contains_token(field: &[u8], token: &[u8]) -> bool {
    field
        .split(|&b| b == b',')
        .any(|item| item.trim_ascii().eq_ignore_ascii_case(token))
}

/// One header field as `(name, value)`.
pub type Field<'h> = (&'h [u8], &'h [u8]);

/// Header values we replace, kept alive for the head writer to borrow.
#[derive(Default)]
pub struct Adjusted {
    etag: Option<Vec<u8>>,
    vary: Option<Vec<u8>>,
    coding: Option<Coding>,
}

impl Adjusted {
    /// Filters `headers` for `decision`, returning the fields to keep; the
    /// replacements come from [`Adjusted::fields`].
    pub fn apply<'h>(
        decision: Decision,
        headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    ) -> (Adjusted, Vec<Field<'h>>) {
        let coding = decision.coding();
        let vary = coding.is_some() || decision == (Decision::Identity { vary: true });
        let mut adjusted = Adjusted {
            coding,
            ..Adjusted::default()
        };
        let mut kept = Vec::new();
        let mut first_vary: Option<&[u8]> = None;
        let mut extra_vary: Vec<&[u8]> = Vec::new();
        let mut has_accept_encoding = false;
        for (name, value) in headers {
            if let Some(coding) = coding {
                if name.eq_ignore_ascii_case(b"content-length")
                    || name.eq_ignore_ascii_case(b"accept-ranges")
                {
                    continue;
                }
                if name.eq_ignore_ascii_case(b"etag") {
                    adjusted.etag = Some(encoded_etag(value, coding));
                    continue;
                }
            }
            if vary && name.eq_ignore_ascii_case(b"vary") {
                has_accept_encoding |=
                    contains_token(value, b"accept-encoding") || contains_token(value, b"*");
                if first_vary.is_none() {
                    first_vary = Some(value);
                } else {
                    extra_vary.push(value);
                }
                continue;
            }
            kept.push((name, value));
        }
        if vary {
            match first_vary {
                None => adjusted.vary = Some(b"Accept-Encoding".to_vec()),
                Some(first) if has_accept_encoding => {
                    kept.push((b"Vary", first));
                    for value in extra_vary {
                        kept.push((b"Vary", value));
                    }
                }
                Some(first) => {
                    // Preserve every existing Vary line and append Accept-Encoding.
                    let mut merged = Vec::with_capacity(first.len() + b", Accept-Encoding".len());
                    merged.extend_from_slice(first);
                    for value in extra_vary {
                        merged.extend_from_slice(b", ");
                        merged.extend_from_slice(value);
                    }
                    merged.extend_from_slice(b", Accept-Encoding");
                    adjusted.vary = Some(merged);
                }
            }
        }
        (adjusted, kept)
    }

    pub fn fields(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        let encoding = self
            .coding
            .map(|c| (&b"Content-Encoding"[..], c.token().as_bytes()));
        let etag = self.etag.as_deref().map(|v| (&b"ETag"[..], v));
        let vary = self.vary.as_deref().map(|v| (&b"Vary"[..], v));
        encoding.into_iter().chain(etag).chain(vary)
    }
}

/// `"abc"` becomes `"abc-gzip"` (RFC 9110 section 8.8.3: a different
/// representation needs a different strong validator); weak ETags stay as
/// they are, since a weak validator already allows a different encoding.
pub fn encoded_etag(etag: &[u8], coding: Coding) -> Vec<u8> {
    match etag.strip_suffix(b"\"") {
        Some(open) if etag.starts_with(b"\"") && etag.len() >= 2 => {
            let mut out = open.to_vec();
            out.push(b'-');
            out.extend_from_slice(coding.token().as_bytes());
            out.push(b'"');
            out
        }
        _ => etag.to_vec(),
    }
}

/// The client's `If-None-Match` as the origin knows it: Caddy strips the
/// suffix [`encoded_etag`] added for the coding this request will get, so an
/// upstream that set the plain ETag can still answer 304. `None` when there
/// is nothing to strip.
pub fn origin_if_none_match(value: &[u8], coding: Coding) -> Option<Vec<u8>> {
    if value.starts_with(b"W/") {
        return None;
    }
    let token = coding.token().as_bytes();
    let open = value.strip_suffix(b"\"")?;
    let base = open.strip_suffix(token)?.strip_suffix(b"-")?;
    let mut out = base.to_vec();
    out.push(b'"');
    Some(out)
}

/// Compresses a whole body at once.
pub fn compress(coding: Coding, data: &[u8]) -> Vec<u8> {
    match coding {
        Coding::Gzip => caph_codec::gzip::gzip(data),
        Coding::Deflate => caph_codec::zlib::zlib(data),
        Coding::Zstd => zstd::zstd(data, zstd::Level::Fast),
        Coding::Br => caph_codec::brotli::brotli(data, zstd::Level::Fast),
    }
}

enum Encoder {
    Gzip(GzipEncoder),
    Deflate(ZlibEncoder),
    Zstd(ZstdEncoder),
    Br(BrotliEncoder),
}

impl Encoder {
    fn write(&mut self, data: &[u8], out: &mut Vec<u8>) {
        match self {
            Encoder::Gzip(e) => e.write(data, out),
            Encoder::Deflate(e) => e.write(data, out),
            Encoder::Zstd(e) => e.write(data, out),
            Encoder::Br(e) => e.write(data, out),
        }
    }

    fn flush(&mut self, out: &mut Vec<u8>) {
        match self {
            Encoder::Gzip(e) => e.flush(out),
            Encoder::Deflate(e) => e.flush(out),
            Encoder::Zstd(e) => e.flush(out),
            Encoder::Br(e) => e.flush(out),
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        match self {
            Encoder::Gzip(e) => e.finish(out),
            Encoder::Deflate(e) => e.finish(out),
            Encoder::Zstd(e) => e.finish(out),
            Encoder::Br(e) => e.finish(out),
        }
    }
}

/// A streaming compressed body: compressed bytes come out of
/// [`Stream::write`], [`Stream::flush`] and [`Stream::finish`], ready to
/// frame as chunks or DATA frames.
pub struct Stream {
    encoder: Box<Encoder>,
    out: Vec<u8>,
}

impl Stream {
    /// `length`, when known, lets zstd and Brotli size their window to it.
    pub fn new(coding: Coding, length: Option<u64>) -> Stream {
        let encoder = match coding {
            Coding::Gzip => Encoder::Gzip(GzipEncoder::new()),
            Coding::Deflate => Encoder::Deflate(ZlibEncoder::new()),
            Coding::Zstd => Encoder::Zstd(ZstdEncoder::new(length, zstd::Level::Fast)),
            Coding::Br => Encoder::Br(BrotliEncoder::new(length, zstd::Level::Fast)),
        };
        Stream {
            encoder: Box::new(encoder),
            out: Vec::with_capacity(16 * 1024),
        }
    }

    /// Compresses `data`; the encoder may hold some of it back.
    pub fn write(&mut self, data: &[u8]) -> &[u8] {
        self.out.clear();
        self.encoder.write(data, &mut self.out);
        &self.out
    }

    /// Compresses `data` into the stream's reusable output buffer, appending
    /// the finalizer bytes into the same buffer when `finish` is true so
    /// callers do not have to copy `write` and `finish` outputs together.
    pub fn write_chunk(&mut self, data: &[u8], finish: bool) -> &[u8] {
        self.out.clear();
        self.encoder.write(data, &mut self.out);
        if finish {
            self.encoder.finish(&mut self.out);
        }
        &self.out
    }

    /// Bytes produced by the most recent [`Stream::write`],
    /// [`Stream::write_chunk`], [`Stream::flush`] or [`Stream::finish`] call.
    pub fn output(&self) -> &[u8] {
        &self.out
    }

    /// Moves out the current output buffer without copying; pair with
    /// [`Stream::restore_output`] to reuse its capacity on the next chunk.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Restores a buffer previously removed with [`Stream::take_output`] so
    /// subsequent writes reuse its allocation.
    pub fn restore_output(&mut self, mut out: Vec<u8>) {
        out.clear();
        self.out = out;
    }

    /// Makes everything written so far decodable.
    pub fn flush(&mut self) -> &[u8] {
        self.out.clear();
        self.encoder.flush(&mut self.out);
        &self.out
    }

    pub fn finish(&mut self) -> &[u8] {
        self.out.clear();
        self.encoder.finish(&mut self.out);
        &self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Encode {
        Encode {
            codings: vec![Coding::Zstd, Coding::Gzip],
            minimum_length: 512,
        }
    }

    fn request(accept: &'static str) -> RequestInfo<'static> {
        RequestInfo {
            method: b"GET",
            streams: true,
            accept_encoding: Some(accept.as_bytes()),
        }
    }

    fn html(length: Option<u64>) -> ResponseInfo<'static> {
        ResponseInfo {
            status: 200,
            content_type: Some(b"text/html; charset=utf-8"),
            content_encoding: None,
            cache_control: None,
            length,
        }
    }

    #[test]
    fn negotiation_follows_q_values_then_server_order() {
        let ours = [Coding::Zstd, Coding::Br, Coding::Gzip];
        let pick = |field: &str| negotiate(&ours, Some(field.as_bytes()));
        assert_eq!(
            pick("gzip, deflate, br, zstd"),
            Some(Coding::Zstd),
            "tie: our order"
        );
        assert_eq!(pick("gzip, br"), Some(Coding::Br));
        assert_eq!(
            pick("zstd;q=0.5, gzip"),
            Some(Coding::Gzip),
            "client weight first"
        );
        assert_eq!(pick("br;q=1.0, GZIP;q=0.5"), Some(Coding::Br));
        assert_eq!(pick("x-gzip"), Some(Coding::Gzip));
        assert_eq!(pick("*"), Some(Coding::Zstd));
        assert_eq!(
            pick("zstd;q=0, *"),
            Some(Coding::Br),
            "* covers codings not named"
        );
        assert_eq!(pick("*;q=0"), None);
        assert_eq!(pick("gzip;q=0.000, br;q=0"), None);
        assert_eq!(pick("deflate, identity"), None, "not offered");
        assert_eq!(
            pick("gzip;q=2, br;q=0.5"),
            Some(Coding::Br),
            "malformed q is skipped"
        );
        assert_eq!(pick("gzip;q=0.0001"), None);
        assert_eq!(negotiate(&ours, None), None);
        assert_eq!(
            negotiate(&[Coding::Deflate], Some(b"deflate;q=0.1")),
            Some(Coding::Deflate)
        );
    }

    #[test]
    fn qvalues_follow_section_12_4_2() {
        assert_eq!(qvalue(b"1"), Some(1000));
        assert_eq!(qvalue(b"1.000"), Some(1000));
        assert_eq!(qvalue(b"0.5"), Some(500));
        assert_eq!(qvalue(b"0.123"), Some(123));
        assert_eq!(qvalue(b"0."), Some(0));
        for bad in [&b"1.5"[..], b"0.1234", b"2", b".5", b"", b"0.x", b"-0"] {
            assert_eq!(qvalue(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn decides_like_caddy() {
        let on = on();
        let zstd = Decision::Encode(Coding::Zstd);
        let gzip = Decision::Encode(Coding::Gzip);
        let vary = Decision::Identity { vary: true };
        let plain = Decision::Identity { vary: false };
        assert_eq!(decide(Some(&on), request("gzip"), html(Some(4096))), gzip);
        assert_eq!(
            decide(Some(&on), request("gzip, zstd"), html(Some(4096))),
            zstd
        );
        assert_eq!(
            decide(Some(&on), request("gzip"), html(None)),
            gzip,
            "unknown length streams"
        );
        assert_eq!(decide(None, request("gzip"), html(Some(4096))), plain);
        assert_eq!(
            decide(Some(&on), request("gzip"), html(Some(100))),
            plain,
            "too small"
        );
        assert_eq!(
            decide(Some(&on), request("br"), html(Some(4096))),
            plain,
            "nothing we offer, no vary"
        );
        let head = RequestInfo {
            method: b"HEAD",
            ..request("gzip")
        };
        assert_eq!(decide(Some(&on), head, html(Some(4096))), plain);
        let old = RequestInfo {
            streams: false,
            ..request("gzip")
        };
        assert_eq!(
            decide(Some(&on), old, html(Some(4096))),
            plain,
            "no chunked framing on 1.0"
        );
        let png = ResponseInfo {
            content_type: Some(b"image/png"),
            ..html(Some(4096))
        };
        assert_eq!(decide(Some(&on), request("gzip"), png), plain);
        let encoded = ResponseInfo {
            content_encoding: Some(b"br"),
            ..html(Some(4096))
        };
        assert_eq!(decide(Some(&on), request("gzip"), encoded), plain);
        let fixed = ResponseInfo {
            cache_control: Some(b"public, no-transform"),
            ..html(Some(4096))
        };
        assert_eq!(decide(Some(&on), request("gzip"), fixed), plain);
        let partial = ResponseInfo {
            status: 206,
            ..html(Some(4096))
        };
        assert_eq!(decide(Some(&on), request("gzip"), partial), plain);
        let not_modified = ResponseInfo {
            status: 304,
            ..html(Some(0))
        };
        assert_eq!(decide(Some(&on), request("gzip"), not_modified), vary);
        assert_eq!(decide(Some(&on), request("br"), not_modified), plain);
        let json = ResponseInfo {
            content_type: Some(b"application/problem+json"),
            ..html(Some(4096))
        };
        assert_eq!(decide(Some(&on), request("gzip"), json), gzip);
    }

    #[test]
    fn rewrites_headers_for_the_coding() {
        let headers: Vec<(&[u8], &[u8])> = vec![
            (b"Content-Type", b"text/html"),
            (b"Content-Length", b"4096"),
            (b"ETag", b"\"abc\""),
            (b"Accept-Ranges", b"bytes"),
            (b"Vary", b"Origin"),
        ];
        let (adjusted, kept) =
            Adjusted::apply(Decision::Encode(Coding::Zstd), headers.clone().into_iter());
        assert_eq!(kept, vec![(&b"Content-Type"[..], &b"text/html"[..])]);
        let added: Vec<(&[u8], &[u8])> = adjusted.fields().collect();
        assert_eq!(
            added,
            vec![
                (&b"Content-Encoding"[..], &b"zstd"[..]),
                (b"ETag", b"\"abc-zstd\""),
                (b"Vary", b"Origin, Accept-Encoding"),
            ]
        );
        let (adjusted, kept) =
            Adjusted::apply(Decision::Identity { vary: true }, headers.into_iter());
        assert_eq!(kept.len(), 4, "only Vary is replaced");
        assert_eq!(
            adjusted.fields().collect::<Vec<_>>(),
            vec![(&b"Vary"[..], &b"Origin, Accept-Encoding"[..])]
        );
        assert_eq!(encoded_etag(b"W/\"x\"", Coding::Gzip), b"W/\"x\"");
    }

    #[test]
    fn multiline_vary_preserves_every_line_when_appending_accept_encoding() {
        let headers: Vec<(&[u8], &[u8])> = vec![
            (b"Content-Type", b"text/html"),
            (b"Vary", b"Cookie"),
            (b"Vary", b"Origin"),
        ];
        let (adjusted, kept) = Adjusted::apply(Decision::Encode(Coding::Gzip), headers.into_iter());
        assert_eq!(kept, vec![(&b"Content-Type"[..], &b"text/html"[..])]);
        assert_eq!(
            adjusted.fields().collect::<Vec<_>>(),
            vec![
                (&b"Content-Encoding"[..], &b"gzip"[..]),
                (&b"Vary"[..], &b"Cookie, Origin, Accept-Encoding"[..]),
            ]
        );
    }

    #[test]
    fn if_none_match_loses_our_suffix_for_the_origin() {
        assert_eq!(
            origin_if_none_match(b"\"abc-gzip\"", Coding::Gzip).as_deref(),
            Some(&b"\"abc\""[..])
        );
        assert_eq!(
            origin_if_none_match(b"\"abc-gzip\"", Coding::Zstd),
            None,
            "other coding"
        );
        assert_eq!(origin_if_none_match(b"W/\"abc-gzip\"", Coding::Gzip), None);
        assert_eq!(origin_if_none_match(b"\"abc\"", Coding::Br), None);
    }

    #[test]
    fn every_coding_matches_the_file_etag_suffixes() {
        // caph-files accepts these suffixes on If-None-Match; they must not drift.
        for coding in Coding::ALL {
            let suffix = format!("-{}", coding.token());
            assert!(
                caph_files::conditional::ENCODED_ETAG_SUFFIXES.contains(&suffix.as_str()),
                "{suffix}"
            );
        }
    }

    #[test]
    fn streams_round_trip_in_every_coding() {
        let body: Vec<u8> = b"<p>caph encodes this</p>\n".repeat(2000);
        for coding in Coding::ALL {
            let mut stream = Stream::new(coding, Some(body.len() as u64));
            let mut out = Vec::new();
            for part in body.chunks(7000) {
                out.extend_from_slice(stream.write(part));
                out.extend_from_slice(stream.flush());
            }
            out.extend_from_slice(stream.finish());
            assert!(out.len() < body.len() / 10, "{coding:?}: {}", out.len());
            assert!(
                compress(coding, &body).len() < body.len() / 10,
                "{coding:?}"
            );
        }
    }

    #[test]
    fn write_chunk_matches_write_and_finish_and_reuses_output_buffer() {
        let body: Vec<u8> = b"<p>caph reusable streaming output buffer check</p>\n".repeat(16_000);
        let chunk_size = 150 * 1024;
        for coding in Coding::ALL {
            let mut reference = Stream::new(coding, Some(body.len() as u64));
            let mut expected = Vec::new();
            for part in body.chunks(chunk_size) {
                expected.extend_from_slice(reference.write(part));
            }
            expected.extend_from_slice(reference.finish());

            let mut stream = Stream::new(coding, Some(body.len() as u64));
            let mut actual = Vec::new();
            let mut ptrs = Vec::new();
            let mut chunks = body.chunks(chunk_size).peekable();
            while let Some(part) = chunks.next() {
                let done = chunks.peek().is_none();
                let ptr = {
                    let out = stream.write_chunk(part, done);
                    (!out.is_empty()).then_some(out.as_ptr() as usize)
                };
                if let Some(ptr) = ptr {
                    ptrs.push(ptr);
                }
                actual.extend_from_slice(stream.output());
            }
            assert_eq!(actual, expected, "{coding:?} multi-chunk parity");
            assert!(
                ptrs.len() >= 2,
                "{coding:?} expected multiple non-empty output chunks"
            );
            assert!(
                ptrs.windows(2).all(|w| w[0] == w[1]),
                "{coding:?} output buffer pointer changed across chunks: {ptrs:?}"
            );

            // Single-chunk finish in one call must match write + finish too.
            let small = b"single chunk body for write_chunk".repeat(64);
            let mut ref_single = Stream::new(coding, Some(small.len() as u64));
            let mut expected_single = ref_single.write(&small).to_vec();
            expected_single.extend_from_slice(ref_single.finish());

            let mut single = Stream::new(coding, Some(small.len() as u64));
            let actual_single = single.write_chunk(&small, true).to_vec();
            assert_eq!(actual_single, expected_single, "{coding:?} single-chunk");
        }
    }

    #[test]
    fn take_and_restore_output_reuses_capacity_without_copying() {
        let part1 = b"first chunk of compressible payload ".repeat(1500);
        let part2 = b"second chunk of compressible payload ".repeat(1500);
        let total = (part1.len() + part2.len()) as u64;

        let mut reference = Stream::new(Coding::Gzip, Some(total));
        let mut expected = reference.write(&part1).to_vec();
        expected.extend_from_slice(reference.write(&part2));
        expected.extend_from_slice(reference.finish());

        let mut stream = Stream::new(Coding::Gzip, Some(total));
        let ptr1 = stream.write_chunk(&part1, false).as_ptr();
        let taken1 = stream.take_output();
        assert_eq!(taken1.as_ptr(), ptr1, "take_output must move without copy");
        assert!(stream.output().is_empty());

        let mut actual = taken1.clone();
        stream.restore_output(taken1);
        let ptr2 = stream.write_chunk(&part2, true).as_ptr();
        assert_eq!(ptr2, ptr1, "restore_output must reuse the same allocation");
        actual.extend_from_slice(stream.output());
        assert_eq!(actual, expected);
    }

    #[test]
    fn negotiate_order_sorts_by_weight_and_breaks_ties_by_offer_order() {
        let offered = [Coding::Zstd, Coding::Br, Coding::Gzip];
        let (ord, n) = negotiate_order(&offered, Some(b"br;q=1, gzip;q=0.8"));
        assert_eq!(&ord[..n], &[Coding::Br, Coding::Gzip]);

        let (ord, n) = negotiate_order(&offered, Some(b"gzip, br, zstd"));
        assert_eq!(&ord[..n], &[Coding::Zstd, Coding::Br, Coding::Gzip]);

        let (ord, n) = negotiate_order(&offered, Some(b"br;q=0, *"));
        assert_eq!(&ord[..n], &[Coding::Zstd, Coding::Gzip]);

        let (ord, n) = negotiate_order(&offered, Some(b"gzip;q=0.5, br;q=0.9, zstd;q=0.9"));
        assert_eq!(&ord[..n], &[Coding::Zstd, Coding::Br, Coding::Gzip]);

        let (_, n) = negotiate_order(&offered, Some(b"identity"));
        assert_eq!(n, 0);

        let (_, n) = negotiate_order(&offered, None);
        assert_eq!(n, 0);
    }
}
