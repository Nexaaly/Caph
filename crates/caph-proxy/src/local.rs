//! Responses Caph generates itself: `respond`, `redirect`, and errors.
//!
//! Errors carry a `Proxy-Status` field (RFC 9209) naming what failed, such as
//! `error=connection_refused`, so operators can tell a dead upstream from a
//! slow one without the body leaking internals.

use std::{io, time::Duration};

use caph_config::{Encode, HeaderOp, RequestVars};
use caph_http::{io::timeout, status};

/// Upper bound on writing a small generated response so a peer that stops
/// reading cannot pin a connection task indefinitely.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

use crate::{
    downstream::{BodyLength, Downstream, FieldSink, Protocol, ResponseStart},
    encode::{self, Decision},
    headers::{Rules, response_fields},
};

#[derive(Default)]
pub struct Local<'a> {
    pub status: u16,
    pub body: &'a [u8],
    /// Explicit `Content-Type` header value; when `None` and `!raw_body`,
    /// non-empty local bodies default to `text/plain; charset=utf-8`.
    pub content_type: Option<&'a [u8]>,
    pub location: Option<&'a str>,
    /// RFC 9209 error type, for example `connection_refused`.
    pub proxy_status: Option<&'a str>,
    /// Further fields, such as `Allow` on a 405.
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// The site's `encode` settings, for `respond` and `module` bodies.
    pub encode: Option<&'a Encode>,
    /// When `true` (used by `module` handlers), preserve an explicit empty
    /// body on `4xx`/`5xx` and omit the default `text/plain` `Content-Type`
    /// when `content_type` is `None`.
    pub raw_body: bool,
}

impl<'a> Local<'a> {
    pub fn error(status: u16, proxy_status: Option<&'a str>) -> Local<'a> {
        Local {
            status,
            proxy_status,
            ..Local::default()
        }
    }
}

/// Writes a complete local response using the default [`WRITE_TIMEOUT`] bound
/// (for early error/reject callers without a loaded config). Returns the body
/// bytes sent.
pub async fn send<D: Downstream>(
    d: &mut D,
    local: &Local<'_>,
    site_rules: &[HeaderOp],
    vars: &RequestVars<'_>,
    keep_alive: bool,
) -> io::Result<u64> {
    send_with_timeout(d, local, site_rules, vars, keep_alive, WRITE_TIMEOUT).await
}

/// Writes a complete local response with a per-write `idle` timeout (typically
/// `timeouts.body_idle`). Returns the body bytes sent.
pub async fn send_with_timeout<D: Downstream>(
    d: &mut D,
    local: &Local<'_>,
    site_rules: &[HeaderOp],
    vars: &RequestVars<'_>,
    keep_alive: bool,
    idle: Duration,
) -> io::Result<u64> {
    // RFC 9110 section 8.6: 204 and 304 must never carry Content-Length or a body.
    // RFC 9110 section 15.3.6: 205 must never carry a body and reports length 0.
    let no_content_status = matches!(local.status, 204 | 304);
    let reset_content_status = local.status == 205;
    let default_body;
    let mut body = if no_content_status || reset_content_status {
        &[][..]
    } else if !local.raw_body && local.body.is_empty() && local.status >= 400 {
        default_body = format!("{} {}\n", local.status, status::reason(local.status));
        default_body.as_bytes()
    } else {
        local.body
    };
    let explicit_ct = local.content_type.or_else(|| {
        (!local.raw_body && !body.is_empty()).then_some(&b"text/plain; charset=utf-8"[..])
    });
    let encode_ct = explicit_ct.or_else(|| {
        local
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(b"content-type"))
            .map(|(_, v)| *v)
    });
    let content_encoding = local
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-encoding"))
        .map(|(_, v)| crate::headers::trim_ows(v))
        .find(|v| !v.eq_ignore_ascii_case(b"identity"));
    let cache_control = local
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"cache-control"))
        .map(|(_, v)| *v)
        .find(|v| {
            v.split(|&b| b == b',')
                .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"no-transform"))
        })
        .or_else(|| {
            local
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(b"cache-control"))
                .map(|(_, v)| *v)
        });
    let decision = encode::decide(
        local.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status: local.status,
            content_type: encode_ct,
            content_encoding,
            cache_control,
            length: Some(body.len() as u64),
        },
    );
    let compressed;
    let weakened_etags: Vec<Vec<u8>> = if let Decision::Encode(coding) = decision {
        compressed = encode::compress(coding, body);
        body = &compressed;
        local
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"etag"))
            .map(|(_, v)| weaken_etag(crate::headers::trim_ows(v)))
            .collect()
    } else {
        Vec::new()
    };
    let did_compress = decision.coding().is_some();
    let has_vary_ae = local.headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(b"vary")
            && v.split(|&b| b == b',').any(|tok| {
                let tok = tok.trim_ascii();
                tok.eq_ignore_ascii_case(b"accept-encoding") || tok == b"*"
            })
    });
    let date = caph_codec::time::http_date_now();
    let proxy_status = local.proxy_status.map(|e| format!("caph; error={e}"));
    let rules = Rules::new(&[], site_rules);
    let write_fields = |sink: &mut dyn FieldSink| {
        // Borrow the field values directly: ordinary generated responses
        // need no allocated field vector, and the order stays the same.
        let fields: [Option<(&[u8], &[u8])>; 4] = [
            Some((b"Date", &date[..])),
            explicit_ct.map(|ct| (&b"Content-Type"[..], ct)),
            local
                .location
                .map(|value| (&b"Location"[..], value.as_bytes())),
            proxy_status
                .as_ref()
                .map(|value| (&b"Proxy-Status"[..], value.as_bytes())),
        ];
        let encoding = decision
            .coding()
            .map(|coding| (&b"Content-Encoding"[..], coding.token().as_bytes()));
        let vary = !matches!(decision, Decision::Identity { vary: false }) && !has_vary_ae;
        let local_headers = local.headers.iter().copied().filter(|(n, _)| {
            !(did_compress
                && (n.eq_ignore_ascii_case(b"etag") || n.eq_ignore_ascii_case(b"content-encoding")))
        });
        let etags = weakened_etags.iter().map(|v| (&b"ETag"[..], v.as_slice()));
        let fields = fields
            .into_iter()
            .flatten()
            .chain(local_headers)
            .chain(etags)
            .chain(encoding)
            .chain(vary.then_some((&b"Vary"[..], &b"Accept-Encoding"[..])));
        response_fields(sink, false, fields, |_| false, &rules, vars);
    };
    let head_only = d.head().method() == b"HEAD";
    let mut length_buf = [0u8; 20];
    let (length, bodiless_length) = if no_content_status {
        (BodyLength::None, None)
    } else if reset_content_status {
        (BodyLength::None, Some(&b"0"[..]))
    } else if head_only {
        let len_text = format_u64(body.len() as u64, &mut length_buf);
        (BodyLength::None, Some(len_text))
    } else {
        (BodyLength::Known(body.len() as u64), None)
    };
    let send_body = !head_only && !no_content_status && !reset_content_status && !body.is_empty();
    timeout(
        idle,
        d.start(
            &ResponseStart {
                status: local.status,
                reason: b"",
                length,
                bodiless_length,
                keep_alive,
                upgrade: None,
                flush: false,
            },
            &write_fields,
        ),
    )
    .await??;
    if send_body {
        let is_h1 = matches!(d.protocol(), Protocol::Http10 | Protocol::Http11);
        let chunk_size = if is_h1 {
            crate::files::h1_static_chunk_size(body.len())
        } else {
            (64 * 1024).min(body.len())
        };
        for chunk in body.chunks(chunk_size) {
            timeout(idle, d.data(chunk)).await??;
        }
    }
    timeout(idle, d.end(b"")).await??;
    Ok(if send_body { body.len() as u64 } else { 0 })
}

/// Weakens a strong entity-tag (`"abc"` -> `W/"abc"`) when `local::send`
/// applies compression (RFC 9110 section 8.8.3). Already weak tags (`W/"abc"`)
/// and non-quoted values are left unchanged.
fn weaken_etag(etag: &[u8]) -> Vec<u8> {
    if etag.starts_with(b"\"") && etag.ends_with(b"\"") && etag.len() >= 2 {
        let mut out = Vec::with_capacity(etag.len() + 2);
        out.extend_from_slice(b"W/");
        out.extend_from_slice(etag);
        out
    } else {
        etag.to_vec()
    }
}

fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use caph_config::{Coding, Encode, RequestVars};
    use caph_http::h1::{Limits, RequestHead};

    use super::*;
    use crate::downstream::{BodyFailure, BodySink, BodySource, ConnInfo, Next, NoBody};

    struct CaptureDownstream {
        head: RequestHead,
        info: ConnInfo,
        protocol: Protocol,
        status: Option<u16>,
        length: Option<BodyLength>,
        bodiless_length: Option<Vec<u8>>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        chunks: Vec<usize>,
        ended: bool,
    }

    impl CaptureDownstream {
        fn new(raw_req: &[u8]) -> Self {
            let mut head = RequestHead::new();
            head.parse(raw_req, &Limits::default()).unwrap();
            Self {
                head,
                info: ConnInfo::new("127.0.0.1:4321".parse().unwrap(), 8080, false, None),
                protocol: Protocol::Http11,
                status: None,
                length: None,
                bodiless_length: None,
                headers: Vec::new(),
                body: Vec::new(),
                chunks: Vec::new(),
                ended: false,
            }
        }

        fn headers_named(&self, name: &str) -> Vec<&str> {
            self.headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
                .collect()
        }
    }

    impl BodySource for CaptureDownstream {
        fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
            Ok(Next::End)
        }
        async fn fill(&mut self, _idle: Duration) -> Result<(), BodyFailure> {
            Ok(())
        }
        fn trailers(&self) -> &[u8] {
            b""
        }
    }

    impl BodySink for CaptureDownstream {
        async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.chunks.push(bytes.len());
            self.body.extend_from_slice(bytes);
            Ok(())
        }
        async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
            self.ended = true;
            Ok(())
        }
    }

    struct VecSink<'a>(&'a mut Vec<(String, String)>);
    impl FieldSink for VecSink<'_> {
        fn field(&mut self, name: &[u8], value: &[u8]) {
            self.0.push((
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            ));
        }
    }

    impl Downstream for CaptureDownstream {
        type Body = NoBody;
        fn detach_body(&mut self) -> Option<Self::Body> {
            None
        }
        fn head(&self) -> &RequestHead {
            &self.head
        }
        fn info(&self) -> &ConnInfo {
            &self.info
        }
        fn protocol(&self) -> Protocol {
            self.protocol
        }
        async fn continue_100(&mut self) -> io::Result<()> {
            Ok(())
        }
        async fn discard_body(&mut self) -> bool {
            true
        }
        async fn interim(
            &mut self,
            _status: u16,
            _fields: crate::downstream::Fields<'_>,
        ) -> io::Result<()> {
            Ok(())
        }
        async fn start(
            &mut self,
            response: &ResponseStart<'_>,
            fields: crate::downstream::Fields<'_>,
        ) -> io::Result<()> {
            self.status = Some(response.status);
            self.length = Some(response.length);
            self.bodiless_length = response.bodiless_length.map(|b| b.to_vec());
            let mut sink = VecSink(&mut self.headers);
            fields(&mut sink);
            Ok(())
        }
    }

    fn test_encode() -> Encode {
        Encode {
            codings: vec![Coding::Gzip],
            minimum_length: 16,
        }
    }

    fn test_vars() -> RequestVars<'static> {
        RequestVars {
            path: "/",
            query: None,
            host: "localhost",
            scheme: "http",
            remote_host: "127.0.0.1",
        }
    }

    fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(fut);
    }

    #[test]
    fn reset_content_205_suppresses_body_and_reports_zero_length() {
        run_async(async {
            let mut d = CaptureDownstream::new(
                b"GET /reset HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            let enc = test_encode();
            let sent = send(
                &mut d,
                &Local {
                    status: 205,
                    body: b"this body must never be transmitted on 205 Reset Content!",
                    content_type: Some(b"text/plain"),
                    encode: Some(&enc),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(sent, 0);
            assert_eq!(d.status, Some(205));
            assert_eq!(d.length, Some(BodyLength::None));
            assert_eq!(d.bodiless_length.as_deref(), Some(b"0".as_slice()));
            assert!(d.body.is_empty());
            assert!(d.headers_named("content-encoding").is_empty());
            assert!(d.ended);
        });
    }

    #[test]
    fn send_respects_existing_content_encoding_and_no_transform() {
        run_async(async {
            let enc = test_encode();
            let payload = b"compressible text payload repeated repeated repeated repeated!";

            // Existing Content-Encoding: gzip must NOT be double-compressed.
            let mut d_encoded = CaptureDownstream::new(
                b"GET /pre HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            send(
                &mut d_encoded,
                &Local {
                    status: 200,
                    body: payload,
                    content_type: Some(b"text/plain"),
                    headers: &[(b"Content-Encoding", b"gzip"), (b"ETag", b"\"pre\"")],
                    encode: Some(&enc),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(d_encoded.body, payload);
            assert_eq!(d_encoded.headers_named("content-encoding"), vec!["gzip"]);
            assert_eq!(d_encoded.headers_named("etag"), vec!["\"pre\""]);

            // Cache-Control: no-transform must suppress compression.
            let mut d_notrans = CaptureDownstream::new(
                b"GET /nt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            send(
                &mut d_notrans,
                &Local {
                    status: 200,
                    body: payload,
                    content_type: Some(b"text/plain"),
                    headers: &[
                        (b"Cache-Control", b"public, no-transform"),
                        (b"ETag", b"\"nt\""),
                    ],
                    encode: Some(&enc),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(d_notrans.body, payload);
            assert!(d_notrans.headers_named("content-encoding").is_empty());
            assert_eq!(d_notrans.headers_named("etag"), vec!["\"nt\""]);

            // Content-Encoding: identity compresses cleanly with a single Content-Encoding header.
            let mut d_ident = CaptureDownstream::new(
                b"GET /id HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            send(
                &mut d_ident,
                &Local {
                    status: 200,
                    body: payload,
                    content_type: Some(b"text/plain"),
                    headers: &[(b"Content-Encoding", b"identity")],
                    encode: Some(&enc),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
            )
            .await
            .unwrap();
            assert_ne!(d_ident.body, payload);
            assert_eq!(d_ident.headers_named("content-encoding"), vec!["gzip"]);
        });
    }

    #[test]
    fn send_weakens_strong_etag_when_compressing_and_deduplicates_vary() {
        run_async(async {
            let enc = test_encode();
            let payload = b"highly compressible text repeated repeated repeated repeated!";
            let mut d = CaptureDownstream::new(
                b"GET /ok HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            send(
                &mut d,
                &Local {
                    status: 200,
                    body: payload,
                    content_type: Some(b"text/plain"),
                    headers: &[
                        (b"ETag", b"\"strong-1\""),
                        (b"Vary", b"Origin, Accept-Encoding"),
                    ],
                    encode: Some(&enc),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(d.headers_named("content-encoding"), vec!["gzip"]);
            assert_eq!(d.headers_named("etag"), vec!["W/\"strong-1\""]);
            assert_eq!(d.headers_named("vary"), vec!["Origin, Accept-Encoding"]);
            assert_ne!(d.body, payload);

            // Already weak ETag stays unchanged.
            assert_eq!(weaken_etag(b"W/\"already\""), b"W/\"already\"");
            assert_eq!(weaken_etag(b"\"abc\""), b"W/\"abc\"");
        });
    }

    #[test]
    fn send_chunks_bodies_by_protocol_and_size() {
        run_async(async {
            // H1 <= 64 KiB sends in a single chunk.
            let payload_64k = vec![b'A'; 64 * 1024];
            let mut h1_small =
                CaptureDownstream::new(b"GET /s HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let sent = send_with_timeout(
                &mut h1_small,
                &Local {
                    status: 200,
                    body: &payload_64k,
                    content_type: Some(b"application/octet-stream"),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, payload_64k.len() as u64);
            assert_eq!(h1_small.chunks, vec![64 * 1024]);
            assert_eq!(h1_small.body, payload_64k);
            assert!(h1_small.ended);

            // H1 > 64 KiB splits into 32 KiB chunks (`H1_LARGE_CHUNK`).
            let payload_70k: Vec<u8> = (0..(70 * 1024)).map(|i| (i % 251) as u8).collect();
            let mut h1_large =
                CaptureDownstream::new(b"GET /l HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let sent = send_with_timeout(
                &mut h1_large,
                &Local {
                    status: 200,
                    body: &payload_70k,
                    content_type: Some(b"application/octet-stream"),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, payload_70k.len() as u64);
            assert_eq!(h1_large.chunks, vec![32 * 1024, 32 * 1024, 6 * 1024]);
            assert_eq!(h1_large.body, payload_70k);
            assert!(h1_large.ended);

            // H2 and H3 split large bodies into 64 KiB chunks.
            let payload_150k: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 241) as u8).collect();
            for proto in [Protocol::Http2, Protocol::Http3] {
                let mut d = CaptureDownstream::new(b"GET /m HTTP/1.1\r\nHost: localhost\r\n\r\n");
                d.protocol = proto;
                let sent = send_with_timeout(
                    &mut d,
                    &Local {
                        status: 200,
                        body: &payload_150k,
                        content_type: Some(b"application/octet-stream"),
                        raw_body: true,
                        ..Local::default()
                    },
                    &[],
                    &test_vars(),
                    true,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(sent, payload_150k.len() as u64);
                assert_eq!(
                    d.chunks,
                    vec![64 * 1024, 64 * 1024, 22 * 1024],
                    "chunking mismatch for {proto:?}"
                );
                assert_eq!(d.body, payload_150k);
                assert!(d.ended);
            }
        });
    }

    #[test]
    fn send_with_timeout_enforces_configured_idle_timeout() {
        struct StalledDataDownstream {
            head: RequestHead,
            info: ConnInfo,
        }
        impl BodySource for StalledDataDownstream {
            fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
                Ok(Next::End)
            }
            async fn fill(&mut self, _idle: Duration) -> Result<(), BodyFailure> {
                Ok(())
            }
            fn trailers(&self) -> &[u8] {
                b""
            }
        }
        impl BodySink for StalledDataDownstream {
            async fn data(&mut self, _bytes: &[u8]) -> io::Result<()> {
                std::future::pending::<io::Result<()>>().await
            }
            async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }
        impl Downstream for StalledDataDownstream {
            type Body = NoBody;
            fn detach_body(&mut self) -> Option<Self::Body> {
                None
            }
            fn head(&self) -> &RequestHead {
                &self.head
            }
            fn info(&self) -> &ConnInfo {
                &self.info
            }
            fn protocol(&self) -> Protocol {
                Protocol::Http11
            }
            async fn continue_100(&mut self) -> io::Result<()> {
                Ok(())
            }
            async fn discard_body(&mut self) -> bool {
                true
            }
            async fn interim(
                &mut self,
                _status: u16,
                _fields: crate::downstream::Fields<'_>,
            ) -> io::Result<()> {
                Ok(())
            }
            async fn start(
                &mut self,
                _response: &ResponseStart<'_>,
                _fields: crate::downstream::Fields<'_>,
            ) -> io::Result<()> {
                Ok(())
            }
        }

        run_async(async {
            let mut head = RequestHead::new();
            head.parse(
                b"GET /stall HTTP/1.1\r\nHost: localhost\r\n\r\n",
                &Limits::default(),
            )
            .unwrap();
            let mut d = StalledDataDownstream {
                head,
                info: ConnInfo::new("127.0.0.1:4321".parse().unwrap(), 8080, false, None),
            };
            let started = std::time::Instant::now();
            let err = send_with_timeout(
                &mut d,
                &Local {
                    status: 200,
                    body: b"stalled-body",
                    content_type: Some(b"text/plain"),
                    raw_body: true,
                    ..Local::default()
                },
                &[],
                &test_vars(),
                true,
                Duration::from_millis(60),
            )
            .await
            .expect_err("stalled data write must time out");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "expected ~60ms idle timeout, not 10s WRITE_TIMEOUT: {:?}",
                started.elapsed()
            );
        });
    }
}
