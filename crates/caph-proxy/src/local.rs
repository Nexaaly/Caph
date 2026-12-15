//! Responses Caph generates itself: `respond`, `redirect`, and errors.
//!
//! Errors carry a `Proxy-Status` field (RFC 9209) naming what failed, such as
//! `error=connection_refused`, so operators can tell a dead upstream from a
//! slow one without the body leaking internals.

use std::{
    io,
    time::{Duration, SystemTime},
};

use caph_config::{Encode, HeaderOp, RequestVars};
use caph_http::{io::timeout, status};

/// Upper bound on writing a small generated response so a peer that stops
/// reading cannot pin a connection task indefinitely.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

use crate::{
    downstream::{BodyLength, Downstream, FieldSink, ResponseStart},
    encode::{self, Decision},
    headers::{Rules, response_fields},
};

#[derive(Default)]
pub struct Local<'a> {
    pub status: u16,
    pub body: &'a [u8],
    pub location: Option<&'a str>,
    /// RFC 9209 error type, for example `connection_refused`.
    pub proxy_status: Option<&'a str>,
    /// Further fields, such as `Allow` on a 405.
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// The site's `encode` settings, for `respond` bodies.
    pub encode: Option<&'a Encode>,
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

/// Writes a complete local response. Returns the body bytes sent.
pub async fn send<D: Downstream>(
    d: &mut D,
    local: &Local<'_>,
    site_rules: &[HeaderOp],
    vars: &RequestVars<'_>,
    keep_alive: bool,
) -> io::Result<u64> {
    let default_body;
    let mut body = if local.body.is_empty() && local.status >= 400 {
        default_body = format!("{} {}\n", local.status, status::reason(local.status));
        default_body.as_bytes()
    } else {
        local.body
    };
    let decision = encode::decide(
        local.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status: local.status,
            content_type: (!body.is_empty()).then_some(&b"text/plain; charset=utf-8"[..]),
            content_encoding: None,
            cache_control: None,
            length: Some(body.len() as u64),
        },
    );
    let compressed;
    if let Decision::Encode(coding) = decision {
        compressed = encode::compress(coding, body);
        body = &compressed;
    }
    let date = caph_codec::time::http_date(SystemTime::now());
    let proxy_status = local.proxy_status.map(|e| format!("caph; error={e}"));
    let rules = Rules::new(&[], site_rules);
    let write_fields = |sink: &mut dyn FieldSink| {
        // Borrow the field values directly: ordinary generated responses
        // need no allocated field vector, and the order stays the same.
        let fields: [Option<(&[u8], &[u8])>; 4] = [
            Some((b"Date", date.as_bytes())),
            (!body.is_empty()).then_some((b"Content-Type", b"text/plain; charset=utf-8")),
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
        let vary = !matches!(decision, Decision::Identity { vary: false });
        let fields = fields
            .into_iter()
            .flatten()
            .chain(local.headers.iter().copied())
            .chain(encoding)
            .chain(vary.then_some((&b"Vary"[..], &b"Accept-Encoding"[..])));
        response_fields(sink, false, fields, |_| false, &rules, vars);
    };
    let head_only = d.head().method() == b"HEAD";
    // RFC 9110 section 8.6: 204 and 304 must never carry Content-Length or a body.
    let no_content_status = matches!(local.status, 204 | 304);
    let mut length_buf = [0u8; 20];
    let (length, bodiless_length) = if no_content_status {
        (BodyLength::None, None)
    } else if head_only {
        let len_text = format_u64(body.len() as u64, &mut length_buf);
        (BodyLength::None, Some(len_text))
    } else {
        (BodyLength::Known(body.len() as u64), None)
    };
    let send_body = !head_only && !no_content_status;
    timeout(WRITE_TIMEOUT, async {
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
        )
        .await?;
        if send_body {
            d.data(body).await?;
        }
        d.end(b"").await
    })
    .await??;
    Ok(if send_body { body.len() as u64 } else { 0 })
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
