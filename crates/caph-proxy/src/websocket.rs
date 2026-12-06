//! WebSocket tunnels: relaying a 101 upgrade both ways ([`tunnel`]), and the
//! opening handshake's key for clients that do not send one.
//!
//! An HTTP/2 or HTTP/3 client opens a WebSocket with an extended CONNECT
//! (RFC 8441, RFC 9220) and no `Sec-WebSocket-Key`: that check was
//! superseded by `:protocol`. The upstream still speaks HTTP/1.1 and expects
//! RFC 6455's handshake, so the proxy makes the key and checks the answer:
//! a 101 without the right `Sec-WebSocket-Accept` came from something that
//! is not a WebSocket server, and fails closed.

use std::{io, sync::Arc};

use aws_lc_rs::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use caph_config::ProxySpec;
use caph_http::{buf::RecvBuf, h1::ResponseHead};

use crate::{
    downstream::{BodyLength, Downstream, FieldSink, ResponseStart},
    forward::{Outcome, Request, fail},
    headers::{Rules, response_fields},
    upconn::UpstreamStream,
};

/// RFC 6455 section 1.3: appended to the key before hashing.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// A fresh `Sec-WebSocket-Key`: 16 random bytes, base64 (section 4.1).
pub fn new_key() -> String {
    let mut nonce = [0u8; 16];
    // The system RNG failing is not recoverable anywhere else either.
    SystemRandom::new()
        .fill(&mut nonce)
        .expect("the system random number generator works");
    caph_codec::base64::encode(&nonce)
}

/// The `Sec-WebSocket-Accept` a server must answer `key` with (section 4.2.2).
pub fn accept_for(key: &[u8]) -> String {
    let mut context = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key);
    context.update(GUID);
    caph_codec::base64::encode(context.finish().as_ref())
}

/// Relays a 101 upgrade: checks our key came back hashed, sends the head,
/// then copies bytes both ways until either side closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn tunnel<D: Downstream>(
    d: &mut D,
    mut stream: UpstreamStream,
    mut up_buf: RecvBuf,
    response: &ResponseHead,
    websocket: bool,
    websocket_key: Option<&str>,
    spec: &ProxySpec,
    request: &Request<'_>,
    label: Option<Arc<str>>,
) -> io::Result<Outcome> {
    // RFC 6455 section 4.1: a 101 WebSocket upgrade must name "websocket".
    if !websocket
        || !response
            .upgrade()
            .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"))
    {
        return fail(d, request, 502, "http_protocol_error", label).await;
    }
    // RFC 6455 section 4.1: a key of ours must come back hashed, or what
    // answered is not a WebSocket server (an HTTP/1.1 client checks this
    // itself; an HTTP/2 or HTTP/3 one cannot, it sent no key).
    if let Some(key) = websocket_key {
        let expected = accept_for(key.as_bytes());
        if response.header(b"sec-websocket-accept") != Some(expected.as_bytes()) {
            return fail(d, request, 502, "http_upgrade_failed", label).await;
        }
    }
    let rules = Rules::new(&spec.header_down, request.site_rules);
    let hop = |name: &[u8]| response.is_hop_by_hop(name);
    let write_fields = |sink: &mut dyn FieldSink| {
        response_fields(sink, true, response.headers(), hop, &rules, request.vars);
    };
    d.start(
        &ResponseStart {
            status: 101,
            reason: response.reason(),
            length: BodyLength::None,
            bodiless_length: None,
            keep_alive: true,
            upgrade: response.upgrade(),
            flush: true,
        },
        &write_fields,
    )
    .await?;
    let early_up = up_buf.take_all();
    let bytes_out = d
        .tunnel(&mut stream, &early_up, spec.timeouts.idle)
        .await?
        .unwrap_or(0);
    Ok(Outcome {
        status: 101,
        bytes_out,
        keep_alive: false,
        upstream: label,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_matches_rfc_6455_example() {
        // RFC 6455 section 1.3.
        assert_eq!(
            accept_for(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let (a, b) = (new_key(), new_key());
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
    }
}
