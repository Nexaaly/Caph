//! WebSocket tunnels: relaying a 101 upgrade both ways ([`tunnel`]), validating
//! client keys on HTTP/1.1, and generating the opening handshake's key for
//! HTTP/2 and HTTP/3 clients that do not send one.
//!
//! An HTTP/2 or HTTP/3 client opens a WebSocket with an extended CONNECT
//! (RFC 8441, RFC 9220) and no `Sec-WebSocket-Key`: that check was
//! superseded by `:protocol`. The upstream still speaks HTTP/1.1 and expects
//! RFC 6455's handshake, so the proxy generates a key for multiplexed clients
//! and validates `Sec-WebSocket-Accept` for every client (HTTP/1.1, HTTP/2,
//! and HTTP/3): a 101 without the matching `Sec-WebSocket-Accept` came from
//! something that is not a WebSocket server and fails closed, preventing
//! HTTP/1.1 upgrade smuggling (RFC 6455 section 4.1, RFC 9931).

use std::{io, sync::Arc};

use aws_lc_rs::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use caph_config::ProxySpec;
use caph_http::{buf::RecvBuf, h1::Version};

use crate::{
    downstream::{BodyLength, Downstream, FieldSink, ResponseStart},
    forward::{Outcome, Request, fail},
    h1up::PooledResponseHead,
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

/// Validates an HTTP/1.1 client `Sec-WebSocket-Key` (RFC 6455 section 4.1):
/// strictly 24 bytes of standard base64 decoding to a 16-byte nonce.
pub(crate) fn is_valid_key(key: &[u8]) -> bool {
    key.len() == 24
        && std::str::from_utf8(key)
            .ok()
            .and_then(|text| caph_codec::base64::decode(text).ok())
            .is_some_and(|raw| raw.len() == 16)
}

/// The `Sec-WebSocket-Accept` a server must answer `key` with (section 4.2.2).
pub fn accept_for(key: &[u8]) -> String {
    let mut context = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key);
    context.update(GUID);
    caph_codec::base64::encode(context.finish().as_ref())
}

/// Relays a 101 upgrade: checks the key came back hashed, sends the head,
/// then copies bytes both ways until either side closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn tunnel<D: Downstream>(
    d: &mut D,
    mut stream: UpstreamStream,
    mut up_buf: RecvBuf,
    response: PooledResponseHead,
    websocket: bool,
    websocket_key: Option<&[u8]>,
    spec: &ProxySpec,
    request: &Request<'_>,
    label: Option<Arc<str>>,
) -> io::Result<Outcome> {
    if d.protocol() == crate::downstream::Protocol::Http11 && d.near_rekey_limit() {
        return fail(d, request, 503, "ktls_rekey_drain", label).await;
    }
    // RFC 9110 section 7.8 / RFC 6455 section 4.2.2: HTTP/1.0 has no 101
    // upgrade semantics, and a 101 WebSocket upgrade must name "websocket" once.
    let single_upgrade = {
        let mut upgrades = response
            .headers()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"upgrade"))
            .map(|(_, v)| v);
        upgrades
            .next()
            .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"))
            && upgrades.next().is_none()
    };
    if !websocket
        || response.version() != Version::Http11
        || !single_upgrade
        || !response
            .upgrade()
            .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"))
    {
        return fail(d, request, 502, "http_protocol_error", label).await;
    }
    // RFC 6455 section 4.1 / section 4.2.2: every upgraded exchange must carry
    // a single matching `Sec-WebSocket-Accept` (our generated key for HTTP/2
    // or HTTP/3, or the client's validated key for HTTP/1.1) that is NOT listed
    // as hop-by-hop in `Connection` (which `response_fields` would strip before
    // forwarding to an HTTP/1.1 client), or what answered is not a WebSocket
    // server and must not open a raw tunnel.
    if response.is_hop_by_hop(b"sec-websocket-accept") {
        return fail(d, request, 502, "http_upgrade_failed", label).await;
    }
    let expected = match websocket_key.or_else(|| d.head().header(b"sec-websocket-key")) {
        Some(key) => accept_for(key),
        None => return fail(d, request, 502, "http_upgrade_failed", label).await,
    };
    let valid_accept = {
        let mut accepts = response
            .headers()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"sec-websocket-accept"))
            .map(|(_, v)| v);
        accepts.next() == Some(expected.as_bytes()) && accepts.next().is_none()
    };
    if !valid_accept {
        return fail(d, request, 502, "http_upgrade_failed", label).await;
    }
    {
        let rules = Rules::new(&spec.header_down, request.site_rules);
        let hop = |name: &[u8]| response.is_hop_by_hop(name);
        let write_fields = |sink: &mut dyn FieldSink| {
            response_fields(sink, true, response.headers(), hop, &rules, request.vars);
        };
        caph_http::io::timeout(
            spec.timeouts.idle,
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
            ),
        )
        .await??;
    }
    // Return the upstream header and receive buffers to their thread-local
    // pools before entering a long-lived tunnel.
    drop(response);
    let early_up = up_buf.take_all();
    drop(up_buf);
    let bytes_out = d
        .tunnel(&mut stream, early_up, spec.timeouts.idle)
        .await?
        .unwrap_or(0);
    Ok(Outcome {
        status: if d.is_extended_connect() { 200 } else { 101 },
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

    #[test]
    fn key_validation_enforces_16_byte_standard_base64() {
        assert!(is_valid_key(b"dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(is_valid_key(new_key().as_bytes()));
        for bad in [
            &b""[..],
            b"k",
            b"dGhlIHNhbXBsZSBub25jZQ=",     // 23 bytes
            b"dGhlIHNhbXBsZSBub25jZQ===",   // 25 bytes
            b"AAAAAAAAAAAAAAAAAAAAAAAA",    // decodes to 18 bytes, not 16
            b"dGhlIHNhbXBsZSBub25jZR==",    // non-zero unused trailing bits
            b"dGhl-HNhbXBsZSBub25jZQ==",    // url-safe alphabet rejected
            b"!!!!!!!!!!!!!!!!!!!!!!!!",    // non-base64
            b"dGhlIHNhbXBsZSBub25j\xffQ==", // non-UTF-8
        ] {
            assert!(!is_valid_key(bad), "accepted invalid key {bad:?}");
        }
    }

    #[test]
    fn tunnel_validates_accept_and_bounds_start_with_idle_timeout() {
        use std::time::{Duration, Instant};

        use caph_config::{Handler, RequestVars};
        use caph_http::h1::{Limits, RequestHead};
        use tokio::net::{TcpListener, TcpStream};

        use crate::downstream::{
            BodyFailure, BodySink, BodySource, ConnInfo, Next, NoBody, Protocol,
        };

        struct MockDown {
            head: RequestHead,
            info: ConnInfo,
            extended_connect: bool,
            stall_start: bool,
            statuses: Vec<u16>,
        }

        impl BodySource for MockDown {
            fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
                Ok(Next::End)
            }
            async fn fill(&mut self, _: Duration) -> Result<(), BodyFailure> {
                Ok(())
            }
            fn trailers(&self) -> &[u8] {
                b""
            }
        }

        impl BodySink for MockDown {
            async fn data(&mut self, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
            async fn end(&mut self, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }

        impl Downstream for MockDown {
            type Body = NoBody;
            fn detach_body(&mut self) -> Option<NoBody> {
                None
            }
            fn head(&self) -> &RequestHead {
                &self.head
            }
            fn is_extended_connect(&self) -> bool {
                self.extended_connect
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
                _: u16,
                _: crate::downstream::Fields<'_>,
            ) -> io::Result<()> {
                Ok(())
            }
            async fn start(
                &mut self,
                response: &ResponseStart<'_>,
                _: crate::downstream::Fields<'_>,
            ) -> io::Result<()> {
                self.statuses.push(response.status);
                if self.stall_start {
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let caphfile = format!(
                "http://app.test:8080 {{\n  proxy {addr} {{\n    timeout {{\n      idle 60ms\n    }}\n  }}\n}}\n"
            );
            let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let Handler::Proxy(spec) = &config.sites[0].routes[0].handler else {
                panic!("expected proxy");
            };
            let vars = RequestVars {
                path: "/ws",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let req = Request {
                target: "/ws",
                host_header: b"app.test",
                vars: &vars,
                site_rules: &[],
                trusted: false,
                body_idle: Duration::from_secs(1),
                min_body_rate: None,
                keep_alive: true,
                encode: None,
                cache: None,
            };
            let info = ConnInfo::new("127.0.0.1:1234".parse().unwrap(), 8080, false, None);
            let mut req_head = RequestHead::new();
            req_head
                .parse(
                    b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                    &Limits::default(),
                )
                .unwrap();

            // 1. Missing, wrong, duplicate, HTTP/1.0, or Connection-stripped
            //    Sec-WebSocket-Accept fails closed with 502.
            for raw in [
                &b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"[..],
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong\r\n\r\n",
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Accept: evil\r\n\r\n",
                b"HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, Sec-WebSocket-Accept\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            ] {
                let mut resp = PooledResponseHead::take();
                resp.parse(raw, &Limits::default()).unwrap();
                let up = TcpStream::connect(addr).await.unwrap();
                let _peer = listener.accept().await.unwrap();
                let mut d = MockDown {
                    head: req_head.clone(),
                    info: info.clone(),
                    extended_connect: false,
                    stall_start: false,
                    statuses: Vec::new(),
                };
                let outcome = tunnel(
                    &mut d,
                    UpstreamStream::Plain(up),
                    RecvBuf::default(),
                    resp,
                    true,
                    None,
                    spec,
                    &req,
                    None,
                )
                .await
                .unwrap();
                assert_eq!(outcome.status, 502);
                assert_eq!(d.statuses, vec![502]);
            }

            // 2. Stalled `d.start` on valid 101 times out under `spec.timeouts.idle`.
            let mut valid = PooledResponseHead::take();
            valid
                .parse(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                    &Limits::default(),
                )
                .unwrap();
            let up = TcpStream::connect(addr).await.unwrap();
            let _peer = listener.accept().await.unwrap();
            let mut d = MockDown {
                head: req_head.clone(),
                info: info.clone(),
                extended_connect: false,
                stall_start: true,
                statuses: Vec::new(),
            };
            let started = Instant::now();
            let err = tunnel(
                &mut d,
                UpstreamStream::Plain(up),
                RecvBuf::default(),
                valid,
                true,
                None,
                spec,
                &req,
                None,
            )
            .await
            .err()
            .expect("stalled start must time out");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));

            // 3. Outcome status logs 101 for H1 and 200 for extended CONNECT.
            for (extended_connect, expected_status) in [(false, 101u16), (true, 200u16)] {
                let mut valid = PooledResponseHead::take();
                valid
                    .parse(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                        &Limits::default(),
                    )
                    .unwrap();
                let up = TcpStream::connect(addr).await.unwrap();
                let _peer = listener.accept().await.unwrap();
                let mut d = MockDown {
                    head: req_head.clone(),
                    info: info.clone(),
                    extended_connect,
                    stall_start: false,
                    statuses: Vec::new(),
                };
                let outcome = tunnel(
                    &mut d,
                    UpstreamStream::Plain(up),
                    RecvBuf::default(),
                    valid,
                    true,
                    None,
                    spec,
                    &req,
                    None,
                )
                .await
                .unwrap();
                assert_eq!(outcome.status, expected_status);
            }
        });
    }
}
