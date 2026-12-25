//! The client side of one exchange, independent of the wire protocol.
//!
//! Handlers (`forward.rs`, `files/`, `local.rs`) and routing (`server.rs`)
//! talk to a [`Downstream`]: they read the request head and body from it and
//! write the response through it. HTTP/1.x (`conn.rs::Client`) implements it
//! over a byte stream; HTTP/2 and HTTP/3 streams implement it over frames.
//!
//! Requests from every protocol arrive as an HTTP/1.1 [`RequestHead`]: HTTP/2
//! and HTTP/3 validate their own field rules, then rebuild the head and parse
//! it with the same strict parser, so routing and header handling have one
//! code path. The head's framing says whether a body follows (`Length`, or
//! `Chunked` for "unknown length"); the body itself always comes from
//! [`BodySource`], never from the head's bytes.
//!
//! Bodies move through [`BodySource`] and [`BodySink`], which the upstream
//! side (`H1Source`, `H1Sink`) implements too, so one pump serves both
//! directions.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use caph_http::{
    buf::{RecvBuf, Scratch},
    h1::{
        BodyError, Decoder, RequestHead, Step,
        write::{self, CRLF, LAST_CHUNK},
    },
    io::{write_all, write_all_vectored},
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Facts about the connection a request arrived on.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    pub peer: IpAddr,
    /// Canonical text form of `peer` (IPv4-mapped IPv6 shown as IPv4).
    pub remote: String,
    /// The configured port of the listener that accepted the connection.
    pub port: u16,
    /// The OS socket local port that accepted the connection (equals `port`
    /// in production; may differ when tests bind an ephemeral port).
    pub local_port: u16,
    pub tls: bool,
    /// The TLS SNI name, for the certificate check in routing.
    pub sni: Option<String>,
    /// Negotiated leaf certificate DER bytes captured when the TLS handshake
    /// completed (both SNI and no-SNI fallback connections), used to enforce
    /// RFC 9110 section 7.4 (`421 Misdirected Request`).
    pub leaf_cert_der: Option<Arc<[u8]>>,
    /// An `Alt-Svc` value advertising HTTP/3 on this port (RFC 7838), for
    /// responses over TCP when a QUIC listener shares the port.
    pub alt_svc: Option<Arc<str>>,
}

/// `ip.to_string()`, with IPv4 (the common case) written directly: the
/// formatting machinery cost more than the rest of `ConnInfo::new`, which
/// runs for every accepted connection and every parked one woken.
fn ip_text(ip: IpAddr) -> String {
    let IpAddr::V4(v4) = ip else {
        return ip.to_string();
    };
    let mut text = String::with_capacity(15);
    for (i, octet) in v4.octets().into_iter().enumerate() {
        if i > 0 {
            text.push('.');
        }
        if octet >= 100 {
            text.push(char::from(b'0' + octet / 100));
        }
        if octet >= 10 {
            text.push(char::from(b'0' + octet / 10 % 10));
        }
        text.push(char::from(b'0' + octet % 10));
    }
    text
}

impl ConnInfo {
    pub fn new(peer: SocketAddr, port: u16, tls: bool, sni: Option<String>) -> ConnInfo {
        let ip = peer.ip().to_canonical();
        ConnInfo {
            peer: ip,
            remote: ip_text(ip),
            port,
            local_port: port,
            tls,
            sni,
            leaf_cert_der: None,
            alt_svc: None,
        }
    }

    pub fn with_local_port(mut self, local_port: u16) -> ConnInfo {
        self.local_port = local_port;
        self
    }

    pub fn with_leaf_cert_der(mut self, leaf_cert_der: Option<Arc<[u8]>>) -> ConnInfo {
        self.leaf_cert_der = leaf_cert_der;
        self
    }

    pub fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Http10,
    Http11,
    Http2,
    Http3,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Http10 => "HTTP/1.0",
            Protocol::Http11 => "HTTP/1.1",
            Protocol::Http2 => "HTTP/2",
            Protocol::Http3 => "HTTP/3",
        }
    }
}

/// The length of a response body, as the handler knows it before sending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyLength {
    /// No body at all (HEAD, 1xx, 204, 304).
    None,
    Known(u64),
    /// Streamed: chunked on HTTP/1.1, close-delimited on HTTP/1.0, frames on
    /// HTTP/2 and HTTP/3.
    Unknown,
}

pub struct ResponseStart<'a> {
    pub status: u16,
    /// HTTP/1 reason phrase; empty means the standard one.
    pub reason: &'a [u8],
    pub length: BodyLength,
    /// `Content-Length` an upstream sent without a body (HEAD, 304).
    pub bodiless_length: Option<&'a [u8]>,
    /// HTTP/1: keep the connection after this response.
    pub keep_alive: bool,
    /// HTTP/1.1 101: the `Upgrade` value to confirm.
    pub upgrade: Option<&'a [u8]>,
    /// Send the head now. Otherwise it may wait for the first body bytes, so
    /// small responses leave in one write. Relayed responses flush when no
    /// body bytes came with the upstream's head, since the rest may take a
    /// while.
    pub flush: bool,
}

/// Receives response header fields in order; the protocol decides encoding.
pub trait FieldSink {
    fn field(&mut self, name: &[u8], value: &[u8]);
}

/// Writes the fields of a response head into a sink.
pub type Fields<'f> = &'f (dyn Fn(&mut dyn FieldSink) + Sync);

pub enum Next<'a> {
    Data(&'a [u8]),
    End,
    /// Nothing buffered: call `fill` and ask again.
    Wait,
}

#[derive(Debug)]
pub struct BodyFailure {
    pub timed_out: bool,
    pub detail: String,
}

impl BodyFailure {
    pub fn new(detail: impl ToString) -> BodyFailure {
        BodyFailure {
            timed_out: false,
            detail: detail.to_string(),
        }
    }

    pub fn timeout() -> BodyFailure {
        BodyFailure {
            timed_out: true,
            detail: "read timed out".into(),
        }
    }
}

/// Where a body comes from.
pub trait BodySource: Send {
    /// The next buffered piece, without waiting. A returned slice is consumed
    /// by the following call.
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure>;
    /// Waits up to `idle` for more of the body. Must be cancellation-safe:
    /// dropping the future before it completes loses no data (the encoding
    /// pump races it against a short timer).
    fn fill(&mut self, idle: Duration) -> impl Future<Output = Result<(), BodyFailure>> + Send;
    /// Trailer lines (`name: value\r\n`), valid once the body ended.
    fn trailers(&self) -> &[u8];
}

/// Where a body goes; the sink adds its own framing.
pub trait BodySink: Send {
    fn data(&mut self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Sends a shared immutable payload, allowing multiplexed sinks (HTTP/2
    /// and HTTP/3) to queue it without allocating or copying.
    fn data_shared(&mut self, bytes: Arc<[u8]>) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.data(&bytes).await }
    }
    /// Ends the body with optional trailer lines (`name: value\r\n`).
    fn end(&mut self, trailers: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

/// Resolves when the client gives up on a request, so handlers stop working
/// (and holding an upstream connection) for nobody. HTTP/2 and HTTP/3
/// streams can be cancelled on their own; an HTTP/1 client leaving shows up
/// as a failed write instead, so for it this never resolves.
pub struct Cancellation(Option<Arc<crate::mux::Shared>>);

impl Cancellation {
    pub fn never() -> Cancellation {
        Cancellation(None)
    }

    pub(crate) fn of(shared: Arc<crate::mux::Shared>) -> Cancellation {
        Cancellation(Some(shared))
    }

    pub async fn wait(&self) {
        match &self.0 {
            Some(shared) => shared.cancelled().await,
            None => std::future::pending().await,
        }
    }
}

/// A request body that never exists: the [`Downstream::Body`] of protocols
/// whose body cannot be detached.
pub enum NoBody {}

impl BodySource for NoBody {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        match *self {}
    }

    async fn fill(&mut self, _idle: Duration) -> Result<(), BodyFailure> {
        match *self {}
    }

    fn trailers(&self) -> &[u8] {
        match *self {}
    }
}

pub trait Downstream: BodySource + BodySink {
    /// The request body once detached ([`Self::detach_body`]).
    type Body: BodySource + 'static;

    /// Takes the request body out as its own source, when the protocol keeps
    /// it apart from the response (HTTP/2, HTTP/3), so the two can flow at
    /// once: gRPC bidirectional streaming needs it. `None` on HTTP/1, whose
    /// request body shares a socket with the response. Afterwards this
    /// stream's own [`BodySource`] reports the body as gone.
    fn detach_body(&mut self) -> Option<Self::Body>;

    fn head(&self) -> &RequestHead;
    fn info(&self) -> &ConnInfo;
    fn protocol(&self) -> Protocol;

    /// True when the underlying transport is approaching its Linux kTLS TX
    /// record limit without in place rekey support and should close after
    /// the current response (`Connection: close` on HTTP/1.1).
    #[inline]
    fn near_rekey_limit(&self) -> bool {
        false
    }

    /// True when this request arrived as an HTTP/2 or HTTP/3 extended CONNECT
    /// (RFC 8441, RFC 9220) rather than an ordinary HTTP/1.1 request.
    fn is_extended_connect(&self) -> bool {
        false
    }

    /// An owned signal for the client cancelling this request.
    fn cancellation(&self) -> Cancellation {
        Cancellation::never()
    }

    /// Whether a body of unknown length can be sent without closing.
    fn can_stream(&self) -> bool {
        self.protocol() != Protocol::Http10
    }

    /// Tells a client waiting on `Expect: 100-continue` to send its body.
    fn continue_100(&mut self) -> impl Future<Output = io::Result<()>> + Send;

    /// Drops an unread request body so the connection can carry on. Returns
    /// whether it can (HTTP/1 may have to close instead).
    fn discard_body(&mut self) -> impl Future<Output = bool> + Send;

    /// Sends an informational (1xx) response such as 103 Early Hints.
    fn interim(
        &mut self,
        status: u16,
        fields: Fields<'_>,
    ) -> impl Future<Output = io::Result<()>> + Send;

    /// Sends the response head. The body follows through [`BodySink`], then
    /// [`BodySink::end`] (also required when the length is `None`).
    fn start(
        &mut self,
        response: &ResponseStart<'_>,
        fields: Fields<'_>,
    ) -> impl Future<Output = io::Result<()>> + Send;

    /// Whether [`Self::splice_target`] would give a socket.
    fn can_splice(&self) -> bool {
        false
    }

    /// Marks this connection as aborted due to a confirmed slow-read or
    /// slow-write attack so TCP teardown uses `SO_LINGER(1, 0)` RST instead of
    /// leaving a `FIN-WAIT-1` orphan.
    fn mark_aborted_slow(&mut self) {}

    /// The client's plain TCP socket, once everything before the body is on
    /// the wire, when the body may be spliced into it (`crate::splice`):
    /// HTTP/1.x without TLS and a `Content-Length` body. `None` otherwise.
    fn splice_target(
        &mut self,
    ) -> impl Future<Output = io::Result<Option<&tokio::net::TcpStream>>> + Send {
        async { Ok(None) }
    }

    /// After a 101 `start` (translated to 200 on HTTP/2 and HTTP/3), relays
    /// bytes both ways with an upstream until either side closes or goes idle.
    /// Takes ownership of `early_from_upstream` so it can be freed before the
    /// long-lived relay loop starts. Returns bytes sent to the client, or
    /// `None` where upgrades do not exist.
    fn tunnel(
        &mut self,
        _upstream: &mut crate::upconn::UpstreamStream,
        _early_from_upstream: Vec<u8>,
        _idle: Duration,
    ) -> impl Future<Output = io::Result<Option<u64>>> + Send {
        async { Ok(None) }
    }
}

/// An HTTP/1 body read from a stream: our decoder over a reusable buffer.
pub struct H1Source<'a, R> {
    pub stream: &'a mut R,
    pub buf: &'a mut RecvBuf,
    pub decoder: Decoder,
    /// Pooled buffer holding the payload slice handed out by the last
    /// `try_next`, so `buf` is consumed immediately without leaving trailing
    /// body bytes unconsumed.
    chunk: Option<Scratch>,
    ended_at_eof: bool,
}

impl<'a, R: AsyncRead + Unpin + Send> H1Source<'a, R> {
    pub fn new(stream: &'a mut R, buf: &'a mut RecvBuf, decoder: Decoder) -> Self {
        H1Source {
            stream,
            buf,
            decoder,
            chunk: None,
            ended_at_eof: false,
        }
    }
}

/// `try_next` over an HTTP/1 decoder, shared by upstream and client sources.
/// Every decoded byte is consumed from `buf` immediately (payload slices live
/// in a pooled [`Scratch`] buffer), so `buf` is already at the next message
/// boundary even if the caller stops after the final `Next::Data`.
pub(crate) fn h1_try_next<'b>(
    buf: &mut RecvBuf,
    decoder: &mut Decoder,
    chunk: &'b mut Option<Scratch>,
    ended_at_eof: bool,
) -> Result<Next<'b>, BodyFailure> {
    if ended_at_eof {
        *chunk = None;
        return Ok(Next::End);
    }
    let (consumed, data) = {
        let input = buf.as_slice();
        let (consumed, step) = decoder
            .decode(input)
            .map_err(|e: BodyError| BodyFailure::new(e))?;
        let data = match step {
            Step::Data(d) => {
                let start = d.as_ptr() as usize - input.as_ptr() as usize;
                Some(Ok(start..start + d.len()))
            }
            Step::NeedMore => Some(Err(())),
            Step::End => None,
        };
        (consumed, data)
    };
    match data {
        Some(Ok(range)) => {
            let out = chunk.get_or_insert_with(Scratch::take);
            out.clear();
            out.extend_from_slice(&buf.as_slice()[range]);
            buf.consume(consumed);
            Ok(Next::Data(out.as_slice()))
        }
        Some(Err(())) => {
            buf.consume(consumed);
            Ok(Next::Wait)
        }
        None => {
            buf.consume(consumed);
            *chunk = None;
            Ok(Next::End)
        }
    }
}

/// Reads more bytes into `buf`; EOF is an error unless the body runs to close.
pub(crate) async fn h1_fill<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut RecvBuf,
    decoder: &mut Decoder,
    ended_at_eof: &mut bool,
    idle: Duration,
) -> Result<(), BodyFailure> {
    match tokio::time::timeout(idle, buf.read_from(stream)).await {
        Ok(Ok(0)) => {
            decoder.finish_at_eof().map_err(BodyFailure::new)?;
            *ended_at_eof = true;
            Ok(())
        }
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(BodyFailure::new(e)),
        Err(_) => Err(BodyFailure::timeout()),
    }
}

impl<R: AsyncRead + Unpin + Send> BodySource for H1Source<'_, R> {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        h1_try_next(
            self.buf,
            &mut self.decoder,
            &mut self.chunk,
            self.ended_at_eof,
        )
    }

    async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
        h1_fill(
            self.stream,
            self.buf,
            &mut self.decoder,
            &mut self.ended_at_eof,
            idle,
        )
        .await
    }

    fn trailers(&self) -> &[u8] {
        self.decoder.trailers()
    }
}

/// How an HTTP/1 body we send is framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H1Framing {
    None,
    Length,
    Chunked,
    /// HTTP/1.0 clients: raw bytes, then close.
    Close,
}

/// Writes an HTTP/1 body with our framing.
pub(crate) async fn h1_data<W: AsyncWrite + Unpin>(
    stream: &mut W,
    framing: H1Framing,
    bytes: &[u8],
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(()); // an empty chunk would end the body
    }
    match framing {
        H1Framing::Chunked => {
            let mut size = [0u8; 18];
            let line = write::chunk_size_line(bytes.len(), &mut size);
            write_all_vectored(stream, &[line, bytes, CRLF]).await?;
        }
        H1Framing::None => return Ok(()),
        H1Framing::Length | H1Framing::Close => write_all(stream, bytes).await?,
    }
    caph_http::io::flush(stream).await
}

pub(crate) async fn h1_end<W: AsyncWrite + Unpin>(
    stream: &mut W,
    framing: H1Framing,
    trailers: &[u8],
) -> io::Result<()> {
    if framing == H1Framing::Chunked {
        write_all_vectored(stream, &[LAST_CHUNK, trailers, CRLF]).await?;
    }
    caph_http::io::flush(stream).await
}

/// An HTTP/1 body written to an upstream connection.
pub struct H1Sink<'a, W> {
    pub stream: &'a mut W,
    pub framing: H1Framing,
}

impl<W: AsyncWrite + Unpin + Send> BodySink for H1Sink<'_, W> {
    async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        h1_data(self.stream, self.framing, bytes).await
    }

    async fn end(&mut self, trailers: &[u8]) -> io::Result<()> {
        h1_end(self.stream, self.framing, trailers).await
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use caph_http::{
        buf::RecvBuf,
        h1::{Decoder, Framing},
    };

    use super::{Next, h1_try_next};

    #[test]
    fn ip_text_matches_display() {
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "127.0.0.1",
            "10.0.100.9",
            "192.168.1.10",
            "8.8.8.8",
            "100.64.0.1",
            "::1",
            "2001:db8::1",
            "fe80::1%1",
        ] {
            let Ok(ip) = ip.parse::<IpAddr>() else {
                continue;
            };
            assert_eq!(super::ip_text(ip), ip.to_string());
        }
    }

    #[test]
    fn h1_try_next_consumes_final_length_chunk_immediately() {
        let mut buf = RecvBuf::default();
        buf.read_with(|data| {
            data.extend_from_slice(b"dataGET /next HTTP/1.1\r\nHost: a\r\n\r\n");
            Ok(data.len())
        })
        .unwrap();
        let mut decoder = Decoder::new(Framing::Length(4));
        let mut chunk = None;
        match h1_try_next(&mut buf, &mut decoder, &mut chunk, false).unwrap() {
            Next::Data(bytes) => assert_eq!(bytes, b"data"),
            _ => panic!("expected final data chunk"),
        }
        // Without any second `try_next`, `buf` must already be at the next request.
        assert!(decoder.is_done());
        assert_eq!(buf.as_slice(), b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(matches!(
            h1_try_next(&mut buf, &mut decoder, &mut chunk, false).unwrap(),
            Next::End
        ));
        assert!(chunk.is_none());
        assert_eq!(buf.as_slice(), b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    }

    #[test]
    fn h1_try_next_preserves_chunked_payload_trailers_and_next_message() {
        let mut buf = RecvBuf::default();
        let wire =
            b"4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: abc\r\nContent-Length: 9\r\n\r\nNEXT";
        buf.read_with(|data| {
            data.extend_from_slice(wire);
            Ok(wire.len())
        })
        .unwrap();
        let mut decoder = Decoder::new(Framing::Chunked);
        let mut chunk = None;
        match h1_try_next(&mut buf, &mut decoder, &mut chunk, false).unwrap() {
            Next::Data(bytes) => assert_eq!(bytes, b"Wiki"),
            _ => panic!("expected first chunk"),
        }
        assert!(buf.as_slice().starts_with(b"\r\n5\r\npedia"));
        match h1_try_next(&mut buf, &mut decoder, &mut chunk, false).unwrap() {
            Next::Data(bytes) => assert_eq!(bytes, b"pedia"),
            _ => panic!("expected second chunk"),
        }
        assert!(buf.as_slice().starts_with(b"\r\n0\r\n"));
        assert!(matches!(
            h1_try_next(&mut buf, &mut decoder, &mut chunk, false).unwrap(),
            Next::End
        ));
        assert!(chunk.is_none());
        assert_eq!(decoder.trailers(), b"X-Checksum: abc\r\n");
        assert_eq!(buf.as_slice(), b"NEXT");
    }
}
