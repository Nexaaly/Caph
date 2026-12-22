//! One connection to an upstream: plain TCP, a local Unix domain socket, or
//! TLS (rustls) over TCP for an `https://` upstream, and the TLS settings it
//! was opened with.
//!
//! An HTTPS upstream's certificate is always verified, against the system
//! roots or the route's `tls_ca`, for the upstream's host or `tls_server_name`.
//! The settings are loaded when a config goes live, so an unreadable CA file
//! fails the reload instead of every later request.

use std::{
    io,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use caph_config::{Transport, UpstreamAddr, UpstreamTarget};
use caph_tls::ClientTls;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UnixStream},
};

/// How to open TLS to one upstream.
pub struct TlsTarget {
    pub config: Arc<ClientConfig>,
    pub name: ServerName<'static>,
}

impl TlsTarget {
    /// The settings for `addr`, or `None` for a plain upstream.
    pub fn for_upstream(addr: &UpstreamAddr) -> Result<Option<Arc<TlsTarget>>, String> {
        let Some(tls) = &addr.tls else {
            return Ok(None);
        };
        let UpstreamTarget::Tcp {
            host: target_host, ..
        } = &addr.target
        else {
            return Err(format!(
                "upstream {}: TLS is not supported on Unix domain socket upstreams",
                addr.label()
            ));
        };
        let roots = match &tls.ca {
            Some(path) => load_roots(path)?,
            None => caph_tls::config::system_roots()?,
        };
        // One protocol, never a choice: the request is built for it already.
        let alpn: &[u8] = match addr.transport {
            Transport::Http1 => b"http/1.1",
            Transport::Http2 => b"h2",
        };
        let config = caph_tls::config::client_config(roots, &[alpn])
            .map_err(|e| format!("upstream {}: {e}", addr.label()))?;
        let host = tls.server_name.as_deref().unwrap_or(target_host);
        let name = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("upstream {}: server name `{host}`: {e}", addr.label()))?;
        Ok(Some(Arc::new(TlsTarget { config, name })))
    }
}

fn load_roots(path: &Path) -> Result<RootCertStore, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let pem = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| format!("{}: {e}", path.display()))?;
        roots
            .add(cert)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no certificates", path.display()));
    }
    Ok(roots)
}

/// Why a TLS handshake with an upstream failed, as Proxy-Status names it
/// (RFC 9209 section 2.3).
#[derive(Debug)]
pub enum TlsFailure {
    /// The upstream's certificate did not verify.
    Certificate(String),
    /// The upstream sent an alert.
    Alert(String),
    Protocol(String),
}

impl TlsFailure {
    pub fn of(error: &io::Error) -> TlsFailure {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::InvalidCertificate(e)) => TlsFailure::Certificate(format!("{e:?}")),
            Some(rustls::Error::AlertReceived(alert)) => TlsFailure::Alert(format!("{alert:?}")),
            _ => TlsFailure::Protocol(error.to_string()),
        }
    }

    pub fn proxy_status(&self) -> &'static str {
        match self {
            TlsFailure::Certificate(_) => "tls_certificate_error",
            TlsFailure::Alert(_) => "tls_alert_received",
            TlsFailure::Protocol(_) => "tls_protocol_error",
        }
    }
}

pub enum UpstreamStream {
    Plain(TcpStream),
    Unix(UnixStream),
    Tls(Box<ClientTls<TcpStream>>),
}

impl UpstreamStream {
    /// The TCP socket, when bytes pass through unchanged (splice).
    ///
    /// Returns `None` for Unix domain sockets as well as TLS: Linux kernels
    /// older than 6.5 return `EINVAL` from `splice(2)` on `AF_UNIX`, so Unix
    /// upstreams always use the buffered `pump` path.
    pub fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            UpstreamStream::Plain(stream) => Some(stream),
            UpstreamStream::Unix(_) | UpstreamStream::Tls(_) => None,
        }
    }

    /// Whether bytes go straight to a cleartext kernel socket (TCP or Unix)
    /// without a TLS record layer in between, so a 0-byte first write error
    /// proves nothing left the process (`SendFailure::HeadNotSent`).
    pub fn is_plain(&self) -> bool {
        matches!(self, UpstreamStream::Plain(_) | UpstreamStream::Unix(_))
    }

    /// Whether an idle pooled connection can carry another request: nothing
    /// to read (plain TCP or Unix), or only TLS handshake messages such as
    /// session tickets (TLS). Data or an end means it closed or is out of sync.
    pub fn idle_and_open(&mut self) -> bool {
        match self {
            UpstreamStream::Plain(stream) => {
                let mut byte = [0u8; 1];
                matches!(stream.try_read(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            }
            UpstreamStream::Unix(stream) => {
                let mut byte = [0u8; 1];
                matches!(stream.try_read(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            }
            UpstreamStream::Tls(stream) => {
                // One read without waiting, outside Tokio's coop budget so an
                // exhausted budget never reports a closed/poisoned socket idle.
                use std::future::Future;
                let mut cx = Context::from_waker(Waker::noop());
                let mut byte = [0u8; 1];
                let mut buf = ReadBuf::new(&mut byte);
                let poll =
                    std::future::poll_fn(|cx| Pin::new(stream.as_mut()).poll_read(cx, &mut buf));
                let poll = std::pin::pin!(tokio::task::coop::unconstrained(poll));
                matches!(poll.poll(&mut cx), Poll::Pending)
            }
        }
    }
}

impl caph_http::io::ReadReady for UpstreamStream {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            UpstreamStream::Plain(s) => s.poll_read_ready(cx),
            UpstreamStream::Unix(s) => s.poll_read_ready(cx),
            UpstreamStream::Tls(s) => s.poll_read_ready(cx),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_write(cx, data),
            UpstreamStream::Unix(s) => Pin::new(s).poll_write(cx, data),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            UpstreamStream::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            UpstreamStream::Plain(s) => s.is_write_vectored(),
            UpstreamStream::Unix(s) => s.is_write_vectored(),
            UpstreamStream::Tls(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Unix(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use caph_config::UpstreamTls;
    use caph_http::io::write_all;

    use super::*;

    #[test]
    fn tls_target_fails_closed_for_unix_upstream() {
        let mut addr = UpstreamAddr::unix("/run/app.sock");
        assert!(TlsTarget::for_upstream(&addr).unwrap().is_none());
        addr.tls = Some(UpstreamTls::default());
        let err = TlsTarget::for_upstream(&addr).err().expect("must fail");
        assert!(err.contains("TLS is not supported"), "{err}");
    }

    #[test]
    fn unix_stream_is_plain_non_tcp_and_tracks_idle_liveness() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (client, mut peer) = UnixStream::pair().unwrap();
            let mut stream = UpstreamStream::Unix(client);
            assert!(stream.as_tcp().is_none());
            assert!(stream.is_plain());
            assert!(stream.idle_and_open());

            // Unsolicited bytes from the peer mark a pooled socket out of sync
            // once the reactor observes the readiness edge.
            write_all(&mut peer, b"x").await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            assert!(!stream.idle_and_open());

            // A closed peer marks the pooled socket dead.
            let (client, peer) = UnixStream::pair().unwrap();
            let mut stream = UpstreamStream::Unix(client);
            assert!(stream.idle_and_open());
            drop(peer);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            assert!(!stream.idle_and_open());
        });
    }
}
