//! Async TLS over any tokio stream, driving a rustls connection by hand
//! (tokio-rustls is off-policy).
//!
//! [`TlsStream`] implements `AsyncRead` and `AsyncWrite` for both server and
//! client connections. rustls does the protocol; this file only moves bytes:
//!
//! - Reads serve decrypted plaintext first; otherwise they flush anything
//!   rustls wants to send (alerts, key-update replies) and read more records.
//! - Writes hand plaintext to rustls and push the resulting records out. When
//!   the socket is full, accepted plaintext stays buffered in rustls (bounded
//!   by its buffer limit) and later writes or flushes push it.
//! - Shutdown sends `close_notify` before closing the socket.
//! - A peer that closes TCP without `close_notify` surfaces as an
//!   `UnexpectedEof` error, never as a clean end: callers treat it as
//!   truncation (RFC 8446 section 6.1).

use std::{
    future::poll_fn,
    io::{self, BufRead, IoSlice, Read, Write},
    ops::DerefMut,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, ServerConfig, ServerConnection, SideData,
    pki_types::ServerName,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct TlsStream<IO, C> {
    io: IO,
    conn: C,
    read_eof: bool,
    /// The peer sent close_notify: our own may fail to arrive, harmlessly.
    peer_closed: bool,
    close_sent: bool,
}

pub type ServerTls<IO> = TlsStream<IO, ServerConnection>;
pub type ClientTls<IO> = TlsStream<IO, ClientConnection>;

/// Completes a server handshake on `io`.
pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    config: Arc<ServerConfig>,
) -> io::Result<ServerTls<IO>> {
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    TlsStream::handshake(io, conn).await
}

/// Why a server handshake failed, as a stable anomaly signature: the kind
/// of failure without per-connection values, so counts group. A client alert
/// such as `BadCertificate` or `UnknownCA` means clients reject our
/// certificate.
pub fn handshake_failure(error: &io::Error) -> String {
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return match error.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe => "tls handshake: client closed the connection".into(),
            _ => "tls handshake: i/o error".into(),
        };
    };
    match tls {
        rustls::Error::AlertReceived(alert) => {
            format!("tls handshake: client sent alert {alert:?}")
        }
        // rustls reports a name we hold no certificate for this way
        // (`ResolvesServerCert` returned nothing).
        rustls::Error::General(message) if message == "no server certificate chain resolved" => {
            "tls handshake: no certificate for the requested name".into()
        }
        rustls::Error::PeerIncompatible(why) => {
            format!("tls handshake: client incompatible ({why:?})")
        }
        rustls::Error::PeerMisbehaved(why) => {
            format!("tls handshake: client misbehaved ({why:?})")
        }
        rustls::Error::InvalidMessage(why) => format!("tls handshake: invalid message ({why:?})"),
        rustls::Error::NoApplicationProtocol => "tls handshake: no common ALPN protocol".into(),
        rustls::Error::InappropriateMessage { .. }
        | rustls::Error::InappropriateHandshakeMessage { .. } => {
            "tls handshake: unexpected message".into()
        }
        rustls::Error::DecryptError => "tls handshake: decrypt error".into(),
        _ => "tls handshake: other error".into(),
    }
}

/// Completes a client handshake with `server_name` on `io`.
pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> io::Result<ClientTls<IO>> {
    let conn = ClientConnection::new(config, server_name).map_err(io::Error::other)?;
    TlsStream::handshake(io, conn).await
}

impl<IO> TlsStream<IO, ServerConnection> {
    /// The SNI host name the client asked for, if any.
    pub fn server_name(&self) -> Option<&str> {
        self.conn.server_name()
    }
}

impl<IO, C, SD> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<SD>> + Unpin,
    SD: SideData + 'static,
{
    async fn handshake(io: IO, conn: C) -> io::Result<Self> {
        let mut stream = TlsStream {
            io,
            conn,
            read_eof: false,
            peer_closed: false,
            close_sent: false,
        };
        poll_fn(|cx| stream.poll_handshake(cx)).await?;
        Ok(stream)
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_flush_tls(cx))?;
            if !self.conn.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during TLS handshake",
                )));
            }
            ready!(self.poll_fill(cx))?;
        }
    }

    /// The negotiated ALPN protocol, such as `http/1.1`.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Queues a TLS 1.3 KeyUpdate (RFC 8446 section 4.6.3): fresh traffic
    /// keys for a long-lived connection. It goes out with the next write or
    /// flush.
    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.conn.refresh_traffic_keys().map_err(io::Error::other)
    }

    /// Writes every pending TLS record to the socket.
    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut SyncIo {
                io: &mut self.io,
                cx,
            }) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads one batch of TLS records and processes them.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.conn.read_tls(&mut SyncIo {
            io: &mut self.io,
            cx,
        }) {
            Ok(0) => self.read_eof = true,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(e) => return Poll::Ready(Err(e)),
        }
        if let Err(e) = self.conn.process_new_packets() {
            // rustls queued an alert explaining the failure; try to send it.
            let _ = self.poll_flush_tls(cx);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO, C, SD> AsyncRead for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<SD>> + Unpin,
    SD: SideData + 'static,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Plaintext is copied chunk by chunk into the uninitialized space,
        // so the caller's buffer is never zeroed first: zeroing a 16 KiB
        // buffer per read cost a memset each time and made every page of it
        // resident.
        let mut copied = 0;
        loop {
            let mut reader = this.conn.reader();
            match reader.fill_buf() {
                // No plaintext left and a clean close_notify: EOF.
                Ok([]) => {
                    if copied == 0 && buf.remaining() > 0 {
                        this.peer_closed = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok(chunk) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    reader.consume(n);
                    copied += n;
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                // What was copied is returned now; the next read sees the
                // error or waits.
                Err(_) if copied > 0 => return Poll::Ready(Ok(())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // UnexpectedEof: the peer dropped TCP without close_notify.
                Err(e) => return Poll::Ready(Err(e)),
            }
            // Pending writes must not stall behind a blocked read.
            if let Poll::Ready(Err(e)) = this.poll_flush_tls(cx) {
                return Poll::Ready(Err(e));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_fill(cx))?;
        }
    }
}

impl<IO, C, SD> caph_http::io::ReadReady for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin + caph_http::io::ReadReady,
    C: DerefMut<Target = ConnectionCommon<SD>> + Unpin,
    SD: SideData + 'static,
{
    /// Ready at once when rustls already holds plaintext, an EOF or an
    /// error; otherwise flush any queued TLS output and wait on the socket.
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Check buffered plaintext/EOF first so pending writes never block an
        // already-ready read; still attempt to drain queued TLS writes and,
        // when waiting, poll both write drain and socket read readiness.
        match self.conn.reader().fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && !self.read_eof => {
                if self.conn.wants_write()
                    && let Poll::Ready(Err(e)) = self.poll_flush_tls(cx)
                {
                    return Poll::Ready(Err(e));
                }
                self.io.poll_read_ready(cx)
            }
            _ => {
                if self.conn.wants_write()
                    && let Poll::Ready(Err(e)) = self.poll_flush_tls(cx)
                {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<IO, C, SD> AsyncWrite for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<SD>> + Unpin,
    SD: SideData + 'static,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut retried = false;
        loop {
            let accepted = this.conn.writer().write(buf)?;
            match this.poll_flush_tls(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // The socket is full; plaintext already accepted stays buffered.
                Poll::Pending if accepted == 0 => return Poll::Pending,
                Poll::Pending => {}
            }
            if accepted > 0 || buf.is_empty() {
                return Poll::Ready(Ok(accepted));
            }
            if retried {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            retried = true;
            // rustls's buffer was full and is now drained: offer the data once more.
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn.writer().flush()?;
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.conn.send_close_notify();
            this.close_sent = true;
        }
        let result = match ready!(this.poll_flush_tls(cx)) {
            Ok(()) => ready!(Pin::new(&mut this.io).poll_shutdown(cx)),
            Err(e) => Err(e),
        };
        match result {
            // After the peer's own close_notify it may already have closed the
            // socket; our goodbye has nobody left to hear it. That is a
            // completed closure, not an error.
            Err(e)
                if this.peer_closed
                    && matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                    ) =>
            {
                Poll::Ready(Ok(()))
            }
            other => Poll::Ready(other),
        }
    }
}

/// Presents an async stream as blocking `Read`/`Write` for rustls, turning
/// `Pending` into `WouldBlock`. The context's waker is registered by the
/// inner poll, so a `WouldBlock` always has a wake-up pending.
struct SyncIo<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> Read for SyncIo<'_, '_, IO> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<IO: AsyncWrite + Unpin> Write for SyncIo<'_, '_, IO> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write_vectored(self.cx, bufs) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
