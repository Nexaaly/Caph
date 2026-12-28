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
    cell::RefCell,
    future::poll_fn,
    io::{self, BufRead, IoSlice, Read, Write},
    ops::DerefMut,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

/// Maximum TLS record plaintext payload packed into thread local scratch so
/// small headers and leading body slices coalesce into one TLS record without
/// `rustls::Writer::write_vectored`'s per call heap `Vec<&[u8]>` allocation.
const TLS_RECORD_SCRATCH_CAP: usize = 16_384;
const _: () = assert!(TLS_RECORD_SCRATCH_CAP.is_power_of_two());

thread_local! {
    static TLS_RECORD_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn write_vectored_coalesced(
    writer: &mut rustls::Writer<'_>,
    bufs: &[IoSlice<'_>],
) -> io::Result<usize> {
    if bufs.is_empty() {
        return Ok(0);
    }
    if bufs.len() == 1 {
        return writer.write(&bufs[0]);
    }

    // Borrow the thread local scratch strictly synchronously around scalar
    // `writer.write(...)` so it is never held across `.await` or `poll_flush_tls`.
    // Loop across ALL remaining small slices (e.g. HTTP/2 9 B headers + 4 KiB
    // bodies on non kTLS fallback) so every consecutive run packs into full
    // 16 KiB TLS records instead of emitting tiny per header stub records.
    let mut run = |scratch: &mut Vec<u8>| -> io::Result<usize> {
        if scratch.capacity() < TLS_RECORD_SCRATCH_CAP {
            scratch.reserve(TLS_RECORD_SCRATCH_CAP);
        }
        let mut total = 0usize;
        let mut idx = 0usize;
        let mut off = 0usize;
        loop {
            while idx < bufs.len() && off >= bufs[idx].len() {
                idx += 1;
                off = 0;
            }
            if idx >= bufs.len() {
                break;
            }
            let slice = &bufs[idx][off..];
            let has_more = bufs[idx + 1..].iter().any(|s| !s.is_empty());
            // Zero copy scalar write for the final remaining slice, or for the
            // largest 16 KiB aligned prefix of a non final large slice so any
            // remainder coalesces with subsequent slices instead of emitting a
            // tiny tail record.
            if !has_more || slice.len() >= TLS_RECORD_SCRATCH_CAP {
                let direct = if has_more {
                    &slice[..(slice.len() & !(TLS_RECORD_SCRATCH_CAP - 1))]
                } else {
                    slice
                };
                match writer.write(direct) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        off += n;
                        if n < direct.len() {
                            break;
                        }
                        continue;
                    }
                    Err(_) if total > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            scratch.clear();
            while idx < bufs.len() && scratch.len() < TLS_RECORD_SCRATCH_CAP {
                let cur = &bufs[idx][off..];
                if cur.is_empty() {
                    idx += 1;
                    off = 0;
                    continue;
                }
                let room = TLS_RECORD_SCRATCH_CAP - scratch.len();
                let take = cur.len().min(room);
                scratch.extend_from_slice(&cur[..take]);
                off += take;
                if off == bufs[idx].len() {
                    idx += 1;
                    off = 0;
                }
            }
            if scratch.is_empty() {
                break;
            }
            match writer.write(scratch) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if n < scratch.len() {
                        break;
                    }
                }
                Err(_) if total > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    };

    TLS_RECORD_SCRATCH.with(|cell| {
        if let Ok(mut scratch) = cell.try_borrow_mut() {
            run(&mut scratch)
        } else {
            let mut fallback = Vec::new();
            run(&mut fallback)
        }
    })
}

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
    /// True while accepted application plaintext has not yet been flushed
    /// through both `rustls` and the underlying `io`, so `poll_shutdown`
    /// flushes it without `peer_closed` suppression before sending
    /// `close_notify`.
    app_data_unflushed: bool,
    /// Latched transport write error from a flush after plaintext bytes were
    /// already accepted into `rustls`, surfaced on the next write or flush so
    /// partial acceptance is never hidden from callers.
    pending_write_err: Option<io::ErrorKind>,
    /// Exact encrypted bytes accepted by the underlying transport `io` since
    /// the last [`TlsStream::take_written_bytes`] call.
    written_to_io: usize,
}

pub type ServerTls<IO> = TlsStream<IO, ServerConnection>;
pub type ClientTls<IO> = TlsStream<IO, ClientConnection>;

pub use crate::ktls::{ServerTcpTls, accept_tcp, accept_tcp_with_prefix};

/// Completes a server handshake on `io`.
pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    config: Arc<ServerConfig>,
) -> io::Result<ServerTls<IO>> {
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    TlsStream::handshake(io, conn).await
}

/// Completes a server handshake on `io` after feeding `prefix` (bytes already
/// read from `io`, such as a Stage 1 `ClientHello`) into `rustls` before
/// polling `io` for the rest of the handshake.
///
/// Returns the exact same [`ServerTls<IO>`] stream type as [`accept`] with
/// zero wrapper overhead on established connections.
pub async fn accept_with_prefix<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    prefix: &[u8],
    config: Arc<ServerConfig>,
) -> io::Result<ServerTls<IO>> {
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    TlsStream::handshake_with_prefix(io, conn, prefix).await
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

pub(crate) struct RawServerTlsParts {
    pub(crate) io: tokio::net::TcpStream,
    pub(crate) conn: ServerConnection,
    pub(crate) read_eof: bool,
    pub(crate) peer_closed: bool,
    pub(crate) close_sent: bool,
    pub(crate) app_data_unflushed: bool,
    pub(crate) pending_write_err: Option<io::ErrorKind>,
    pub(crate) written_to_io: usize,
}

impl TlsStream<tokio::net::TcpStream, ServerConnection> {
    pub(crate) fn into_raw_parts(self) -> RawServerTlsParts {
        RawServerTlsParts {
            io: self.io,
            conn: self.conn,
            read_eof: self.read_eof,
            peer_closed: self.peer_closed,
            close_sent: self.close_sent,
            app_data_unflushed: self.app_data_unflushed,
            pending_write_err: self.pending_write_err,
            written_to_io: self.written_to_io,
        }
    }

    pub(crate) fn from_raw_parts(parts: RawServerTlsParts) -> Self {
        Self {
            io: parts.io,
            conn: parts.conn,
            read_eof: parts.read_eof,
            peer_closed: parts.peer_closed,
            close_sent: parts.close_sent,
            app_data_unflushed: parts.app_data_unflushed,
            pending_write_err: parts.pending_write_err,
            written_to_io: parts.written_to_io,
        }
    }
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
        Self::handshake_with_prefix(io, conn, &[]).await
    }

    async fn handshake_with_prefix(io: IO, conn: C, mut prefix: &[u8]) -> io::Result<Self> {
        let mut stream = TlsStream {
            io,
            conn,
            read_eof: false,
            peer_closed: false,
            close_sent: false,
            app_data_unflushed: false,
            pending_write_err: None,
            written_to_io: 0,
        };
        poll_fn(|cx| stream.poll_handshake_with_prefix(cx, &mut prefix)).await?;
        Ok(stream)
    }

    fn poll_handshake_with_prefix(
        &mut self,
        cx: &mut Context<'_>,
        prefix: &mut &[u8],
    ) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_flush_tls(cx))?;
            if !self.conn.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if !prefix.is_empty() {
                let mut cursor = io::Cursor::new(&**prefix);
                let n = self.conn.read_tls(&mut cursor)?;
                *prefix = &prefix[n..];
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "rustls stopped accepting prefixed TLS handshake bytes",
                    )));
                }
                self.process_packets_or_flush(cx)?;
                continue;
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

    /// Sets rustls's internal outgoing plaintext and ciphertext buffer limit
    /// (default 64 KiB). Raising this to 128 KiB on negotiated HTTP/2 streams
    /// lets a single `writev` submit 8 full 16 KiB TLS records instead of 4.
    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.conn.set_buffer_limit(limit);
    }

    /// True when rustls holds encrypted TLS records waiting to be written to
    /// the underlying transport, or when a deferred transport write error has
    /// not yet been surfaced to the caller.
    #[inline]
    pub fn wants_write(&self) -> bool {
        self.pending_write_err.is_some() || self.conn.wants_write()
    }

    #[inline]
    fn take_pending_write_err(&mut self) -> io::Result<()> {
        if let Some(kind) = self.pending_write_err.take() {
            Err(io::Error::new(kind, "TLS transport write failed"))
        } else {
            Ok(())
        }
    }

    /// Encrypts plaintext from `bufs` into rustls's bounded send buffer without
    /// immediately issuing a transport write, allowing a bounded write pass to
    /// aggregate multiple slice batches up to the configured buffer limit
    /// before flushing once via [`TlsStream::poll_flush_tls_records`] or
    /// [`AsyncWrite::poll_flush`].
    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.take_pending_write_err()?;
        let n = write_vectored_coalesced(&mut self.conn.writer(), bufs)?;
        if n > 0 {
            self.app_data_unflushed = true;
        }
        Ok(n)
    }

    /// Flushes all pending encrypted TLS records from rustls to the underlying
    /// transport, recording real socket bytes written for
    /// [`TlsStream::take_written_bytes`].
    pub fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(e) = self.take_pending_write_err() {
            return Poll::Ready(Err(e));
        }
        self.poll_flush_tls(cx)
    }

    /// Returns and resets the exact number of encrypted bytes accepted by the
    /// underlying transport since the previous call. Never counts plaintext
    /// merely buffered inside rustls when the socket is blocked.
    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        std::mem::take(&mut self.written_to_io)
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
                Ok(n) => {
                    self.written_to_io = self.written_to_io.saturating_add(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn process_packets_or_flush(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        match self.conn.process_new_packets() {
            Ok(state) => {
                // RFC 8446 section 6.1: record close_notify as soon as rustls
                // processes it, even if a caller reads the exact remaining
                // plaintext without issuing an extra EOF read afterwards.
                if state.peer_has_closed() {
                    self.peer_closed = true;
                }
                Ok(())
            }
            Err(e) => {
                // rustls queued an alert explaining the failure; try to send it.
                let _ = self.poll_flush_tls(cx);
                Err(io::Error::new(io::ErrorKind::InvalidData, e))
            }
        }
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
        self.process_packets_or_flush(cx)?;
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
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        // Plaintext is copied chunk by chunk into the uninitialized space,
        // so the caller's buffer is never zeroed first: zeroing a 16 KiB
        // buffer per read cost a memset each time and made every page of it
        // resident.
        let mut copied = 0;
        loop {
            let mut reader = this.conn.reader();
            match reader.fill_buf() {
                // No plaintext left and a clean close_notify: EOF (RFC 8446
                // section 6.1). Record peer_closed even if earlier chunks were
                // copied in the same poll_read, so an immediate shutdown still
                // treats a closed peer socket as clean.
                Ok([]) => {
                    this.peer_closed = true;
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
                // RFC 8446 section 6.1: EOF without close_notify is truncation.
                return Poll::Ready(if this.peer_closed {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without TLS close_notify",
                    ))
                });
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

impl<IO, C, SD> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<SD>> + Unpin,
    SD: SideData + 'static,
{
    fn poll_write_with(
        &mut self,
        cx: &mut Context<'_>,
        is_empty: bool,
        mut write: impl FnMut(&mut rustls::Writer<'_>) -> io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        if let Err(e) = self.take_pending_write_err() {
            return Poll::Ready(Err(e));
        }
        let mut retried = false;
        loop {
            let accepted = write(&mut self.conn.writer())?;
            if accepted > 0 {
                self.app_data_unflushed = true;
            }
            match self.poll_flush_tls(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) if accepted > 0 => {
                    self.pending_write_err = Some(e.kind());
                    return Poll::Ready(Ok(accepted));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // The socket is full; plaintext already accepted stays buffered.
                Poll::Pending if accepted == 0 => return Poll::Pending,
                Poll::Pending => {}
            }
            if accepted > 0 || is_empty {
                return Poll::Ready(Ok(accepted));
            }
            if retried {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            retried = true;
            // rustls's buffer was full and is now drained: offer the data once more.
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
        self.get_mut()
            .poll_write_with(cx, buf.is_empty(), |writer| writer.write(buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let is_empty = bufs.is_empty() || (bufs[0].is_empty() && bufs.iter().all(|s| s.is_empty()));
        self.get_mut().poll_write_with(cx, is_empty, |writer| {
            write_vectored_coalesced(writer, bufs)
        })
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.take_pending_write_err() {
            return Poll::Ready(Err(e));
        }
        this.conn.writer().flush()?;
        ready!(this.poll_flush_tls(cx))?;
        ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        this.app_data_unflushed = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_write_err.is_some() {
            // Preserve the deferred application-write error across inner
            // `Poll::Pending` and never suppress it behind `peer_closed`:
            // receiving peer `close_notify` only proves the peer stopped
            // sending, not that it received our buffered application data.
            let _ = ready!(Pin::new(&mut this.io).poll_shutdown(cx));
            return Poll::Ready(this.take_pending_write_err());
        }
        if !this.close_sent {
            if this.app_data_unflushed {
                // Flush buffered application records through both `rustls` and
                // `io` before queueing `close_notify` so a failed application
                // write is never suppressed by `peer_closed` grace (which
                // applies only to the reciprocal `close_notify` and final
                // socket shutdown).
                this.conn.writer().flush()?;
                ready!(this.poll_flush_tls(cx))?;
                ready!(Pin::new(&mut this.io).poll_flush(cx))?;
                this.app_data_unflushed = false;
            }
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
        if bufs.len() == 1 {
            return self.write(&bufs[0]);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertStore, Certs, config, selfsigned, store::certified_key};
    use caph_http::io::{flush, join, read_buf, shutdown, write_all, write_all_vectored};
    use rustls::{
        RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use std::{
        collections::VecDeque,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        task::Waker,
        time::Duration,
    };

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn tls_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let store = Arc::new(CertStore::new());
        let issued = selfsigned::generate(&["unit.test"], Duration::from_secs(3600), &[]).unwrap();
        let cert = CertificateDer::from(issued.cert_der);
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let key = certified_key(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap();
        let mut certs = Certs::default();
        certs.insert("unit.test", key);
        store.replace_files(certs);
        (
            config::server_config(store, &[b"http/1.1"]).unwrap(),
            config::client_config(roots, &[b"http/1.1"]).unwrap(),
        )
    }

    #[derive(Default)]
    struct Half {
        buf: VecDeque<u8>,
        closed: bool,
        /// Optional cap on queued bytes to exercise write backpressure.
        limit: Option<usize>,
        read_waker: Option<Waker>,
        write_waker: Option<Waker>,
    }

    struct MemSide {
        rx: Arc<Mutex<Half>>,
        tx: Arc<Mutex<Half>>,
        reads: Arc<AtomicUsize>,
        writes: Arc<AtomicUsize>,
        fail_tx_broken_pipe: bool,
        fail_flush_broken_pipe: bool,
        pending_shutdown_once: bool,
    }

    fn mem_pair(tx_limit_a_to_b: Option<usize>) -> (MemSide, MemSide) {
        let a_to_b = Arc::new(Mutex::new(Half {
            limit: tx_limit_a_to_b,
            ..Half::default()
        }));
        let b_to_a = Arc::new(Mutex::new(Half::default()));
        (
            MemSide {
                rx: Arc::clone(&b_to_a),
                tx: Arc::clone(&a_to_b),
                reads: Arc::new(AtomicUsize::new(0)),
                writes: Arc::new(AtomicUsize::new(0)),
                fail_tx_broken_pipe: false,
                fail_flush_broken_pipe: false,
                pending_shutdown_once: false,
            },
            MemSide {
                rx: a_to_b,
                tx: b_to_a,
                reads: Arc::new(AtomicUsize::new(0)),
                writes: Arc::new(AtomicUsize::new(0)),
                fail_tx_broken_pipe: false,
                fail_flush_broken_pipe: false,
                pending_shutdown_once: false,
            },
        )
    }

    impl AsyncRead for MemSide {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let mut rx = self.rx.lock().unwrap();
            if rx.buf.is_empty() {
                if rx.closed {
                    return Poll::Ready(Ok(()));
                }
                rx.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let want = buf.remaining().min(rx.buf.len());
            for _ in 0..want {
                buf.put_slice(&[rx.buf.pop_front().unwrap()]);
            }
            if let Some(waker) = rx.write_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MemSide {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            if self.fail_tx_broken_pipe {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let mut tx = self.tx.lock().unwrap();
            let space = match tx.limit {
                Some(limit) => limit.saturating_sub(tx.buf.len()),
                None => buf.len(),
            };
            if space == 0 && !buf.is_empty() {
                tx.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = buf.len().min(space);
            tx.buf.extend(&buf[..n]);
            if let Some(waker) = tx.read_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            if self.fail_tx_broken_pipe {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let mut tx = self.tx.lock().unwrap();
            let total: usize = bufs.iter().map(|b| b.len()).sum();
            let space = match tx.limit {
                Some(limit) => limit.saturating_sub(tx.buf.len()),
                None => total,
            };
            if space == 0 && total > 0 {
                tx.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let mut left = space;
            let mut wrote = 0;
            for slice in bufs {
                let n = slice.len().min(left);
                tx.buf.extend(&slice[..n]);
                wrote += n;
                left -= n;
                if left == 0 {
                    break;
                }
            }
            if let Some(waker) = tx.read_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(wrote))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.fail_flush_broken_pipe {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.pending_shutdown_once {
                self.pending_shutdown_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if self.fail_tx_broken_pipe {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let mut tx = self.tx.lock().unwrap();
            tx.closed = true;
            if let Some(waker) = tx.read_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn vectored_write_coalesces_slices_into_one_tls_record() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let server_writes = Arc::clone(&server_io.writes);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            assert!(Pin::new(&server_tls).is_write_vectored());
            server_writes.store(0, Ordering::Relaxed);

            write_all_vectored(&mut server_tls, &[b"5\r\n", b"hello", b"\r\n"])
                .await
                .unwrap();
            flush(&mut server_tls).await.unwrap();
            assert_eq!(
                server_writes.load(Ordering::Relaxed),
                1,
                "all three chunk slices must encrypt and flush in one TLS record write"
            );

            let mut got = Vec::new();
            while got.len() < 10 {
                assert!(read_buf(&mut client_tls, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, b"5\r\nhello\r\n");
        });
    }

    #[test]
    fn coalesced_data_and_close_notify_marks_peer_closed_for_shutdown() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            write_all(&mut server_tls, b"ok").await.unwrap();
            shutdown(&mut server_tls).await.unwrap();
            drop(server_tls);

            // Simulate the peer having closed its socket after sending close_notify.
            client_tls.io.fail_tx_broken_pipe = true;

            // One read drains "ok" and processes close_notify in the same call.
            let mut got = Vec::new();
            let n = read_buf(&mut client_tls, &mut got).await.unwrap();
            assert_eq!((n, got.as_slice()), (2, b"ok".as_slice()));

            // Immediate shutdown without a second read must still treat EPIPE as clean.
            shutdown(&mut client_tls).await.unwrap();
        });
    }

    #[test]
    fn exact_size_read_with_coalesced_close_notify_marks_peer_closed() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            write_all(&mut server_tls, b"ok").await.unwrap();
            shutdown(&mut server_tls).await.unwrap();
            drop(server_tls);

            client_tls.io.fail_tx_broken_pipe = true;

            // Exact 2-byte ReadBuf returns immediately when filled without a
            // second `fill_buf()` iteration; `poll_fill` must still have
            // recorded `peer_closed` from `IoState::peer_has_closed()`.
            let mut exact = [0u8; 2];
            poll_fn(|cx| {
                let mut read_buf = ReadBuf::new(&mut exact);
                Pin::new(&mut client_tls).poll_read(cx, &mut read_buf)
            })
            .await
            .unwrap();
            assert_eq!(&exact, b"ok");
            shutdown(&mut client_tls).await.unwrap();
        });
    }

    #[test]
    fn zero_capacity_read_buf_returns_ready_without_polling_transport() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let client_reads = Arc::clone(&client_io.reads);
            let (_server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let mut client_tls = client_tls.unwrap();
            client_reads.store(0, Ordering::Relaxed);

            let mut empty = [];
            let mut read_buf = ReadBuf::new(&mut empty);
            let mut cx = Context::from_waker(Waker::noop());
            let poll = Pin::new(&mut client_tls).poll_read(&mut cx, &mut read_buf);
            assert!(matches!(poll, Poll::Ready(Ok(()))));
            assert_eq!(client_reads.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn write_backpressure_registers_waker_and_drains_large_payload() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            // Tight 2 KiB transport cap forces rustls's 64 KiB send buffer to fill
            // and poll_write to return Pending with a registered write waker.
            let (server_io, client_io) = mem_pair(Some(2048));
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            let payload: Vec<u8> = (0..160_000u32).map(|i| (i % 251) as u8).collect();
            let sent = payload.clone();
            let writer = async move {
                write_all(&mut server_tls, &sent).await.unwrap();
                shutdown(&mut server_tls).await.unwrap();
            };
            let reader = async move {
                let mut got = Vec::new();
                while read_buf(&mut client_tls, &mut got).await.unwrap() > 0 {}
                got
            };
            let ((), got) = join(writer, reader).await;
            assert_eq!(got, payload);
        });
    }

    #[test]
    fn buffer_limit_128k_and_bounded_write_aggregation_flush_in_one_writev() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let server_writes = Arc::clone(&server_io.writes);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            server_tls.set_buffer_limit(Some(128 * 1024));
            let _ = server_tls.take_written_bytes();
            server_writes.store(0, Ordering::Relaxed);

            let chunk_a: Vec<u8> = (0..60 * 1024usize).map(|i| (i * 7 % 251) as u8).collect();
            let chunk_b: Vec<u8> = (0..60 * 1024usize).map(|i| (i * 13 % 251) as u8).collect();

            // Stage two separate vectored batches up to 120 KiB before flushing.
            let n1 = server_tls
                .stage_write_vectored(&[
                    IoSlice::new(&chunk_a[..30 * 1024]),
                    IoSlice::new(&chunk_a[30 * 1024..]),
                ])
                .unwrap();
            assert_eq!(n1, 60 * 1024);
            let n2 = server_tls
                .stage_write_vectored(&[
                    IoSlice::new(&chunk_b[..30 * 1024]),
                    IoSlice::new(&chunk_b[30 * 1024..]),
                ])
                .unwrap();
            assert_eq!(n2, 60 * 1024);
            assert!(server_tls.wants_write());
            assert_eq!(server_writes.load(Ordering::Relaxed), 0);
            assert_eq!(server_tls.take_written_bytes(), 0);

            // One flush delivers all 8 encrypted TLS records (~120 KiB) in ONE writev.
            poll_fn(|cx| server_tls.poll_flush_tls_records(cx))
                .await
                .unwrap();
            assert!(!server_tls.wants_write());
            assert_eq!(
                server_writes.load(Ordering::Relaxed),
                1,
                "120 KiB across 8 TLS records must flush in one vectored write"
            );
            let written = server_tls.take_written_bytes();
            assert!(
                written > 120 * 1024,
                "real encrypted bytes written must exceed plaintext length, got {written}"
            );
            assert_eq!(server_tls.take_written_bytes(), 0);

            let mut expected = Vec::with_capacity(120 * 1024);
            expected.extend_from_slice(&chunk_a);
            expected.extend_from_slice(&chunk_b);
            let mut got = Vec::with_capacity(120 * 1024);
            while got.len() < expected.len() {
                assert!(read_buf(&mut client_tls, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn real_socket_write_progress_never_fakes_progress_when_socket_blocked() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let tx_half = Arc::clone(&server_io.tx);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            server_tls.set_buffer_limit(Some(128 * 1024));
            let _ = server_tls.take_written_bytes();

            // Block the underlying transport completely (0-byte headroom).
            tx_half.lock().unwrap().limit = Some(0);
            let payload: Vec<u8> = (0..100 * 1024usize).map(|i| (i * 19 % 251) as u8).collect();
            let accepted = server_tls
                .stage_write_vectored(&[IoSlice::new(&payload)])
                .unwrap();
            assert_eq!(accepted, payload.len());
            assert!(server_tls.wants_write());

            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                server_tls.poll_flush_tls_records(&mut cx),
                Poll::Pending
            ));
            // CRITICAL: rustls buffered 100 KiB, but the socket wrote 0 bytes.
            assert_eq!(
                server_tls.take_written_bytes(),
                0,
                "blocked socket must report 0 written bytes to RateWatch"
            );

            // Allow exactly 4096 bytes of additional socket headroom -> must report exact 4096 bytes.
            {
                let mut tx = tx_half.lock().unwrap();
                tx.limit = Some(tx.buf.len() + 4096);
            }
            assert!(matches!(
                server_tls.poll_flush_tls_records(&mut cx),
                Poll::Pending
            ));
            assert_eq!(server_tls.take_written_bytes(), 4096);

            // Unblock transport completely -> drains remaining bytes and round-trips bit-exact.
            tx_half.lock().unwrap().limit = None;
            poll_fn(|cx| server_tls.poll_flush_tls_records(cx))
                .await
                .unwrap();
            let rest = server_tls.take_written_bytes();
            assert!(rest + 4096 > payload.len());

            let mut got = Vec::with_capacity(payload.len());
            while got.len() < payload.len() {
                assert!(read_buf(&mut client_tls, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, payload);
        });
    }

    #[test]
    fn accept_with_prefix_completes_handshake_and_fast_fails_invalid_prefix() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();

            // 1. Pre-read the complete ClientHello from `server_io`, then pass
            //    it to `accept_with_prefix` and verify a full TLS round trip.
            let (mut server_io, client_io) = mem_pair(None);
            let client_task = tokio::spawn({
                let client_cfg = Arc::clone(&client_cfg);
                async move {
                    let mut tls = connect(
                        client_io,
                        client_cfg,
                        ServerName::try_from("unit.test").unwrap(),
                    )
                    .await
                    .unwrap();
                    write_all(&mut tls, b"hello-prefix").await.unwrap();
                    let mut reply = Vec::new();
                    while reply.len() < 2 {
                        assert!(read_buf(&mut tls, &mut reply).await.unwrap() > 0);
                    }
                    reply
                }
            });

            let mut prefix = Vec::new();
            while prefix.len() < 5 {
                assert!(read_buf(&mut server_io, &mut prefix).await.unwrap() > 0);
            }
            assert_eq!(prefix[0], 0x16);
            let rec_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
            while prefix.len() < 5 + rec_len {
                assert!(read_buf(&mut server_io, &mut prefix).await.unwrap() > 0);
            }

            let mut server_tls = accept_with_prefix(server_io, &prefix, Arc::clone(&server_cfg))
                .await
                .unwrap();
            let mut got = Vec::new();
            while got.len() < b"hello-prefix".len() {
                assert!(read_buf(&mut server_tls, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, b"hello-prefix");
            write_all(&mut server_tls, b"ok").await.unwrap();
            flush(&mut server_tls).await.unwrap();
            assert_eq!(client_task.await.unwrap(), b"ok");

            // 2. Non-0x16 prefix (plain HTTP) and zero-length handshake record
            //    both fail fast without ever polling `server_io` for reads.
            for bad_prefix in [
                b"GET / HTTP/1.1\r\nHost: unit.test\r\n\r\n".as_slice(),
                &[0x16, 0x03, 0x01, 0x00, 0x00],
            ] {
                let (bad_server_io, _bad_client_io) = mem_pair(None);
                let reads = Arc::clone(&bad_server_io.reads);
                let err = accept_with_prefix(bad_server_io, bad_prefix, Arc::clone(&server_cfg))
                    .await
                    .err()
                    .expect("invalid prefix must fail immediately");
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert_eq!(
                    reads.load(Ordering::Relaxed),
                    0,
                    "invalid prefix must fast-fail without reading from transport"
                );
            }
        });
    }

    #[test]
    fn multi_slice_vectored_write_matches_plaintext_under_normal_and_tight_buffer_limits() {
        block_on(async {
            let head1 = b"HTTP/1.1 200 OK\r\nContent-Length: 24576\r\n".to_vec();
            let head2 = b"Content-Type: application/octet-stream\r\n\r\n".to_vec();
            let body_24k: Vec<u8> = (0..24 * 1024usize)
                .map(|i| ((i * 31 + 17) % 251) as u8)
                .collect();
            let mut expected = Vec::with_capacity(head1.len() + head2.len() + body_24k.len());
            expected.extend_from_slice(&head1);
            expected.extend_from_slice(&head2);
            expected.extend_from_slice(&body_24k);

            // Test normal default limit (None), tight 4 KiB (partial within scratch),
            // and tight 20 KiB (full 16 KiB scratch + partial tail), both with
            // unblocked and tight transport backpressure.
            for (buf_limit, tx_cap) in [
                (None, None),
                (Some(4 * 1024), Some(1024)),
                (Some(20 * 1024), Some(2048)),
                (Some(4 * 1024), None),
                (Some(20 * 1024), None),
            ] {
                let (server_cfg, client_cfg) = tls_configs();
                let (server_io, client_io) = mem_pair(tx_cap);
                let (server_tls, client_tls) = join(
                    accept(server_io, server_cfg),
                    connect(
                        client_io,
                        client_cfg,
                        ServerName::try_from("unit.test").unwrap(),
                    ),
                )
                .await;
                let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
                if let Some(lim) = buf_limit {
                    server_tls.set_buffer_limit(Some(lim));
                }

                let h1 = head1.clone();
                let h2 = head2.clone();
                let body = body_24k.clone();
                let writer = async move {
                    write_all_vectored(&mut server_tls, &[&h1, &h2, &body])
                        .await
                        .unwrap();
                    shutdown(&mut server_tls).await.unwrap();
                };
                let reader = async move {
                    let mut got = Vec::with_capacity(25 * 1024);
                    while read_buf(&mut client_tls, &mut got).await.unwrap() > 0 {}
                    got
                };
                let ((), got) = join(writer, reader).await;
                assert_eq!(
                    got, expected,
                    "plaintext mismatch for buf_limit={buf_limit:?} tx_cap={tx_cap:?}"
                );
            }
        });
    }

    #[test]
    fn multi_slice_h2_pattern_packs_all_records_without_tiny_header_stubs() {
        block_on(async {
            // 20 alternating [9 B H2 DATA header, 4096 B body] slices = 82,100 B.
            // Looping TLS_RECORD_SCRATCH must pack ALL 20 headers into 5 full
            // 16 KiB TLS records plus 1 final 180 B tail (6 records total, ZERO
            // tiny 26 B stub records!).
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            server_tls.set_buffer_limit(Some(144 * 1024));

            let headers: Vec<[u8; 9]> = (0..20u8).map(|i| [i; 9]).collect();
            let bodies: Vec<Vec<u8>> = (0..20u8).map(|i| vec![b'a' + i; 4096]).collect();
            let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(40);
            let mut expected = Vec::with_capacity(20 * 4105);
            for i in 0..20 {
                slices.push(IoSlice::new(&headers[i]));
                slices.push(IoSlice::new(&bodies[i]));
                expected.extend_from_slice(&headers[i]);
                expected.extend_from_slice(&bodies[i]);
            }

            let before_len = server_tls.io.tx.lock().unwrap().buf.len();
            let written = poll_fn(|cx| Pin::new(&mut server_tls).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
            assert_eq!(written, expected.len());
            // Count raw TLS records emitted on the wire for this vectored write
            // (excluding any prior handshake NewSessionTicket already queued).
            let raw: Vec<u8> = server_tls
                .io
                .tx
                .lock()
                .unwrap()
                .buf
                .iter()
                .copied()
                .skip(before_len)
                .collect();
            let mut pos = 0usize;
            let mut record_lens = Vec::new();
            while pos + 5 <= raw.len() {
                let len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
                record_lens.push(len);
                pos += 5 + len;
            }
            assert_eq!(pos, raw.len());
            assert_eq!(
                record_lens.len(),
                6,
                "expected 5 full 16 KiB records + 1 tail (got {record_lens:?})"
            );
            assert!(
                record_lens[..5].iter().all(|&l| l >= 16_384),
                "first 5 TLS records must be full 16 KiB records: {record_lens:?}"
            );

            shutdown(&mut server_tls).await.unwrap();
            let mut got = Vec::with_capacity(expected.len());
            while read_buf(&mut client_tls, &mut got).await.unwrap() > 0 {}
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn poll_write_returns_accepted_prefix_and_surfaces_latched_flush_error_next() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            // Fail transport write once, then immediately restore it so the
            // next flush proves the error came from the latch rather than a
            // second transport failure.
            server_tls.io.fail_tx_broken_pipe = true;

            let n = poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, b"accepted-prefix"))
                .await
                .expect("accepted prefix must be reported before transport error");
            assert_eq!(n, b"accepted-prefix".len());
            server_tls.io.fail_tx_broken_pipe = false;
            assert!(server_tls.wants_write());

            let writes_before = server_tls.io.writes.load(Ordering::Relaxed);
            let err = poll_fn(|cx| Pin::new(&mut server_tls).poll_flush(cx))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(
                server_tls.io.writes.load(Ordering::Relaxed),
                writes_before,
                "latched error must surface without issuing another transport write"
            );

            // Subsequent flush after consuming the latch succeeds and delivers
            // the buffered ciphertext to the peer.
            poll_fn(|cx| Pin::new(&mut server_tls).poll_flush(cx))
                .await
                .unwrap();

            // Next-write consumption also surfaces a latched error without
            // accepting new plaintext once transport recovers.
            server_tls.io.fail_tx_broken_pipe = true;
            assert_eq!(
                poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, b"-tail"))
                    .await
                    .unwrap(),
                5
            );
            server_tls.io.fail_tx_broken_pipe = false;
            let err = poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, b"-ignored"))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

            shutdown(&mut server_tls).await.unwrap();
            let mut got = Vec::new();
            while read_buf(&mut client_tls, &mut got).await.unwrap() > 0 {}
            assert_eq!(got, b"accepted-prefix-tail");
        });
    }

    #[test]
    fn poll_shutdown_surfaces_latched_write_error_after_peer_close_and_pending() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());

            // Peer sends close_notify and server observes clean EOF so
            // `peer_closed` is true.
            shutdown(&mut client_tls).await.unwrap();
            let mut sink = Vec::new();
            assert_eq!(read_buf(&mut server_tls, &mut sink).await.unwrap(), 0);
            assert!(server_tls.peer_closed);

            // Application write fails to flush with BrokenPipe, then transport
            // recovers and inner shutdown yields Pending once.
            server_tls.io.fail_tx_broken_pipe = true;
            let n = poll_fn(|cx| {
                Pin::new(&mut server_tls)
                    .poll_write_vectored(cx, &[IoSlice::new(b"app-"), IoSlice::new(b"data")])
            })
            .await
            .unwrap();
            assert_eq!(n, 8);
            server_tls.io.fail_tx_broken_pipe = false;
            server_tls.io.pending_shutdown_once = true;

            // First shutdown poll returns Pending without losing the latch.
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                Pin::new(&mut server_tls).poll_shutdown(&mut cx),
                Poll::Pending
            ));
            assert!(server_tls.wants_write());

            // Second shutdown poll MUST surface the deferred BrokenPipe error
            // even though `peer_closed` is true.
            let err = match Pin::new(&mut server_tls).poll_shutdown(&mut cx) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected Ready(Err(BrokenPipe)), got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        });
    }

    #[test]
    fn specialized_apis_and_wants_write_preserve_latched_error_across_read_drain() {
        block_on(async {
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());

            // Case 1: read-side opportunistic flush drains ciphertext onto a
            // restored transport, yet wants_write() stays true and
            // poll_flush_tls_records surfaces the latched error.
            server_tls.io.fail_tx_broken_pipe = true;
            assert_eq!(
                poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, b"first"))
                    .await
                    .unwrap(),
                5
            );
            server_tls.io.fail_tx_broken_pipe = false;

            // Client writes a byte so server's poll_read runs opportunistic
            // poll_flush_tls, draining rustls's ciphertext queue completely.
            poll_fn(|cx| Pin::new(&mut client_tls).poll_write(cx, b"ping"))
                .await
                .unwrap();
            let mut rx_buf = Vec::new();
            assert_eq!(read_buf(&mut server_tls, &mut rx_buf).await.unwrap(), 4);
            assert_eq!(rx_buf, b"ping");
            assert!(!server_tls.conn.wants_write());
            assert!(
                server_tls.wants_write(),
                "wants_write() must remain true while a deferred write error is pending"
            );
            let err = poll_fn(|cx| server_tls.poll_flush_tls_records(cx))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert!(!server_tls.wants_write());

            // Case 2: stage_write_vectored also surfaces a latched write error
            // instead of accepting more plaintext.
            server_tls.io.fail_tx_broken_pipe = true;
            assert_eq!(
                poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, b"second"))
                    .await
                    .unwrap(),
                6
            );
            server_tls.io.fail_tx_broken_pipe = false;
            let err = server_tls
                .stage_write_vectored(&[IoSlice::new(b"more")])
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        });
    }

    #[test]
    fn vectored_non_aligned_large_slice_coalesces_tail_with_following_slices() {
        block_on(async {
            // Test both [16_385, 9, 4_096] (expected 2 records: 16_384 + 4_106)
            // and HTTP/1.1 chunked [7, 65_536, 2] (expected 5 records: 4x 16_384 + 9).
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            server_tls.set_buffer_limit(Some(144 * 1024));

            let count_records = |raw: &[u8]| -> Vec<usize> {
                let mut pos = 0usize;
                let mut lens = Vec::new();
                while pos + 5 <= raw.len() {
                    let len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
                    lens.push(len);
                    pos += 5 + len;
                }
                assert_eq!(pos, raw.len());
                lens
            };

            let big = vec![b'A'; 16_385];
            let hdr = [b'H'; 9];
            let body = vec![b'B'; 4_096];
            let before1 = server_tls.io.tx.lock().unwrap().buf.len();
            let n1 = poll_fn(|cx| {
                Pin::new(&mut server_tls).poll_write_vectored(
                    cx,
                    &[IoSlice::new(&big), IoSlice::new(&hdr), IoSlice::new(&body)],
                )
            })
            .await
            .unwrap();
            assert_eq!(n1, big.len() + hdr.len() + body.len());
            let raw1: Vec<u8> = server_tls
                .io
                .tx
                .lock()
                .unwrap()
                .buf
                .iter()
                .copied()
                .skip(before1)
                .collect();
            let lens1 = count_records(&raw1);
            assert_eq!(
                lens1.len(),
                2,
                "16385 + 9 + 4096 must pack into 2 TLS records (got {lens1:?})"
            );
            assert!(lens1[0] >= 16_384 && lens1[1] >= 4_106);

            let chunk_hdr = b"10000\r\n";
            let chunk_body = vec![b'C'; 65_536];
            let chunk_crlf = b"\r\n";
            let before2 = server_tls.io.tx.lock().unwrap().buf.len();
            let n2 = poll_fn(|cx| {
                Pin::new(&mut server_tls).poll_write_vectored(
                    cx,
                    &[
                        IoSlice::new(chunk_hdr),
                        IoSlice::new(&chunk_body),
                        IoSlice::new(chunk_crlf),
                    ],
                )
            })
            .await
            .unwrap();
            assert_eq!(n2, chunk_hdr.len() + chunk_body.len() + chunk_crlf.len());
            let raw2: Vec<u8> = server_tls
                .io
                .tx
                .lock()
                .unwrap()
                .buf
                .iter()
                .copied()
                .skip(before2)
                .collect();
            let lens2 = count_records(&raw2);
            assert_eq!(
                lens2.len(),
                5,
                "7 + 65536 + 2 must pack into 4 full records + 1 9B tail (got {lens2:?})"
            );
            assert!(lens2[..4].iter().all(|&l| l >= 16_384));

            shutdown(&mut server_tls).await.unwrap();
            let mut expected = Vec::with_capacity(n1 + n2);
            expected.extend_from_slice(&big);
            expected.extend_from_slice(&hdr);
            expected.extend_from_slice(&body);
            expected.extend_from_slice(chunk_hdr);
            expected.extend_from_slice(&chunk_body);
            expected.extend_from_slice(chunk_crlf);
            let mut got = Vec::with_capacity(expected.len());
            while read_buf(&mut client_tls, &mut got).await.unwrap() > 0 {}
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn poll_shutdown_does_not_suppress_unflushed_app_data_error_after_peer_close() {
        block_on(async {
            // Case 1: staged application data (no latched error yet) + peer
            // close_notify + BrokenPipe during poll_shutdown MUST return Err.
            let (server_cfg, client_cfg) = tls_configs();
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, Arc::clone(&server_cfg)),
                connect(
                    client_io,
                    Arc::clone(&client_cfg),
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());

            shutdown(&mut client_tls).await.unwrap();
            let mut sink = Vec::new();
            assert_eq!(read_buf(&mut server_tls, &mut sink).await.unwrap(), 0);
            assert!(server_tls.peer_closed);

            assert_eq!(
                server_tls
                    .stage_write_vectored(&[IoSlice::new(b"staged-app-data")])
                    .unwrap(),
                15
            );
            assert!(server_tls.pending_write_err.is_none());
            server_tls.io.fail_tx_broken_pipe = true;
            let err = shutdown(&mut server_tls).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

            // Case 2: ordinary poll_write accepted plaintext under backpressure
            // (Poll::Pending flush, no latched error), peer already sent
            // close_notify, first poll_shutdown yields Pending without setting
            // close_sent, then transport breaks -> next poll_shutdown MUST fail.
            let (server_io, client_io) = mem_pair(Some(8192));
            let (server_tls, client_tls) = join(
                accept(server_io, Arc::clone(&server_cfg)),
                connect(
                    client_io,
                    Arc::clone(&client_cfg),
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());

            shutdown(&mut client_tls).await.unwrap();
            let mut sink = Vec::new();
            assert_eq!(read_buf(&mut server_tls, &mut sink).await.unwrap(), 0);
            assert!(server_tls.peer_closed);

            // Fill the bounded tx pipe so poll_write accepts plaintext into
            // rustls while poll_flush_tls returns Poll::Pending.
            let big = vec![b'X'; 12 * 1024];
            let n = poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, &big))
                .await
                .unwrap();
            assert_eq!(n, big.len());
            assert!(server_tls.pending_write_err.is_none());
            assert!(server_tls.app_data_unflushed);

            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                Pin::new(&mut server_tls).poll_shutdown(&mut cx),
                Poll::Pending
            ));
            assert!(!server_tls.close_sent);

            server_tls.io.fail_tx_broken_pipe = true;
            let err = match Pin::new(&mut server_tls).poll_shutdown(&mut cx) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected Ready(Err(BrokenPipe)), got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

            // Case 3: generic buffered IO where ciphertext drained out of
            // rustls into the transport buffer (`!conn.wants_write()`) but
            // `io.poll_flush` fails with BrokenPipe during `poll_shutdown`
            // under `peer_closed` -> MUST surface BrokenPipe (not Ok(())),
            // whereas once `poll_flush` succeeds, subsequent `close_notify`
            // BrokenPipe still honors `peer_closed` grace.
            let (server_io, client_io) = mem_pair(None);
            let (server_tls, client_tls) = join(
                accept(server_io, server_cfg),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("unit.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());

            shutdown(&mut client_tls).await.unwrap();
            let mut sink = Vec::new();
            assert_eq!(read_buf(&mut server_tls, &mut sink).await.unwrap(), 0);
            assert!(server_tls.peer_closed);

            let n = poll_fn(|cx| Pin::new(&mut server_tls).poll_write(cx, b"buffered-io"))
                .await
                .unwrap();
            assert_eq!(n, 11);
            assert!(!server_tls.conn.wants_write());
            assert!(server_tls.pending_write_err.is_none());
            assert!(server_tls.app_data_unflushed);

            server_tls.io.fail_flush_broken_pipe = true;
            let err = shutdown(&mut server_tls).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert!(!server_tls.close_sent);

            // Once transport flush succeeds, app_data_unflushed clears and
            // reciprocal close_notify failure still gets peer_closed grace.
            server_tls.io.fail_flush_broken_pipe = false;
            poll_fn(|cx| Pin::new(&mut server_tls).poll_flush(cx))
                .await
                .unwrap();
            assert!(!server_tls.app_data_unflushed);
            server_tls.io.fail_tx_broken_pipe = true;
            shutdown(&mut server_tls).await.unwrap();
        });
    }
}
