//! Nonblocking buffered `rustls::ServerConnection` stream and transactional
//! gather-and-send ciphertext sink for single-owner `epoll` HTTP/2 reactors.
//!
//! Uses standard `rustls::ServerConnection` (`aws-lc-rs`) directly with zero
//! custom TLS record framing and zero `unsafe` blocks in `caph-tls`: all raw
//! nonblocking socket syscalls (`send` / `sendmsg` with `MSG_DONTWAIT |
//! MSG_NOSIGNAL`, `SIOCOUTQNSD`) live strictly inside `caph-sys`.

use std::{
    io::{self, BufRead, IoSlice, Read, Write},
    net::{Shutdown, TcpStream as StdTcpStream},
    os::fd::{AsRawFd, RawFd},
};

use rustls::{IoState, ServerConnection};
use tokio::net::TcpStream as TokioTcpStream;

use crate::{
    ktls::ServerTcpTls,
    stream::{RawServerTlsParts, ServerTls},
};

/// Per worker reusable ciphertext gather slab size (`68 KiB = 69,632 B`),
/// sized to coalesce four full 16 KiB TLS 1.3 records (`4 * 16,406 = 65,624 B`)
/// plus framing headroom into one nonblocking `send(2)` while keeping two Zen 2
/// SMT siblings inside their shared 512 KiB L2 cache.
///
/// Proof #24 (`gather_sink_wire_conservation_and_bound`, formally verified via
/// `nxmath` `lean_check` Lean 4.36.0 record `c9dda3b962b6-3rncffuh` rather than
/// `verification/src/proofs.rs`) proves wire byte conservation and the
/// `<= H2_TLS_CIPHER_SLAB` gather slab bound for [`GatherSocketSink`]. Note
/// that `rustls::ServerConnection::set_buffer_limit(Some(H2_TLS_CIPHER_SLAB))`
/// caps the plaintext side staging budget before record framing overhead; the
/// HTTP/2 reactor stages at most `64 KiB` plaintext (four records) after
/// draining residual ciphertext first, keeping normal 4 record reactor batches
/// strictly within `68 KiB`.
pub const H2_TLS_CIPHER_SLAB: usize = 68 * 1024;

/// Reusable worker-local ciphertext gather slab passed to
/// [`RawRustlsStream::flush_ciphertext`] and [`RawRustlsStream::try_shutdown`].
///
/// The slab never retains durable ciphertext across calls: unsent ciphertext
/// remains owned by `rustls::ServerConnection` so zero per-connection slab
/// memory is allocated and slots never alias.
#[derive(Debug)]
pub struct GatherSlab {
    buf: Vec<u8>,
}

impl GatherSlab {
    /// Allocates a worker-local gather slab pre-sized to [`H2_TLS_CIPHER_SLAB`].
    pub fn new() -> Self {
        Self::with_capacity(H2_TLS_CIPHER_SLAB)
    }

    /// Allocates a gather slab with at least `capacity` bytes reserved.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    #[inline]
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
}

impl Default for GatherSlab {
    fn default() -> Self {
        Self::new()
    }
}

trait NonBlockingSender {
    fn send_single(&mut self, data: &[u8]) -> io::Result<usize>;
    fn send_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize>;
}

impl NonBlockingSender for StdTcpStream {
    #[inline]
    fn send_single(&mut self, data: &[u8]) -> io::Result<usize> {
        let single = [IoSlice::new(data)];
        caph_sys::send_vectored_nonblocking(self.as_raw_fd(), &single)
    }

    #[inline]
    fn send_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        caph_sys::send_vectored_nonblocking(self.as_raw_fd(), slices)
    }
}

struct GatherSinkCore<'a, S: NonBlockingSender> {
    sender: &'a mut S,
    slab: &'a mut Vec<u8>,
    direct_only: &'a mut bool,
}

impl<S: NonBlockingSender> Write for GatherSinkCore<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.sender.send_single(buf) {
            Ok(n) => {
                if n < buf.len() {
                    *self.direct_only = true;
                }
                Ok(n)
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::WouldBlock {
                    *self.direct_only = true;
                }
                Err(e)
            }
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        // Count whether we have 0, 1, or >= 2 non-empty slices without allocating.
        let mut first: Option<&[u8]> = None;
        let mut multiple = false;
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            if first.is_none() {
                first = Some(slice);
            } else {
                multiple = true;
                break;
            }
        }
        let Some(first_slice) = first else {
            return Ok(0);
        };
        if !multiple {
            return self.write(first_slice);
        }

        // After any `WouldBlock` or short write on this connection, retry
        // residual ciphertext directly via `sendmsg` (`writev`) until
        // `tls.wants_write() == false` so slow sockets never repeat gather copies.
        if *self.direct_only {
            return self.sender.send_vectored(bufs);
        }

        // Gather multiple fresh ciphertext chunks up to `H2_TLS_CIPHER_SLAB`
        // into the caller-provided worker slab and fire ONE nonblocking `send`.
        if self.slab.capacity() < H2_TLS_CIPHER_SLAB {
            self.slab
                .reserve(H2_TLS_CIPHER_SLAB.saturating_sub(self.slab.len()));
        }
        self.slab.clear();
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            let room = H2_TLS_CIPHER_SLAB - self.slab.len();
            if room == 0 {
                break;
            }
            let take = slice.len().min(room);
            self.slab.extend_from_slice(&slice[..take]);
        }
        let offered = self.slab.len();
        let res = self.sender.send_single(self.slab);
        // Scratch NEVER owns durable bytes after returning.
        self.slab.clear();
        match res {
            Ok(n) => {
                if n < offered {
                    *self.direct_only = true;
                }
                Ok(n)
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::WouldBlock {
                    *self.direct_only = true;
                }
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Transactional `io::Write` adapter passed to `rustls::ServerConnection::write_tls`,
/// backed by a borrowed nonblocking [`StdTcpStream`], a worker-local reusable
/// `Vec<u8>` gather slab (`H2_TLS_CIPHER_SLAB = 68 KiB`), and per-connection
/// `direct_only` residual ciphertext flag.
///
/// - A single non-empty ciphertext slice sends directly via nonblocking
///   `send(MSG_DONTWAIT | MSG_NOSIGNAL)` with zero slab copy.
/// - Multiple fresh ciphertext slices gather up to `68 KiB` into `slab` and
///   fire one nonblocking `send(MSG_DONTWAIT | MSG_NOSIGNAL)`, clearing `slab`
///   immediately and returning only the exact byte count accepted by the kernel.
/// - After any `WouldBlock` or short write (`n < offered`), sets `*direct_only =
///   true` so subsequent retries use direct vectored `sendmsg` (`writev`) until
///   `tls.wants_write() == false`.
pub struct GatherSocketSink<'a> {
    io: &'a mut StdTcpStream,
    slab: &'a mut Vec<u8>,
    direct_only: &'a mut bool,
}

impl<'a> GatherSocketSink<'a> {
    #[inline]
    pub fn new(io: &'a mut StdTcpStream, slab: &'a mut Vec<u8>, direct_only: &'a mut bool) -> Self {
        Self {
            io,
            slab,
            direct_only,
        }
    }
}

impl Write for GatherSocketSink<'_> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        GatherSinkCore {
            sender: self.io,
            slab: self.slab,
            direct_only: self.direct_only,
        }
        .write(buf)
    }

    #[inline]
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        GatherSinkCore {
            sender: self.io,
            slab: self.slab,
            direct_only: self.direct_only,
        }
        .write_vectored(bufs)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Outcome of one nonblocking [`RawRustlsStream::try_read_tls_and_process`] step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsReadEvent {
    /// Decrypted application plaintext is ready to drain via
    /// [`RawRustlsStream::drain_plaintext_into`]; contains total decrypted
    /// plaintext bytes currently buffered in `rustls`.
    PlaintextAvailable(usize),
    /// Ciphertext was read and processed (such as a partial TLS record or
    /// post-handshake `KeyUpdate`) with no decrypted application plaintext
    /// ready yet. Callers should flush if [`RawRustlsStream::wants_write`]
    /// became true, and may loop until `WouldBlock`.
    Progress,
    /// Peer sent a clean TLS `close_notify` alert and zero unread plaintext
    /// remains (RFC 8446 section 6.1 clean EOF).
    CleanEof,
}

struct NonBlockingReader<'a> {
    io: &'a mut StdTcpStream,
    saw_eof: bool,
}

impl Read for NonBlockingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.io.read(buf) {
                Ok(0) => {
                    self.saw_eof = true;
                    return Ok(0);
                }
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

struct DirectNonBlockingWriter<'a>(&'a mut StdTcpStream);

impl Write for DirectNonBlockingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let single = [IoSlice::new(buf)];
        caph_sys::send_vectored_nonblocking(self.0.as_raw_fd(), &single)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        caph_sys::send_vectored_nonblocking(self.0.as_raw_fd(), bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Small multi slice ciphertext gather ceiling (`4 KiB`): tiny fragmented TLS
/// chunks (such as a `KeyUpdate` plus a small H2 response) coalesce into the
/// worker local [`GatherSlab`] via [`GatherSinkCore`] (Proof #24, `nxmath`
/// `lean_check` Lean 4.36.0 record `c9dda3b962b6-3rncffuh`) for a single
/// `send(2)`, while multi record bulk TLS ciphertext (`> 4 KiB`, for example
/// four `16,406 B` records) bypasses the slab directly to nonblocking
/// `sendmsg(2)` (`writev`) with zero userspace `memcpy`, keeping the gather
/// slab empty (`0 <= H2_TLS_CIPHER_SLAB`) while returning the exact kernel byte
/// count.
const CIPHER_GATHER_THRESHOLD: usize = 4 * 1024;

struct AdaptiveCipherSinkCore<'a, S: NonBlockingSender> {
    sender: &'a mut S,
    slab: &'a mut Vec<u8>,
    direct_only: &'a mut bool,
}

impl<S: NonBlockingSender> Write for AdaptiveCipherSinkCore<'_, S> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        GatherSinkCore {
            sender: self.sender,
            slab: self.slab,
            direct_only: self.direct_only,
        }
        .write(buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut first: Option<&[u8]> = None;
        let mut multiple = false;
        let mut total = 0usize;
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            total = total.saturating_add(slice.len());
            if first.is_none() {
                first = Some(slice);
            } else {
                multiple = true;
            }
        }
        let Some(first_slice) = first else {
            return Ok(0);
        };
        if !multiple {
            return self.write(first_slice);
        }
        if *self.direct_only || total > CIPHER_GATHER_THRESHOLD {
            match self.sender.send_vectored(bufs) {
                Ok(n) => {
                    if n < total {
                        *self.direct_only = true;
                    }
                    return Ok(n);
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::WouldBlock {
                        *self.direct_only = true;
                    }
                    return Err(e);
                }
            }
        }
        GatherSinkCore {
            sender: self.sender,
            slab: self.slab,
            direct_only: self.direct_only,
        }
        .write_vectored(bufs)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Nonblocking buffered `rustls::ServerConnection` owning a deregistered
/// `std::net::TcpStream` for direct per-worker `epoll` HTTP/2 reactors.
///
/// Created via [`ServerTcpTls::into_raw_rustls`] and convertible back cleanly
/// to Tokio via [`RawRustlsStream::into_tokio_rustls`] (after removing the
/// socket fd from any custom `epoll` instance).
pub struct RawRustlsStream {
    io: StdTcpStream,
    conn: ServerConnection,
    read_eof: bool,
    peer_closed: bool,
    close_sent: bool,
    app_data_unflushed: bool,
    pending_write_err: Option<io::ErrorKind>,
    written_to_io: usize,
    has_buffered_plaintext: bool,
    direct_only: bool,
}

impl AsRawFd for RawRustlsStream {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.io.as_raw_fd()
    }
}

impl RawRustlsStream {
    /// Deregisters `stream`'s Tokio `TcpStream`, sets rustls's plaintext side
    /// send buffer limit to [`H2_TLS_CIPHER_SLAB`] (`68 KiB`, keeping normal
    /// four record `64 KiB` reactor plaintext bursts within `68 KiB`
    /// ciphertext), and preserves all unread TLS RX bytes, buffered plaintext,
    /// buffered ciphertext, session tickets, `KeyUpdate`, and `close_notify`
    /// state.
    pub(crate) fn from_server_tls(stream: ServerTls<TokioTcpStream>) -> io::Result<Self> {
        let mut parts = stream.into_raw_parts();
        let io = parts.io.into_std()?;
        io.set_nonblocking(true)?;
        parts.conn.set_buffer_limit(Some(H2_TLS_CIPHER_SLAB));
        let mut peer_closed = parts.peer_closed;
        let has_buffered_plaintext = match parts.conn.reader().fill_buf() {
            Ok([]) => {
                peer_closed = true;
                false
            }
            Ok(_) => true,
            Err(_) => false,
        };
        Ok(Self {
            io,
            conn: parts.conn,
            read_eof: parts.read_eof,
            peer_closed,
            close_sent: parts.close_sent,
            app_data_unflushed: parts.app_data_unflushed,
            pending_write_err: parts.pending_write_err,
            written_to_io: parts.written_to_io,
            has_buffered_plaintext,
            direct_only: false,
        })
    }

    /// Converts this raw nonblocking `rustls` stream back into a Tokio
    /// [`ServerTcpTls`] (`TcpStream::from_std`).
    ///
    /// Callers MUST deregister `self.as_raw_fd()` from any custom `epoll`
    /// instance BEFORE calling this method.
    pub fn into_tokio_rustls(self) -> io::Result<ServerTcpTls> {
        let io = TokioTcpStream::from_std(self.io)?;
        let stream = ServerTls::from_raw_parts(RawServerTlsParts {
            io,
            conn: self.conn,
            read_eof: self.read_eof,
            peer_closed: self.peer_closed,
            close_sent: self.close_sent,
            app_data_unflushed: self.app_data_unflushed,
            pending_write_err: self.pending_write_err,
            written_to_io: self.written_to_io,
        });
        Ok(ServerTcpTls::from_rustls(stream))
    }

    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.io.as_raw_fd()
    }

    #[inline]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    #[inline]
    pub fn server_name(&self) -> Option<&str> {
        self.conn.server_name()
    }

    #[inline]
    pub fn get_ref(&self) -> &StdTcpStream {
        &self.io
    }

    #[inline]
    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.conn.set_buffer_limit(limit);
    }

    /// True when `rustls` wants to read more encrypted TLS records from the
    /// underlying TCP socket. Note: `rustls` returns `false` while decrypted
    /// plaintext remains unread in its receive buffer; callers must always
    /// drain [`Self::has_buffered_plaintext`] via [`Self::drain_plaintext_into`].
    #[inline]
    pub fn wants_read(&self) -> bool {
        !self.read_eof && !self.peer_closed && self.conn.wants_read()
    }

    /// True when `rustls` holds encrypted TLS ciphertext records waiting to be
    /// flushed to the TCP socket, or when a deferred transport write error has
    /// not yet been surfaced.
    #[inline]
    pub fn wants_write(&self) -> bool {
        self.pending_write_err.is_some() || self.conn.wants_write()
    }

    /// True when decrypted application plaintext is buffered inside `rustls`
    /// and immediately drainable via [`Self::drain_plaintext_into`] without
    /// waiting for socket readability (even when `!self.wants_read()`).
    #[inline]
    pub fn has_buffered_plaintext(&self) -> bool {
        self.has_buffered_plaintext
    }

    /// True once a clean TLS `close_notify` alert has been received from the peer.
    #[inline]
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// True while residual ciphertext is retrying via direct vectored `sendmsg`
    /// after a `WouldBlock` or short write.
    #[inline]
    pub fn is_direct_only(&self) -> bool {
        self.direct_only
    }

    /// Returns and resets the exact number of encrypted ciphertext bytes
    /// accepted by the kernel socket since the previous call.
    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        std::mem::take(&mut self.written_to_io)
    }

    /// Queries Linux `SIOCOUTQNSD` kernel unsent bytes on this TCP socket.
    #[inline]
    pub fn unsent_bytes(&self) -> io::Result<usize> {
        caph_sys::tcp_notsent_bytes(self.io.as_raw_fd()).map(|n| n as usize)
    }

    /// Queues a TLS 1.3 `KeyUpdate` (RFC 8446 section 4.6.3) to rotate traffic
    /// keys on the next flush.
    ///
    /// Rejects key rotation once local `close_notify` has been queued
    /// (RFC 8446 section 6.1) or when a latched transport write error is
    /// pending.
    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.take_pending_write_err()?;
        if self.close_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot refresh traffic keys after TLS close_notify",
            ));
        }
        self.conn.refresh_traffic_keys().map_err(io::Error::other)
    }

    #[inline]
    fn take_pending_write_err(&mut self) -> io::Result<()> {
        if let Some(kind) = self.pending_write_err.take() {
            Err(io::Error::new(kind, "TLS transport write failed"))
        } else {
            Ok(())
        }
    }

    fn flush_alert_best_effort(&mut self) {
        let mut writer = DirectNonBlockingWriter(&mut self.io);
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut writer) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    self.written_to_io = self.written_to_io.saturating_add(n);
                }
            }
        }
    }

    fn process_packets_or_flush_alert(&mut self) -> io::Result<IoState> {
        match self.conn.process_new_packets() {
            Ok(state) => {
                if state.peer_has_closed() {
                    self.peer_closed = true;
                }
                Ok(state)
            }
            Err(e) => {
                self.flush_alert_best_effort();
                Err(io::Error::new(io::ErrorKind::InvalidData, e))
            }
        }
    }

    #[inline]
    fn refresh_plaintext_flag(&mut self) {
        match self.conn.reader().fill_buf() {
            Ok([]) => {
                self.peer_closed = true;
                self.has_buffered_plaintext = false;
            }
            Ok(_) => {
                self.has_buffered_plaintext = true;
            }
            Err(_) => {
                self.has_buffered_plaintext = false;
            }
        }
    }

    /// Reads nonblocking TLS ciphertext bytes from the socket into
    /// `rustls::ServerConnection::read_tls` and runs `process_new_packets`.
    ///
    /// - Surfaces any already-buffered decrypted plaintext first
    ///   ([`TlsReadEvent::PlaintextAvailable`]).
    /// - Returns [`TlsReadEvent::CleanEof`] iff zero unread plaintext remains
    ///   and the peer sent a valid TLS `close_notify` alert.
    /// - Returns `Err(UnexpectedEof)` when the peer closes TCP without
    ///   `close_notify` (RFC 8446 section 6.1 truncation).
    /// - Returns [`TlsReadEvent::Progress`] when ciphertext was processed (such
    ///   as a partial record or post-handshake `KeyUpdate`) without yielding
    ///   application plaintext yet.
    /// - Returns `Err(WouldBlock)` when no socket bytes are currently available.
    pub fn try_read_tls_and_process(&mut self) -> io::Result<TlsReadEvent> {
        if self.has_buffered_plaintext {
            let state = self.process_packets_or_flush_alert()?;
            let avail = state.plaintext_bytes_to_read();
            if avail > 0 {
                self.has_buffered_plaintext = true;
                return Ok(TlsReadEvent::PlaintextAvailable(avail));
            }
            self.has_buffered_plaintext = false;
        }
        if self.peer_closed {
            return Ok(TlsReadEvent::CleanEof);
        }
        if self.read_eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed connection without TLS close_notify",
            ));
        }

        let mut reader = NonBlockingReader {
            io: &mut self.io,
            saw_eof: false,
        };
        match self.conn.read_tls(&mut reader) {
            Ok(0) => {
                if reader.saw_eof {
                    self.read_eof = true;
                    let state = self.process_packets_or_flush_alert()?;
                    let avail = state.plaintext_bytes_to_read();
                    self.has_buffered_plaintext = avail > 0;
                    if avail > 0 {
                        return Ok(TlsReadEvent::PlaintextAvailable(avail));
                    }
                    if self.peer_closed {
                        return Ok(TlsReadEvent::CleanEof);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without TLS close_notify",
                    ));
                }
                let state = self.process_packets_or_flush_alert()?;
                let avail = state.plaintext_bytes_to_read();
                self.has_buffered_plaintext = avail > 0;
                if avail > 0 {
                    Ok(TlsReadEvent::PlaintextAvailable(avail))
                } else if self.peer_closed {
                    Ok(TlsReadEvent::CleanEof)
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                }
            }
            Ok(_) => {
                let state = self.process_packets_or_flush_alert()?;
                let avail = state.plaintext_bytes_to_read();
                self.has_buffered_plaintext = avail > 0;
                if avail > 0 {
                    Ok(TlsReadEvent::PlaintextAvailable(avail))
                } else if self.peer_closed {
                    Ok(TlsReadEvent::CleanEof)
                } else {
                    Ok(TlsReadEvent::Progress)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Drains up to `max_len` bytes of already-decrypted application plaintext
    /// from `rustls` into `dst`, independent of [`Self::wants_read`].
    ///
    /// Returns the number of bytes appended to `dst` (`0` when no plaintext is
    /// currently buffered or `max_len == 0`), updating
    /// [`Self::has_buffered_plaintext`] and [`Self::peer_closed`] accurately.
    pub fn drain_plaintext_into(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
        if max_len == 0 {
            return Ok(0);
        }
        let mut copied = 0usize;
        while copied < max_len {
            let mut reader = self.conn.reader();
            match reader.fill_buf() {
                Ok([]) => {
                    self.peer_closed = true;
                    self.has_buffered_plaintext = false;
                    return Ok(copied);
                }
                Ok(chunk) => {
                    let take = chunk.len().min(max_len - copied);
                    dst.extend_from_slice(&chunk[..take]);
                    reader.consume(take);
                    copied += take;
                }
                Err(_) if copied > 0 => {
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.has_buffered_plaintext = false;
                    return Ok(0);
                }
                Err(e) => {
                    self.has_buffered_plaintext = false;
                    return Err(e);
                }
            }
        }
        self.refresh_plaintext_flag();
        Ok(copied)
    }

    /// Convenience nonblocking read combining [`Self::drain_plaintext_into`]
    /// and [`Self::try_read_tls_and_process`], returning `Ok(n)` for `n > 0`
    /// decrypted bytes appended to `dst`, `Ok(0)` on clean TLS `close_notify`
    /// EOF, `Err(UnexpectedEof)` on TCP FIN without `close_notify`, and
    /// `Err(WouldBlock)` when no decrypted data is available yet.
    pub fn try_read_vec(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
        if max_len == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let drained = self.drain_plaintext_into(dst, max_len)?;
        if drained > 0 {
            return Ok(drained);
        }
        loop {
            match self.try_read_tls_and_process()? {
                TlsReadEvent::PlaintextAvailable(_) => {
                    let n = self.drain_plaintext_into(dst, max_len)?;
                    if n > 0 {
                        return Ok(n);
                    }
                }
                TlsReadEvent::CleanEof => return Ok(0),
                TlsReadEvent::Progress => continue,
            }
        }
    }

    /// Encrypts plaintext from `buf` into `rustls`'s bounded outgoing record
    /// buffer without performing a socket write.
    ///
    /// Rejects application plaintext after local `close_notify` has been queued
    /// and returns `Ok(0)` if `rustls`'s buffer limit is temporarily full.
    pub fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.take_pending_write_err()?;
        if self.close_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot write plaintext after TLS close_notify",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.conn.writer().write(buf)?;
        if n > 0 {
            self.app_data_unflushed = true;
        }
        Ok(n)
    }

    /// Encrypts vectored plaintext slices directly through
    /// `rustls::Writer::write_vectored` into `rustls`'s bounded outgoing record
    /// buffer without intermediate plaintext staging copies or socket writes,
    /// keeping a direct single slice fast path for pure inline HTTP/2 writes.
    ///
    /// Note: `rustls 0.23.45`'s `Writer::write_vectored` collects multi slice
    /// inputs into a short lived `Vec<&[u8]>` (freed before returning). This
    /// documented exception trades that tiny temporary descriptor list to
    /// eliminate copying up to 16 KiB of payload per TLS record into a staging
    /// buffer.
    ///
    /// Rejects application plaintext after local `close_notify` has been queued,
    /// surfaces any latched transport write error first, returns `Ok(0)` without
    /// touching TLS control state when `bufs` contains no non empty slices, and
    /// returns `Ok(0)` when `rustls`'s buffer limit is full.
    pub fn write_plaintext_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.take_pending_write_err()?;
        if self.close_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot write plaintext after TLS close_notify",
            ));
        }
        let n = match bufs {
            [] => return Ok(0),
            [only] => {
                if only.is_empty() {
                    return Ok(0);
                }
                self.conn.writer().write(only)?
            }
            _ => {
                if bufs.iter().all(|b| b.is_empty()) {
                    return Ok(0);
                }
                self.conn.writer().write_vectored(bufs)?
            }
        };
        if n > 0 {
            self.app_data_unflushed = true;
        }
        Ok(n)
    }

    /// Flushes encrypted TLS ciphertext from `rustls` to the nonblocking TCP
    /// socket using single-slice `send(2)`, worker-local [`GatherSlab`]
    /// coalescing for tiny fragmented bursts (`<= 4 KiB`), and zero-copy
    /// vectored `sendmsg(2)` for multi-record bulk ciphertext (`> 4 KiB`) or
    /// residual `direct_only` retries.
    ///
    /// Returns the total ciphertext bytes accepted by the kernel (`Ok(n)`), or
    /// `Err(WouldBlock)` if zero bytes could be sent before the socket blocked.
    /// Whenever `self.wants_write()` remains `true` after returning, callers
    /// should arm `EPOLLOUT`; `self.direct_only` remains set so residual
    /// ciphertext retries via direct `sendmsg` (`writev`) without repeated
    /// gather copies, resetting automatically once `self.wants_write()` clears.
    pub fn flush_ciphertext(&mut self, slab: &mut GatherSlab) -> io::Result<usize> {
        self.take_pending_write_err()?;
        let mut total_sent = 0usize;
        while self.conn.wants_write() {
            let mut sink = AdaptiveCipherSinkCore {
                sender: &mut self.io,
                slab: &mut slab.buf,
                direct_only: &mut self.direct_only,
            };
            match self.conn.write_tls(&mut sink) {
                Ok(0) => {
                    if total_sent > 0 {
                        self.pending_write_err = Some(io::ErrorKind::WriteZero);
                        return Ok(total_sent);
                    }
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(n) => {
                    total_sent = total_sent.saturating_add(n);
                    self.written_to_io = self.written_to_io.saturating_add(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if total_sent > 0 {
                        return Ok(total_sent);
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        self.direct_only = false;
        self.app_data_unflushed = false;
        Ok(total_sent)
    }

    /// Nonblocking graceful TLS shutdown: flushes buffered application
    /// ciphertext first, queues TLS `close_notify`, flushes `close_notify`,
    /// and shuts down the TCP write half. Returns `Err(WouldBlock)` if the
    /// socket needs `EPOLLOUT` to finish flushing.
    pub fn try_shutdown(&mut self, slab: &mut GatherSlab) -> io::Result<()> {
        if self.pending_write_err.is_some() {
            let _ = self.io.shutdown(Shutdown::Write);
            return self.take_pending_write_err();
        }
        if !self.close_sent {
            if self.app_data_unflushed {
                self.conn.writer().flush()?;
                if self.conn.wants_write() {
                    self.flush_ciphertext(slab)?;
                    if self.pending_write_err.is_some() {
                        let _ = self.io.shutdown(Shutdown::Write);
                        return self.take_pending_write_err();
                    }
                    if self.conn.wants_write() {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                }
                self.app_data_unflushed = false;
            }
            self.conn.send_close_notify();
            self.close_sent = true;
        }
        let flush_res = if self.conn.wants_write() {
            match self.flush_ciphertext(slab) {
                Ok(_) if self.pending_write_err.is_some() => {
                    let _ = self.io.shutdown(Shutdown::Write);
                    self.take_pending_write_err()
                }
                Ok(_) if self.conn.wants_write() => return Err(io::ErrorKind::WouldBlock.into()),
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        };
        let result = match flush_res {
            Ok(()) => self.io.shutdown(Shutdown::Write),
            Err(e) => Err(e),
        };
        match result {
            Err(e)
                if self.peer_closed
                    && matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                    ) =>
            {
                Ok(())
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        io::{self, IoSlice, Write},
        sync::Arc,
        time::Duration,
    };

    use caph_http::io::{flush, join, read_buf, shutdown, write_all};
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{CertStore, Certs, accept_tcp, connect, selfsigned, store::certified_key};

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    async fn read_to_end_vec<IO: tokio::io::AsyncRead + Unpin>(io: &mut IO) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        while read_buf(io, &mut out).await? > 0 {}
        Ok(out)
    }

    async fn read_exact_vec<IO: tokio::io::AsyncRead + Unpin>(
        io: &mut IO,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let n = read_buf(io, &mut out).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
            }
        }
        assert_eq!(out.len(), len);
        Ok(out)
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = join(TcpStream::connect(addr), listener.accept()).await;
        (client.unwrap(), server.unwrap().0)
    }

    fn make_tls13_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let store = Arc::new(CertStore::new());
        let issued = selfsigned::generate(&["raw.test"], Duration::from_secs(3600), &[]).unwrap();
        let cert_der = CertificateDer::from(issued.cert_der);
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let key = certified_key(
            vec![cert_der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap();
        let mut certs = Certs::default();
        certs.insert("raw.test", key);
        store.replace_files(certs);

        let mut server_cfg =
            ServerConfig::builder_with_provider(Arc::new(crate::config::server_crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(store);
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        server_cfg.enable_secret_extraction = false;

        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];

        (Arc::new(server_cfg), Arc::new(client_cfg))
    }

    async fn raw_pair() -> (RawRustlsStream, crate::ClientTls<TcpStream>) {
        let (server_cfg, client_cfg) = make_tls13_configs();
        let (c_io, s_io) = tcp_pair().await;
        let (srv_res, cli_res) = join(
            accept_tcp(s_io, server_cfg),
            connect(c_io, client_cfg, ServerName::try_from("raw.test").unwrap()),
        )
        .await;
        let srv = srv_res.unwrap();
        let cli = cli_res.unwrap();
        assert!(!srv.is_ktls());
        let raw = srv
            .into_raw_rustls()
            .ok()
            .expect("buffered Rustls ServerTcpTls must convert to RawRustlsStream")
            .expect("TcpStream::into_std succeeds");
        (raw, cli)
    }

    #[derive(Debug, PartialEq, Eq)]
    enum MockSendCall {
        Single(usize),
        Vectored(usize, usize),
    }

    struct MockSender {
        outcomes: VecDeque<io::Result<usize>>,
        sent: Vec<u8>,
        calls: Vec<MockSendCall>,
    }

    impl MockSender {
        fn new(outcomes: impl IntoIterator<Item = io::Result<usize>>) -> Self {
            Self {
                outcomes: outcomes.into_iter().collect(),
                sent: Vec::new(),
                calls: Vec::new(),
            }
        }
    }

    impl NonBlockingSender for MockSender {
        fn send_single(&mut self, data: &[u8]) -> io::Result<usize> {
            self.calls.push(MockSendCall::Single(data.len()));
            let out = self.outcomes.pop_front().unwrap_or(Ok(data.len()))?;
            let take = out.min(data.len());
            self.sent.extend_from_slice(&data[..take]);
            Ok(take)
        }

        fn send_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize> {
            let total: usize = slices.iter().map(|s| s.len()).sum();
            let non_empty = slices.iter().filter(|s| !s.is_empty()).count();
            self.calls.push(MockSendCall::Vectored(non_empty, total));
            let out = self.outcomes.pop_front().unwrap_or(Ok(total))?;
            let mut rem = out.min(total);
            for s in slices {
                if rem == 0 {
                    break;
                }
                let take = s.len().min(rem);
                self.sent.extend_from_slice(&s[..take]);
                rem -= take;
            }
            Ok(out.min(total))
        }
    }

    #[test]
    fn gather_sink_direct_single_slice_multi_gather_partial_write_and_direct_only_retry() {
        assert_eq!(H2_TLS_CIPHER_SLAB, 68 * 1024);
        let mut slab = GatherSlab::new();
        assert!(slab.capacity() >= H2_TLS_CIPHER_SLAB);

        // 1. Single non-empty slice bypasses gather slab completely.
        let mut direct_only = false;
        let mut sender = MockSender::new([Ok(5)]);
        {
            let mut sink = GatherSinkCore {
                sender: &mut sender,
                slab: slab.as_mut_vec(),
                direct_only: &mut direct_only,
            };
            let n = sink
                .write_vectored(&[IoSlice::new(&[]), IoSlice::new(b"hello"), IoSlice::new(&[])])
                .unwrap();
            assert_eq!(n, 5);
        }
        assert!(!direct_only);
        assert_eq!(sender.calls, vec![MockSendCall::Single(5)]);
        assert_eq!(sender.sent, b"hello");
        assert!(slab.as_mut_vec().is_empty());

        // 2. Multiple fresh slices (> 68 KiB total) gather up to exact 68 KiB in
        //    ONE single send, clearing slab immediately after return.
        let rec_a = vec![b'A'; 16_406];
        let rec_b = vec![b'B'; 16_406];
        let rec_c = vec![b'C'; 16_406];
        let rec_d = vec![b'D'; 16_406];
        let rec_e = vec![b'E'; 16_406];
        let mut sender2 = MockSender::new([Ok(H2_TLS_CIPHER_SLAB)]);
        {
            let mut sink = GatherSinkCore {
                sender: &mut sender2,
                slab: slab.as_mut_vec(),
                direct_only: &mut direct_only,
            };
            let n = sink
                .write_vectored(&[
                    IoSlice::new(&rec_a),
                    IoSlice::new(&rec_b),
                    IoSlice::new(&rec_c),
                    IoSlice::new(&rec_d),
                    IoSlice::new(&rec_e),
                ])
                .unwrap();
            assert_eq!(n, H2_TLS_CIPHER_SLAB);
        }
        assert!(!direct_only, "full accept keeps gather mode enabled");
        assert_eq!(
            sender2.calls,
            vec![MockSendCall::Single(H2_TLS_CIPHER_SLAB)]
        );
        assert!(
            slab.as_mut_vec().is_empty(),
            "slab never owns durable bytes"
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(&rec_a);
        expected.extend_from_slice(&rec_b);
        expected.extend_from_slice(&rec_c);
        expected.extend_from_slice(&rec_d);
        expected.extend_from_slice(&rec_e[..(H2_TLS_CIPHER_SLAB - 4 * 16_406)]);
        assert_eq!(sender2.sent, expected);

        // 3. Short write (`n < offered`) flips `direct_only = true`, so the next
        //    multi-slice retry fires direct `send_vectored` with zero gather copy.
        let mut sender3 = MockSender::new([Ok(100), Ok(200)]);
        {
            let mut sink = GatherSinkCore {
                sender: &mut sender3,
                slab: slab.as_mut_vec(),
                direct_only: &mut direct_only,
            };
            let n1 = sink
                .write_vectored(&[IoSlice::new(&[1u8; 150]), IoSlice::new(&[2u8; 150])])
                .unwrap();
            assert_eq!(n1, 100);
            assert!(*sink.direct_only, "short write must flip direct_only");
            assert!(sink.slab.is_empty());

            let n2 = sink
                .write_vectored(&[IoSlice::new(&[1u8; 50]), IoSlice::new(&[2u8; 150])])
                .unwrap();
            assert_eq!(n2, 200);
        }
        assert!(direct_only);
        assert!(slab.as_mut_vec().is_empty());
        assert_eq!(
            sender3.calls,
            vec![MockSendCall::Single(300), MockSendCall::Vectored(2, 200)]
        );
        let mut expected3 = vec![1u8; 150];
        expected3.extend_from_slice(&[2u8; 150]);
        assert_eq!(sender3.sent, expected3);

        // 4. `WouldBlock` on multi-slice gather flips `direct_only = true` with
        //    zero bytes sent and clears slab immediately.
        direct_only = false;
        let mut sender4 = MockSender::new([Err(io::ErrorKind::WouldBlock.into()), Ok(40)]);
        {
            let mut sink = GatherSinkCore {
                sender: &mut sender4,
                slab: slab.as_mut_vec(),
                direct_only: &mut direct_only,
            };
            let err = sink
                .write_vectored(&[IoSlice::new(&[7u8; 20]), IoSlice::new(&[8u8; 20])])
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            assert!(*sink.direct_only);
            assert!(sink.slab.is_empty());

            let n = sink
                .write_vectored(&[IoSlice::new(&[7u8; 20]), IoSlice::new(&[8u8; 20])])
                .unwrap();
            assert_eq!(n, 40);
        }
        assert_eq!(
            sender4.calls,
            vec![MockSendCall::Single(40), MockSendCall::Vectored(2, 40)]
        );
    }

    #[test]
    fn raw_rustls_loopback_multi_record_gather_drain_and_clean_eof_vs_truncation() {
        block_on(async {
            let (mut raw, mut cli) = raw_pair().await;
            assert_eq!(raw.server_name(), Some("raw.test"));
            assert_eq!(raw.alpn_protocol(), Some(&b"h2"[..]));
            assert!(raw.unsent_bytes().is_ok());

            let mut slab = GatherSlab::new();
            // Flush any post-handshake NewSessionTicket records cleanly first.
            if raw.wants_write() {
                let _ = raw.flush_ciphertext(&mut slab).unwrap();
            }

            // 1. Multi-record vectored plaintext encryption + gather send (`64 KiB`
            //    split into 9 B H2-style headers + body chunks -> 4 full TLS records).
            let payload: Vec<u8> = (0..64 * 1024).map(|i| ((i * 29 + 3) % 251) as u8).collect();
            let mut written_plain = 0usize;
            let mut client_recv = Vec::new();
            let _ = raw.take_written_bytes();

            while written_plain < payload.len()
                || raw.wants_write()
                || client_recv.len() < payload.len()
            {
                if written_plain < payload.len() {
                    let rem = &payload[written_plain..];
                    let split = rem.len().min(9);
                    let rest = &rem[split..rem.len().min(16 * 1024)];
                    let slices = [IoSlice::new(&rem[..split]), IoSlice::new(rest)];
                    let n = raw.write_plaintext_vectored(&slices).unwrap();
                    written_plain += n;
                }
                if raw.wants_write() {
                    match raw.flush_ciphertext(&mut slab) {
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => panic!("unexpected flush error: {e}"),
                    }
                }
                if client_recv.len() < payload.len() {
                    let n = tokio::time::timeout(
                        Duration::from_secs(2),
                        read_buf(&mut cli, &mut client_recv),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert!(n > 0);
                }
            }
            assert_eq!(client_recv, payload);
            assert!(raw.take_written_bytes() > payload.len());
            assert!(!raw.wants_write());
            assert!(!raw.is_direct_only());

            // 2. Client sends 40 KiB burst + clean close_notify; verify server drains
            //    incremental 4 KiB slices via `drain_plaintext_into` even when
            //    `!raw.wants_read()` and then observes `TlsReadEvent::CleanEof`.
            let c2s: Vec<u8> = (0..40 * 1024).map(|i| ((i * 17 + 5) % 251) as u8).collect();
            let c2s_clone = c2s.clone();
            let cli_task = tokio::spawn(async move {
                write_all(&mut cli, &c2s_clone).await.unwrap();
                shutdown(&mut cli).await.unwrap();
                cli
            });

            let mut got = Vec::new();
            let mut saw_clean_eof = false;
            let mut saw_not_wants_read_with_buffered = false;
            for _ in 0..2000 {
                if raw.has_buffered_plaintext() {
                    if !raw.wants_read() {
                        saw_not_wants_read_with_buffered = true;
                    }
                    let n = raw.drain_plaintext_into(&mut got, 4096).unwrap();
                    assert!(n > 0);
                    continue;
                }
                match raw.try_read_tls_and_process() {
                    Ok(TlsReadEvent::PlaintextAvailable(_)) => {
                        assert!(raw.has_buffered_plaintext());
                        if !raw.wants_read() {
                            saw_not_wants_read_with_buffered = true;
                        }
                        let n = raw.drain_plaintext_into(&mut got, 4096).unwrap();
                        assert!(n > 0);
                    }
                    Ok(TlsReadEvent::Progress) => {}
                    Ok(TlsReadEvent::CleanEof) => {
                        saw_clean_eof = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(e) => panic!("unexpected read error: {e}"),
                }
            }
            assert!(saw_clean_eof, "peer close_notify must surface CleanEof");
            assert!(
                saw_not_wants_read_with_buffered,
                "drain_plaintext_into must drain buffered plaintext when !wants_read()"
            );
            assert_eq!(got, c2s);
            assert!(raw.peer_closed());

            // 3. Server graceful shutdown (`try_shutdown`) sends close_notify and
            //    rejects any further plaintext writes (`afterClose` invariant).
            raw.try_shutdown(&mut slab).unwrap();
            assert_eq!(
                raw.write_plaintext(b"forbidden").unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            let mut cli = cli_task.await.unwrap();
            let tail = read_to_end_vec(&mut cli).await.unwrap();
            assert!(tail.is_empty());

            // 4. Bare TCP FIN without TLS close_notify surfaces `UnexpectedEof` (truncation).
            //    Exchange one short message first so the client drains server
            //    post-handshake NewSessionTicket records and `drop(cli_trunc)`
            //    sends a clean TCP FIN rather than a Linux unread-RX TCP RST.
            let (mut raw_trunc, mut cli_trunc) = raw_pair().await;
            assert_eq!(raw_trunc.write_plaintext(b"ok").unwrap(), 2);
            raw_trunc.flush_ciphertext(&mut slab).unwrap();
            assert_eq!(read_exact_vec(&mut cli_trunc, 2).await.unwrap(), b"ok");
            drop(cli_trunc);
            let mut trunc_err = None;
            for _ in 0..500 {
                match raw_trunc.try_read_tls_and_process() {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(e) => {
                        trunc_err = Some(e.kind());
                        break;
                    }
                    Ok(TlsReadEvent::Progress) => {}
                    Ok(other) => panic!("expected truncation error, got {other:?}"),
                }
            }
            assert_eq!(trunc_err, Some(io::ErrorKind::UnexpectedEof));
        });
    }

    #[test]
    fn raw_rustls_backpressure_partial_write_wouldblock_conserves_every_byte() {
        block_on(async {
            let (mut raw, mut cli) = raw_pair().await;
            let mut slab = GatherSlab::new();
            // Lower `TCP_NOTSENT_LOWAT` so loopback write hits real kernel `WouldBlock`
            // and short writes deterministically while client is paused!
            caph_sys::set_tcp_notsent_lowat(raw.as_raw_fd(), 16 * 1024).unwrap();

            // Write 2 MiB of patterned plaintext while client stays paused until
            // `flush_ciphertext` experiences real `WouldBlock` / short write and
            // flips `direct_only == true`, then drain client concurrently and verify
            // 100% exact byte conservation with zero duplicate encryption.
            let total_plain = 2 * 1024 * 1024;
            let expected: Vec<u8> = (0..total_plain)
                .map(|i| ((i * 37 + 11) % 251) as u8)
                .collect();
            let mut off = 0usize;
            let mut saw_backpressure = false;

            // Phase 1: push until real kernel backpressure triggers `direct_only`.
            while off < expected.len() && !saw_backpressure {
                let end = (off + 32 * 1024).min(expected.len());
                let n = raw.write_plaintext(&expected[off..end]).unwrap();
                off += n;
                match raw.flush_ciphertext(&mut slab) {
                    Ok(_) => {
                        if raw.wants_write() || raw.is_direct_only() {
                            saw_backpressure = true;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        saw_backpressure = true;
                    }
                    Err(e) => panic!("unexpected flush error: {e}"),
                }
                if n == 0 && raw.wants_write() {
                    saw_backpressure = true;
                }
            }
            assert!(
                saw_backpressure && raw.is_direct_only() && raw.wants_write(),
                "paused loopback peer must trigger real WouldBlock/short-write and direct_only=true"
            );

            // Phase 2: spawn client reader to drain all 2 MiB while server finishes
            // flushing residual ciphertext via `direct_only` and resumes gather sends.
            let reader = tokio::spawn(async move { read_to_end_vec(&mut cli).await.unwrap() });

            while off < expected.len() || raw.wants_write() {
                if off < expected.len() {
                    let end = (off + 64 * 1024).min(expected.len());
                    let n = raw.write_plaintext(&expected[off..end]).unwrap();
                    off += n;
                }
                if raw.wants_write() {
                    match raw.flush_ciphertext(&mut slab) {
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        Err(e) => panic!("flush error during drain: {e}"),
                    }
                }
            }
            assert!(!raw.wants_write());
            assert!(
                !raw.is_direct_only(),
                "direct_only must reset to false once all residual ciphertext drains"
            );
            raw.try_shutdown(&mut slab).unwrap();
            let got = reader.await.unwrap();
            assert_eq!(got.len(), expected.len());
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn raw_rustls_key_update_and_into_tokio_rustls_roundtrip_preserve_buffered_state() {
        block_on(async {
            // 1. TLS 1.3 KeyUpdate (both server-initiated and client-initiated)
            //    over RawRustlsStream with application data before & after rekey.
            let (mut raw, mut cli) = raw_pair().await;
            let mut slab = GatherSlab::new();
            let _ = raw.flush_ciphertext(&mut slab);

            // Server initiates KeyUpdate, writes data, client reads and initiates KeyUpdate back.
            raw.refresh_traffic_keys().unwrap();
            assert_eq!(raw.write_plaintext(b"after-srv-rekey").unwrap(), 15);
            raw.flush_ciphertext(&mut slab).unwrap();

            let got = read_exact_vec(&mut cli, 15).await.unwrap();
            assert_eq!(got, b"after-srv-rekey");

            cli.refresh_traffic_keys().unwrap();
            write_all(&mut cli, b"after-cli-rekey").await.unwrap();
            flush(&mut cli).await.unwrap();

            let mut srv_got = Vec::new();
            for _ in 0..500 {
                match raw.try_read_vec(&mut srv_got, 64) {
                    Ok(n) if n > 0 => {
                        if raw.wants_write() {
                            let _ = raw.flush_ciphertext(&mut slab).unwrap();
                        }
                        if srv_got.len() >= 15 {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    other => panic!("unexpected result during client KeyUpdate: {other:?}"),
                }
            }
            assert_eq!(srv_got, b"after-cli-rekey");

            // 2. Round-trip `RawRustlsStream::into_tokio_rustls` preserving BOTH
            //    unread buffered plaintext AND unflushed outbound ciphertext!
            write_all(&mut cli, b"preserved-rx-bytes").await.unwrap();
            flush(&mut cli).await.unwrap();
            // Pull ciphertext into rustls and decrypt, draining ONLY first 9 bytes
            // so the remaining 9 bytes stay buffered inside `rustls` across conversion!
            let mut partial_rx = Vec::new();
            for _ in 0..500 {
                match raw.try_read_vec(&mut partial_rx, 9) {
                    Ok(n) if n > 0 => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    other => panic!("unexpected result: {other:?}"),
                }
            }
            assert_eq!(partial_rx, b"preserved");
            assert!(raw.has_buffered_plaintext());

            // Also stage outbound plaintext WITHOUT calling `flush_ciphertext` so
            // outbound ciphertext stays buffered inside `rustls` across conversion!
            assert_eq!(raw.write_plaintext(b"preserved-tx-bytes").unwrap(), 18);
            assert!(raw.wants_write());

            let mut tokio_tls = raw.into_tokio_rustls().expect("into_tokio_rustls succeeds");
            assert!(!tokio_tls.is_ktls());
            assert!(tokio_tls.wants_write());

            // Flush preserved TX via Tokio AsyncWrite and read on client.
            flush(&mut tokio_tls).await.unwrap();
            let tx_got = read_exact_vec(&mut cli, 18).await.unwrap();
            assert_eq!(tx_got, b"preserved-tx-bytes");

            // Read preserved RX tail via Tokio AsyncRead (zero extra network bytes needed).
            let rx_tail = read_exact_vec(&mut tokio_tls, 9).await.unwrap();
            assert_eq!(rx_tail, b"-rx-bytes");

            // Verify converting back to RawRustlsStream a second time still works!
            let mut raw2 = tokio_tls
                .into_raw_rustls()
                .ok()
                .unwrap()
                .expect("second into_raw_rustls succeeds");
            raw2.try_shutdown(&mut slab).unwrap();
            let eof_buf = read_to_end_vec(&mut cli).await.unwrap();
            assert!(eof_buf.is_empty());
        });
    }

    #[test]
    fn adaptive_cipher_sink_gathers_small_and_sends_large_vectored_zero_copy() {
        let mut slab = GatherSlab::new();
        let mut direct_only = false;

        // 1. Small multi-slice burst (<= 4 KiB) coalesces into worker GatherSlab.
        let mut small_sender = MockSender::new([Ok(48)]);
        {
            let mut sink = AdaptiveCipherSinkCore {
                sender: &mut small_sender,
                slab: slab.as_mut_vec(),
                direct_only: &mut direct_only,
            };
            let n = sink
                .write_vectored(&[IoSlice::new(&[1u8; 24]), IoSlice::new(&[2u8; 24])])
                .unwrap();
            assert_eq!(n, 48);
        }
        assert!(!direct_only);
        assert!(slab.as_mut_vec().is_empty());
        assert_eq!(small_sender.calls, vec![MockSendCall::Single(48)]);

        // 2. Bulk multi-record burst (> 4 KiB) sends directly via send_vectored
        //    with zero slab copy, flipping direct_only on short write or WouldBlock.
        let r1 = vec![b'A'; 16_406];
        let r2 = vec![b'B'; 16_406];
        let mut bulk_sender = MockSender::new([Ok(32_812), Ok(10_000)]);
        {
            let mut sink = AdaptiveCipherSinkCore {
                sender: &mut bulk_sender,
                slab: slab.as_mut_vec(),
                direct_only: &mut direct_only,
            };
            let n1 = sink
                .write_vectored(&[IoSlice::new(&r1), IoSlice::new(&r2)])
                .unwrap();
            assert_eq!(n1, 32_812);
            assert!(!*sink.direct_only);

            let n2 = sink
                .write_vectored(&[IoSlice::new(&r1), IoSlice::new(&r2)])
                .unwrap();
            assert_eq!(n2, 10_000);
            assert!(
                *sink.direct_only,
                "short vectored write must flip direct_only"
            );
        }
        assert!(slab.as_mut_vec().is_empty());
        assert_eq!(
            bulk_sender.calls,
            vec![
                MockSendCall::Vectored(2, 32_812),
                MockSendCall::Vectored(2, 32_812)
            ]
        );
    }

    #[test]
    fn refresh_traffic_keys_rejects_after_close_notify_and_latched_write_error() {
        block_on(async {
            // 1. Latched pending_write_err must surface immediately from
            //    refresh_traffic_keys instead of rotating keys.
            let (mut raw_err, _cli_err) = raw_pair().await;
            raw_err.pending_write_err = Some(io::ErrorKind::WriteZero);
            let err = raw_err
                .refresh_traffic_keys()
                .expect_err("latched write error must fail refresh_traffic_keys");
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);

            // 2. Once close_notify is queued (`close_sent = true`),
            //    refresh_traffic_keys must refuse with BrokenPipe so no
            //    KeyUpdate record can ever be appended after close_notify.
            let (mut raw_closed, _cli_closed) = raw_pair().await;
            raw_closed.close_sent = true;
            let err = raw_closed
                .refresh_traffic_keys()
                .expect_err("close_sent must reject refresh_traffic_keys");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        });
    }

    #[test]
    fn try_shutdown_surfaces_latched_write_zero_immediately_without_wouldblock() {
        block_on(async {
            let (mut raw, _cli) = raw_pair().await;
            let mut slab = GatherSlab::new();
            assert_eq!(raw.write_plaintext(b"pending-body").unwrap(), 12);
            assert!(raw.wants_write());
            raw.pending_write_err = Some(io::ErrorKind::WriteZero);
            let err = raw
                .try_shutdown(&mut slab)
                .expect_err("try_shutdown must surface latched WriteZero");
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        });
    }

    const STATIC_H2_SLICE_LENS: [usize; 14] = [
        62, 9, 735, 62, 9, 3899, 62, 9, 11_340, 62, 9, 16_384, 9, 16_384,
    ];

    fn make_fragmented_static_h2_chunks() -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut chunks = Vec::with_capacity(STATIC_H2_SLICE_LENS.len());
        let mut expected = Vec::new();
        let mut cursor = 0usize;
        for &len in &STATIC_H2_SLICE_LENS {
            let mut chunk = Vec::with_capacity(len);
            for _ in 0..len {
                let b = ((cursor.wrapping_mul(41) + 19) % 251) as u8;
                chunk.push(b);
                expected.push(b);
                cursor += 1;
            }
            chunks.push(chunk);
        }
        (chunks, expected)
    }

    fn parse_tls_record_lengths(wire: &[u8]) -> Vec<(u8, usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < wire.len() {
            assert!(
                wire.len() - pos >= 5,
                "truncated TLS record header at offset {pos}"
            );
            let content_type = wire[pos];
            assert_eq!(wire[pos + 1], 0x03);
            assert_eq!(wire[pos + 2], 0x03);
            let payload_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            let total_len = 5 + payload_len;
            assert!(
                pos + total_len <= wire.len(),
                "truncated TLS record payload at offset {pos}"
            );
            out.push((content_type, payload_len, total_len));
            pos += total_len;
        }
        out
    }

    #[test]
    fn write_plaintext_vectored_coalesces_fragmented_static_h2_slices_into_full_tls_records() {
        block_on(async {
            let (mut raw, mut cli) = raw_pair().await;
            let mut slab = GatherSlab::new();
            // Flush post handshake NewSessionTicket records before measuring app data records.
            if raw.wants_write() {
                let _ = raw.flush_ciphertext(&mut slab).unwrap();
            }
            assert!(!raw.wants_write());

            let (chunks, expected) = make_fragmented_static_h2_chunks();
            assert_eq!(expected.len(), 49_035);
            let slices: Vec<IoSlice<'_>> = chunks.iter().map(|c| IoSlice::new(c)).collect();

            let n = raw.write_plaintext_vectored(&slices).unwrap();
            assert_eq!(n, expected.len());
            assert!(raw.app_data_unflushed);
            assert!(raw.wants_write());

            let mut wire = Vec::new();
            while raw.conn.wants_write() {
                let wrote = raw.conn.write_tls(&mut wire).unwrap();
                assert!(wrote > 0);
            }
            let records = parse_tls_record_lengths(&wire);
            let payload_lens: Vec<usize> = records.iter().map(|&(_, p, _)| p).collect();
            assert_eq!(
                payload_lens,
                vec![16_401, 16_401, 16_284],
                "14 fragmented static-h2 slices must coalesce into full TLS 1.3 records"
            );
            for &(ct, _payload_len, total_len) in &records {
                assert_eq!(ct, 0x17, "TLS 1.3 encrypted record content type");
                assert!(
                    total_len <= 16_406,
                    "TLS record wire size bounded at 16406 B"
                );
            }

            // Forward the exact captured ciphertext records over the socket and verify
            // bit identical decryption on the real peer.
            let expected_len = expected.len();
            let reader = tokio::spawn(async move { read_exact_vec(&mut cli, expected_len).await });
            let mut sent = 0usize;
            while sent < wire.len() {
                match raw.io.write(&wire[sent..]) {
                    Ok(k) if k > 0 => sent += k,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    other => panic!("unexpected raw socket write result: {other:?}"),
                }
            }
            let decrypted = reader.await.unwrap().unwrap();
            assert_eq!(decrypted, expected);
        });
    }

    #[test]
    fn write_plaintext_vectored_tight_buffer_limits_conserve_every_byte_across_mid_header_splits() {
        block_on(async {
            let (chunks, expected) = make_fragmented_static_h2_chunks();
            let limits = [
                5usize, 9, 13, 61, 62, 63, 71, 800, 4096, 16_384, 16_406, 20_000,
            ];
            let mut saw_mid_header_split = false;
            let mut saw_buffer_full_zero = false;

            for limit in limits {
                let (mut raw, mut cli) = raw_pair().await;
                let mut slab = GatherSlab::new();
                if raw.wants_write() {
                    let _ = raw.flush_ciphertext(&mut slab).unwrap();
                }
                raw.set_buffer_limit(Some(limit));

                let expected_len = expected.len();
                let reader =
                    tokio::spawn(async move { read_exact_vec(&mut cli, expected_len).await });

                let mut slice_idx = 0usize;
                let mut slice_off = 0usize;
                let mut total_written = 0usize;
                let mut checked_full_once = false;

                while slice_idx < chunks.len() || raw.wants_write() {
                    if slice_idx < chunks.len() {
                        let mut rem_slices = Vec::with_capacity(chunks.len() - slice_idx);
                        rem_slices.push(IoSlice::new(&chunks[slice_idx][slice_off..]));
                        for chunk in &chunks[slice_idx + 1..] {
                            rem_slices.push(IoSlice::new(chunk));
                        }
                        let rem_total: usize = rem_slices.iter().map(|s| s.len()).sum();
                        let n = raw.write_plaintext_vectored(&rem_slices).unwrap();
                        assert!(n <= rem_total);
                        if n == 0 {
                            saw_buffer_full_zero = true;
                        } else {
                            total_written += n;
                            let mut advance = n;
                            while advance > 0 {
                                let avail = chunks[slice_idx].len() - slice_off;
                                if advance < avail {
                                    slice_off += advance;
                                    if chunks[slice_idx].len() == 9
                                        && slice_off > 0
                                        && slice_off < 9
                                    {
                                        saw_mid_header_split = true;
                                    }
                                    advance = 0;
                                } else {
                                    advance -= avail;
                                    slice_idx += 1;
                                    slice_off = 0;
                                }
                            }
                        }

                        // While ciphertext sits unflushed at or above the buffer limit,
                        // a retry without flushing must return Ok(0) without losing bytes.
                        if !checked_full_once && slice_idx < chunks.len() && raw.wants_write() {
                            let mut probe_slices = Vec::with_capacity(chunks.len() - slice_idx);
                            probe_slices.push(IoSlice::new(&chunks[slice_idx][slice_off..]));
                            for chunk in &chunks[slice_idx + 1..] {
                                probe_slices.push(IoSlice::new(chunk));
                            }
                            let probe = raw.write_plaintext_vectored(&probe_slices).unwrap();
                            if probe == 0 {
                                saw_buffer_full_zero = true;
                                checked_full_once = true;
                            } else {
                                total_written += probe;
                                let mut advance = probe;
                                while advance > 0 {
                                    let avail = chunks[slice_idx].len() - slice_off;
                                    if advance < avail {
                                        slice_off += advance;
                                        advance = 0;
                                    } else {
                                        advance -= avail;
                                        slice_idx += 1;
                                        slice_off = 0;
                                    }
                                }
                            }
                        }
                    }

                    if raw.wants_write() {
                        match raw.flush_ciphertext(&mut slab) {
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                            Err(e) => panic!("unexpected flush error for limit={limit}: {e}"),
                        }
                    }
                }

                assert_eq!(
                    total_written, expected_len,
                    "written plaintext total mismatch for limit={limit}"
                );
                let decrypted = reader.await.unwrap().unwrap();
                assert_eq!(
                    decrypted, expected,
                    "decrypted bytes mismatch for buffer_limit={limit}"
                );
            }

            assert!(
                saw_mid_header_split,
                "tight buffer limits must exercise mid 9B header splits"
            );
            assert!(
                saw_buffer_full_zero,
                "tight buffer limits must exercise Ok(0) buffer full retries"
            );
        });
    }

    #[test]
    fn write_plaintext_vectored_preserves_single_slice_empty_error_and_close_semantics() {
        block_on(async {
            let (mut raw, mut cli) = raw_pair().await;
            let mut slab = GatherSlab::new();
            if raw.wants_write() {
                let _ = raw.flush_ciphertext(&mut slab).unwrap();
            }
            assert!(!raw.wants_write());
            assert!(!raw.app_data_unflushed);

            // Empty slice variants return Ok(0) and leave TLS state untouched.
            assert_eq!(raw.write_plaintext_vectored(&[]).unwrap(), 0);
            assert_eq!(
                raw.write_plaintext_vectored(&[IoSlice::new(&[])]).unwrap(),
                0
            );
            assert_eq!(
                raw.write_plaintext_vectored(&[IoSlice::new(&[]), IoSlice::new(&[])])
                    .unwrap(),
                0
            );
            assert!(!raw.app_data_unflushed);
            assert!(!raw.wants_write());

            // Single slice fast path works cleanly and decrypts bit identically.
            let msg = b"baseline-h2-single-slice";
            assert_eq!(
                raw.write_plaintext_vectored(&[IoSlice::new(msg)]).unwrap(),
                msg.len()
            );
            assert!(raw.app_data_unflushed);
            raw.flush_ciphertext(&mut slab).unwrap();
            assert_eq!(read_exact_vec(&mut cli, msg.len()).await.unwrap(), msg);

            // Latched transport write error surfaces immediately before encrypting
            // (including for all empty multi slice calls).
            raw.pending_write_err = Some(io::ErrorKind::WriteZero);
            let err = raw
                .write_plaintext_vectored(&[IoSlice::new(&[]), IoSlice::new(&[])])
                .expect_err("latched pending_write_err must fail even on empty multi slice");
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            raw.pending_write_err = Some(io::ErrorKind::WriteZero);
            let err = raw
                .write_plaintext_vectored(&[IoSlice::new(b"a"), IoSlice::new(b"b")])
                .expect_err("latched pending_write_err must fail write_plaintext_vectored");
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            assert!(!raw.wants_write());

            // Writing after local close_notify returns BrokenPipe (including all empty slices).
            raw.try_shutdown(&mut slab).unwrap();
            let err = raw
                .write_plaintext_vectored(&[IoSlice::new(&[]), IoSlice::new(&[])])
                .expect_err("empty multi slice write after close_notify must fail");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            let err = raw
                .write_plaintext_vectored(&[IoSlice::new(b"after"), IoSlice::new(b"close")])
                .expect_err("write after close_notify must fail");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            let tail = read_to_end_vec(&mut cli).await.unwrap();
            assert!(tail.is_empty());
        });
    }
}
