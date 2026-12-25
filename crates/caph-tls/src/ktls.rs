//! Production grade Linux kernel TLS (kTLS) stream, unbuffered rustls
//! fallback, and unified [`ServerTcpTls`] wrapper.
//!
//! All `unsafe` and raw syscall code lives strictly in `caph-sys`; this module
//! contains zero `unsafe` blocks.

use std::{
    future::poll_fn,
    io::{self, IoSlice},
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use caph_sys::ktls::{
    KtlsCryptoInfo, KtlsRecv, KtlsSupport, TLS_RECORD_TYPE_ALERT,
    TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC, TLS_RECORD_TYPE_DATA, TLS_RECORD_TYPE_HANDSHAKE,
    Tls12CryptoInfoAesGcm128, Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChaCha20Poly1305,
    TlsDirection, is_ebusy, is_eio,
};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ProtocolVersion, ServerConfig, SupportedCipherSuite,
    kernel::KernelConnection,
    pki_types::DnsName,
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{ConnectionState, EncodeError, EncryptError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
    net::TcpStream,
};

use crate::stream::{ServerTls, accept_with_prefix};

/// Proactive TLS 1.3 TX key update threshold (`1 << 23`), strictly below the
/// `1 << 24` AES GCM confidentiality limit enforced by RFC 8446 / rustls.
pub const KEY_UPDATE_RECORD_LIMIT: u64 = 1 << 23;

/// Maximum TLS record plaintext chunk encrypted per record (RFC 8446 section 5.1).
const TLS_MAX_RECORD_PAYLOAD: usize = 16_384;

/// Maximum valid inbound TLS ciphertext record payload (TLS 1.2 upper bound).
const MAX_TLS_RECORD_PAYLOAD: usize = 16_384 + 2048;

/// Cap on accumulated incoming handshake bytes during an unbuffered handshake.
const MAX_HANDSHAKE_BUF: usize = 128 * 1024;

/// Maximum buffered post handshake TLS message size on a kTLS socket.
const MAX_POST_HANDSHAKE_LEN: usize = 256;

/// Maximum buffered ClientHello bytes for SNI extraction.
const MAX_CLIENT_HELLO_SNI_BUF: usize = 64 * 1024;

/// Default staging buffer cap matching rustls `DEFAULT_BUFFER_LIMIT`.
const DEFAULT_BUFFER_LIMIT: usize = 64 * 1024;

/// TLS 1.3 `close_notify` alert payload: level `warning (1)`, description `close_notify (0)`.
const CLOSE_NOTIFY_ALERT: [u8; 2] = [1, 0];

/// Returns cached Linux kernel kTLS capability details probed once per process.
pub fn support() -> KtlsSupport {
    caph_sys::ktls::probe_ktls_support()
}

/// Low level kTLS socket operations abstracted behind a trait so the full
/// [`KtlsStream`] control plane can be unit tested deterministically on kernels
/// without `tls.ko`.
pub trait KtlsOps: Send + Sync + Unpin {
    fn set_tcp_ulp_tls(&self, fd: RawFd) -> io::Result<()>;

    fn set_tls_crypto(&self, fd: RawFd, dir: TlsDirection, info: &KtlsCryptoInfo)
    -> io::Result<()>;

    fn send_tls_record(&self, fd: RawFd, record_type: u8, payload: &[u8]) -> io::Result<usize>;

    fn recv_tls_record(&self, fd: RawFd, buf: &mut [u8]) -> io::Result<KtlsRecv>;

    fn send_vectored_nonblocking(&self, fd: RawFd, slices: &[IoSlice<'_>]) -> io::Result<usize>;

    fn poll_read_ready(&self, io: &TcpStream, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        io.poll_read_ready(cx)
    }

    fn poll_recv_record(
        &self,
        io: &TcpStream,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<KtlsRecv>> {
        let fd = io.as_raw_fd();
        loop {
            ready!(io.poll_read_ready(cx))?;
            match io.try_io(Interest::READABLE, || self.recv_tls_record(fd, buf)) {
                Ok(rec) => return Poll::Ready(Ok(rec)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_send_record(
        &self,
        io: &TcpStream,
        cx: &mut Context<'_>,
        record_type: u8,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        let fd = io.as_raw_fd();
        loop {
            ready!(io.poll_write_ready(cx))?;
            match io.try_io(Interest::WRITABLE, || {
                self.send_tls_record(fd, record_type, payload)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_send_vectored(
        &self,
        io: &TcpStream,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let fd = io.as_raw_fd();
        loop {
            ready!(io.poll_write_ready(cx))?;
            match io.try_io(Interest::WRITABLE, || {
                self.send_vectored_nonblocking(fd, slices)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

/// Real Linux kTLS syscall implementation backed by `caph-sys`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SysKtlsOps;

impl KtlsOps for SysKtlsOps {
    fn set_tcp_ulp_tls(&self, fd: RawFd) -> io::Result<()> {
        caph_sys::ktls::set_tcp_ulp_tls(fd)
    }

    fn set_tls_crypto(
        &self,
        fd: RawFd,
        dir: TlsDirection,
        info: &KtlsCryptoInfo,
    ) -> io::Result<()> {
        caph_sys::ktls::set_tls_crypto(fd, dir, info)
    }

    fn send_tls_record(&self, fd: RawFd, record_type: u8, payload: &[u8]) -> io::Result<usize> {
        caph_sys::ktls::send_tls_record(fd, record_type, payload)
    }

    fn recv_tls_record(&self, fd: RawFd, buf: &mut [u8]) -> io::Result<KtlsRecv> {
        caph_sys::ktls::recv_tls_record(fd, buf)
    }

    fn send_vectored_nonblocking(&self, fd: RawFd, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        caph_sys::ktls::send_vectored_nonblocking(fd, slices)
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingKeyUpdate {
    msg: [u8; 5],
    off: usize,
}

impl PendingKeyUpdate {
    const fn new(request_update: u8) -> Self {
        Self {
            msg: [24, 0, 0, 1, request_update],
            off: 0,
        }
    }
}

/// Kernel offloaded TLS 1.3 TCP stream with full RFC 8446 control plane parity
/// (`close_notify`, fatal alerts, `KeyUpdate` TX/RX rotation, legacy middlebox
/// CCS filtering, and truncation checks).
pub struct KtlsStream<O: KtlsOps = SysKtlsOps> {
    io: TcpStream,
    conn: Box<KernelConnection<ServerConnectionData>>,
    ops: O,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    supports_rekey: bool,
    tx_records: u64,
    written_to_io: usize,
    buffer_limit: Option<usize>,
    staged_tx: Vec<u8>,
    staged_tx_off: usize,
    pending_tx_key_update: Option<PendingKeyUpdate>,
    alert_buf: [u8; 2],
    alert_len: u8,
    ccs_byte: u8,
    ccs_len: u8,
    ccs_seen: bool,
    hs_buf: Vec<u8>,
    peer_closed: bool,
    tx_closed: bool,
    close_sent: bool,
    close_notify_off: u8,
}

impl<O: KtlsOps> KtlsStream<O> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        io: TcpStream,
        conn: KernelConnection<ServerConnectionData>,
        ops: O,
        alpn: Option<Vec<u8>>,
        server_name: Option<String>,
        supports_rekey: bool,
        initial_tx_seq: u64,
    ) -> Self {
        Self {
            io,
            conn: Box::new(conn),
            ops,
            alpn,
            server_name,
            supports_rekey,
            tx_records: initial_tx_seq,
            written_to_io: 0,
            buffer_limit: Some(DEFAULT_BUFFER_LIMIT),
            staged_tx: Vec::new(),
            staged_tx_off: 0,
            pending_tx_key_update: None,
            alert_buf: [0; 2],
            alert_len: 0,
            ccs_byte: 0,
            ccs_len: 0,
            ccs_seen: false,
            hs_buf: Vec::new(),
            peer_closed: false,
            tx_closed: false,
            close_sent: false,
            close_notify_off: 0,
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.io
    }

    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.buffer_limit = limit;
    }

    #[inline]
    pub fn wants_write(&self) -> bool {
        self.pending_tx_key_update.is_some() || self.staged_tx_off < self.staged_tx.len()
    }

    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        std::mem::take(&mut self.written_to_io)
    }

    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.tx_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kTLS stream write half closed",
            ));
        }
        let pending = self.staged_tx.len() - self.staged_tx_off;
        let mut budget = match self.buffer_limit {
            Some(limit) => limit.saturating_sub(pending),
            None => usize::MAX,
        };
        if budget == 0 {
            return Ok(0);
        }
        let mut accepted = 0usize;
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            let take = slice.len().min(budget);
            if take == 0 {
                break;
            }
            self.staged_tx.extend_from_slice(&slice[..take]);
            accepted += take;
            budget -= take;
            if budget == 0 {
                break;
            }
        }
        Ok(accepted)
    }

    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        if self.tx_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kTLS stream write half closed",
            ));
        }
        if !self.supports_rekey {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel kTLS does not support TLS 1.3 key updates",
            ));
        }
        if self.pending_tx_key_update.is_none() {
            self.pending_tx_key_update = Some(PendingKeyUpdate::new(1));
        }
        Ok(())
    }

    /// Sends application data slices directly via nonblocking vectored
    /// `sendmsg` (`MSG_DONTWAIT | MSG_NOSIGNAL`), updating `written_to_io` and
    /// `tx_records` with proactive TLS 1.3 rekey before
    /// [`KEY_UPDATE_RECORD_LIMIT`].
    pub fn poll_write_vectored_ktls(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.tx_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kTLS stream write half closed",
            )));
        }
        ready!(self.poll_flush_staged(cx))?;
        ready!(self.poll_prepare_tx_key(cx))?;
        if bufs.iter().all(|s| s.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let n = ready!(self.ops.poll_send_vectored(&self.io, cx, bufs))?;
        if n > 0 {
            self.written_to_io = self.written_to_io.saturating_add(n);
            let recs = (n as u64).div_ceil(TLS_MAX_RECORD_PAYLOAD as u64).max(1);
            self.tx_records = self.tx_records.saturating_add(recs);
        }
        Poll::Ready(Ok(n))
    }

    pub fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_pending_key_update(cx))?;
        ready!(self.poll_flush_staged(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_prepare_tx_key(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_tx_key_update.is_none() && self.tx_records >= KEY_UPDATE_RECORD_LIMIT {
            if self.supports_rekey {
                self.pending_tx_key_update = Some(PendingKeyUpdate::new(0));
            } else {
                self.best_effort_send_close_notify();
                self.tx_closed = true;
                self.close_sent = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "kTLS TX record confidentiality limit reached without kernel rekey support",
                )));
            }
        }
        self.poll_flush_pending_key_update(cx)
    }

    fn poll_flush_staged(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.staged_tx_off < self.staged_tx.len() {
            ready!(self.poll_prepare_tx_key(cx))?;
            let slice = [IoSlice::new(&self.staged_tx[self.staged_tx_off..])];
            let n = ready!(self.ops.poll_send_vectored(&self.io, cx, &slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.staged_tx_off += n;
            self.written_to_io = self.written_to_io.saturating_add(n);
            let recs = (n as u64).div_ceil(TLS_MAX_RECORD_PAYLOAD as u64).max(1);
            self.tx_records = self.tx_records.saturating_add(recs);
        }
        if !self.staged_tx.is_empty() {
            self.staged_tx.clear();
            self.staged_tx_off = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pending_key_update(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(mut pending) = self.pending_tx_key_update {
            if pending.off < pending.msg.len() {
                match self.ops.poll_send_record(
                    &self.io,
                    cx,
                    TLS_RECORD_TYPE_HANDSHAKE,
                    &pending.msg[pending.off..],
                ) {
                    Poll::Pending => {
                        self.pending_tx_key_update = Some(pending);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        self.pending_tx_key_update = Some(pending);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        self.pending_tx_key_update = Some(pending);
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => {
                        pending.off += n;
                        self.written_to_io = self.written_to_io.saturating_add(n);
                        if pending.off < pending.msg.len() {
                            self.pending_tx_key_update = Some(pending);
                            continue;
                        }
                    }
                }
            }
            self.pending_tx_key_update = None;
            let (tx_seq, tx_secrets) = self
                .conn
                .update_tx_secret()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let tx_info = crypto_info_from_secrets(tx_seq, &tx_secrets)?;
            match self
                .ops
                .set_tls_crypto(self.io.as_raw_fd(), TlsDirection::Tx, &tx_info)
            {
                Ok(()) => {
                    self.tx_records = tx_seq;
                }
                Err(e) if is_ebusy(&e) => {
                    self.tx_closed = true;
                    self.close_sent = true;
                    self.peer_closed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "kernel rejected TLS_TX rekey with EBUSY",
                    )));
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn best_effort_send_close_notify(&mut self) {
        if !self.close_sent && (self.close_notify_off as usize) < CLOSE_NOTIFY_ALERT.len() {
            let _ = self.ops.send_tls_record(
                self.io.as_raw_fd(),
                TLS_RECORD_TYPE_ALERT,
                &CLOSE_NOTIFY_ALERT[self.close_notify_off as usize..],
            );
            self.close_notify_off = CLOSE_NOTIFY_ALERT.len() as u8;
            self.close_sent = true;
        }
    }

    fn handle_rx_key_update(&mut self, cx: &mut Context<'_>, req: u8) -> io::Result<bool> {
        if !self.supports_rekey {
            self.best_effort_send_close_notify();
            self.peer_closed = true;
            self.tx_closed = true;
            return Ok(true);
        }
        let (rx_seq, rx_secrets) = self
            .conn
            .update_rx_secret()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let rx_info = crypto_info_from_secrets(rx_seq, &rx_secrets)?;
        match self
            .ops
            .set_tls_crypto(self.io.as_raw_fd(), TlsDirection::Rx, &rx_info)
        {
            Ok(()) => {}
            Err(e) if is_ebusy(&e) => {
                self.best_effort_send_close_notify();
                self.peer_closed = true;
                self.tx_closed = true;
                return Ok(true);
            }
            Err(e) => return Err(e),
        }
        if req == 1 {
            if self.pending_tx_key_update.is_none() {
                self.pending_tx_key_update = Some(PendingKeyUpdate::new(0));
            }
            match self.poll_flush_pending_key_update(cx) {
                Poll::Ready(Ok(())) | Poll::Pending => {}
                Poll::Ready(Err(_)) if self.peer_closed => return Ok(true),
                Poll::Ready(Err(e)) => return Err(e),
            }
        }
        Ok(false)
    }
}

impl<O: KtlsOps> AsyncRead for KtlsStream<O> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.peer_closed {
            return Poll::Ready(Ok(()));
        }
        if this.pending_tx_key_update.is_some() {
            match this.poll_flush_pending_key_update(cx) {
                Poll::Ready(Ok(())) | Poll::Pending => {}
                Poll::Ready(Err(_)) if this.peer_closed => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }

        loop {
            let dst = buf.initialize_unfilled();
            let rec = match ready!(this.ops.poll_recv_record(&this.io, cx, dst)) {
                Ok(rec) => rec,
                Err(e) if is_eio(&e) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
                Err(e) => return Poll::Ready(Err(e)),
            };
            if rec.ctrunc {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kTLS control message truncated",
                )));
            }
            if rec.len == 0 {
                return Poll::Ready(if this.peer_closed {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without TLS close_notify",
                    ))
                });
            }

            // Reject interleaved TLS record types while a control record is fragmented.
            if (this.alert_len > 0 && rec.record_type != TLS_RECORD_TYPE_ALERT)
                || (!this.hs_buf.is_empty() && rec.record_type != TLS_RECORD_TYPE_HANDSHAKE)
                || (this.ccs_len > 0 && rec.record_type != TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC)
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "interleaved TLS record during fragmented control message",
                )));
            }

            match rec.record_type {
                TLS_RECORD_TYPE_DATA => {
                    buf.advance(rec.len);
                    return Poll::Ready(Ok(()));
                }
                TLS_RECORD_TYPE_ALERT => {
                    let cur = this.alert_len as usize;
                    if cur + rec.len > this.alert_buf.len() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "oversized TLS alert record",
                        )));
                    }
                    this.alert_buf[cur..cur + rec.len].copy_from_slice(&dst[..rec.len]);
                    this.alert_len = (cur + rec.len) as u8;
                    if !rec.eor {
                        continue;
                    }
                    let alert = this.alert_buf;
                    let len = this.alert_len;
                    this.alert_len = 0;
                    if len == 2 && alert == CLOSE_NOTIFY_ALERT {
                        this.peer_closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS alert received: len={len} alert={alert:?}"),
                    )));
                }
                TLS_RECORD_TYPE_HANDSHAKE => {
                    if this.hs_buf.len() + rec.len > MAX_POST_HANDSHAKE_LEN {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "oversized post handshake TLS message",
                        )));
                    }
                    this.hs_buf.extend_from_slice(&dst[..rec.len]);
                    if !rec.eor {
                        continue;
                    }
                    let req = match this.hs_buf.as_slice() {
                        [24, 0, 0, 1, req @ (0 | 1)] => *req,
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected post handshake TLS message",
                            )));
                        }
                    };
                    this.hs_buf.clear();
                    let closed = this.handle_rx_key_update(cx, req)?;
                    if closed {
                        return Poll::Ready(Ok(()));
                    }
                }
                TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC => {
                    if this.ccs_seen || (this.ccs_len as usize) + rec.len > 1 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected TLS ChangeCipherSpec record",
                        )));
                    }
                    this.ccs_byte = dst[0];
                    this.ccs_len = 1;
                    if !rec.eor {
                        continue;
                    }
                    if this.ccs_byte != 1 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid TLS ChangeCipherSpec payload",
                        )));
                    }
                    this.ccs_len = 0;
                    this.ccs_seen = true;
                }
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type {other}"),
                    )));
                }
            }
        }
    }
}

impl<O: KtlsOps> caph_http::io::ReadReady for KtlsStream<O> {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.peer_closed {
            return Poll::Ready(Ok(()));
        }
        if self.wants_write()
            && let Poll::Ready(Err(e)) = self.poll_flush_tls_records(cx)
        {
            return Poll::Ready(Err(e));
        }
        self.ops.poll_read_ready(&self.io, cx)
    }
}

impl<O: KtlsOps> AsyncWrite for KtlsStream<O> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let slices = [IoSlice::new(buf)];
        self.get_mut().poll_write_vectored_ktls(cx, &slices)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_vectored_ktls(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_tls_records(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tx_closed {
            ready!(this.poll_flush_tls_records(cx))?;
        }
        if !this.close_sent {
            while (this.close_notify_off as usize) < CLOSE_NOTIFY_ALERT.len() {
                match ready!(this.ops.poll_send_record(
                    &this.io,
                    cx,
                    TLS_RECORD_TYPE_ALERT,
                    &CLOSE_NOTIFY_ALERT[this.close_notify_off as usize..],
                )) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        this.close_notify_off = (this.close_notify_off as usize + n) as u8;
                        this.written_to_io = this.written_to_io.saturating_add(n);
                    }
                    Err(e)
                        if this.peer_closed
                            && matches!(
                                e.kind(),
                                io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::NotConnected
                            ) =>
                    {
                        this.close_notify_off = CLOSE_NOTIFY_ALERT.len() as u8;
                        break;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            this.close_sent = true;
            this.tx_closed = true;
        }
        match ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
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

/// Async server TLS adapter over `rustls::server::UnbufferedServerConnection`,
/// used as a seamless zero drop fallback when a kTLS eligible handshake
/// negotiates TLS 1.2, an unsupported cipher, or encounters a `TCP_ULP` error.
pub struct UnbufferedServerTls<IO> {
    io: IO,
    conn: Box<UnbufferedServerConnection>,
    server_name: Option<String>,
    incoming_tls: Vec<u8>,
    incoming_plain: Vec<u8>,
    incoming_plain_off: usize,
    outgoing_tls: Vec<u8>,
    outgoing_tls_off: usize,
    buffer_limit: Option<usize>,
    read_eof: bool,
    peer_closed: bool,
    close_sent: bool,
    written_to_io: usize,
}

impl<IO> UnbufferedServerTls<IO> {
    pub(crate) fn new(
        io: IO,
        conn: Box<UnbufferedServerConnection>,
        server_name: Option<String>,
        incoming_tls: Vec<u8>,
        incoming_plain: Vec<u8>,
        outgoing_tls: Vec<u8>,
    ) -> Self {
        Self {
            io,
            conn,
            server_name,
            incoming_tls,
            incoming_plain,
            incoming_plain_off: 0,
            outgoing_tls,
            outgoing_tls_off: 0,
            buffer_limit: Some(DEFAULT_BUFFER_LIMIT),
            read_eof: false,
            peer_closed: false,
            close_sent: false,
            written_to_io: 0,
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.buffer_limit = limit;
    }

    #[inline]
    pub fn wants_write(&self) -> bool {
        self.outgoing_tls_off < self.outgoing_tls.len() || self.conn.wants_write()
    }

    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        std::mem::take(&mut self.written_to_io)
    }

    #[inline]
    fn outgoing_pending_len(&self) -> usize {
        self.outgoing_tls.len() - self.outgoing_tls_off
    }

    #[inline]
    fn incoming_plain_pending_len(&self) -> usize {
        self.incoming_plain.len() - self.incoming_plain_off
    }

    fn drain_control_records(&mut self) {
        loop {
            let status = self.conn.process_tls_records(&mut []);
            match status.state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    while let Some(Ok(rec)) = rt.next_record() {
                        self.incoming_plain.extend_from_slice(rec.payload);
                    }
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                }
                Ok(ConnectionState::Closed) => {
                    self.peer_closed = true;
                    break;
                }
                Ok(_) | Err(_) => break,
            }
        }
    }

    fn pump_incoming(&mut self) -> io::Result<()> {
        loop {
            let mut extra_discard = 0usize;
            let status = self.conn.process_tls_records(&mut self.incoming_tls);
            let discard = status.discard;
            let result = match status.state {
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    let mut err = None;
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(rec) => {
                                extra_discard += rec.discard;
                                self.incoming_plain.extend_from_slice(rec.payload);
                            }
                            Err(e) => {
                                err = Some(e);
                                break;
                            }
                        }
                    }
                    match err {
                        Some(e) => Err(e),
                        None => Ok(true),
                    }
                }
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                    Ok(true)
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    Ok(true)
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                    Ok(true)
                }
                Ok(ConnectionState::Closed) => {
                    self.peer_closed = true;
                    Ok(false)
                }
                Ok(ConnectionState::WriteTraffic(_)) | Ok(ConnectionState::BlockedHandshake) => {
                    Ok(false)
                }
                Ok(_) => Ok(false),
                Err(e) => Err(e),
            };
            let total_discard = (discard + extra_discard).min(self.incoming_tls.len());
            if total_discard > 0 {
                self.incoming_tls.drain(..total_discard);
            }
            match result {
                Ok(true) => continue,
                Ok(false) => return Ok(()),
                Err(e) => {
                    self.drain_control_records();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            }
        }
    }

    fn encrypt_chunk(&mut self, plain: &[u8]) -> io::Result<()> {
        if plain.is_empty() {
            return Ok(());
        }
        loop {
            let status = self.conn.process_tls_records(&mut []);
            match status.state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    while let Some(Ok(rec)) = rt.next_record() {
                        self.incoming_plain.extend_from_slice(rec.payload);
                    }
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                }
                Ok(ConnectionState::Closed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TLS connection is closed",
                    ));
                }
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    let old_len = self.outgoing_tls.len();
                    let mut need = plain.len() + 64;
                    loop {
                        self.outgoing_tls.resize(old_len + need, 0);
                        match wt.encrypt(plain, &mut self.outgoing_tls[old_len..]) {
                            Ok(written) => {
                                self.outgoing_tls.truncate(old_len + written);
                                break;
                            }
                            Err(EncryptError::InsufficientSize(err)) => {
                                need = err.required_size;
                            }
                            Err(EncryptError::EncryptExhausted) => {
                                self.outgoing_tls.truncate(old_len);
                                self.drain_control_records();
                                return Err(io::Error::other("TLS encrypter exhausted"));
                            }
                        }
                    }
                    self.drain_control_records();
                    return Ok(());
                }
                Ok(_) => {
                    return Err(io::Error::other("TLS connection cannot encrypt traffic"));
                }
                Err(e) => {
                    self.drain_control_records();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            }
        }
    }

    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.drain_control_records();
        let mut budget = match self.buffer_limit {
            Some(limit) => limit.saturating_sub(self.outgoing_pending_len()),
            None => usize::MAX,
        };
        if budget == 0 {
            return Ok(0);
        }

        let mut accepted = 0usize;
        let mut idx = 0usize;
        let mut off = 0usize;
        let mut coalesce = Vec::new();
        while idx < bufs.len() && budget > 0 {
            let slice = &bufs[idx][off..];
            if slice.is_empty() {
                idx += 1;
                off = 0;
                continue;
            }
            if coalesce.is_empty() && slice.len() >= TLS_MAX_RECORD_PAYLOAD.min(budget) {
                let take = slice.len().min(TLS_MAX_RECORD_PAYLOAD).min(budget);
                self.encrypt_chunk(&slice[..take])?;
                accepted += take;
                budget -= take;
                off += take;
                if off == bufs[idx].len() {
                    idx += 1;
                    off = 0;
                }
                continue;
            }
            let room = TLS_MAX_RECORD_PAYLOAD
                .saturating_sub(coalesce.len())
                .min(budget);
            let take = slice.len().min(room);
            coalesce.extend_from_slice(&slice[..take]);
            accepted += take;
            budget -= take;
            off += take;
            if off == bufs[idx].len() {
                idx += 1;
                off = 0;
            }
            if coalesce.len() == TLS_MAX_RECORD_PAYLOAD || budget == 0 {
                self.encrypt_chunk(&coalesce)?;
                coalesce.clear();
            }
        }
        if !coalesce.is_empty() {
            self.encrypt_chunk(&coalesce)?;
        }
        Ok(accepted)
    }

    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        loop {
            let status = self.conn.process_tls_records(&mut []);
            match status.state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    while let Some(Ok(rec)) = rt.next_record() {
                        self.incoming_plain.extend_from_slice(rec.payload);
                    }
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                }
                Ok(ConnectionState::WriteTraffic(wt)) => {
                    wt.refresh_traffic_keys().map_err(io::Error::other)?;
                    self.drain_control_records();
                    return Ok(());
                }
                Ok(_) => {
                    return Err(io::Error::other("cannot refresh TLS traffic keys"));
                }
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }

    fn queue_close_notify(&mut self) {
        if self.close_sent {
            return;
        }
        loop {
            let status = self.conn.process_tls_records(&mut []);
            match status.state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    while let Some(Ok(rec)) = rt.next_record() {
                        self.incoming_plain.extend_from_slice(rec.payload);
                    }
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                }
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    let old_len = self.outgoing_tls.len();
                    let mut need = 64usize;
                    loop {
                        self.outgoing_tls.resize(old_len + need, 0);
                        match wt.queue_close_notify(&mut self.outgoing_tls[old_len..]) {
                            Ok(written) => {
                                self.outgoing_tls.truncate(old_len + written);
                                break;
                            }
                            Err(EncryptError::InsufficientSize(err)) => {
                                need = err.required_size;
                            }
                            Err(EncryptError::EncryptExhausted) => {
                                self.outgoing_tls.truncate(old_len);
                                break;
                            }
                        }
                    }
                    break;
                }
                Ok(_) | Err(_) => break,
            }
        }
        self.close_sent = true;
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> UnbufferedServerTls<IO> {
    pub fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain_control_records();
        while self.outgoing_tls_off < self.outgoing_tls.len() {
            let n = ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.outgoing_tls[self.outgoing_tls_off..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.outgoing_tls_off += n;
            self.written_to_io = self.written_to_io.saturating_add(n);
        }
        if !self.outgoing_tls.is_empty() {
            self.outgoing_tls.clear();
            self.outgoing_tls_off = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write_slices(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let is_empty = bufs.iter().all(|s| s.is_empty());
        let mut retried = false;
        loop {
            let accepted = self.stage_write_vectored(bufs)?;
            match self.poll_flush_tls_records(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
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
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for UnbufferedServerTls<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.incoming_plain_off < this.incoming_plain.len() {
                let avail = &this.incoming_plain[this.incoming_plain_off..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                this.incoming_plain_off += take;
                if this.incoming_plain_off == this.incoming_plain.len() {
                    this.incoming_plain.clear();
                    this.incoming_plain_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.incoming_tls.is_empty()
                && let Err(e) = this.pump_incoming()
            {
                let _ = this.poll_flush_tls_records(cx);
                return Poll::Ready(Err(e));
            }
            if this.incoming_plain_off < this.incoming_plain.len() {
                continue;
            }
            if this.wants_write()
                && let Poll::Ready(Err(e)) = this.poll_flush_tls_records(cx)
            {
                return Poll::Ready(Err(e));
            }
            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection without TLS close_notify",
                )));
            }

            let old_len = this.incoming_tls.len();
            this.incoming_tls.resize(old_len + 8 * 1024, 0);
            let poll = {
                let mut read_buf = ReadBuf::new(&mut this.incoming_tls[old_len..]);
                Pin::new(&mut this.io)
                    .poll_read(cx, &mut read_buf)
                    .map_ok(|()| read_buf.filled().len())
            };
            match poll {
                Poll::Pending => {
                    this.incoming_tls.truncate(old_len);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.incoming_tls.truncate(old_len);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.incoming_tls.truncate(old_len);
                    this.read_eof = true;
                }
                Poll::Ready(Ok(n)) => {
                    this.incoming_tls.truncate(old_len + n);
                    if let Err(e) = this.pump_incoming() {
                        let _ = this.poll_flush_tls_records(cx);
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + caph_http::io::ReadReady> caph_http::io::ReadReady
    for UnbufferedServerTls<IO>
{
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.incoming_plain_pending_len() > 0 || self.peer_closed || self.read_eof {
            if self.wants_write()
                && let Poll::Ready(Err(e)) = self.poll_flush_tls_records(cx)
            {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(()));
        }
        if self.wants_write()
            && let Poll::Ready(Err(e)) = self.poll_flush_tls_records(cx)
        {
            return Poll::Ready(Err(e));
        }
        self.io.poll_read_ready(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for UnbufferedServerTls<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let slices = [IoSlice::new(buf)];
        self.get_mut().poll_write_slices(cx, &slices)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_tls_records(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_close_notify();
        let result = match ready!(this.poll_flush_tls_records(cx)) {
            Ok(()) => ready!(Pin::new(&mut this.io).poll_shutdown(cx)),
            Err(e) => Err(e),
        };
        match result {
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

/// Unified TCP server TLS stream backed by either buffered `rustls`, Linux
/// kTLS offload, or unbuffered `rustls` fallback.
pub struct ServerTcpTls {
    inner: ServerTcpTlsInner,
}

enum ServerTcpTlsInner {
    Rustls(Box<ServerTls<TcpStream>>),
    Ktls(KtlsStream),
    Unbuffered(UnbufferedServerTls<TcpStream>),
}

impl ServerTcpTls {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.inner {
            ServerTcpTlsInner::Rustls(s) => s.alpn_protocol(),
            ServerTcpTlsInner::Ktls(s) => s.alpn_protocol(),
            ServerTcpTlsInner::Unbuffered(s) => s.alpn_protocol(),
        }
    }

    pub fn server_name(&self) -> Option<&str> {
        match &self.inner {
            ServerTcpTlsInner::Rustls(s) => s.server_name(),
            ServerTcpTlsInner::Ktls(s) => s.server_name(),
            ServerTcpTlsInner::Unbuffered(s) => s.server_name(),
        }
    }

    pub fn get_ref(&self) -> &TcpStream {
        match &self.inner {
            ServerTcpTlsInner::Rustls(s) => s.get_ref(),
            ServerTcpTlsInner::Ktls(s) => s.get_ref(),
            ServerTcpTlsInner::Unbuffered(s) => s.get_ref(),
        }
    }

    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        match &mut self.inner {
            ServerTcpTlsInner::Rustls(s) => s.set_buffer_limit(limit),
            ServerTcpTlsInner::Ktls(s) => s.set_buffer_limit(limit),
            ServerTcpTlsInner::Unbuffered(s) => s.set_buffer_limit(limit),
        }
    }

    #[inline]
    pub fn wants_write(&self) -> bool {
        match &self.inner {
            ServerTcpTlsInner::Rustls(s) => s.wants_write(),
            ServerTcpTlsInner::Ktls(s) => s.wants_write(),
            ServerTcpTlsInner::Unbuffered(s) => s.wants_write(),
        }
    }

    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match &mut self.inner {
            ServerTcpTlsInner::Rustls(s) => s.stage_write_vectored(bufs),
            ServerTcpTlsInner::Ktls(s) => s.stage_write_vectored(bufs),
            ServerTcpTlsInner::Unbuffered(s) => s.stage_write_vectored(bufs),
        }
    }

    pub fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ServerTcpTlsInner::Rustls(s) => s.poll_flush_tls_records(cx),
            ServerTcpTlsInner::Ktls(s) => s.poll_flush_tls_records(cx),
            ServerTcpTlsInner::Unbuffered(s) => s.poll_flush_tls_records(cx),
        }
    }

    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        match &mut self.inner {
            ServerTcpTlsInner::Rustls(s) => s.take_written_bytes(),
            ServerTcpTlsInner::Ktls(s) => s.take_written_bytes(),
            ServerTcpTlsInner::Unbuffered(s) => s.take_written_bytes(),
        }
    }

    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        match &mut self.inner {
            ServerTcpTlsInner::Rustls(s) => s.refresh_traffic_keys(),
            ServerTcpTlsInner::Ktls(s) => s.refresh_traffic_keys(),
            ServerTcpTlsInner::Unbuffered(s) => s.refresh_traffic_keys(),
        }
    }

    /// Returns `true` when symmetric encryption and decryption are offloaded to
    /// Linux kTLS on the underlying TCP socket.
    #[inline]
    pub fn is_ktls(&self) -> bool {
        matches!(self.inner, ServerTcpTlsInner::Ktls(_))
    }

    /// Direct vectored `sendmsg` fast path on kTLS streams (updating
    /// `written_to_io` and `tx_records` with proactive key updates before
    /// [`KEY_UPDATE_RECORD_LIMIT`]). Falls back to `AsyncWrite::poll_write_vectored`
    /// on non kTLS variants.
    pub fn poll_write_vectored_ktls(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            ServerTcpTlsInner::Ktls(s) => s.poll_write_vectored_ktls(cx, bufs),
            ServerTcpTlsInner::Rustls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            ServerTcpTlsInner::Unbuffered(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }
}

impl AsyncRead for ServerTcpTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            ServerTcpTlsInner::Rustls(s) => Pin::new(s).poll_read(cx, buf),
            ServerTcpTlsInner::Ktls(s) => Pin::new(s).poll_read(cx, buf),
            ServerTcpTlsInner::Unbuffered(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl caph_http::io::ReadReady for ServerTcpTls {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ServerTcpTlsInner::Rustls(s) => s.poll_read_ready(cx),
            ServerTcpTlsInner::Ktls(s) => s.poll_read_ready(cx),
            ServerTcpTlsInner::Unbuffered(s) => s.poll_read_ready(cx),
        }
    }
}

impl AsyncWrite for ServerTcpTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            ServerTcpTlsInner::Rustls(s) => Pin::new(s).poll_write(cx, buf),
            ServerTcpTlsInner::Ktls(s) => Pin::new(s).poll_write(cx, buf),
            ServerTcpTlsInner::Unbuffered(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            ServerTcpTlsInner::Rustls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            ServerTcpTlsInner::Ktls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            ServerTcpTlsInner::Unbuffered(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            ServerTcpTlsInner::Rustls(s) => Pin::new(s).poll_flush(cx),
            ServerTcpTlsInner::Ktls(s) => Pin::new(s).poll_flush(cx),
            ServerTcpTlsInner::Unbuffered(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            ServerTcpTlsInner::Rustls(s) => Pin::new(s).poll_shutdown(cx),
            ServerTcpTlsInner::Ktls(s) => Pin::new(s).poll_shutdown(cx),
            ServerTcpTlsInner::Unbuffered(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Completes a server TLS handshake on a TCP socket, upgrading to Linux kTLS
/// automatically when supported by the running kernel and enabled on `config`.
pub async fn accept_tcp(io: TcpStream, config: Arc<ServerConfig>) -> io::Result<ServerTcpTls> {
    accept_tcp_with_prefix(io, &[], config).await
}

/// Completes a server TLS handshake on a TCP socket after feeding already read
/// `prefix` bytes (such as a Stage 1 `ClientHello`), upgrading to Linux kTLS
/// when supported by the kernel and enabled on `config`.
pub async fn accept_tcp_with_prefix(
    io: TcpStream,
    prefix: &[u8],
    config: Arc<ServerConfig>,
) -> io::Result<ServerTcpTls> {
    let cap = support();
    if cap.enabled && config.enable_secret_extraction {
        let inner = accept_tcp_unbuffered_with_ops(io, prefix, config, cap, SysKtlsOps).await?;
        return Ok(ServerTcpTls { inner });
    }
    let stream = Box::pin(accept_with_prefix(io, prefix, config)).await?;
    Ok(ServerTcpTls {
        inner: ServerTcpTlsInner::Rustls(Box::new(stream)),
    })
}

enum UnbufferedHandshakeOutcome<O: KtlsOps> {
    Ktls(KtlsStream<O>),
    Unbuffered(UnbufferedServerTls<TcpStream>),
}

async fn accept_tcp_unbuffered_with_ops(
    io: TcpStream,
    prefix: &[u8],
    config: Arc<ServerConfig>,
    cap: KtlsSupport,
    ops: SysKtlsOps,
) -> io::Result<ServerTcpTlsInner> {
    match accept_unbuffered_generic(io, prefix, config, cap, ops).await? {
        UnbufferedHandshakeOutcome::Ktls(s) => Ok(ServerTcpTlsInner::Ktls(s)),
        UnbufferedHandshakeOutcome::Unbuffered(s) => Ok(ServerTcpTlsInner::Unbuffered(s)),
    }
}

async fn accept_unbuffered_generic<O: KtlsOps>(
    mut io: TcpStream,
    prefix: &[u8],
    config: Arc<ServerConfig>,
    cap: KtlsSupport,
    ops: O,
) -> io::Result<UnbufferedHandshakeOutcome<O>> {
    let mut conn = Box::new(UnbufferedServerConnection::new(config).map_err(io::Error::other)?);
    let mut incoming_tls = Vec::with_capacity(4096);
    let mut outgoing_tls = Vec::with_capacity(4096);
    let mut incoming_plain = Vec::new();
    let mut sni_parser = ClientHelloSniParser::new();
    let mut prefix_pos = 0usize;

    'handshake: loop {
        loop {
            let mut extra_discard = 0usize;
            let status = conn.process_tls_records(&mut incoming_tls);
            let discard = status.discard;
            enum Step {
                Continue,
                NeedRecord,
                Transmit,
                HandshakeDone,
                Failed(rustls::Error),
            }
            let step = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut outgoing_tls);
                    Step::Continue
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    // Flush all encoded handshake bytes (including NewSessionTickets)
                    // before signaling done to rustls.
                    tx.done();
                    Step::Transmit
                }
                Ok(ConnectionState::BlockedHandshake) => Step::NeedRecord,
                Ok(ConnectionState::WriteTraffic(_)) => {
                    if conn.is_handshaking() {
                        // TLS 1.3 0.5 RTT: server flight sent, ClientFinished still pending.
                        Step::NeedRecord
                    } else {
                        Step::HandshakeDone
                    }
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    let mut err = None;
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(rec) => {
                                extra_discard += rec.discard;
                                incoming_plain.extend_from_slice(rec.payload);
                            }
                            Err(e) => {
                                err = Some(e);
                                break;
                            }
                        }
                    }
                    match err {
                        Some(e) => Step::Failed(e),
                        None => Step::Continue,
                    }
                }
                Ok(ConnectionState::ReadEarlyData(mut rt)) => {
                    let mut err = None;
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(rec) => {
                                extra_discard += rec.discard;
                                incoming_plain.extend_from_slice(rec.payload);
                            }
                            Err(e) => {
                                err = Some(e);
                                break;
                            }
                        }
                    }
                    match err {
                        Some(e) => Step::Failed(e),
                        None => Step::Continue,
                    }
                }
                Ok(ConnectionState::PeerClosed) | Ok(ConnectionState::Closed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed during TLS handshake",
                    ));
                }
                Ok(_) => Step::NeedRecord,
                Err(e) => Step::Failed(e),
            };
            let total_discard = (discard + extra_discard).min(incoming_tls.len());
            if total_discard > 0 {
                incoming_tls.drain(..total_discard);
            }
            match step {
                Step::Continue => continue,
                Step::Transmit => {
                    write_all_to_io(&mut io, &mut outgoing_tls).await?;
                    continue;
                }
                Step::NeedRecord => break,
                Step::HandshakeDone => {
                    if !outgoing_tls.is_empty() {
                        write_all_to_io(&mut io, &mut outgoing_tls).await?;
                    }
                    break 'handshake;
                }
                Step::Failed(err) => {
                    best_effort_flush_handshake_alert(&mut io, &mut conn, &mut outgoing_tls).await;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                }
            }
        }

        read_one_tls_record(
            &mut io,
            prefix,
            &mut prefix_pos,
            &mut incoming_tls,
            &mut sni_parser,
        )
        .await?;
    }

    let server_name = sni_parser.take_sni();
    let leftover_prefix = prefix_pos < prefix.len();
    let eligible = !leftover_prefix
        && incoming_tls.is_empty()
        && incoming_plain.is_empty()
        && outgoing_tls.is_empty()
        && suite_supported(cap, conn.protocol_version(), conn.negotiated_cipher_suite());

    if eligible {
        let fd = io.as_raw_fd();
        if ops.set_tcp_ulp_tls(fd).is_ok() {
            let alpn = conn.alpn_protocol().map(|p| p.to_vec());
            let (secrets, kernel_conn) = (*conn)
                .dangerous_into_kernel_connection()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let tx_info = crypto_info_from_secrets(secrets.tx.0, &secrets.tx.1)?;
            let rx_info = crypto_info_from_secrets(secrets.rx.0, &secrets.rx.1)?;
            ops.set_tls_crypto(fd, TlsDirection::Tx, &tx_info)?;
            ops.set_tls_crypto(fd, TlsDirection::Rx, &rx_info)?;
            return Ok(UnbufferedHandshakeOutcome::Ktls(KtlsStream::new(
                io,
                kernel_conn,
                ops,
                alpn,
                server_name,
                cap.supports_rekey,
                secrets.tx.0,
            )));
        }
    }

    if leftover_prefix {
        incoming_tls.extend_from_slice(&prefix[prefix_pos..]);
    }
    Ok(UnbufferedHandshakeOutcome::Unbuffered(
        UnbufferedServerTls::new(
            io,
            conn,
            server_name,
            incoming_tls,
            incoming_plain,
            outgoing_tls,
        ),
    ))
}

fn encode_into_vec(
    enc: &mut rustls::unbuffered::EncodeTlsData<'_, ServerConnectionData>,
    outgoing_tls: &mut Vec<u8>,
) {
    let old_len = outgoing_tls.len();
    let mut need = 1024usize;
    loop {
        outgoing_tls.resize(old_len + need, 0);
        match enc.encode(&mut outgoing_tls[old_len..]) {
            Ok(written) => {
                outgoing_tls.truncate(old_len + written);
                return;
            }
            Err(EncodeError::InsufficientSize(err)) => {
                need = err.required_size;
            }
            Err(EncodeError::AlreadyEncoded) => {
                outgoing_tls.truncate(old_len);
                return;
            }
        }
    }
}

async fn write_all_to_io<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    outgoing_tls: &mut Vec<u8>,
) -> io::Result<()> {
    let mut off = 0usize;
    while off < outgoing_tls.len() {
        let n = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, &outgoing_tls[off..])).await?;
        if n == 0 {
            outgoing_tls.drain(..off);
            return Err(io::ErrorKind::WriteZero.into());
        }
        off += n;
    }
    outgoing_tls.clear();
    Ok(())
}

async fn best_effort_flush_handshake_alert<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    conn: &mut UnbufferedServerConnection,
    outgoing_tls: &mut Vec<u8>,
) {
    loop {
        let status = conn.process_tls_records(&mut []);
        match status.state {
            Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                encode_into_vec(&mut enc, outgoing_tls);
            }
            Ok(ConnectionState::TransmitTlsData(tx)) => {
                tx.done();
                let _ = write_all_to_io(io, outgoing_tls).await;
            }
            _ => break,
        }
    }
    if !outgoing_tls.is_empty() {
        let _ = write_all_to_io(io, outgoing_tls).await;
    }
}

async fn read_exact_prefix_or_io<IO: AsyncRead + Unpin>(
    io: &mut IO,
    prefix: &[u8],
    prefix_pos: &mut usize,
    dst: &mut Vec<u8>,
    count: usize,
) -> io::Result<()> {
    let mut remaining = count;
    if *prefix_pos < prefix.len() {
        let take = remaining.min(prefix.len() - *prefix_pos);
        dst.extend_from_slice(&prefix[*prefix_pos..*prefix_pos + take]);
        *prefix_pos += take;
        remaining -= take;
    }
    if remaining == 0 {
        return Ok(());
    }
    let start = dst.len();
    dst.resize(start + remaining, 0);
    let mut filled = 0usize;
    while filled < remaining {
        let n = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut dst[start + filled..start + remaining]);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read_buf))?;
            Poll::Ready(Ok::<usize, io::Error>(read_buf.filled().len()))
        })
        .await?;
        if n == 0 {
            dst.truncate(start + filled);
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during TLS handshake",
            ));
        }
        filled += n;
    }
    Ok(())
}

async fn read_one_tls_record<IO: AsyncRead + Unpin>(
    io: &mut IO,
    prefix: &[u8],
    prefix_pos: &mut usize,
    incoming_tls: &mut Vec<u8>,
    sni_parser: &mut ClientHelloSniParser,
) -> io::Result<()> {
    let record_start = incoming_tls.len();
    read_exact_prefix_or_io(io, prefix, prefix_pos, incoming_tls, 5).await?;
    let typ = incoming_tls[record_start];
    let ver_major = incoming_tls[record_start + 1];
    let payload_len = u16::from_be_bytes([
        incoming_tls[record_start + 3],
        incoming_tls[record_start + 4],
    ]) as usize;

    let valid_type = matches!(
        typ,
        TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC
            | TLS_RECORD_TYPE_ALERT
            | TLS_RECORD_TYPE_HANDSHAKE
            | TLS_RECORD_TYPE_DATA
    );
    if !valid_type
        || ver_major != 0x03
        || (typ != TLS_RECORD_TYPE_DATA && payload_len == 0)
        || payload_len > MAX_TLS_RECORD_PAYLOAD
    {
        return Ok(());
    }
    if incoming_tls.len() + payload_len > MAX_HANDSHAKE_BUF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake buffer limit exceeded",
        ));
    }

    read_exact_prefix_or_io(io, prefix, prefix_pos, incoming_tls, payload_len).await?;
    if typ == TLS_RECORD_TYPE_HANDSHAKE {
        sni_parser.feed_handshake_record(&incoming_tls[record_start + 5..]);
    }
    Ok(())
}

pub(crate) fn suite_supported(
    cap: KtlsSupport,
    version: Option<ProtocolVersion>,
    suite: Option<SupportedCipherSuite>,
) -> bool {
    if !cap.enabled || version != Some(ProtocolVersion::TLSv1_3) {
        return false;
    }
    match suite.map(|s| s.suite()) {
        Some(CipherSuite::TLS13_AES_128_GCM_SHA256) => cap.aes_128_gcm,
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384) => cap.aes_256_gcm,
        Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => cap.chacha20_poly1305,
        _ => false,
    }
}

pub(crate) fn crypto_info_from_secrets(
    seq: u64,
    secrets: &ConnectionTrafficSecrets,
) -> io::Result<KtlsCryptoInfo> {
    let rec_seq = seq.to_be_bytes();
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let key_bytes: [u8; 16] = key.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid AES 128 GCM key length")
            })?;
            let iv_all: [u8; 12] = iv.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid AES 128 GCM IV length")
            })?;
            let salt: [u8; 4] = iv_all[..4].try_into().unwrap();
            let explicit_iv: [u8; 8] = iv_all[4..12].try_into().unwrap();
            Ok(KtlsCryptoInfo::AesGcm128(
                Tls12CryptoInfoAesGcm128::new_tls13(explicit_iv, key_bytes, salt, rec_seq),
            ))
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key_bytes: [u8; 32] = key.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid AES 256 GCM key length")
            })?;
            let iv_all: [u8; 12] = iv.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid AES 256 GCM IV length")
            })?;
            let salt: [u8; 4] = iv_all[..4].try_into().unwrap();
            let explicit_iv: [u8; 8] = iv_all[4..12].try_into().unwrap();
            Ok(KtlsCryptoInfo::AesGcm256(
                Tls12CryptoInfoAesGcm256::new_tls13(explicit_iv, key_bytes, salt, rec_seq),
            ))
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let key_bytes: [u8; 32] = key.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid ChaCha20 key length")
            })?;
            let iv_all: [u8; 12] = iv.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid ChaCha20 IV length")
            })?;
            Ok(KtlsCryptoInfo::ChaCha20Poly1305(
                Tls12CryptoInfoChaCha20Poly1305::new_tls13(iv_all, key_bytes, rec_seq),
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported kTLS cipher suite",
        )),
    }
}

struct ClientHelloSniParser {
    done: bool,
    buf: Vec<u8>,
    sni: Option<String>,
}

impl ClientHelloSniParser {
    const fn new() -> Self {
        Self {
            done: false,
            buf: Vec::new(),
            sni: None,
        }
    }

    fn feed_handshake_record(&mut self, fragment: &[u8]) {
        if self.done || fragment.is_empty() {
            return;
        }
        // Fast zero allocation path when the entire ClientHello fits in one TLS record.
        if self.buf.is_empty() && fragment.len() >= 4 {
            if fragment[0] != 0x01 {
                self.done = true;
                return;
            }
            let body_len = ((fragment[1] as usize) << 16)
                | ((fragment[2] as usize) << 8)
                | fragment[3] as usize;
            let total = 4usize.saturating_add(body_len);
            if total > MAX_CLIENT_HELLO_SNI_BUF {
                self.done = true;
                return;
            }
            if fragment.len() >= total {
                self.sni = parse_sni_from_client_hello_body(&fragment[4..total]);
                self.done = true;
                return;
            }
        }
        if self.buf.len() + fragment.len() > MAX_CLIENT_HELLO_SNI_BUF {
            self.buf.clear();
            self.done = true;
            return;
        }
        self.buf.extend_from_slice(fragment);
        if self.buf.len() < 4 {
            return;
        }
        if self.buf[0] != 0x01 {
            self.buf.clear();
            self.done = true;
            return;
        }
        let body_len =
            ((self.buf[1] as usize) << 16) | ((self.buf[2] as usize) << 8) | self.buf[3] as usize;
        let total = 4usize.saturating_add(body_len);
        if total > MAX_CLIENT_HELLO_SNI_BUF {
            self.buf.clear();
            self.done = true;
            return;
        }
        if self.buf.len() >= total {
            self.sni = parse_sni_from_client_hello_body(&self.buf[4..total]);
            self.buf.clear();
            self.buf.shrink_to_fit();
            self.done = true;
        }
    }

    fn take_sni(&mut self) -> Option<String> {
        self.sni.take()
    }
}

fn parse_sni_from_client_hello_body(body: &[u8]) -> Option<String> {
    // legacy_version (2) + random (32)
    let mut pos = 34usize;
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    let cs_hi = *body.get(pos)?;
    let cs_lo = *body.get(pos + 1)?;
    let cs_len = u16::from_be_bytes([cs_hi, cs_lo]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    if pos == body.len() {
        return None;
    }
    let ext_hi = *body.get(pos)?;
    let ext_lo = *body.get(pos + 1)?;
    let exts_len = u16::from_be_bytes([ext_hi, ext_lo]) as usize;
    pos = pos.checked_add(2)?;
    let mut exts = body.get(pos..pos.checked_add(exts_len)?)?;

    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let ext_data = exts.get(4..4 + ext_len)?;
        exts = &exts[4 + ext_len..];
        if ext_type != 0x0000 {
            continue;
        }
        if ext_data.len() < 2 {
            return None;
        }
        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
        let mut list = ext_data.get(2..2 + list_len)?;
        while list.len() >= 3 {
            let name_type = list[0];
            let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
            let name_bytes = list.get(3..3 + name_len)?;
            list = &list[3 + name_len..];
            if name_type == 0x00 {
                let raw = std::str::from_utf8(name_bytes).ok()?;
                let dns = DnsName::try_from(raw.to_owned()).ok()?;
                return Some(dns.to_lowercase_owned().as_ref().to_owned());
            }
        }
        return None;
    }
    None
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
        task::Waker,
        time::Duration,
    };

    use caph_http::io::{
        ReadReady, flush, join, read_buf, shutdown, write_all, write_all_vectored,
    };
    use rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };
    use tokio::net::TcpListener;

    use super::*;
    use crate::{CertStore, Certs, config, connect, selfsigned, store::certified_key};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    fn make_configs(
        enable_secret_extraction: bool,
        tls12_only_client: bool,
    ) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let store = Arc::new(CertStore::new());
        let issued = selfsigned::generate(&["ktls.test"], Duration::from_secs(3600), &[]).unwrap();
        let cert = CertificateDer::from(issued.cert_der);
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let key = certified_key(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8)),
        )
        .unwrap();
        let mut certs = Certs::default();
        certs.insert("ktls.test", key);
        store.replace_files(certs);

        let mut server =
            ServerConfig::builder_with_provider(Arc::new(config::server_crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(store);
        server.ignore_client_order = true;
        server.enable_secret_extraction = enable_secret_extraction;
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let client = if tls12_only_client {
            let mut cfg =
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        } else {
            config::client_config(roots, &[b"h2", b"http/1.1"]).unwrap()
        };
        (Arc::new(server), client)
    }

    #[derive(Debug)]
    enum MockRxItem {
        Record {
            record_type: u8,
            data: Vec<u8>,
            eor: bool,
            ctrunc: bool,
        },
        Err(i32),
        Pending,
    }

    #[derive(Default)]
    struct MockState {
        ulp_fail: bool,
        ulp_calls: usize,
        crypto_calls: Vec<(TlsDirection, u16, u16, [u8; 8])>,
        fail_tx_rekey_ebusy: bool,
        fail_rx_rekey_ebusy: bool,
        rx_queue: VecDeque<MockRxItem>,
        sent_control: Vec<(u8, Vec<u8>)>,
        sent_data: Vec<u8>,
        tx_chunk_limit: Option<usize>,
        tx_pending_once: bool,
        rx_read_ready: bool,
    }

    #[derive(Clone, Default)]
    struct MockKtlsOps {
        state: Arc<Mutex<MockState>>,
    }

    impl KtlsOps for MockKtlsOps {
        fn set_tcp_ulp_tls(&self, _fd: RawFd) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            st.ulp_calls += 1;
            if st.ulp_fail {
                return Err(io::Error::from_raw_os_error(2)); // ENOENT
            }
            Ok(())
        }

        fn set_tls_crypto(
            &self,
            _fd: RawFd,
            dir: TlsDirection,
            info: &KtlsCryptoInfo,
        ) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            let (ver, cipher, seq) = match info {
                KtlsCryptoInfo::AesGcm128(s) => (s.info.version, s.info.cipher_type, s.rec_seq),
                KtlsCryptoInfo::AesGcm256(s) => (s.info.version, s.info.cipher_type, s.rec_seq),
                KtlsCryptoInfo::ChaCha20Poly1305(s) => {
                    (s.info.version, s.info.cipher_type, s.rec_seq)
                }
            };
            let prev_same_dir = st
                .crypto_calls
                .iter()
                .filter(|(d, _, _, _)| *d == dir)
                .count();
            if prev_same_dir >= 1 {
                if dir == TlsDirection::Tx && st.fail_tx_rekey_ebusy {
                    return Err(io::Error::from_raw_os_error(16)); // EBUSY
                }
                if dir == TlsDirection::Rx && st.fail_rx_rekey_ebusy {
                    return Err(io::Error::from_raw_os_error(16)); // EBUSY
                }
            }
            st.crypto_calls.push((dir, ver, cipher, seq));
            Ok(())
        }

        fn send_tls_record(
            &self,
            _fd: RawFd,
            record_type: u8,
            payload: &[u8],
        ) -> io::Result<usize> {
            let mut st = self.state.lock().unwrap();
            if st.tx_pending_once {
                st.tx_pending_once = false;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let take = st
                .tx_chunk_limit
                .map_or(payload.len(), |lim| payload.len().min(lim));
            st.sent_control
                .push((record_type, payload[..take].to_vec()));
            Ok(take)
        }

        fn recv_tls_record(&self, _fd: RawFd, buf: &mut [u8]) -> io::Result<KtlsRecv> {
            let mut st = self.state.lock().unwrap();
            match st.rx_queue.pop_front() {
                Some(MockRxItem::Record {
                    record_type,
                    data,
                    eor,
                    ctrunc,
                }) => {
                    let take = data.len().min(buf.len());
                    buf[..take].copy_from_slice(&data[..take]);
                    let all_consumed = take == data.len();
                    if !all_consumed {
                        st.rx_queue.push_front(MockRxItem::Record {
                            record_type,
                            data: data[take..].to_vec(),
                            eor,
                            ctrunc,
                        });
                    }
                    Ok(KtlsRecv {
                        len: take,
                        record_type,
                        eor: all_consumed && eor,
                        ctrunc,
                    })
                }
                Some(MockRxItem::Err(errno)) => Err(io::Error::from_raw_os_error(errno)),
                Some(MockRxItem::Pending) | None => Err(io::ErrorKind::WouldBlock.into()),
            }
        }

        fn send_vectored_nonblocking(
            &self,
            _fd: RawFd,
            slices: &[IoSlice<'_>],
        ) -> io::Result<usize> {
            let mut st = self.state.lock().unwrap();
            if st.tx_pending_once {
                st.tx_pending_once = false;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut budget = st.tx_chunk_limit.unwrap_or(usize::MAX);
            let mut wrote = 0usize;
            for slice in slices {
                let take = slice.len().min(budget);
                st.sent_data.extend_from_slice(&slice[..take]);
                wrote += take;
                budget -= take;
                if budget == 0 {
                    break;
                }
            }
            Ok(wrote)
        }

        fn poll_read_ready(&self, _io: &TcpStream, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.state.lock().unwrap().rx_read_ready {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn poll_recv_record(
            &self,
            io: &TcpStream,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<KtlsRecv>> {
            match self.recv_tls_record(io.as_raw_fd(), buf) {
                Ok(rec) => Poll::Ready(Ok(rec)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            }
        }

        fn poll_send_record(
            &self,
            io: &TcpStream,
            _cx: &mut Context<'_>,
            record_type: u8,
            payload: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.send_tls_record(io.as_raw_fd(), record_type, payload) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            }
        }

        fn poll_send_vectored(
            &self,
            io: &TcpStream,
            _cx: &mut Context<'_>,
            slices: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            match self.send_vectored_nonblocking(io.as_raw_fd(), slices) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            }
        }
    }

    fn all_ktls_support(supports_rekey: bool) -> KtlsSupport {
        KtlsSupport {
            enabled: true,
            aes_128_gcm: true,
            aes_256_gcm: true,
            chacha20_poly1305: true,
            supports_rekey,
        }
    }

    async fn mock_ktls_stream(
        supports_rekey: bool,
        ops: MockKtlsOps,
    ) -> (KtlsStream<MockKtlsOps>, crate::ClientTls<TcpStream>) {
        let (server_cfg, client_cfg) = make_configs(true, false);
        let (client_io, server_io) = tcp_pair().await;
        let (server_res, client_res) = join(
            accept_unbuffered_generic(
                server_io,
                &[],
                server_cfg,
                all_ktls_support(supports_rekey),
                ops,
            ),
            connect(
                client_io,
                client_cfg,
                ServerName::try_from("ktls.test").unwrap(),
            ),
        )
        .await;
        let ktls = match server_res.unwrap() {
            UnbufferedHandshakeOutcome::Ktls(s) => s,
            UnbufferedHandshakeOutcome::Unbuffered(_) => panic!("expected mock kTLS upgrade"),
        };
        (ktls, client_res.unwrap())
    }

    #[test]
    fn types_are_send_unpin_and_accept_future_is_compact() {
        fn assert_send_unpin<T: Send + Unpin + 'static>() {}
        assert_send_unpin::<ServerTcpTls>();
        assert_send_unpin::<KtlsStream>();
        assert_send_unpin::<UnbufferedServerTls<TcpStream>>();

        block_on(async {
            let (server_cfg, _) = make_configs(true, false);
            let (_c, s) = tcp_pair().await;
            let fut = accept_tcp_with_prefix(s, &[], Arc::clone(&server_cfg));
            let size = std::mem::size_of_val(&fut);
            assert!(
                size <= 1024,
                "accept_tcp_with_prefix future must stay compact (heap scratch), got {size} B"
            );
            drop(fut);
            let (_c2, s2) = tcp_pair().await;
            let unbuf_fut = accept_unbuffered_generic(
                s2,
                &[],
                server_cfg,
                all_ktls_support(true),
                MockKtlsOps::default(),
            );
            let unbuf_size = std::mem::size_of_val(&unbuf_fut);
            assert!(
                unbuf_size <= 1024,
                "unbuffered kTLS handshake future must stay compact, got {unbuf_size} B"
            );
        });
    }

    #[test]
    fn client_hello_sni_parser_handles_single_fragmented_uppercase_ip_and_missing() {
        let build_ch = |sni: Option<&str>| -> Vec<u8> {
            let mut cfg =
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth();
            cfg.enable_sni = sni.is_some();
            let name = ServerName::try_from(sni.unwrap_or("ignored.test").to_owned()).unwrap();
            let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
            let mut wire = Vec::new();
            conn.write_tls(&mut wire).unwrap();
            wire
        };

        // Single record ClientHello with uppercase SNI normalizes to lowercase.
        let wire = build_ch(Some("API.Ktls.TEST"));
        let mut p = ClientHelloSniParser::new();
        p.feed_handshake_record(&wire[5..]);
        assert_eq!(p.take_sni().as_deref(), Some("api.ktls.test"));

        // Fragmented across two TLS handshake records.
        let mut p2 = ClientHelloSniParser::new();
        let payload = &wire[5..];
        let mid = payload.len() / 2;
        p2.feed_handshake_record(&payload[..mid]);
        assert_eq!(p2.take_sni(), None);
        p2.feed_handshake_record(&payload[mid..]);
        assert_eq!(p2.take_sni().as_deref(), Some("api.ktls.test"));

        // Missing SNI returns None.
        let no_sni = build_ch(None);
        let mut p3 = ClientHelloSniParser::new();
        p3.feed_handshake_record(&no_sni[5..]);
        assert_eq!(p3.take_sni(), None);

        // Literal IP address inside SNI returns None (matching rustls RFC 6066 handling).
        let mut ip_p = ClientHelloSniParser::new();
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // sid
        body.extend_from_slice(&[0, 2, 0x13, 0x01]); // suites
        body.extend_from_slice(&[1, 0]); // comp
        let host = b"127.0.0.1";
        let list_len = (3 + host.len()) as u16;
        let ext_len = 2 + list_len;
        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![
            0x01,
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);
        ip_p.feed_handshake_record(&hs);
        assert_eq!(ip_p.take_sni(), None);
    }

    #[test]
    fn unbuffered_handshake_preserves_pipelined_h2_preface_and_upgrades_to_ktls() {
        block_on(async {
            let (server_cfg, client_cfg) = make_configs(true, false);
            let (client_io, server_io) = tcp_pair().await;
            let ops = MockKtlsOps::default();
            let state = Arc::clone(&ops.state);

            let h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            let client_task = tokio::spawn(async move {
                let mut client = connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("ktls.test").unwrap(),
                )
                .await
                .unwrap();
                // Immediately pipeline the HTTP/2 preface right after ClientFinished.
                write_all(&mut client, h2_preface).await.unwrap();
                flush(&mut client).await.unwrap();
                client
            });

            let outcome =
                accept_unbuffered_generic(server_io, &[], server_cfg, all_ktls_support(true), ops)
                    .await
                    .unwrap();
            let _client = client_task.await.unwrap();

            let ktls = match outcome {
                UnbufferedHandshakeOutcome::Ktls(k) => k,
                UnbufferedHandshakeOutcome::Unbuffered(_) => panic!("expected kTLS upgrade"),
            };
            assert_eq!(ktls.server_name(), Some("ktls.test"));
            assert_eq!(ktls.alpn_protocol(), Some(&b"h2"[..]));

            {
                let st = state.lock().unwrap();
                assert_eq!(st.ulp_calls, 1);
                assert_eq!(st.crypto_calls.len(), 2);
                assert_eq!(st.crypto_calls[0].0, TlsDirection::Tx);
                assert_eq!(st.crypto_calls[0].1, caph_sys::ktls::TLS_1_3_VERSION);
                assert_eq!(st.crypto_calls[0].2, caph_sys::ktls::TLS_CIPHER_AES_GCM_128);
                assert_eq!(st.crypto_calls[1].0, TlsDirection::Rx);
                assert_eq!(st.crypto_calls[1].3, 0u64.to_be_bytes());
            }

            // CRITICAL: the pipelined HTTP/2 preface ciphertext MUST still sit
            // unread in the kernel TCP recv queue (0 bytes over read during handshake).
            let mut peek = [0u8; 64];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                match ktls.get_ref().try_read(&mut peek) {
                    Ok(n) => {
                        assert!(
                            n >= 5,
                            "expected full encrypted H2 preface record in TCP queue"
                        );
                        assert_eq!(
                            peek[0], TLS_RECORD_TYPE_DATA,
                            "pipelined record must be untouched TLS 1.3 ciphertext"
                        );
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(tokio::time::Instant::now() < deadline);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(e) => panic!("unexpected try_read error: {e}"),
                }
            }
        });
    }

    #[test]
    fn unbuffered_handshake_falls_back_cleanly_on_tls12_and_ulp_failure() {
        block_on(async {
            // Case 1: TLS 1.2 client -> falls back cleanly to UnbufferedServerTls.
            let (server_cfg, client12_cfg) = make_configs(true, true);
            let (client_io, server_io) = tcp_pair().await;
            let ops = MockKtlsOps::default();
            let state = Arc::clone(&ops.state);
            let (server_res, client_res) = join(
                accept_unbuffered_generic(server_io, &[], server_cfg, all_ktls_support(true), ops),
                connect(
                    client_io,
                    client12_cfg,
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            assert_eq!(
                state.lock().unwrap().ulp_calls,
                0,
                "TLS 1.2 must not attempt TCP_ULP=tls"
            );
            let mut server = match server_res.unwrap() {
                UnbufferedHandshakeOutcome::Unbuffered(u) => ServerTcpTls {
                    inner: ServerTcpTlsInner::Unbuffered(u),
                },
                UnbufferedHandshakeOutcome::Ktls(_) => panic!("TLS 1.2 must stay unbuffered"),
            };
            let mut client = client_res.unwrap();
            assert!(!server.is_ktls());
            assert_eq!(server.server_name(), Some("ktls.test"));
            assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));

            write_all(&mut client, b"tls12-req").await.unwrap();
            let mut got = Vec::new();
            while got.len() < 9 {
                assert!(read_buf(&mut server, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, b"tls12-req");
            write_all_vectored(&mut server, &[b"tls12-", b"resp"])
                .await
                .unwrap();
            shutdown(&mut server).await.unwrap();
            let mut resp = Vec::new();
            while read_buf(&mut client, &mut resp).await.unwrap() > 0 {}
            assert_eq!(resp, b"tls12-resp");

            // Case 2: TLS 1.3 client + TCP_ULP failure -> falls back cleanly to UnbufferedServerTls!
            let (server_cfg, client13_cfg) = make_configs(true, false);
            let (client_io, server_io) = tcp_pair().await;
            let ops_fail = MockKtlsOps::default();
            ops_fail.state.lock().unwrap().ulp_fail = true;
            let (server_res, client_res) = join(
                accept_unbuffered_generic(
                    server_io,
                    &[],
                    server_cfg,
                    all_ktls_support(true),
                    ops_fail,
                ),
                connect(
                    client_io,
                    client13_cfg,
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            let mut server = match server_res.unwrap() {
                UnbufferedHandshakeOutcome::Unbuffered(u) => ServerTcpTls {
                    inner: ServerTcpTlsInner::Unbuffered(u),
                },
                UnbufferedHandshakeOutcome::Ktls(_) => panic!("ULP failure must fall back"),
            };
            let mut client = client_res.unwrap();
            assert!(!server.is_ktls());
            server.set_buffer_limit(Some(128 * 1024));
            let _ = server.take_written_bytes();
            let staged = server
                .stage_write_vectored(&[IoSlice::new(b"hello "), IoSlice::new(b"fallback")])
                .unwrap();
            assert_eq!(staged, 14);
            assert!(server.wants_write());
            poll_fn(|cx| server.poll_flush_tls_records(cx))
                .await
                .unwrap();
            assert!(server.take_written_bytes() > 14);

            // Also verify TLS 1.3 KeyUpdate refresh works on UnbufferedServerTls.
            server.refresh_traffic_keys().unwrap();
            write_all(&mut server, b"-after-rekey").await.unwrap();
            shutdown(&mut server).await.unwrap();

            let mut received = Vec::new();
            while read_buf(&mut client, &mut received).await.unwrap() > 0 {}
            assert_eq!(received, b"hello fallback-after-rekey");
            shutdown(&mut client).await.unwrap();
        });
    }

    #[test]
    fn ktls_control_plane_rx_appdata_alert_ccs_truncation_eio_and_ctrunc() {
        block_on(async {
            let ops = MockKtlsOps::default();
            let state = Arc::clone(&ops.state);
            let (mut ktls, _client) = mock_ktls_stream(true, ops).await;

            // 1. Legacy middlebox CCS [1] ignored once; AppData delivered directly.
            {
                let mut st = state.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC,
                    data: vec![1],
                    eor: true,
                    ctrunc: false,
                });
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"plaintext-body".to_vec(),
                    eor: true,
                    ctrunc: false,
                });
            }
            let mut buf = [0u8; 32];
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"plaintext-body");

            // 2. Second legacy CCS rejected with InvalidData.
            state
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC,
                    data: vec![1],
                    eor: true,
                    ctrunc: false,
                });
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // 3. EIO maps to InvalidData.
            state.lock().unwrap().rx_queue.push_back(MockRxItem::Err(5)); // EIO
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // 4. MSG_CTRUNC maps to InvalidData.
            state
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"x".to_vec(),
                    eor: true,
                    ctrunc: true,
                });
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // 5. Fatal alert maps to InvalidData.
            state
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_ALERT,
                    data: vec![2, 40],
                    eor: true,
                    ctrunc: false,
                });
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // 6. 0 bytes without peer close_notify returns UnexpectedEof (RFC 8446 section 6.1).
            state
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: Vec::new(),
                    eor: true,
                    ctrunc: false,
                });
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

            // 7. Fragmented close_notify [1] (eor=false) + [0] (eor=true) returns clean EOF.
            {
                let mut st = state.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_ALERT,
                    data: vec![1],
                    eor: false,
                    ctrunc: false,
                });
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_ALERT,
                    data: vec![0],
                    eor: true,
                    ctrunc: false,
                });
            }
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(n, 0);
            assert!(ktls.peer_closed);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(ktls.poll_read_ready(&mut cx), Poll::Ready(Ok(()))));
        });
    }

    #[test]
    fn ktls_control_plane_key_update_rx_and_tx_and_ebusy_handling() {
        block_on(async {
            // Case A: Kernel supports rekey -> fragmented KeyUpdate(1) updates
            // RX secret, sends KeyUpdate(0), updates TX secret, and keeps flowing.
            let ops = MockKtlsOps::default();
            let state = Arc::clone(&ops.state);
            let (mut ktls, _client) = mock_ktls_stream(true, ops).await;
            {
                let mut st = state.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_HANDSHAKE,
                    data: vec![24, 0, 0],
                    eor: false,
                    ctrunc: false,
                });
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_HANDSHAKE,
                    data: vec![1, 1],
                    eor: true,
                    ctrunc: false,
                });
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"post-rekey".to_vec(),
                    eor: true,
                    ctrunc: false,
                });
            }
            let mut buf = [0u8; 32];
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"post-rekey");
            {
                let st = state.lock().unwrap();
                // Initial Tx+Rx (2) + rekey Rx + rekey Tx (2) = 4.
                assert_eq!(st.crypto_calls.len(), 4);
                assert_eq!(st.crypto_calls[2].0, TlsDirection::Rx);
                assert_eq!(st.crypto_calls[2].3, 0u64.to_be_bytes());
                assert_eq!(st.crypto_calls[3].0, TlsDirection::Tx);
                assert_eq!(st.crypto_calls[3].3, 0u64.to_be_bytes());
                assert_eq!(
                    st.sent_control,
                    vec![(TLS_RECORD_TYPE_HANDSHAKE, vec![24, 0, 0, 1, 0])]
                );
            }

            // Case B: Proactive TX rekey at KEY_UPDATE_RECORD_LIMIT.
            ktls.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let _ = ktls.take_written_bytes();
            let sent = poll_fn(|cx| {
                ktls.poll_write_vectored_ktls(cx, &[IoSlice::new(b"abc"), IoSlice::new(b"def")])
            })
            .await
            .unwrap();
            assert_eq!(sent, 6);
            assert_eq!(ktls.tx_records, 1);
            // 5 bytes KeyUpdate(0) + 6 bytes payload = 11 bytes written.
            assert_eq!(ktls.take_written_bytes(), 11);
            {
                let st = state.lock().unwrap();
                assert_eq!(st.crypto_calls.len(), 5);
                assert_eq!(st.crypto_calls[4].0, TlsDirection::Tx);
                assert_eq!(st.sent_data, b"abcdef");
            }

            // Case C: Shutdown sends close_notify [1, 0] once.
            shutdown(&mut ktls).await.unwrap();
            shutdown(&mut ktls).await.unwrap();
            {
                let st = state.lock().unwrap();
                let alerts: Vec<_> = st
                    .sent_control
                    .iter()
                    .filter(|(t, _)| *t == TLS_RECORD_TYPE_ALERT)
                    .collect();
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].1, vec![1, 0]);
            }

            // Case D: Kernel without rekey support (!supports_rekey) cleanly
            // sends close_notify and returns EOF on RX KeyUpdate.
            let ops_no_rekey = MockKtlsOps::default();
            let st_no_rekey = Arc::clone(&ops_no_rekey.state);
            let (mut ktls_old, _client2) = mock_ktls_stream(false, ops_no_rekey).await;
            st_no_rekey
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_HANDSHAKE,
                    data: vec![24, 0, 0, 1, 0],
                    eor: true,
                    ctrunc: false,
                });
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_old).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(n, 0);
            assert!(ktls_old.peer_closed);
            assert_eq!(
                st_no_rekey.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![1, 0])]
            );

            // Case E: Kernel reports supports_rekey=true but returns EBUSY on TLS_RX rekey.
            let ops_ebusy = MockKtlsOps::default();
            let st_ebusy = Arc::clone(&ops_ebusy.state);
            st_ebusy.lock().unwrap().fail_rx_rekey_ebusy = true;
            let (mut ktls_ebusy, _client3) = mock_ktls_stream(true, ops_ebusy).await;
            st_ebusy
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_HANDSHAKE,
                    data: vec![24, 0, 0, 1, 0],
                    eor: true,
                    ctrunc: false,
                });
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_ebusy).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(n, 0);
            assert!(ktls_ebusy.peer_closed);

            // Case F: Oversized (> 256 B) or invalid post handshake message fails with InvalidData.
            let ops_bad = MockKtlsOps::default();
            let st_bad = Arc::clone(&ops_bad.state);
            let (mut ktls_bad, _client4) = mock_ktls_stream(true, ops_bad).await;
            st_bad
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_HANDSHAKE,
                    data: vec![24, 0, 0, 1, 2], // invalid KeyUpdateRequest value
                    eor: true,
                    ctrunc: false,
                });
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_bad).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn accept_tcp_and_accept_tcp_with_prefix_round_trip_and_fast_fail_bad_prefix() {
        block_on(async {
            let (server_cfg, client_cfg) = make_configs(support().enabled, false);
            let (client_io, server_io) = tcp_pair().await;
            let (server_tls, client_tls) = join(
                accept_tcp(server_io, Arc::clone(&server_cfg)),
                connect(
                    client_io,
                    Arc::clone(&client_cfg),
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            let (mut server_tls, mut client_tls) = (server_tls.unwrap(), client_tls.unwrap());
            assert_eq!(server_tls.server_name(), Some("ktls.test"));
            assert_eq!(server_tls.alpn_protocol(), Some(&b"h2"[..]));
            assert_eq!(server_tls.is_ktls(), support().enabled);

            write_all(&mut client_tls, b"ping-tcp").await.unwrap();
            let mut got = Vec::new();
            while got.len() < 8 {
                assert!(read_buf(&mut server_tls, &mut got).await.unwrap() > 0);
            }
            assert_eq!(got, b"ping-tcp");

            let _ = server_tls.take_written_bytes();
            poll_fn(|cx| {
                server_tls
                    .poll_write_vectored_ktls(cx, &[IoSlice::new(b"pong-"), IoSlice::new(b"tcp")])
            })
            .await
            .unwrap();
            shutdown(&mut server_tls).await.unwrap();
            let mut back = Vec::new();
            while read_buf(&mut client_tls, &mut back).await.unwrap() > 0 {}
            assert_eq!(back, b"pong-tcp");

            // Bad HTTP prefix fails fast on unbuffered path without waiting for peer reads.
            let (server_cfg_ext, _) = make_configs(true, false);
            let (_c, s) = tcp_pair().await;
            let err = accept_unbuffered_generic(
                s,
                b"GET / HTTP/1.1\r\nHost: ktls.test\r\n\r\n",
                server_cfg_ext,
                all_ktls_support(true),
                MockKtlsOps::default(),
            )
            .await
            .err()
            .expect("plain HTTP prefix must fail fast");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn crypto_info_from_secrets_maps_all_three_tls13_ciphers_verbatim() {
        use rustls::crypto::cipher::{AeadKey, Iv};

        let iv_raw: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let seq = 0x0102_0304_0506_0708u64;

        // AES 128 GCM: salt = iv[..4], explicit_iv = iv[4..12], key = 16 B, rec_seq = BE.
        let mut key16_full = [0u8; 32];
        for (i, b) in key16_full[..16].iter_mut().enumerate() {
            *b = 0x10 + i as u8;
        }
        // Build via real TLS 1.3 handshake key extraction for all three ciphers!
        for (suite, expected_cipher) in [
            (
                aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
                caph_sys::ktls::TLS_CIPHER_AES_GCM_128,
            ),
            (
                aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
                caph_sys::ktls::TLS_CIPHER_AES_GCM_256,
            ),
            (
                aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                caph_sys::ktls::TLS_CIPHER_CHACHA20_POLY1305,
            ),
        ] {
            let tls13 = suite.tls13().unwrap();
            let aead_key = AeadKey::from([0xABu8; 32]);
            let key_len = tls13.aead_alg.key_len();
            // Extract keys using real aws_lc_rs Tls13AeadAlgorithm::extract_keys
            // on a live handshake below; here test ChaCha20 and AES 256 directly
            // where key_len == 32.
            if key_len == 32 {
                let secrets = tls13
                    .aead_alg
                    .extract_keys(aead_key, Iv::from(iv_raw))
                    .unwrap();
                let info = crypto_info_from_secrets(seq, &secrets).unwrap();
                match info {
                    KtlsCryptoInfo::AesGcm256(s) => {
                        assert_eq!(expected_cipher, caph_sys::ktls::TLS_CIPHER_AES_GCM_256);
                        assert_eq!(s.info.version, caph_sys::ktls::TLS_1_3_VERSION);
                        assert_eq!(s.info.cipher_type, expected_cipher);
                        assert_eq!(s.salt, [1, 2, 3, 4]);
                        assert_eq!(s.iv, [5, 6, 7, 8, 9, 10, 11, 12]);
                        assert_eq!(s.key, [0xABu8; 32]);
                        assert_eq!(s.rec_seq, seq.to_be_bytes());
                    }
                    KtlsCryptoInfo::ChaCha20Poly1305(s) => {
                        assert_eq!(
                            expected_cipher,
                            caph_sys::ktls::TLS_CIPHER_CHACHA20_POLY1305
                        );
                        assert_eq!(s.info.version, caph_sys::ktls::TLS_1_3_VERSION);
                        assert_eq!(s.info.cipher_type, expected_cipher);
                        assert_eq!(s.iv, iv_raw);
                        assert_eq!(s.key, [0xABu8; 32]);
                        assert_eq!(s.rec_seq, seq.to_be_bytes());
                    }
                    KtlsCryptoInfo::AesGcm128(_) => panic!("unexpected AES 128 for 32 B key"),
                }
            }
        }

        // Verify AES 128 GCM layout end to end from a real rustls handshake.
        block_on(async {
            let (server_cfg, client_cfg) = make_configs(true, false);
            let (client_io, server_io) = tcp_pair().await;
            let (mut server_conn, client_task) = (
                UnbufferedServerConnection::new(server_cfg).unwrap(),
                tokio::spawn(async move {
                    connect(
                        client_io,
                        client_cfg,
                        ServerName::try_from("ktls.test").unwrap(),
                    )
                    .await
                    .unwrap()
                }),
            );
            let mut io = server_io;
            let mut inc = Vec::new();
            let mut out = Vec::new();
            let mut sni = ClientHelloSniParser::new();
            let mut ppos = 0usize;
            'hs: loop {
                loop {
                    let st = server_conn.process_tls_records(&mut inc);
                    let d = st.discard;
                    let done = match st.state.unwrap() {
                        ConnectionState::EncodeTlsData(mut enc) => {
                            encode_into_vec(&mut enc, &mut out);
                            false
                        }
                        ConnectionState::TransmitTlsData(tx) => {
                            tx.done();
                            write_all_to_io(&mut io, &mut out).await.unwrap();
                            false
                        }
                        ConnectionState::WriteTraffic(_) => {
                            if !server_conn.is_handshaking() {
                                true
                            } else {
                                break;
                            }
                        }
                        _ => break,
                    };
                    if d > 0 {
                        inc.drain(..d);
                    }
                    if done {
                        break 'hs;
                    }
                }
                read_one_tls_record(&mut io, &[], &mut ppos, &mut inc, &mut sni)
                    .await
                    .unwrap();
            }
            let _c = client_task.await.unwrap();
            let (secrets, _kc) = server_conn.dangerous_into_kernel_connection().unwrap();
            let (expected_key, expected_iv) = match &secrets.tx.1 {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                    (key.as_ref().to_vec(), iv.as_ref().to_vec())
                }
                _ => panic!("expected AES 128 GCM"),
            };
            let info = crypto_info_from_secrets(secrets.tx.0, &secrets.tx.1).unwrap();
            match info {
                KtlsCryptoInfo::AesGcm128(s) => {
                    assert_eq!(s.info.version, caph_sys::ktls::TLS_1_3_VERSION);
                    assert_eq!(s.info.cipher_type, caph_sys::ktls::TLS_CIPHER_AES_GCM_128);
                    assert_eq!(s.key.as_slice(), expected_key.as_slice());
                    assert_eq!(s.salt.as_slice(), &expected_iv[..4]);
                    assert_eq!(s.iv.as_slice(), &expected_iv[4..12]);
                    assert_eq!(s.rec_seq, secrets.tx.0.to_be_bytes());
                }
                _ => panic!("expected AesGcm128"),
            }
        });
    }

    #[test]
    fn ktls_pending_partial_rekey_staging_interleaving_and_limit_enforcement() {
        block_on(async {
            let ops = MockKtlsOps::default();
            let state = Arc::clone(&ops.state);
            let (mut ktls, _client) = mock_ktls_stream(true, ops).await;
            let mut cx = Context::from_waker(Waker::noop());

            // 1. Zero capacity ReadBuf returns Ready without consuming mock queue.
            {
                let mut empty = [];
                let mut rb = ReadBuf::new(&mut empty);
                assert!(matches!(
                    Pin::new(&mut ktls).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
            }

            // 2. MockRxItem::Pending returns Poll::Pending, followed by AppData.
            {
                let mut st = state.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::Pending);
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"after-pending".to_vec(),
                    eor: true,
                    ctrunc: false,
                });
            }
            let mut buf = [0u8; 32];
            {
                let mut rb = ReadBuf::new(&mut buf);
                assert!(matches!(
                    Pin::new(&mut ktls).poll_read(&mut cx, &mut rb),
                    Poll::Pending
                ));
            }
            {
                let mut rb = ReadBuf::new(&mut buf);
                assert!(matches!(
                    Pin::new(&mut ktls).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(rb.filled(), b"after-pending");
            }

            // 3. Explicit refresh_traffic_keys with partial 2 B sendmsg chunks + Pending.
            ktls.refresh_traffic_keys().unwrap();
            assert!(ktls.wants_write());
            {
                let mut st = state.lock().unwrap();
                st.tx_pending_once = true;
                st.tx_chunk_limit = Some(2);
            }
            assert!(matches!(
                ktls.poll_flush_tls_records(&mut cx),
                Poll::Pending
            ));
            // Next flush sends [24, 0], [0, 1], [1] (3 partial chunks) and updates TLS_TX once!
            assert!(matches!(
                ktls.poll_flush_tls_records(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(!ktls.wants_write());
            {
                let st = state.lock().unwrap();
                assert_eq!(st.crypto_calls.len(), 3);
                assert_eq!(st.crypto_calls[2].0, TlsDirection::Tx);
                let combined: Vec<u8> = st
                    .sent_control
                    .iter()
                    .flat_map(|(_, bytes)| bytes.iter().copied())
                    .collect();
                assert_eq!(combined, vec![24, 0, 0, 1, 1]);
            }

            // 4. Staged writes respect set_buffer_limit and drain cleanly.
            state.lock().unwrap().tx_chunk_limit = None;
            ktls.set_buffer_limit(Some(4));
            assert_eq!(
                ktls.stage_write_vectored(&[IoSlice::new(b"abcdef")])
                    .unwrap(),
                4
            );
            assert_eq!(
                ktls.stage_write_vectored(&[IoSlice::new(b"ef")]).unwrap(),
                0
            );
            assert!(ktls.wants_write());
            assert!(matches!(
                ktls.poll_flush_tls_records(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(state.lock().unwrap().sent_data, b"abcd");

            // 5. Interleaved record type during fragmented alert fails with InvalidData.
            {
                let mut st = state.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_ALERT,
                    data: vec![1],
                    eor: false,
                    ctrunc: false,
                });
                st.rx_queue.push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"bad".to_vec(),
                    eor: true,
                    ctrunc: false,
                });
            }
            let mut rb = ReadBuf::new(&mut buf);
            let err = match Pin::new(&mut ktls).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected InvalidData, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // 6. Oversized handshake (> 256 B) fails with InvalidData.
            let ops_big = MockKtlsOps::default();
            let st_big = Arc::clone(&ops_big.state);
            let (mut ktls_big, _c2) = mock_ktls_stream(true, ops_big).await;
            st_big
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_HANDSHAKE,
                    data: vec![0u8; 300],
                    eor: true,
                    ctrunc: false,
                });
            let mut big_buf = [0u8; 512];
            let mut rb = ReadBuf::new(&mut big_buf);
            let err = match Pin::new(&mut ktls_big).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected InvalidData, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // 7. Confidentiality limit without kernel rekey support sends close_notify and refuses write.
            let ops_lim = MockKtlsOps::default();
            let st_lim = Arc::clone(&ops_lim.state);
            let (mut ktls_lim, _c3) = mock_ktls_stream(false, ops_lim).await;
            assert_eq!(
                ktls_lim.refresh_traffic_keys().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            ktls_lim.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let err = match ktls_lim.poll_write_vectored_ktls(&mut cx, &[IoSlice::new(b"x")]) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected BrokenPipe at limit without rekey, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(
                st_lim.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![1, 0])]
            );

            // 8. TX rekey EBUSY closes TX cleanly without sending data under stale key.
            let ops_tx_ebusy = MockKtlsOps::default();
            let st_tx_ebusy = Arc::clone(&ops_tx_ebusy.state);
            st_tx_ebusy.lock().unwrap().fail_tx_rekey_ebusy = true;
            let (mut ktls_tx_ebusy, _c4) = mock_ktls_stream(true, ops_tx_ebusy).await;
            ktls_tx_ebusy.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let err = match ktls_tx_ebusy.poll_write_vectored_ktls(&mut cx, &[IoSlice::new(b"x")]) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected BrokenPipe on TX EBUSY, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert!(st_tx_ebusy.lock().unwrap().sent_data.is_empty());
        });
    }

    #[test]
    fn accept_unbuffered_with_stage1_prefix_and_truncation_check() {
        block_on(async {
            let (server_cfg, client_cfg) = make_configs(true, false);
            let (client_io, mut server_io) = tcp_pair().await;

            let client_task = tokio::spawn(async move {
                let mut tls = connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("ktls.test").unwrap(),
                )
                .await
                .unwrap();
                write_all(&mut tls, b"prefixed-ok").await.unwrap();
                flush(&mut tls).await.unwrap();
                // Drop without close_notify to verify UnbufferedServerTls detects truncation.
                drop(tls);
            });

            // Pre read the exact Stage 1 ClientHello record from server_io.
            let mut prefix = Vec::new();
            while prefix.len() < 5 {
                assert!(read_buf(&mut server_io, &mut prefix).await.unwrap() > 0);
            }
            assert_eq!(prefix[0], TLS_RECORD_TYPE_HANDSHAKE);
            let rec_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
            while prefix.len() < 5 + rec_len {
                assert!(read_buf(&mut server_io, &mut prefix).await.unwrap() > 0);
            }

            // Force fallback to UnbufferedServerTls by failing TCP_ULP.
            let ops = MockKtlsOps::default();
            ops.state.lock().unwrap().ulp_fail = true;
            let mut server = match accept_unbuffered_generic(
                server_io,
                &prefix,
                server_cfg,
                all_ktls_support(true),
                ops,
            )
            .await
            .unwrap()
            {
                UnbufferedHandshakeOutcome::Unbuffered(u) => u,
                UnbufferedHandshakeOutcome::Ktls(_) => panic!("expected unbuffered fallback"),
            };
            assert_eq!(server.server_name(), Some("ktls.test"));
            assert_eq!(server.alpn_protocol(), Some(&b"h2"[..]));

            let mut got = Vec::new();
            let err = loop {
                match read_buf(&mut server, &mut got).await {
                    Ok(0) => panic!("truncation without close_notify must not return clean EOF"),
                    Ok(_) => {}
                    Err(e) => break e,
                }
            };
            assert_eq!(got, b"prefixed-ok");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            client_task.await.unwrap();
        });
    }
}
