//! Production grade Linux kernel TLS (kTLS) stream, unbuffered rustls
//! fallback, and unified [`ServerTcpTls`] wrapper.
//!
//! All `unsafe` and raw syscall code lives strictly in `caph-sys`; this module
//! contains zero `unsafe` blocks.

use std::{
    cell::RefCell,
    ffi::OsStr,
    future::poll_fn,
    io::{self, IoSlice},
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, ready},
};

use caph_sys::ktls::{
    KtlsCryptoInfo, KtlsRecv, KtlsSupport, TLS_RECORD_TYPE_ALERT,
    TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC, TLS_RECORD_TYPE_DATA, TLS_RECORD_TYPE_HANDSHAKE,
    Tls12CryptoInfoAesGcm128, Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChaCha20Poly1305,
    TlsDirection, is_ebadmsg, is_ebusy, is_eio, is_emsgsize,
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

use crate::{
    raw_rustls::RawRustlsStream,
    stream::{ServerTls, accept_with_prefix},
};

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

/// Maximum consecutive peer `KeyUpdate` messages without intervening
/// application data (matches rustls `INITIAL_KEY_UPDATE_REQUESTS`).
const MAX_CONSECUTIVE_KEY_UPDATES: u8 = 32;

/// Maximum consecutive zero length application data records without progress.
const MAX_CONSECUTIVE_EMPTY_APPDATA: u8 = 32;

/// Maximum warning alerts (`user_canceled`) tolerated over the lifetime of one
/// kTLS connection (matches rustls `common_state.rs` cap of 4, never reset).
const MAX_WARNING_ALERTS: u8 = 4;

/// Lead window before [`KEY_UPDATE_RECORD_LIMIT`] where [`KtlsStream::near_rekey_limit`]
/// signals HTTP/2 and HTTP/1.1 to drain gracefully when kernel rekey is unavailable.
const REKEY_NEAR_LIMIT_HEADROOM: u64 = 65_536;

/// TLS 1.3 `close_notify` alert payload: level `warning (1)`, description `close_notify (0)`.
const CLOSE_NOTIFY_ALERT: [u8; 2] = [1, 0];

/// TLS 1.3 `user_canceled` alert payload: level `warning (1)`, description `user_canceled (90)`
/// (RFC 8446 section 6.1: servers accept and ignore warning `user_canceled`).
const USER_CANCELED_ALERT: [u8; 2] = [1, 90];

/// TLS 1.3 fatal `unexpected_message` alert payload (RFC 8446 section 6.2).
const FATAL_UNEXPECTED_MESSAGE_ALERT: [u8; 2] = [2, 10];

/// TLS 1.3 fatal `illegal_parameter` alert payload (RFC 8446 section 4.6.3 / 6.2).
const FATAL_ILLEGAL_PARAMETER_ALERT: [u8; 2] = [2, 47];

/// TLS 1.3 fatal `decode_error` alert payload (RFC 8446 section 6.2).
const FATAL_DECODE_ERROR_ALERT: [u8; 2] = [2, 50];

/// Maximum handshake payload bytes inspected by [`predict_h2_alpn`].
const MAX_PREDICT_ALPN_BYTES: usize = 16 * 1024;

/// Control payload stack buffer size passed to `recv_tls_record_spare`.
/// Valid post handshake TLS 1.3 control records are 2 bytes (Alert) or 5 bytes
/// (`KeyUpdate`), while `recv_tls_record_spare` still reports full `rec.len` so
/// oversized control records fail closed with exact RFC alerts.
const KTLS_CTRL_BUF_LEN: usize = 64;

thread_local! {
    /// Thread local receive scratch used only by `AsyncRead::poll_read` when a
    /// caller passes an uninitialized `ReadBuf` (avoiding per read `memset`
    /// while keeping zero `unsafe` in `caph-tls`).
    static KTLS_RX_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn ktls_env_enabled(val: Option<&OsStr>) -> bool {
    matches!(
        val.and_then(OsStr::to_str),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Returns whether explicit Linux kTLS opt in (`CAPH_KTLS` set to `"1"`,
/// `"true"`, `"TRUE"`, `"yes"`, or `"YES"`, cached process wide via `OnceLock`)
/// is enabled for this process.
///
/// Linux software kTLS is gated off by default so HTTP/2 uses buffered
/// userspace `rustls::ServerConnection` (`aws-lc-rs`), avoiding kernel
/// `tls_sw_sendmsg` overhead and cgroup `tls_rec` memory amplification while
/// keeping kTLS cleanly available when explicitly requested via `CAPH_KTLS`.
pub fn ktls_opt_in() -> bool {
    static OPT_IN: OnceLock<bool> = OnceLock::new();
    *OPT_IN.get_or_init(|| ktls_env_enabled(std::env::var_os("CAPH_KTLS").as_deref()))
}

/// Returns raw cached Linux kernel kTLS capability details probed once per
/// process, independent of the `CAPH_KTLS` opt in policy.
pub fn kernel_support() -> KtlsSupport {
    caph_sys::ktls::probe_ktls_support()
}

/// Returns effective Linux kernel kTLS capability details for this process.
///
/// Linux software kTLS is gated off by default; unless `CAPH_KTLS` enables opt
/// in (`"1"`, `"true"`, `"TRUE"`, `"yes"`, or `"YES"`), returns
/// [`KtlsSupport::disabled`] so HTTP/2 stays on buffered
/// `rustls::ServerConnection`.
pub fn support() -> KtlsSupport {
    if !ktls_opt_in() {
        return KtlsSupport::disabled();
    }
    kernel_support()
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

    fn recv_tls_record_spare(
        &self,
        fd: RawFd,
        buf: &mut Vec<u8>,
        ctrl_buf: &mut [u8],
    ) -> io::Result<KtlsRecv>;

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
            match io.try_io(Interest::READABLE, || self.recv_tls_record(fd, buf)) {
                Ok(rec) => return Poll::Ready(Ok(rec)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(io.poll_read_ready(cx))?;
        }
    }

    fn poll_recv_record_spare(
        &self,
        io: &TcpStream,
        cx: &mut Context<'_>,
        buf: &mut Vec<u8>,
        ctrl_buf: &mut [u8],
    ) -> Poll<io::Result<KtlsRecv>> {
        let fd = io.as_raw_fd();
        loop {
            match io.try_io(Interest::READABLE, || {
                self.recv_tls_record_spare(fd, buf, ctrl_buf)
            }) {
                Ok(rec) => return Poll::Ready(Ok(rec)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(io.poll_read_ready(cx))?;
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
            match io.try_io(Interest::WRITABLE, || {
                self.send_tls_record(fd, record_type, payload)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(io.poll_write_ready(cx))?;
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
            match io.try_io(Interest::WRITABLE, || {
                self.send_vectored_nonblocking(fd, slices)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(io.poll_write_ready(cx))?;
        }
    }

    /// Opportunistic non blocking record send that never calls
    /// `poll_write_ready(cx)` so read side control flushes never overwrite a
    /// separate writer task's Tokio waker slot.
    fn try_send_record_nonblocking(
        &self,
        io: &TcpStream,
        record_type: u8,
        payload: &[u8],
    ) -> io::Result<Option<usize>> {
        let fd = io.as_raw_fd();
        match io.try_io(Interest::WRITABLE, || {
            self.send_tls_record(fd, record_type, payload)
        }) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Opportunistic non blocking vectored send without registering a write waker.
    fn try_send_vectored_nonblocking(
        &self,
        io: &TcpStream,
        slices: &[IoSlice<'_>],
    ) -> io::Result<Option<usize>> {
        let fd = io.as_raw_fd();
        match io.try_io(Interest::WRITABLE, || {
            self.send_vectored_nonblocking(fd, slices)
        }) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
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

    fn recv_tls_record_spare(
        &self,
        fd: RawFd,
        buf: &mut Vec<u8>,
        ctrl_buf: &mut [u8],
    ) -> io::Result<KtlsRecv> {
        caph_sys::ktls::recv_tls_record_spare(fd, buf, ctrl_buf)
    }

    fn send_vectored_nonblocking(&self, fd: RawFd, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        caph_sys::ktls::send_vectored_nonblocking(fd, slices)
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingKeyUpdate {
    msg: [u8; 5],
}

impl PendingKeyUpdate {
    const fn new(request_update: u8) -> Self {
        Self {
            msg: [24, 0, 0, 1, request_update],
        }
    }
}

/// Shared RFC 8446 kernel TLS control plane and state machine used by both
/// async Tokio [`KtlsStream`] and raw nonblocking [`RawKtlsStream`].
struct KtlsCore<O: KtlsOps> {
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
    hs_buf: Vec<u8>,
    consecutive_key_updates: u8,
    consecutive_empty_appdata: u8,
    warning_alerts: u8,
    peer_closed: bool,
    tx_closed: bool,
    close_sent: bool,
    fatal_err: Option<io::ErrorKind>,
}

impl<O: KtlsOps> KtlsCore<O> {
    fn new(
        conn: KernelConnection<ServerConnectionData>,
        ops: O,
        alpn: Option<Vec<u8>>,
        server_name: Option<String>,
        supports_rekey: bool,
        initial_tx_seq: u64,
    ) -> Self {
        Self {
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
            hs_buf: Vec::new(),
            consecutive_key_updates: 0,
            consecutive_empty_appdata: 0,
            warning_alerts: 0,
            peer_closed: false,
            tx_closed: false,
            close_sent: false,
            fatal_err: None,
        }
    }

    #[inline]
    fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    #[inline]
    fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    #[inline]
    fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.buffer_limit = limit;
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        !self.supports_rekey
            && self.tx_records >= KEY_UPDATE_RECORD_LIMIT.saturating_sub(REKEY_NEAR_LIMIT_HEADROOM)
    }

    #[inline]
    fn wants_write(&self) -> bool {
        !self.tx_closed
            && self.fatal_err.is_none()
            && (self.pending_tx_key_update.is_some() || self.staged_tx_off < self.staged_tx.len())
    }

    #[inline]
    fn healthy_direct_tx(&self) -> bool {
        !self.tx_closed
            && self.fatal_err.is_none()
            && self.pending_tx_key_update.is_none()
            && self.staged_tx_off == self.staged_tx.len()
            && self.tx_records < KEY_UPDATE_RECORD_LIMIT
    }

    #[inline]
    fn take_written_bytes(&mut self) -> usize {
        std::mem::take(&mut self.written_to_io)
    }

    #[inline]
    fn check_fatal(&self) -> io::Result<()> {
        if let Some(kind) = self.fatal_err {
            return Err(io::Error::new(kind, "kTLS stream fatally closed"));
        }
        Ok(())
    }

    #[inline]
    fn check_tx_open(&self) -> io::Result<()> {
        self.check_fatal()?;
        if self.tx_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kTLS stream write half closed",
            ));
        }
        Ok(())
    }

    #[inline]
    fn record_app_tx(&mut self, n: usize) {
        if n > 0 {
            self.written_to_io = self.written_to_io.saturating_add(n);
            let recs = (n as u64).div_ceil(TLS_MAX_RECORD_PAYLOAD as u64).max(1);
            self.tx_records = self.tx_records.saturating_add(recs);
        }
    }

    fn latch_fatal(&mut self, kind: io::ErrorKind) {
        if self.fatal_err.is_none() {
            self.fatal_err = Some(kind);
        }
        self.tx_closed = true;
        self.staged_tx.clear();
        self.staged_tx_off = 0;
        self.pending_tx_key_update = None;
    }

    fn fail_protocol(
        &mut self,
        fd: RawFd,
        alert: Option<[u8; 2]>,
        msg: impl Into<String>,
    ) -> io::Error {
        if let Some(alert_bytes) = alert
            && !self.tx_closed
            && !self.close_sent
            && let Ok(n) = self
                .ops
                .send_tls_record(fd, TLS_RECORD_TYPE_ALERT, &alert_bytes)
        {
            self.written_to_io = self.written_to_io.saturating_add(n);
        }
        self.close_sent = true;
        self.latch_fatal(io::ErrorKind::InvalidData);
        io::Error::new(io::ErrorKind::InvalidData, msg.into())
    }

    fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.check_tx_open()?;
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

    fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.check_tx_open()?;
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

    fn best_effort_send_close_notify(&mut self, fd: RawFd) {
        if self.close_sent {
            return;
        }
        match self
            .ops
            .send_tls_record(fd, TLS_RECORD_TYPE_ALERT, &CLOSE_NOTIFY_ALERT)
        {
            Ok(n) if n == CLOSE_NOTIFY_ALERT.len() => {
                self.written_to_io = self.written_to_io.saturating_add(n);
                self.close_sent = true;
            }
            Ok(0) | Err(_) => {
                // Leave `close_sent = false` so shutdown can complete it.
            }
            Ok(n) => {
                // Unexpected short alert write: never send a second split
                // alert record; poison the stream instead.
                self.written_to_io = self.written_to_io.saturating_add(n);
                self.close_sent = true;
                self.latch_fatal(io::ErrorKind::WriteZero);
            }
        }
    }

    fn ensure_tx_key_limit(&mut self, fd: RawFd) -> io::Result<()> {
        self.check_tx_open()?;
        if self.pending_tx_key_update.is_none() && self.tx_records >= KEY_UPDATE_RECORD_LIMIT {
            if self.supports_rekey {
                self.pending_tx_key_update = Some(PendingKeyUpdate::new(0));
            } else {
                self.best_effort_send_close_notify(fd);
                self.latch_fatal(io::ErrorKind::ConnectionAborted);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "kTLS TX record confidentiality limit reached without kernel rekey support",
                ));
            }
        }
        Ok(())
    }

    /// Completes TX key rotation immediately after the queued `KeyUpdate`
    /// handshake record has been written in full to the socket.
    fn finish_sent_key_update(&mut self, fd: RawFd) -> io::Result<()> {
        // The outbound KeyUpdate is now on the wire; any failure updating
        // TX secrets leaves peer and kernel TX keys out of sync, so mark
        // close_sent and poison the stream to block any stale key writes.
        self.pending_tx_key_update = None;
        let (tx_seq, tx_secrets) = match self.conn.update_tx_secret() {
            Ok(pair) => pair,
            Err(e) => {
                self.close_sent = true;
                self.latch_fatal(io::ErrorKind::InvalidData);
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        let tx_info = match crypto_info_from_secrets(tx_seq, &tx_secrets) {
            Ok(info) => info,
            Err(e) => {
                self.close_sent = true;
                self.latch_fatal(e.kind());
                return Err(e);
            }
        };
        match self.ops.set_tls_crypto(fd, TlsDirection::Tx, &tx_info) {
            Ok(()) => {
                self.tx_records = tx_seq;
                Ok(())
            }
            Err(e) if is_ebusy(&e) => {
                self.close_sent = true;
                self.latch_fatal(io::ErrorKind::ConnectionAborted);
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "kernel rejected TLS_TX rekey with EBUSY",
                ))
            }
            Err(e) => {
                self.close_sent = true;
                self.latch_fatal(e.kind());
                Err(e)
            }
        }
    }

    fn fail_short_key_update(&mut self, n: usize) -> io::Error {
        // RFC 8446 section 5.1: never split a control message into
        // a second TLS record after an unexpected short write.
        if n > 0 {
            self.written_to_io = self.written_to_io.saturating_add(n);
            self.close_sent = true;
        }
        self.latch_fatal(io::ErrorKind::WriteZero);
        io::Error::new(
            io::ErrorKind::WriteZero,
            "short kTLS KeyUpdate control record write",
        )
    }

    /// Flushes any queued outbound `KeyUpdate` record using a caller supplied
    /// nonblocking send closure returning `Ok(None)` on `WouldBlock`.
    fn try_flush_pending_key_update_with(
        &mut self,
        fd: RawFd,
        mut send_record: impl FnMut(&O, u8, &[u8]) -> io::Result<Option<usize>>,
    ) -> io::Result<bool> {
        self.check_tx_open()?;
        while let Some(pending) = self.pending_tx_key_update {
            match send_record(&self.ops, TLS_RECORD_TYPE_HANDSHAKE, &pending.msg)? {
                None => return Ok(false),
                Some(n) if n == pending.msg.len() => {
                    self.written_to_io = self.written_to_io.saturating_add(n);
                }
                Some(n) => return Err(self.fail_short_key_update(n)),
            }
            self.finish_sent_key_update(fd)?;
        }
        Ok(true)
    }

    fn handle_rx_key_update(
        &mut self,
        fd: RawFd,
        req: u8,
        send_record: impl FnMut(&O, u8, &[u8]) -> io::Result<Option<usize>>,
    ) -> io::Result<()> {
        if !self.supports_rekey {
            self.best_effort_send_close_notify(fd);
            self.latch_fatal(io::ErrorKind::ConnectionAborted);
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "peer sent TLS KeyUpdate without kernel kTLS rekey support",
            ));
        }
        let (rx_seq, rx_secrets) = match self.conn.update_rx_secret() {
            Ok(pair) => pair,
            Err(e) => {
                self.latch_fatal(io::ErrorKind::InvalidData);
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        let rx_info = match crypto_info_from_secrets(rx_seq, &rx_secrets) {
            Ok(info) => info,
            Err(e) => {
                self.latch_fatal(e.kind());
                return Err(e);
            }
        };
        match self.ops.set_tls_crypto(fd, TlsDirection::Rx, &rx_info) {
            Ok(()) => {}
            Err(e) if is_ebusy(&e) => {
                self.best_effort_send_close_notify(fd);
                self.latch_fatal(io::ErrorKind::ConnectionAborted);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "kernel rejected TLS_RX rekey with EBUSY",
                ));
            }
            Err(e) => {
                self.best_effort_send_close_notify(fd);
                self.latch_fatal(e.kind());
                return Err(e);
            }
        }
        // RFC 8446 section 4.6.3 / 6.1: never queue a KeyUpdate reply on a
        // write half that is already closed or has sent close_notify. When the
        // peer requested an update (`req == 1`), normalize any unsent self
        // initiated `KeyUpdate(1)` to `update_not_requested (0)` so we fulfill
        // the peer's request cleanly without triggering an extra ping pong.
        if req == 1 && !self.tx_closed && !self.close_sent {
            self.pending_tx_key_update = Some(PendingKeyUpdate::new(0));
            let _ = self.try_flush_pending_key_update_with(fd, send_record)?;
        }
        Ok(())
    }

    #[inline]
    fn prepare_read(
        &mut self,
        fd: RawFd,
        send_record: impl FnMut(&O, u8, &[u8]) -> io::Result<Option<usize>>,
    ) -> io::Result<bool> {
        if self.peer_closed {
            return Ok(true);
        }
        if !self.tx_closed && self.pending_tx_key_update.is_some() {
            let _ = self.try_flush_pending_key_update_with(fd, send_record)?;
        }
        Ok(false)
    }

    fn map_recv_err(&mut self, err: io::Error) -> io::Error {
        if is_eio(&err) || is_ebadmsg(&err) || is_emsgsize(&err) {
            self.close_sent = true;
            self.latch_fatal(io::ErrorKind::InvalidData);
            io::Error::new(io::ErrorKind::InvalidData, err)
        } else {
            err
        }
    }

    /// Processes a received kTLS record metadata header and (for non data
    /// control records) its payload bytes, keeping `KtlsStream` and
    /// `RawKtlsStream` on one shared RFC 8446 control state machine.
    fn process_rx_record(
        &mut self,
        fd: RawFd,
        rec: KtlsRecv,
        ctrl_payload: &[u8],
        send_record: impl FnMut(&O, u8, &[u8]) -> io::Result<Option<usize>>,
    ) -> io::Result<KtlsRxAction> {
        if rec.ctrunc {
            return Err(self.fail_protocol(fd, None, "kTLS control message truncated"));
        }
        if rec.len == 0 {
            if !rec.has_record_type_cmsg {
                return if self.peer_closed {
                    Ok(KtlsRxAction::Eof)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without TLS close_notify",
                    ))
                };
            }
            // RFC 8446 section 5.1: zero length non ApplicationData records
            // (such as empty Alert or Handshake records) are illegal.
            if rec.record_type != TLS_RECORD_TYPE_DATA {
                return Err(self.fail_protocol(
                    fd,
                    Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                    format!(
                        "empty TLS control record received: type={}",
                        rec.record_type
                    ),
                ));
            }
            if self.alert_len > 0 || !self.hs_buf.is_empty() {
                return Err(self.fail_protocol(
                    fd,
                    Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                    "interleaved TLS record during fragmented control message",
                ));
            }
            if self.consecutive_empty_appdata >= MAX_CONSECUTIVE_EMPTY_APPDATA {
                return Err(self.fail_protocol(
                    fd,
                    Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                    "too many consecutive empty TLS application data records",
                ));
            }
            self.consecutive_empty_appdata += 1;
            return Ok(KtlsRxAction::Continue);
        }

        // RFC 8446 section 5.1: reject interleaved TLS record types while a
        // control message is fragmented across records or recvmsg calls.
        if (self.alert_len > 0 && rec.record_type != TLS_RECORD_TYPE_ALERT)
            || (!self.hs_buf.is_empty() && rec.record_type != TLS_RECORD_TYPE_HANDSHAKE)
        {
            return Err(self.fail_protocol(
                fd,
                Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                "interleaved TLS record during fragmented control message",
            ));
        }

        match rec.record_type {
            TLS_RECORD_TYPE_DATA => {
                self.consecutive_key_updates = 0;
                self.consecutive_empty_appdata = 0;
                Ok(KtlsRxAction::Data(rec.len))
            }
            TLS_RECORD_TYPE_ALERT => {
                let cur = self.alert_len as usize;
                if cur + rec.len > self.alert_buf.len() {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_DECODE_ERROR_ALERT),
                        "oversized TLS alert record",
                    ));
                }
                debug_assert!(ctrl_payload.len() >= rec.len);
                self.alert_buf[cur..cur + rec.len].copy_from_slice(&ctrl_payload[..rec.len]);
                self.alert_len = (cur + rec.len) as u8;
                if !rec.eor {
                    return Ok(KtlsRxAction::Continue);
                }
                let alert = self.alert_buf;
                let len = self.alert_len;
                self.alert_len = 0;
                if len == 2 && (alert == CLOSE_NOTIFY_ALERT || alert == [2, 0]) {
                    self.peer_closed = true;
                    return Ok(KtlsRxAction::Eof);
                }
                if len == 2 && alert == USER_CANCELED_ALERT {
                    // RFC 8446 section 6.1: ignore up to MAX_WARNING_ALERTS
                    // warning user_canceled alerts over the connection lifetime
                    // (matching rustls) and fail closed against warning floods.
                    self.warning_alerts = self.warning_alerts.saturating_add(1);
                    if self.warning_alerts > MAX_WARNING_ALERTS {
                        return Err(self.fail_protocol(
                            fd,
                            Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                            "too many TLS warning alerts",
                        ));
                    }
                    return Ok(KtlsRxAction::Continue);
                }
                let reply_alert = if len != 2 {
                    Some(FATAL_DECODE_ERROR_ALERT)
                } else if alert[0] == 2 {
                    // RFC 8446 section 6.2: do not echo a fatal alert in
                    // response to a peer fatal alert.
                    None
                } else {
                    Some(FATAL_UNEXPECTED_MESSAGE_ALERT)
                };
                Err(self.fail_protocol(
                    fd,
                    reply_alert,
                    format!("TLS alert received: len={len} alert={alert:?}"),
                ))
            }
            TLS_RECORD_TYPE_HANDSHAKE => {
                if self.hs_buf.len().saturating_add(rec.len) > MAX_POST_HANDSHAKE_LEN {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_DECODE_ERROR_ALERT),
                        "oversized post handshake TLS message",
                    ));
                }
                let copy_len = rec.len.min(ctrl_payload.len());
                self.hs_buf.extend_from_slice(&ctrl_payload[..copy_len]);
                let total_hs_len = self
                    .hs_buf
                    .len()
                    .saturating_add(rec.len.saturating_sub(copy_len));
                if self.hs_buf.len() < 4 {
                    // RFC 8446 section 5.1: handshake messages may span
                    // multiple TLS records (including across MSG_EOR).
                    return Ok(KtlsRxAction::Continue);
                }
                let msg_type = self.hs_buf[0];
                if msg_type != 24 {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                        "unexpected post handshake TLS message",
                    ));
                }
                let body_len = ((self.hs_buf[1] as usize) << 16)
                    | ((self.hs_buf[2] as usize) << 8)
                    | (self.hs_buf[3] as usize);
                if body_len != 1 {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_DECODE_ERROR_ALERT),
                        "malformed TLS KeyUpdate message length",
                    ));
                }
                let msg_len = 4 + body_len;
                if total_hs_len < msg_len {
                    return Ok(KtlsRxAction::Continue);
                }
                // RFC 8446 section 5.1: a KeyUpdate precedes a key change
                // and MUST align with the TLS record boundary.
                if total_hs_len > msg_len || !rec.eor {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                        "unaligned TLS KeyUpdate handshake record",
                    ));
                }
                let req = self.hs_buf[4];
                self.hs_buf.clear();
                if req != 0 && req != 1 {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_ILLEGAL_PARAMETER_ALERT),
                        "invalid TLS KeyUpdate request value",
                    ));
                }
                if self.consecutive_key_updates >= MAX_CONSECUTIVE_KEY_UPDATES {
                    return Err(self.fail_protocol(
                        fd,
                        Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                        "too many consecutive TLS KeyUpdate messages",
                    ));
                }
                self.consecutive_key_updates += 1;
                self.handle_rx_key_update(fd, req, send_record)?;
                Ok(KtlsRxAction::Continue)
            }
            TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC => {
                // RFC 8446 section 5: ChangeCipherSpec is forbidden after
                // the peer Finished message on an established TLS 1.3 link.
                Err(self.fail_protocol(
                    fd,
                    Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                    "unexpected post handshake TLS ChangeCipherSpec record",
                ))
            }
            other => Err(self.fail_protocol(
                fd,
                Some(FATAL_UNEXPECTED_MESSAGE_ALERT),
                format!("unexpected TLS record type {other}"),
            )),
        }
    }

    fn finish_close_notify_result(&mut self, res: io::Result<usize>) -> io::Result<()> {
        match res {
            Ok(n) if n == CLOSE_NOTIFY_ALERT.len() => {
                self.written_to_io = self.written_to_io.saturating_add(n);
                self.close_sent = true;
                self.tx_closed = true;
                self.staged_tx.clear();
                self.staged_tx_off = 0;
                self.pending_tx_key_update = None;
                Ok(())
            }
            Ok(n) => {
                // RFC 8446 section 5.1: never fragment a 2 byte alert across
                // separate TLS records after an unexpected short write.
                if n > 0 {
                    self.written_to_io = self.written_to_io.saturating_add(n);
                }
                self.close_sent = true;
                self.latch_fatal(io::ErrorKind::WriteZero);
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short kTLS close_notify alert write",
                ))
            }
            Err(e)
                if self.peer_closed
                    && matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                    ) =>
            {
                self.close_sent = true;
                self.tx_closed = true;
                self.staged_tx.clear();
                self.staged_tx_off = 0;
                self.pending_tx_key_update = None;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn map_tcp_shutdown_result(&self, res: io::Result<()>) -> io::Result<()> {
        let shutdown_res = match res {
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
        };
        if let Some(kind) = self.fatal_err {
            return Err(io::Error::new(kind, "kTLS stream fatally closed"));
        }
        shutdown_res
    }
}

/// Raw nonblocking kernel offloaded TLS 1.3 TCP stream decoupled from Tokio
/// (`std::net::TcpStream` + shared [`KtlsCore`] RFC 8446 control plane), built
/// for direct per worker `epoll` reactors with seamless escalation back to
/// Tokio via [`RawKtlsStream::into_tokio_ktls`].
pub struct RawKtlsStream<O: KtlsOps = SysKtlsOps> {
    io: std::net::TcpStream,
    core: KtlsCore<O>,
}

impl<O: KtlsOps> AsRawFd for RawKtlsStream<O> {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.io.as_raw_fd()
    }
}

impl<O: KtlsOps> RawKtlsStream<O> {
    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.io.as_raw_fd()
    }

    #[inline]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.core.alpn_protocol()
    }

    #[inline]
    pub fn server_name(&self) -> Option<&str> {
        self.core.server_name()
    }

    #[inline]
    pub fn get_ref(&self) -> &std::net::TcpStream {
        &self.io
    }

    #[inline]
    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.core.set_buffer_limit(limit);
    }

    /// Returns `true` when this kTLS stream cannot rekey in place and is within
    /// `65_536` TX records of [`KEY_UPDATE_RECORD_LIMIT`].
    #[inline]
    pub fn near_rekey_limit(&self) -> bool {
        self.core.near_rekey_limit()
    }

    /// Returns `true` when outbound kTLS control records (`KeyUpdate`) or
    /// staged bytes still need flushing before application writes.
    #[inline]
    pub fn has_pending_control(&self) -> bool {
        self.core.wants_write()
    }

    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        self.core.take_written_bytes()
    }

    /// Queries Linux `SIOCOUTQNSD` kernel unsent bytes on this kTLS socket.
    #[inline]
    pub fn unsent_bytes(&self) -> io::Result<usize> {
        caph_sys::tcp_notsent_bytes(self.io.as_raw_fd()).map(|n| n as usize)
    }

    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.core.stage_write_vectored(bufs)
    }

    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.core.refresh_traffic_keys()
    }

    /// Converts this raw nonblocking stream back into a Tokio [`KtlsStream`]
    /// (`TcpStream::from_std`). Callers MUST deregister the socket fd from any
    /// custom `epoll` instance BEFORE calling this method.
    pub fn into_ktls_stream(self) -> io::Result<KtlsStream<O>> {
        let io = TcpStream::from_std(self.io)?;
        Ok(KtlsStream {
            io,
            core: self.core,
        })
    }

    fn try_flush_pending_key_update(&mut self) -> io::Result<()> {
        let fd = self.io.as_raw_fd();
        let flushed = self.core.try_flush_pending_key_update_with(
            fd,
            |ops, record_type, payload| match ops.send_tls_record(fd, record_type, payload) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            },
        )?;
        if !flushed {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    fn try_prepare_tx_key(&mut self) -> io::Result<()> {
        let fd = self.io.as_raw_fd();
        self.core.ensure_tx_key_limit(fd)?;
        self.try_flush_pending_key_update()
    }

    /// Nonblocking flush of queued kTLS control records (`KeyUpdate`) and
    /// staged bytes, returning `Err(WouldBlock)` if the socket send buffer is
    /// full so the reactor can arm `EPOLLOUT`.
    pub fn try_flush_control(&mut self) -> io::Result<()> {
        self.core.check_tx_open()?;
        self.try_flush_pending_key_update()?;
        let fd = self.io.as_raw_fd();
        while self.core.staged_tx_off < self.core.staged_tx.len() {
            self.try_prepare_tx_key()?;
            let slice = [IoSlice::new(
                &self.core.staged_tx[self.core.staged_tx_off..],
            )];
            let n = self.core.ops.send_vectored_nonblocking(fd, &slice)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.core.staged_tx_off += n;
            self.core.record_app_tx(n);
        }
        if !self.core.staged_tx.is_empty() {
            self.core.staged_tx.clear();
            self.core.staged_tx_off = 0;
        }
        Ok(())
    }

    /// Nonblocking zero `memset` read of decrypted application data directly
    /// into `dst`'s spare capacity (bounded by `max_len` bytes added per call),
    /// driving the shared RFC 8446 control plane (`close_notify`, alerts,
    /// `user_canceled`, `KeyUpdate`, CCS, `MSG_CTRUNC`, `EIO`/`EBADMSG`/`EMSGSIZE`).
    ///
    /// Returns `Ok(0)` unambiguously on clean TLS `close_notify` EOF, and
    /// `Err(WouldBlock)` when no decrypted application data is currently ready
    /// (or defensively if called with `max_len == 0`).
    pub fn try_read_vec(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
        self.core.check_fatal()?;
        if max_len == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let fd = self.io.as_raw_fd();
        if self.core.prepare_read(fd, |ops, record_type, payload| {
            match ops.send_tls_record(fd, record_type, payload) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        })? {
            return Ok(0);
        }

        let want = max_len.min(TLS_MAX_RECORD_PAYLOAD);
        if dst.capacity() - dst.len() < want {
            dst.reserve(want);
        }

        loop {
            let old_len = dst.len();
            let spare = dst.capacity() - old_len;
            let mut ctrl_buf = [0u8; KTLS_CTRL_BUF_LEN];
            let rec_res = if spare <= max_len {
                self.core.ops.recv_tls_record_spare(fd, dst, &mut ctrl_buf)
            } else {
                // Caller passed a smaller per call cap than `dst`'s spare
                // capacity: receive into the thread local scratch without
                // `memset` so we strictly honor `max_len`.
                KTLS_RX_SCRATCH.with(|cell| {
                    let mut run = |scratch: &mut Vec<u8>| {
                        if scratch.len() < want {
                            scratch.resize(TLS_MAX_RECORD_PAYLOAD, 0);
                        }
                        let slice = &mut scratch[..want];
                        let rec = self.core.ops.recv_tls_record(fd, slice)?;
                        if !rec.ctrunc {
                            if rec.record_type == TLS_RECORD_TYPE_DATA && rec.len > 0 {
                                if self.core.alert_len == 0 && self.core.hs_buf.is_empty() {
                                    dst.extend_from_slice(&slice[..rec.len]);
                                }
                            } else if rec.len > 0 {
                                let copy_len = rec.len.min(ctrl_buf.len());
                                ctrl_buf[..copy_len].copy_from_slice(&slice[..copy_len]);
                            }
                        }
                        Ok(rec)
                    };
                    if let Ok(mut scratch) = cell.try_borrow_mut() {
                        run(&mut scratch)
                    } else {
                        let mut fallback = Vec::new();
                        run(&mut fallback)
                    }
                })
            };
            let rec = match rec_res {
                Ok(rec) => rec,
                Err(e) => {
                    dst.truncate(old_len);
                    return Err(self.core.map_recv_err(e));
                }
            };
            let ctrl_len = if !rec.ctrunc && rec.record_type != TLS_RECORD_TYPE_DATA {
                rec.len.min(ctrl_buf.len())
            } else {
                0
            };
            match self.core.process_rx_record(
                fd,
                rec,
                &ctrl_buf[..ctrl_len],
                |ops, record_type, payload| match ops.send_tls_record(fd, record_type, payload) {
                    Ok(n) => Ok(Some(n)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                    Err(e) => Err(e),
                },
            ) {
                Ok(KtlsRxAction::Data(n)) => return Ok(n),
                Ok(KtlsRxAction::Eof) => {
                    dst.truncate(old_len);
                    return Ok(0);
                }
                Ok(KtlsRxAction::Continue) => {
                    dst.truncate(old_len);
                    continue;
                }
                Err(e) => {
                    dst.truncate(old_len);
                    return Err(e);
                }
            }
        }
    }

    /// Nonblocking single slice application data send (`send(2)` with
    /// `MSG_DONTWAIT | MSG_NOSIGNAL`), updating `written_to_io` and
    /// `tx_records` with proactive TLS 1.3 rekey before
    /// [`KEY_UPDATE_RECORD_LIMIT`].
    #[inline]
    pub fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let slices = [IoSlice::new(buf)];
        self.try_write_vectored(&slices)
    }

    /// Nonblocking vectored application data send (`send(2)` for one slice,
    /// `sendmsg(2)` for multiple slices, always `MSG_DONTWAIT | MSG_NOSIGNAL`),
    /// flushing any pending control records and updating `tx_records`.
    pub fn try_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if !self.core.healthy_direct_tx() {
            self.try_flush_control()?;
            self.try_prepare_tx_key()?;
        }
        if bufs.is_empty() || (bufs[0].is_empty() && bufs.iter().all(|s| s.is_empty())) {
            return Ok(0);
        }
        let n = self
            .core
            .ops
            .send_vectored_nonblocking(self.io.as_raw_fd(), bufs)?;
        self.core.record_app_tx(n);
        Ok(n)
    }

    #[inline]
    pub fn peer_closed(&self) -> bool {
        self.core.peer_closed
    }

    /// Nonblocking graceful TLS shutdown: flushes pending control/staged
    /// records, sends TLS 1.3 `close_notify`, and shuts down the TCP write
    /// half. Returns `Err(WouldBlock)` if control or `close_notify` transmission
    /// must wait for `EPOLLOUT`.
    pub fn try_shutdown(&mut self) -> io::Result<()> {
        if !self.core.tx_closed {
            self.try_flush_control()?;
        }
        if !self.core.close_sent {
            let res = self.core.ops.send_tls_record(
                self.io.as_raw_fd(),
                TLS_RECORD_TYPE_ALERT,
                &CLOSE_NOTIFY_ALERT,
            );
            if let Err(e) = &res
                && e.kind() == io::ErrorKind::WouldBlock
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.core.finish_close_notify_result(res)?;
        }
        let tcp_res = self.io.shutdown(std::net::Shutdown::Write);
        self.core.map_tcp_shutdown_result(tcp_res)
    }
}

impl RawKtlsStream<SysKtlsOps> {
    /// Converts this raw nonblocking kTLS stream back into a Tokio
    /// [`ServerTcpTls`] (`TcpStream::from_std`) for seamless escalation to
    /// async Tokio drivers. Callers MUST deregister the socket fd from any
    /// custom `epoll` instance BEFORE calling this method.
    pub fn into_tokio_ktls(self) -> io::Result<ServerTcpTls> {
        Ok(ServerTcpTls {
            inner: ServerTcpTlsInner::Ktls(self.into_ktls_stream()?),
        })
    }
}

/// Kernel offloaded TLS 1.3 TCP stream with full RFC 8446 control plane parity
/// (`close_notify`, fatal alerts, `KeyUpdate` TX/RX rotation, strict post
/// handshake CCS rejection, and truncation checks).
pub struct KtlsStream<O: KtlsOps = SysKtlsOps> {
    io: TcpStream,
    core: KtlsCore<O>,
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
            core: KtlsCore::new(conn, ops, alpn, server_name, supports_rekey, initial_tx_seq),
        }
    }

    /// Deregisters the underlying socket from Tokio (`TcpStream::into_std`)
    /// and returns a raw nonblocking [`RawKtlsStream`] owning the exact same
    /// kTLS state machine.
    pub fn into_raw(self) -> io::Result<RawKtlsStream<O>> {
        let io = self.io.into_std()?;
        Ok(RawKtlsStream {
            io,
            core: self.core,
        })
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.core.alpn_protocol()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.core.server_name()
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.io
    }

    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.core.set_buffer_limit(limit);
    }

    /// Returns `true` when this kTLS stream cannot rekey in place and is within
    /// `65_536` TX records of [`KEY_UPDATE_RECORD_LIMIT`], allowing HTTP/2 to
    /// emit graceful `GOAWAY` and HTTP/1.1 to send `Connection: close` before
    /// hitting the hard confidentiality limit.
    #[inline]
    pub fn near_rekey_limit(&self) -> bool {
        self.core.near_rekey_limit()
    }

    #[inline]
    pub fn wants_write(&self) -> bool {
        self.core.wants_write()
    }

    #[inline]
    pub fn take_written_bytes(&mut self) -> usize {
        self.core.take_written_bytes()
    }

    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.core.stage_write_vectored(bufs)
    }

    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.core.refresh_traffic_keys()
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
        if !self.core.healthy_direct_tx() {
            self.core.check_tx_open()?;
            ready!(self.poll_flush_staged(cx))?;
            ready!(self.poll_prepare_tx_key(cx))?;
        }
        if bufs.is_empty() || (bufs[0].is_empty() && bufs.iter().all(|s| s.is_empty())) {
            return Poll::Ready(Ok(0));
        }
        let n = ready!(self.core.ops.poll_send_vectored(&self.io, cx, bufs))?;
        self.core.record_app_tx(n);
        Poll::Ready(Ok(n))
    }

    pub fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.check_tx_open()?;
        ready!(self.poll_flush_pending_key_update(cx))?;
        ready!(self.poll_flush_staged(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_prepare_tx_key(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.ensure_tx_key_limit(self.io.as_raw_fd())?;
        self.poll_flush_pending_key_update(cx)
    }

    fn poll_flush_staged(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.check_tx_open()?;
        while self.core.staged_tx_off < self.core.staged_tx.len() {
            ready!(self.poll_prepare_tx_key(cx))?;
            let slice = [IoSlice::new(
                &self.core.staged_tx[self.core.staged_tx_off..],
            )];
            let n = ready!(self.core.ops.poll_send_vectored(&self.io, cx, &slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.core.staged_tx_off += n;
            self.core.record_app_tx(n);
        }
        if !self.core.staged_tx.is_empty() {
            self.core.staged_tx.clear();
            self.core.staged_tx_off = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pending_key_update(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.check_tx_open()?;
        let fd = self.io.as_raw_fd();
        while let Some(pending) = self.core.pending_tx_key_update {
            match self.core.ops.poll_send_record(
                &self.io,
                cx,
                TLS_RECORD_TYPE_HANDSHAKE,
                &pending.msg,
            ) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) if n == pending.msg.len() => {
                    self.core.written_to_io = self.core.written_to_io.saturating_add(n);
                }
                Poll::Ready(Ok(n)) => return Poll::Ready(Err(self.core.fail_short_key_update(n))),
            }
            self.core.finish_sent_key_update(fd)?;
        }
        Poll::Ready(Ok(()))
    }

    /// Opportunistic read side flush of any queued `KeyUpdate` control record
    /// without registering the reader's waker on Tokio's writer slot.
    fn try_flush_pending_key_update_nonblocking(&mut self) -> io::Result<()> {
        let fd = self.io.as_raw_fd();
        let io = &self.io;
        let _ = self
            .core
            .try_flush_pending_key_update_with(fd, |ops, record_type, payload| {
                ops.try_send_record_nonblocking(io, record_type, payload)
            })?;
        Ok(())
    }

    fn try_flush_tls_records_nonblocking(&mut self) -> io::Result<()> {
        self.core.check_tx_open()?;
        self.try_flush_pending_key_update_nonblocking()?;
        if self.core.pending_tx_key_update.is_some() {
            return Ok(());
        }
        let fd = self.io.as_raw_fd();
        while self.core.staged_tx_off < self.core.staged_tx.len() {
            self.core.ensure_tx_key_limit(fd)?;
            if self.core.pending_tx_key_update.is_some() {
                self.try_flush_pending_key_update_nonblocking()?;
                if self.core.pending_tx_key_update.is_some() {
                    return Ok(());
                }
            }
            let slice = [IoSlice::new(
                &self.core.staged_tx[self.core.staged_tx_off..],
            )];
            let Some(n) = self
                .core
                .ops
                .try_send_vectored_nonblocking(&self.io, &slice)?
            else {
                return Ok(());
            };
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.core.staged_tx_off += n;
            self.core.record_app_tx(n);
        }
        if !self.core.staged_tx.is_empty() {
            self.core.staged_tx.clear();
            self.core.staged_tx_off = 0;
        }
        Ok(())
    }

    #[inline]
    fn prepare_read(&mut self, _cx: &mut Context<'_>) -> io::Result<bool> {
        let fd = self.io.as_raw_fd();
        let io = &self.io;
        self.core.prepare_read(fd, |ops, record_type, payload| {
            ops.try_send_record_nonblocking(io, record_type, payload)
        })
    }

    fn process_rx_record(
        &mut self,
        _cx: &mut Context<'_>,
        rec: KtlsRecv,
        ctrl_payload: &[u8],
    ) -> io::Result<KtlsRxAction> {
        let fd = self.io.as_raw_fd();
        let io = &self.io;
        self.core
            .process_rx_record(fd, rec, ctrl_payload, |ops, record_type, payload| {
                ops.try_send_record_nonblocking(io, record_type, payload)
            })
    }

    /// Receives decrypted application data directly into `buf`'s spare
    /// capacity with zero `memset`, running the full RFC 8446 control record
    /// state machine (`close_notify`, alerts, `user_canceled`, `KeyUpdate`,
    /// CCS, truncation, `EIO`/`EBADMSG`/`EMSGSIZE`, and empty application data).
    ///
    /// Returns `Ok(0)` on clean TLS `close_notify` EOF or when `buf` has zero
    /// spare capacity.
    pub fn poll_read_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Vec<u8>,
    ) -> Poll<io::Result<usize>> {
        self.core.check_fatal()?;
        if buf.len() == buf.capacity() {
            return Poll::Ready(Ok(0));
        }
        if self.prepare_read(cx)? {
            return Poll::Ready(Ok(0));
        }

        loop {
            let old_len = buf.len();
            let mut ctrl_buf = [0u8; KTLS_CTRL_BUF_LEN];
            let rec = match ready!(self.core.ops.poll_recv_record_spare(
                &self.io,
                cx,
                buf,
                &mut ctrl_buf
            )) {
                Ok(rec) => rec,
                Err(e) => {
                    buf.truncate(old_len);
                    return Poll::Ready(Err(self.core.map_recv_err(e)));
                }
            };
            let ctrl_len = if !rec.ctrunc && rec.record_type != TLS_RECORD_TYPE_DATA {
                rec.len.min(ctrl_buf.len())
            } else {
                0
            };
            match self.process_rx_record(cx, rec, &ctrl_buf[..ctrl_len]) {
                Ok(KtlsRxAction::Data(n)) => return Poll::Ready(Ok(n)),
                Ok(KtlsRxAction::Eof) => {
                    buf.truncate(old_len);
                    return Poll::Ready(Ok(0));
                }
                Ok(KtlsRxAction::Continue) => {
                    buf.truncate(old_len);
                    continue;
                }
                Err(e) => {
                    buf.truncate(old_len);
                    return Poll::Ready(Err(e));
                }
            }
        }
    }
}

enum KtlsRxAction {
    Data(usize),
    Eof,
    Continue,
}

impl<O: KtlsOps> AsyncRead for KtlsStream<O> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.core.check_fatal()?;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.prepare_read(cx)? {
            return Poll::Ready(Ok(()));
        }

        // Fast zero copy path when the caller's ReadBuf is already initialized
        // (such as `ReadBuf::new(&mut array)`): receive directly with zero memset.
        if buf.initialized().len() == buf.capacity() {
            let filled = buf.filled().len();
            loop {
                let mut ctrl_buf = [0u8; KTLS_CTRL_BUF_LEN];
                let rec = {
                    let dst = &mut buf.initialized_mut()[filled..];
                    match ready!(this.core.ops.poll_recv_record(&this.io, cx, dst)) {
                        Ok(rec) => {
                            if !rec.ctrunc && rec.record_type != TLS_RECORD_TYPE_DATA && rec.len > 0
                            {
                                let copy_len = rec.len.min(ctrl_buf.len());
                                ctrl_buf[..copy_len].copy_from_slice(&dst[..copy_len]);
                            }
                            rec
                        }
                        Err(e) => return Poll::Ready(Err(this.core.map_recv_err(e))),
                    }
                };
                let ctrl_len = if !rec.ctrunc && rec.record_type != TLS_RECORD_TYPE_DATA {
                    rec.len.min(ctrl_buf.len())
                } else {
                    0
                };
                match this.process_rx_record(cx, rec, &ctrl_buf[..ctrl_len])? {
                    KtlsRxAction::Data(n) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    KtlsRxAction::Eof => return Poll::Ready(Ok(())),
                    KtlsRxAction::Continue => continue,
                }
            }
        }

        // Uninitialized ReadBuf (such as `ReadBuf::uninit(vec.spare_capacity_mut())`):
        // avoid `buf.initialize_unfilled()` memset completely by receiving into a
        // thread local buffer allocated once per thread and copying only the
        // received payload bytes via `buf.put_slice`.
        let want = buf.remaining().min(TLS_MAX_RECORD_PAYLOAD);
        loop {
            let mut ctrl_buf = [0u8; KTLS_CTRL_BUF_LEN];
            let rec_poll = KTLS_RX_SCRATCH.with(|cell| {
                let mut run = |scratch: &mut Vec<u8>| {
                    if scratch.len() < want {
                        scratch.resize(TLS_MAX_RECORD_PAYLOAD, 0);
                    }
                    let dst = &mut scratch[..want];
                    match this.core.ops.poll_recv_record(&this.io, cx, dst) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Ready(Ok(rec)) => {
                            if !rec.ctrunc && rec.record_type == TLS_RECORD_TYPE_DATA && rec.len > 0
                            {
                                if this.core.alert_len == 0 && this.core.hs_buf.is_empty() {
                                    buf.put_slice(&dst[..rec.len]);
                                }
                            } else if !rec.ctrunc && rec.len > 0 {
                                let copy_len = rec.len.min(ctrl_buf.len());
                                ctrl_buf[..copy_len].copy_from_slice(&dst[..copy_len]);
                            }
                            Poll::Ready(Ok(rec))
                        }
                    }
                };
                if let Ok(mut scratch) = cell.try_borrow_mut() {
                    run(&mut scratch)
                } else {
                    let mut fallback = Vec::new();
                    run(&mut fallback)
                }
            });
            let rec = match ready!(rec_poll) {
                Ok(rec) => rec,
                Err(e) => return Poll::Ready(Err(this.core.map_recv_err(e))),
            };
            let ctrl_len = if !rec.ctrunc && rec.record_type != TLS_RECORD_TYPE_DATA {
                rec.len.min(ctrl_buf.len())
            } else {
                0
            };
            match this.process_rx_record(cx, rec, &ctrl_buf[..ctrl_len])? {
                KtlsRxAction::Data(_) | KtlsRxAction::Eof => return Poll::Ready(Ok(())),
                KtlsRxAction::Continue => continue,
            }
        }
    }
}

impl<O: KtlsOps> caph_http::io::ReadReady for KtlsStream<O> {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.check_fatal()?;
        if self.core.peer_closed {
            return Poll::Ready(Ok(()));
        }
        if self.wants_write() {
            self.try_flush_tls_records_nonblocking()?;
        }
        self.core.ops.poll_read_ready(&self.io, cx)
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
        if !this.core.tx_closed {
            ready!(this.poll_flush_tls_records(cx))?;
        }
        if !this.core.close_sent {
            let res = ready!(this.core.ops.poll_send_record(
                &this.io,
                cx,
                TLS_RECORD_TYPE_ALERT,
                &CLOSE_NOTIFY_ALERT,
            ));
            this.core.finish_close_notify_result(res)?;
        }
        let tcp_res = ready!(Pin::new(&mut this.io).poll_shutdown(cx));
        Poll::Ready(this.core.map_tcp_shutdown_result(tcp_res))
    }
}

enum UnbufferedAction<'a> {
    DriveOnly,
    Encrypt(&'a [u8]),
    RefreshKeys,
    CloseNotify,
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
    transmit_pending: bool,
    fatal_err: Option<io::ErrorKind>,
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
            transmit_pending: false,
            fatal_err: None,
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
        self.outgoing_tls_off < self.outgoing_tls.len()
            || self.conn.wants_write()
            || self.transmit_pending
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

    #[inline]
    fn check_fatal(&self) -> io::Result<()> {
        if let Some(kind) = self.fatal_err {
            return Err(io::Error::new(kind, "TLS connection fatally closed"));
        }
        Ok(())
    }

    /// Encodes any queued TLS alerts into `outgoing_tls` after a protocol
    /// error, always supplying `&mut self.incoming_tls` and applying discard so
    /// rustls's handshake deframer offsets stay strictly in bounds.
    fn encode_pending_alerts(&mut self) {
        while self.conn.wants_write() {
            let mut extra_discard = 0usize;
            let status = self.conn.process_tls_records(&mut self.incoming_tls);
            let discard = status.discard;
            let keep_going = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                    true
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(rec) => {
                                extra_discard += rec.discard;
                                self.incoming_plain.extend_from_slice(rec.payload);
                            }
                            Err(_) => break,
                        }
                    }
                    true
                }
                Ok(ConnectionState::ReadEarlyData(mut rt)) => {
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(rec) => {
                                extra_discard += rec.discard;
                                self.incoming_plain.extend_from_slice(rec.payload);
                            }
                            Err(_) => break,
                        }
                    }
                    true
                }
                _ => false,
            };
            let total_discard = (discard + extra_discard).min(self.incoming_tls.len());
            if total_discard > 0 {
                self.incoming_tls.drain(..total_discard);
            }
            if !keep_going {
                break;
            }
        }
    }

    /// Unified state machine driver over `&mut self.incoming_tls`.
    ///
    /// Always passes the retained `incoming_tls` buffer, always drains
    /// `status.discard + extra_discard`, propagates record errors, and defers
    /// `TransmitTlsData::done()` until `outgoing_tls` has been flushed to `io`.
    fn drive_unbuffered(&mut self, action: UnbufferedAction<'_>) -> io::Result<()> {
        self.check_fatal()?;
        enum DriveStep {
            Continue,
            Done,
            DriveAfterAction,
            ReorderControl(usize),
            TlsErr(rustls::Error),
            IoErr(io::Error),
            IoErrWithAlert(io::Error),
        }

        fn apply_write_traffic(
            mut wt: rustls::unbuffered::WriteTraffic<'_, ServerConnectionData>,
            action: &UnbufferedAction<'_>,
            outgoing_tls: &mut Vec<u8>,
            close_sent: &mut bool,
        ) -> DriveStep {
            match action {
                UnbufferedAction::DriveOnly => DriveStep::Done,
                UnbufferedAction::Encrypt(plain) => {
                    let old_len = outgoing_tls.len();
                    let mut need = plain.len() + 64;
                    loop {
                        outgoing_tls.resize(old_len + need, 0);
                        match wt.encrypt(plain, &mut outgoing_tls[old_len..]) {
                            Ok(written) => {
                                outgoing_tls.truncate(old_len + written);
                                return DriveStep::ReorderControl(old_len);
                            }
                            Err(EncryptError::InsufficientSize(err)) => {
                                need = err.required_size;
                            }
                            Err(EncryptError::EncryptExhausted) => {
                                outgoing_tls.truncate(old_len);
                                return DriveStep::IoErrWithAlert(io::Error::other(
                                    "TLS encrypter exhausted",
                                ));
                            }
                        }
                    }
                }
                UnbufferedAction::RefreshKeys => match wt.refresh_traffic_keys() {
                    Ok(()) => DriveStep::DriveAfterAction,
                    Err(e) => DriveStep::IoErr(io::Error::other(e)),
                },
                UnbufferedAction::CloseNotify => {
                    let old_len = outgoing_tls.len();
                    let mut need = 64usize;
                    loop {
                        outgoing_tls.resize(old_len + need, 0);
                        match wt.queue_close_notify(&mut outgoing_tls[old_len..]) {
                            Ok(written) => {
                                outgoing_tls.truncate(old_len + written);
                                *close_sent = true;
                                return DriveStep::Done;
                            }
                            Err(EncryptError::InsufficientSize(err)) => {
                                need = err.required_size;
                            }
                            Err(EncryptError::EncryptExhausted) => {
                                outgoing_tls.truncate(old_len);
                                *close_sent = true;
                                return DriveStep::Done;
                            }
                        }
                    }
                }
            }
        }

        loop {
            let mut extra_discard = 0usize;
            let outgoing_empty = self.outgoing_pending_len() == 0;
            let status = self.conn.process_tls_records(&mut self.incoming_tls);
            let discard = status.discard;
            let step = match status.state {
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
                        Some(e) => DriveStep::TlsErr(e),
                        None => DriveStep::Continue,
                    }
                }
                Ok(ConnectionState::ReadEarlyData(mut rt)) => {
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
                        Some(e) => DriveStep::TlsErr(e),
                        None => DriveStep::Continue,
                    }
                }
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    encode_into_vec(&mut enc, &mut self.outgoing_tls);
                    DriveStep::Continue
                }
                Ok(ConnectionState::TransmitTlsData(mut tx)) => {
                    if outgoing_empty {
                        tx.done();
                        self.transmit_pending = false;
                        DriveStep::Continue
                    } else {
                        self.transmit_pending = true;
                        match action {
                            UnbufferedAction::DriveOnly => DriveStep::Done,
                            _ => {
                                if let Some(wt) = tx.may_encrypt_app_data() {
                                    apply_write_traffic(
                                        wt,
                                        &action,
                                        &mut self.outgoing_tls,
                                        &mut self.close_sent,
                                    )
                                } else {
                                    match action {
                                        UnbufferedAction::CloseNotify => {
                                            self.close_sent = true;
                                            DriveStep::Done
                                        }
                                        UnbufferedAction::RefreshKeys => DriveStep::IoErr(
                                            io::Error::other("cannot refresh TLS traffic keys"),
                                        ),
                                        UnbufferedAction::Encrypt(_) => {
                                            DriveStep::IoErr(io::Error::other(
                                                "TLS connection cannot encrypt traffic",
                                            ))
                                        }
                                        UnbufferedAction::DriveOnly => DriveStep::Done,
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                    DriveStep::Continue
                }
                Ok(ConnectionState::Closed) => {
                    self.peer_closed = true;
                    match action {
                        UnbufferedAction::DriveOnly => DriveStep::Done,
                        UnbufferedAction::CloseNotify => {
                            self.close_sent = true;
                            DriveStep::Done
                        }
                        UnbufferedAction::Encrypt(_) | UnbufferedAction::RefreshKeys => {
                            DriveStep::IoErr(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "TLS connection is closed",
                            ))
                        }
                    }
                }
                Ok(ConnectionState::WriteTraffic(wt)) => {
                    apply_write_traffic(wt, &action, &mut self.outgoing_tls, &mut self.close_sent)
                }
                Ok(ConnectionState::BlockedHandshake) | Ok(_) => match action {
                    UnbufferedAction::DriveOnly => DriveStep::Done,
                    UnbufferedAction::CloseNotify => {
                        self.close_sent = true;
                        DriveStep::Done
                    }
                    UnbufferedAction::Encrypt(_) => {
                        DriveStep::IoErr(io::Error::other("TLS connection cannot encrypt traffic"))
                    }
                    UnbufferedAction::RefreshKeys => {
                        DriveStep::IoErr(io::Error::other("cannot refresh TLS traffic keys"))
                    }
                },
                Err(e) => DriveStep::TlsErr(e),
            };
            let total_discard = (discard + extra_discard).min(self.incoming_tls.len());
            if total_discard > 0 {
                self.incoming_tls.drain(..total_discard);
            }
            match step {
                DriveStep::Continue => continue,
                DriveStep::Done => return Ok(()),
                DriveStep::DriveAfterAction => {
                    return self.drive_unbuffered(UnbufferedAction::DriveOnly);
                }
                DriveStep::ReorderControl(old_len) => {
                    // If rustls triggered an automatic TLS 1.3 key update
                    // inside `WriteTraffic::encrypt`, move the newly queued
                    // KeyUpdate ahead of the just encrypted application data.
                    if self.conn.wants_write() {
                        let encrypted = self.outgoing_tls.split_off(old_len);
                        let res = self.drive_unbuffered(UnbufferedAction::DriveOnly);
                        self.outgoing_tls.extend_from_slice(&encrypted);
                        return res;
                    }
                    return Ok(());
                }
                DriveStep::TlsErr(e) => {
                    self.encode_pending_alerts();
                    self.fatal_err = Some(io::ErrorKind::InvalidData);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
                DriveStep::IoErr(e) => return Err(e),
                DriveStep::IoErrWithAlert(e) => {
                    self.encode_pending_alerts();
                    self.fatal_err = Some(e.kind());
                    return Err(e);
                }
            }
        }
    }

    fn encrypt_chunk(&mut self, plain: &[u8]) -> io::Result<()> {
        if plain.is_empty() {
            return Ok(());
        }
        self.drive_unbuffered(UnbufferedAction::Encrypt(plain))
    }

    pub fn stage_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.drive_unbuffered(UnbufferedAction::DriveOnly)?;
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
        self.drive_unbuffered(UnbufferedAction::RefreshKeys)
    }

    fn queue_close_notify(&mut self) -> io::Result<()> {
        if self.close_sent {
            return Ok(());
        }
        self.drive_unbuffered(UnbufferedAction::CloseNotify)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> UnbufferedServerTls<IO> {
    fn poll_flush_outgoing_bytes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

    pub fn poll_flush_tls_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Err(e) = self.drive_unbuffered(UnbufferedAction::DriveOnly) {
                let _ = self.poll_flush_outgoing_bytes(cx);
                return Poll::Ready(Err(e));
            }
            if self.outgoing_pending_len() == 0 {
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_flush_outgoing_bytes(cx))?;
            if !self.transmit_pending && !self.conn.wants_write() {
                return Poll::Ready(Ok(()));
            }
        }
    }

    fn poll_write_slices(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let is_empty = bufs.iter().all(|s| s.is_empty());
        let mut retried = false;
        loop {
            let accepted = match self.stage_write_vectored(bufs) {
                Ok(n) => n,
                Err(e) => {
                    let _ = self.poll_flush_outgoing_bytes(cx);
                    return Poll::Ready(Err(e));
                }
            };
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
        let this = self.get_mut();
        this.check_fatal()?;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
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
                && let Err(e) = this.drive_unbuffered(UnbufferedAction::DriveOnly)
            {
                let _ = this.poll_flush_outgoing_bytes(cx);
                return Poll::Ready(Err(e));
            }
            if this.incoming_plain_off < this.incoming_plain.len() {
                continue;
            }
            if this.wants_write() {
                match this.poll_flush_tls_records(cx) {
                    Poll::Ready(Ok(())) => {
                        if this.incoming_plain_off < this.incoming_plain.len() {
                            continue;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    // If the peer already sent TCP FIN while a prior write was
                    // still pending, finish flushing outgoing TLS data first so
                    // rustls can transition from TransmitTlsData to PeerClosed
                    // instead of throwing a spurious UnexpectedEof.
                    Poll::Pending if this.read_eof => return Poll::Pending,
                    Poll::Pending => {}
                }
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
            if old_len >= MAX_HANDSHAKE_BUF {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS incoming buffer limit exceeded",
                )));
            }
            let grow = (MAX_HANDSHAKE_BUF - old_len).min(8 * 1024);
            this.incoming_tls.resize(old_len + grow, 0);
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
                    if let Err(e) = this.drive_unbuffered(UnbufferedAction::DriveOnly) {
                        let _ = this.poll_flush_outgoing_bytes(cx);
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
        self.check_fatal()?;
        if self.incoming_plain_pending_len() > 0
            || self.peer_closed
            || self.incoming_tls.len() >= MAX_HANDSHAKE_BUF
        {
            if self.wants_write()
                && let Poll::Ready(Err(e)) = self.poll_flush_tls_records(cx)
            {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            if self.wants_write() {
                ready!(self.poll_flush_tls_records(cx))?;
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
        if let Some(kind) = this.fatal_err {
            let _ = ready!(this.poll_flush_outgoing_bytes(cx));
            let _ = ready!(Pin::new(&mut this.io).poll_shutdown(cx));
            return Poll::Ready(Err(io::Error::new(kind, "TLS connection fatally closed")));
        }
        if let Err(e) = this.queue_close_notify() {
            let _ = this.poll_flush_outgoing_bytes(cx);
            return Poll::Ready(Err(e));
        }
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

    /// Returns `true` when a kTLS stream cannot rekey in place and is within
    /// `65_536` TX records of [`KEY_UPDATE_RECORD_LIMIT`]. Always `false` for
    /// userspace `rustls` streams, which rotate keys automatically.
    #[inline]
    pub fn near_rekey_limit(&self) -> bool {
        match &self.inner {
            ServerTcpTlsInner::Ktls(s) => s.near_rekey_limit(),
            ServerTcpTlsInner::Rustls(_) | ServerTcpTlsInner::Unbuffered(_) => false,
        }
    }

    /// Unwraps the inner buffered [`ServerTls<TcpStream>`] when this connection
    /// stayed on the buffered `rustls` path, returning `Err(self)` for kTLS or
    /// unbuffered streams.
    #[allow(clippy::result_large_err)]
    pub fn into_buffered(self) -> Result<ServerTls<TcpStream>, Self> {
        match self.inner {
            ServerTcpTlsInner::Rustls(s) => Ok(*s),
            other => Err(Self { inner: other }),
        }
    }

    /// Unwraps an established buffered `rustls` stream into a raw nonblocking
    /// [`RawRustlsStream`] by deregistering its socket from Tokio first
    /// (`TcpStream::into_std`) and configuring the `68 KiB`
    /// [`crate::raw_rustls::H2_TLS_CIPHER_SLAB`] buffer limit while preserving
    /// all unread TLS RX bytes, buffered plaintext, buffered ciphertext,
    /// session tickets, `KeyUpdate`, and `close_notify` state.
    ///
    /// Returns `Ok(Ok(raw))` on success, `Ok(Err(e))` if `TcpStream::into_std`
    /// fails, or `Err(self)` untouched for `Ktls` / `Unbuffered` variants.
    #[allow(clippy::result_large_err)]
    pub fn into_raw_rustls(self) -> Result<io::Result<RawRustlsStream>, Self> {
        match self.inner {
            ServerTcpTlsInner::Rustls(s) => Ok(RawRustlsStream::from_server_tls(*s)),
            other => Err(Self { inner: other }),
        }
    }

    pub(crate) fn from_rustls(stream: ServerTls<TcpStream>) -> Self {
        Self {
            inner: ServerTcpTlsInner::Rustls(Box::new(stream)),
        }
    }

    /// Unwraps an established Linux kTLS stream into a raw nonblocking
    /// [`RawKtlsStream`] by deregistering its socket from Tokio first
    /// (`TcpStream::into_std`), enforcing single readiness ownership before
    /// enrolling into a custom `epoll` reactor.
    ///
    /// Returns `Ok(Ok(raw))` on kTLS deregistration success, `Ok(Err(e))` if
    /// `TcpStream::into_std` fails on a kTLS socket, or `Err(self)` untouched
    /// for userspace `rustls` (`Rustls` / `Unbuffered`) streams.
    #[allow(clippy::result_large_err)]
    pub fn into_raw_ktls(self) -> Result<io::Result<RawKtlsStream>, Self> {
        match self.inner {
            ServerTcpTlsInner::Ktls(k) => Ok(k.into_raw()),
            other => Err(Self { inner: other }),
        }
    }

    /// Receives decrypted application data directly into `buf`'s spare
    /// capacity using zero `memset` `recvmsg` on kTLS streams and
    /// [`caph_http::io::poll_read_buf`] on userspace `rustls` variants.
    pub fn poll_read_vec_ktls(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Vec<u8>,
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            ServerTcpTlsInner::Ktls(s) => s.poll_read_vec(cx, buf),
            ServerTcpTlsInner::Rustls(s) => caph_http::io::poll_read_buf(Pin::new(s), cx, buf),
            ServerTcpTlsInner::Unbuffered(s) => caph_http::io::poll_read_buf(Pin::new(s), cx, buf),
        }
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

/// Streaming, allocation free cursor over consecutive TLS `0x16` handshake
/// records inside `prefix`, bounded strictly at `limit` payload bytes.
struct HandshakeRecordCursor<'a> {
    rest: &'a [u8],
    frag: &'a [u8],
    consumed: usize,
    limit: usize,
}

impl<'a> HandshakeRecordCursor<'a> {
    const fn new(prefix: &'a [u8]) -> Self {
        Self {
            rest: prefix,
            frag: &[],
            consumed: 0,
            limit: MAX_PREDICT_ALPN_BYTES,
        }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.limit - self.consumed
    }

    fn refill(&mut self) -> Option<()> {
        while self.frag.is_empty() {
            if self.rest.len() < 5 {
                return None;
            }
            if self.rest[0] != TLS_RECORD_TYPE_HANDSHAKE {
                return None;
            }
            let ver = u16::from_be_bytes([self.rest[1], self.rest[2]]);
            if !(0x0300..=0x0303).contains(&ver) {
                return None;
            }
            let rec_len = u16::from_be_bytes([self.rest[3], self.rest[4]]) as usize;
            if rec_len == 0 || rec_len > MAX_PREDICT_ALPN_BYTES {
                return None;
            }
            let payload = self.rest.get(5..5 + rec_len)?;
            self.frag = payload;
            self.rest = &self.rest[5 + rec_len..];
        }
        Some(())
    }

    #[inline]
    fn read_u8(&mut self) -> Option<u8> {
        if self.consumed >= self.limit {
            return None;
        }
        self.refill()?;
        let byte = self.frag[0];
        self.frag = &self.frag[1..];
        self.consumed += 1;
        Some(byte)
    }

    #[inline]
    fn read_u16(&mut self) -> Option<u16> {
        let hi = self.read_u8()?;
        let lo = self.read_u8()?;
        Some(u16::from_be_bytes([hi, lo]))
    }

    #[inline]
    fn read_u24(&mut self) -> Option<usize> {
        let b0 = self.read_u8()? as usize;
        let b1 = self.read_u8()? as usize;
        let b2 = self.read_u8()? as usize;
        Some((b0 << 16) | (b1 << 8) | b2)
    }

    fn skip(&mut self, mut n: usize) -> Option<()> {
        if n > self.remaining() {
            return None;
        }
        while n > 0 {
            self.refill()?;
            let take = n.min(self.frag.len());
            self.frag = &self.frag[take..];
            self.consumed += take;
            n -= take;
        }
        Some(())
    }

    fn read_exact_into(&mut self, dst: &mut [u8]) -> Option<()> {
        if dst.len() > self.remaining() {
            return None;
        }
        let mut off = 0usize;
        while off < dst.len() {
            self.refill()?;
            let take = (dst.len() - off).min(self.frag.len());
            dst[off..off + take].copy_from_slice(&self.frag[..take]);
            self.frag = &self.frag[take..];
            self.consumed += take;
            off += take;
        }
        Some(())
    }
}

/// Strictly inspects a pre read TLS `ClientHello` `prefix` without heap
/// allocation and returns `true` only when `rustls` server order ALPN
/// selection (RFC 7301 / RFC 8446) will choose `b"h2"`.
///
/// Any malformed, incomplete, duplicate `0x0010`, or oversized (`> 16 KiB`)
/// input returns `false` so buffered `rustls` parses authoritatively and emits
/// exact RFC alerts.
pub fn predict_h2_alpn(prefix: &[u8], server_alpn: &[Vec<u8>]) -> bool {
    if !server_alpn.iter().any(|p| p == b"h2") {
        return false;
    }
    predict_h2_alpn_inner(prefix, server_alpn).unwrap_or(false)
}

fn predict_h2_alpn_inner(prefix: &[u8], server_alpn: &[Vec<u8>]) -> Option<bool> {
    let mut cursor = HandshakeRecordCursor::new(prefix);
    let hs_type = cursor.read_u8()?;
    if hs_type != 0x01 {
        return Some(false);
    }
    let body_len = cursor.read_u24()?;
    let total_len = 4usize.checked_add(body_len)?;
    if total_len > MAX_PREDICT_ALPN_BYTES {
        return Some(false);
    }
    cursor.limit = total_len;

    // ClientHello fixed fields: legacy_version (2), random (32),
    // legacy_session_id<0..32>, cipher_suites<2..2^16-2>,
    // legacy_compression_methods<1..2^8-1>.
    let legacy_ver = cursor.read_u16()?;
    if !(0x0300..=0x0303).contains(&legacy_ver) {
        return Some(false);
    }
    cursor.skip(32)?;

    let sid_len = cursor.read_u8()? as usize;
    if sid_len > 32 {
        return Some(false);
    }
    cursor.skip(sid_len)?;

    let cs_len = cursor.read_u16()? as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return Some(false);
    }
    cursor.skip(cs_len)?;

    let comp_len = cursor.read_u8()? as usize;
    if comp_len < 1 {
        return Some(false);
    }
    cursor.skip(comp_len)?;

    if cursor.remaining() == 0 {
        return Some(false);
    }
    let exts_len = cursor.read_u16()? as usize;
    if exts_len != cursor.remaining() {
        return Some(false);
    }

    let mut saw_alpn = false;
    let mut best_server_rank: Option<usize> = None;
    let mut proto_buf = [0u8; 255];

    while cursor.remaining() > 0 {
        if cursor.remaining() < 4 {
            return Some(false);
        }
        let ext_type = cursor.read_u16()?;
        let ext_len = cursor.read_u16()? as usize;
        if ext_len > cursor.remaining() {
            return Some(false);
        }
        if ext_type != 0x0010 {
            cursor.skip(ext_len)?;
            continue;
        }
        if saw_alpn {
            return Some(false);
        }
        saw_alpn = true;
        if ext_len < 4 {
            return Some(false);
        }
        let list_len = cursor.read_u16()? as usize;
        if list_len != ext_len - 2 || list_len < 2 {
            return Some(false);
        }
        let mut left = list_len;
        while left > 0 {
            let proto_len = cursor.read_u8()? as usize;
            left -= 1;
            if proto_len < 1 || proto_len > left {
                return Some(false);
            }
            let proto = &mut proto_buf[..proto_len];
            cursor.read_exact_into(proto)?;
            left -= proto_len;
            if let Some(rank) = server_alpn.iter().position(|p| p.as_slice() == proto) {
                best_server_rank = Some(match best_server_rank {
                    Some(cur) => cur.min(rank),
                    None => rank,
                });
            }
        }
    }

    // Reject trailing garbage inside the same final ClientHello TLS record
    // while still permitting subsequent framed TLS records in `cursor.rest`.
    if !cursor.frag.is_empty() {
        return Some(false);
    }

    Some(best_server_rank.is_some_and(|rank| server_alpn[rank].as_slice() == b"h2"))
}

/// Completes a server TLS handshake on a TCP socket, upgrading to Linux kTLS
/// automatically when supported by the running kernel, enabled on `config`,
/// and negotiated with HTTP/2 (`h2`) ALPN.
pub async fn accept_tcp(io: TcpStream, config: Arc<ServerConfig>) -> io::Result<ServerTcpTls> {
    accept_tcp_with_prefix(io, &[], config).await
}

/// Completes a server TLS handshake on a TCP socket after feeding already read
/// `prefix` bytes (such as a Stage 1 `ClientHello`), upgrading to Linux kTLS
/// only when supported by the kernel, enabled on `config`, and predicted or
/// negotiated to use HTTP/2 (`h2`) ALPN.
pub async fn accept_tcp_with_prefix(
    io: TcpStream,
    prefix: &[u8],
    config: Arc<ServerConfig>,
) -> io::Result<ServerTcpTls> {
    let cap = support();
    if cap.enabled
        && config.enable_secret_extraction
        && config.alpn_protocols.iter().any(|p| p == b"h2")
        && (prefix.is_empty() || predict_h2_alpn(prefix, &config.alpn_protocols))
    {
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
                    // to `io` before signaling `done()` to rustls.
                    if outgoing_tls.is_empty() {
                        tx.done();
                        Step::Continue
                    } else {
                        Step::Transmit
                    }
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
                    best_effort_flush_handshake_alert(
                        &mut io,
                        &mut conn,
                        &mut incoming_tls,
                        &mut outgoing_tls,
                    )
                    .await;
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
    let version = conn.protocol_version();
    let suite = conn.negotiated_cipher_suite();
    let eligible = !leftover_prefix
        && incoming_tls.is_empty()
        && incoming_plain.is_empty()
        && outgoing_tls.is_empty()
        && conn.alpn_protocol() == Some(b"h2".as_slice())
        && suite_supported(cap, version, suite);
    let cipher_supports_rekey = suite_supports_rekey(cap, version, suite);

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
                cipher_supports_rekey,
                secrets.tx.0,
            )));
        }
    }

    if leftover_prefix {
        append_bounded_incoming_tls(&mut incoming_tls, &prefix[prefix_pos..])?;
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

fn append_bounded_incoming_tls(incoming_tls: &mut Vec<u8>, rest: &[u8]) -> io::Result<()> {
    if incoming_tls.len().saturating_add(rest.len()) > MAX_HANDSHAKE_BUF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS incoming buffer limit exceeded",
        ));
    }
    incoming_tls.extend_from_slice(rest);
    Ok(())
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
    incoming_tls: &mut Vec<u8>,
    outgoing_tls: &mut Vec<u8>,
) {
    enum AlertStep {
        Continue,
        Transmit,
        Stop,
    }
    loop {
        let mut extra_discard = 0usize;
        let status = conn.process_tls_records(incoming_tls);
        let discard = status.discard;
        let step = match status.state {
            Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                encode_into_vec(&mut enc, outgoing_tls);
                AlertStep::Continue
            }
            Ok(ConnectionState::TransmitTlsData(tx)) => {
                if outgoing_tls.is_empty() {
                    tx.done();
                    AlertStep::Continue
                } else {
                    AlertStep::Transmit
                }
            }
            Ok(ConnectionState::ReadTraffic(mut rt)) => {
                while let Some(rec) = rt.next_record() {
                    match rec {
                        Ok(rec) => extra_discard += rec.discard,
                        Err(_) => break,
                    }
                }
                AlertStep::Continue
            }
            Ok(ConnectionState::ReadEarlyData(mut rt)) => {
                while let Some(rec) = rt.next_record() {
                    match rec {
                        Ok(rec) => extra_discard += rec.discard,
                        Err(_) => break,
                    }
                }
                AlertStep::Continue
            }
            _ => AlertStep::Stop,
        };
        let total_discard = (discard + extra_discard).min(incoming_tls.len());
        if total_discard > 0 {
            incoming_tls.drain(..total_discard);
        }
        match step {
            AlertStep::Continue => continue,
            AlertStep::Transmit => {
                if write_all_to_io(io, outgoing_tls).await.is_err() {
                    break;
                }
            }
            AlertStep::Stop => break,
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
    if incoming_tls.len().saturating_add(5) > MAX_HANDSHAKE_BUF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake buffer limit exceeded",
        ));
    }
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
    if !valid_type {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported TLS record content type",
        ));
    }
    if ver_major != 0x03 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported TLS record version",
        ));
    }
    if typ != TLS_RECORD_TYPE_DATA && payload_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty TLS control record during handshake",
        ));
    }
    // Match rustls `read_opaque_message_header` strictly: `len >= 18432` is invalid.
    if payload_len >= MAX_TLS_RECORD_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized TLS record during handshake",
        ));
    }
    if incoming_tls.len().saturating_add(payload_len) > MAX_HANDSHAKE_BUF {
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

pub(crate) fn suite_supports_rekey(
    cap: KtlsSupport,
    version: Option<ProtocolVersion>,
    suite: Option<SupportedCipherSuite>,
) -> bool {
    if !cap.enabled || version != Some(ProtocolVersion::TLSv1_3) {
        return false;
    }
    match suite.map(|s| s.suite()) {
        Some(CipherSuite::TLS13_AES_128_GCM_SHA256) => cap.aes_128_gcm && cap.aes128_rekey,
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384) => cap.aes_256_gcm && cap.aes256_rekey,
        Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => {
            cap.chacha20_poly1305 && cap.chacha20_rekey
        }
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
            let key_slice = key.as_ref();
            let iv_slice = iv.as_ref();
            if key_slice.len() != 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid AES 128 GCM key length",
                ));
            }
            if iv_slice.len() != 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid AES 128 GCM IV length",
                ));
            }
            // Populate fields in place inside the drop zeroized UAPI struct so
            // no temporary secret copies linger on the stack.
            let mut out = KtlsCryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128::new_tls13(
                [0; 8], [0; 16], [0; 4], rec_seq,
            ));
            if let KtlsCryptoInfo::AesGcm128(ref mut info) = out {
                info.salt.copy_from_slice(&iv_slice[..4]);
                info.iv.copy_from_slice(&iv_slice[4..12]);
                info.key.copy_from_slice(key_slice);
            }
            Ok(out)
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key_slice = key.as_ref();
            let iv_slice = iv.as_ref();
            if key_slice.len() != 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid AES 256 GCM key length",
                ));
            }
            if iv_slice.len() != 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid AES 256 GCM IV length",
                ));
            }
            let mut out = KtlsCryptoInfo::AesGcm256(Tls12CryptoInfoAesGcm256::new_tls13(
                [0; 8], [0; 32], [0; 4], rec_seq,
            ));
            if let KtlsCryptoInfo::AesGcm256(ref mut info) = out {
                info.salt.copy_from_slice(&iv_slice[..4]);
                info.iv.copy_from_slice(&iv_slice[4..12]);
                info.key.copy_from_slice(key_slice);
            }
            Ok(out)
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let key_slice = key.as_ref();
            let iv_slice = iv.as_ref();
            if key_slice.len() != 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid ChaCha20 key length",
                ));
            }
            if iv_slice.len() != 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid ChaCha20 IV length",
                ));
            }
            let mut out = KtlsCryptoInfo::ChaCha20Poly1305(
                Tls12CryptoInfoChaCha20Poly1305::new_tls13([0; 12], [0; 32], rec_seq),
            );
            if let KtlsCryptoInfo::ChaCha20Poly1305(ref mut info) = out {
                info.iv.copy_from_slice(iv_slice);
                info.key.copy_from_slice(key_slice);
            }
            Ok(out)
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
            has_record_type_cmsg: bool,
        },
        TcpEof,
        Err(i32),
        Pending,
    }

    impl MockRxItem {
        fn rec(record_type: u8, data: Vec<u8>, eor: bool) -> Self {
            Self::Record {
                record_type,
                data,
                eor,
                ctrunc: false,
                has_record_type_cmsg: true,
            }
        }
    }

    #[derive(Default)]
    struct MockState {
        ulp_fail: bool,
        ulp_calls: usize,
        crypto_calls: Vec<(TlsDirection, u16, u16, [u8; 8])>,
        fail_tx_rekey_errno: Option<i32>,
        fail_rx_rekey_errno: Option<i32>,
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
                if dir == TlsDirection::Tx
                    && let Some(errno) = st.fail_tx_rekey_errno
                {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                if dir == TlsDirection::Rx
                    && let Some(errno) = st.fail_rx_rekey_errno
                {
                    return Err(io::Error::from_raw_os_error(errno));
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
                    has_record_type_cmsg,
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
                            has_record_type_cmsg,
                        });
                    }
                    Ok(KtlsRecv {
                        len: take,
                        record_type,
                        has_record_type_cmsg,
                        eor: all_consumed && eor,
                        ctrunc,
                    })
                }
                Some(MockRxItem::TcpEof) => Ok(KtlsRecv {
                    len: 0,
                    record_type: TLS_RECORD_TYPE_DATA,
                    has_record_type_cmsg: false,
                    eor: false,
                    ctrunc: false,
                }),
                Some(MockRxItem::Err(errno)) => Err(io::Error::from_raw_os_error(errno)),
                Some(MockRxItem::Pending) | None => Err(io::ErrorKind::WouldBlock.into()),
            }
        }

        fn recv_tls_record_spare(
            &self,
            _fd: RawFd,
            buf: &mut Vec<u8>,
            ctrl_buf: &mut [u8],
        ) -> io::Result<KtlsRecv> {
            let mut st = self.state.lock().unwrap();
            let cap_left = buf.capacity() - buf.len();
            match st.rx_queue.pop_front() {
                Some(MockRxItem::Record {
                    record_type,
                    data,
                    eor,
                    ctrunc,
                    has_record_type_cmsg,
                }) => {
                    let take = data.len().min(cap_left);
                    let all_consumed = take == data.len();
                    if !all_consumed {
                        st.rx_queue.push_front(MockRxItem::Record {
                            record_type,
                            data: data[take..].to_vec(),
                            eor,
                            ctrunc,
                            has_record_type_cmsg,
                        });
                    }
                    if !ctrunc {
                        if record_type == TLS_RECORD_TYPE_DATA {
                            buf.extend_from_slice(&data[..take]);
                        } else {
                            let copy_len = take.min(ctrl_buf.len());
                            ctrl_buf[..copy_len].copy_from_slice(&data[..copy_len]);
                        }
                    }
                    Ok(KtlsRecv {
                        len: take,
                        record_type,
                        has_record_type_cmsg,
                        eor: all_consumed && eor,
                        ctrunc,
                    })
                }
                Some(MockRxItem::TcpEof) => Ok(KtlsRecv {
                    len: 0,
                    record_type: TLS_RECORD_TYPE_DATA,
                    has_record_type_cmsg: false,
                    eor: false,
                    ctrunc: false,
                }),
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

        fn poll_recv_record_spare(
            &self,
            io: &TcpStream,
            _cx: &mut Context<'_>,
            buf: &mut Vec<u8>,
            ctrl_buf: &mut [u8],
        ) -> Poll<io::Result<KtlsRecv>> {
            match self.recv_tls_record_spare(io.as_raw_fd(), buf, ctrl_buf) {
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

        fn try_send_record_nonblocking(
            &self,
            io: &TcpStream,
            record_type: u8,
            payload: &[u8],
        ) -> io::Result<Option<usize>> {
            match self.send_tls_record(io.as_raw_fd(), record_type, payload) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }

        fn try_send_vectored_nonblocking(
            &self,
            io: &TcpStream,
            slices: &[IoSlice<'_>],
        ) -> io::Result<Option<usize>> {
            match self.send_vectored_nonblocking(io.as_raw_fd(), slices) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }
    }

    fn all_ktls_support(supports_rekey: bool) -> KtlsSupport {
        KtlsSupport {
            enabled: true,
            aes_128_gcm: true,
            aes_256_gcm: true,
            chacha20_poly1305: true,
            aes128_rekey: supports_rekey,
            aes256_rekey: supports_rekey,
            chacha20_rekey: supports_rekey,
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

            // Also verify TLS 1.3 KeyUpdate refresh works on UnbufferedServerTls
            // and defers TransmitTlsData::done() until outgoing_tls is flushed.
            server.refresh_traffic_keys().unwrap();
            if let ServerTcpTlsInner::Unbuffered(ref u) = server.inner {
                assert!(u.transmit_pending);
                assert!(u.outgoing_pending_len() > 0);
            }
            assert!(!server.near_rekey_limit());
            write_all(&mut server, b"-after-rekey").await.unwrap();
            if let ServerTcpTlsInner::Unbuffered(ref u) = server.inner {
                assert!(!u.transmit_pending);
                assert_eq!(u.outgoing_pending_len(), 0);
            }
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
            let mut buf = [0u8; 32];

            // 1. AppData delivered directly; bare TCP EOF without close_notify
            // returns UnexpectedEof; fragmented close_notify returns clean EOF.
            let ops = MockKtlsOps::default();
            let state = Arc::clone(&ops.state);
            let (mut ktls, _client) = mock_ktls_stream(true, ops).await;
            {
                let mut st = state.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"plaintext-body".to_vec(),
                    true,
                ));
                st.rx_queue.push_back(MockRxItem::TcpEof);
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1], false));
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![0], true));
            }
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"plaintext-body");

            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(n, 0);
            assert!(ktls.core.peer_closed);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(ktls.poll_read_ready(&mut cx), Poll::Ready(Ok(()))));

            // 2. Post handshake ChangeCipherSpec is rejected immediately with
            // fatal unexpected_message alert [2, 10] and poisons the stream.
            let ops_ccs = MockKtlsOps::default();
            let st_ccs = Arc::clone(&ops_ccs.state);
            let (mut ktls_ccs, _c_ccs) = mock_ktls_stream(true, ops_ccs).await;
            st_ccs.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC,
                vec![1],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_ccs).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_ccs.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 10])]
            );
            assert_eq!(ktls_ccs.core.fatal_err, Some(io::ErrorKind::InvalidData));
            assert!(!ktls_ccs.core.peer_closed);

            // 3. EIO, EBADMSG (74), and EMSGSIZE (90) all map to InvalidData and poison.
            for errno in [5, 74, 90] {
                let ops_e = MockKtlsOps::default();
                let st_e = Arc::clone(&ops_e.state);
                let (mut ktls_e, _c_e) = mock_ktls_stream(true, ops_e).await;
                st_e.lock()
                    .unwrap()
                    .rx_queue
                    .push_back(MockRxItem::Err(errno));
                let err = poll_fn(|cx| {
                    let mut rb = ReadBuf::new(&mut buf);
                    Pin::new(&mut ktls_e).poll_read(cx, &mut rb)
                })
                .await
                .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert_eq!(ktls_e.core.fatal_err, Some(io::ErrorKind::InvalidData));
                // Poisoned stream rejects subsequent writes too.
                let werr = match ktls_e.poll_write_vectored_ktls(&mut cx, &[IoSlice::new(b"x")]) {
                    Poll::Ready(Err(e)) => e,
                    other => panic!("expected InvalidData after errno {errno}, got {other:?}"),
                };
                assert_eq!(werr.kind(), io::ErrorKind::InvalidData);
            }

            // 4. MSG_CTRUNC maps to InvalidData and poisons.
            let ops_ct = MockKtlsOps::default();
            let st_ct = Arc::clone(&ops_ct.state);
            let (mut ktls_ct, _c_ct) = mock_ktls_stream(true, ops_ct).await;
            st_ct
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"x".to_vec(),
                    eor: true,
                    ctrunc: true,
                    has_record_type_cmsg: true,
                });
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_ct).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(ktls_ct.core.fatal_err, Some(io::ErrorKind::InvalidData));

            // 5. Fatal alert from peer maps to InvalidData without echoing another fatal alert.
            let ops_al = MockKtlsOps::default();
            let st_al = Arc::clone(&ops_al.state);
            let (mut ktls_al, _c_al) = mock_ktls_stream(true, ops_al).await;
            st_al.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_ALERT,
                vec![2, 40],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_al).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(st_al.lock().unwrap().sent_control.is_empty());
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
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0],
                    false,
                ));
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_HANDSHAKE, vec![1, 1], true));
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"post-rekey".to_vec(),
                    true,
                ));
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
            ktls.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let _ = ktls.take_written_bytes();
            let sent = poll_fn(|cx| {
                ktls.poll_write_vectored_ktls(cx, &[IoSlice::new(b"abc"), IoSlice::new(b"def")])
            })
            .await
            .unwrap();
            assert_eq!(sent, 6);
            assert_eq!(ktls.core.tx_records, 1);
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

            // Case D: Kernel without rekey support (!supports_rekey) sends
            // close_notify and returns terminal ConnectionAborted (never clean EOF!).
            let ops_no_rekey = MockKtlsOps::default();
            let st_no_rekey = Arc::clone(&ops_no_rekey.state);
            let (mut ktls_old, _client2) = mock_ktls_stream(false, ops_no_rekey).await;
            st_no_rekey
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 0],
                    true,
                ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_old).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(!ktls_old.core.peer_closed);
            assert!(ktls_old.core.tx_closed);
            assert_eq!(
                ktls_old.core.fatal_err,
                Some(io::ErrorKind::ConnectionAborted)
            );
            assert_eq!(
                st_no_rekey.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![1, 0])]
            );
            // Subsequent poll_read and poll_write must also propagate ConnectionAborted.
            let err2 = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_old).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err2.kind(), io::ErrorKind::ConnectionAborted);

            // Case E: Kernel reports supports_rekey=true but returns EBUSY on TLS_RX rekey.
            let ops_ebusy = MockKtlsOps::default();
            let st_ebusy = Arc::clone(&ops_ebusy.state);
            st_ebusy.lock().unwrap().fail_rx_rekey_errno = Some(16); // EBUSY
            let (mut ktls_ebusy, _client3) = mock_ktls_stream(true, ops_ebusy).await;
            st_ebusy.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![24, 0, 0, 1, 0],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_ebusy).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(!ktls_ebusy.core.peer_closed);
            assert!(ktls_ebusy.core.tx_closed);
            assert_eq!(
                ktls_ebusy.core.fatal_err,
                Some(io::ErrorKind::ConnectionAborted)
            );

            // Case F: Invalid KeyUpdateRequest value sends decode_error alert [2, 50]
            // and fails with InvalidData.
            let ops_bad = MockKtlsOps::default();
            let st_bad = Arc::clone(&ops_bad.state);
            let (mut ktls_bad, _client4) = mock_ktls_stream(true, ops_bad).await;
            st_bad.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![24, 0, 0, 1, 2], // invalid KeyUpdateRequest value
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_bad).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_bad.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 47])]
            );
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
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"after-pending".to_vec(),
                    true,
                ));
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

            // 3. Explicit refresh_traffic_keys retries unchanged after Pending
            // and transmits the complete 5 byte KeyUpdate(1) in one sendmsg.
            ktls.refresh_traffic_keys().unwrap();
            assert!(ktls.wants_write());
            state.lock().unwrap().tx_pending_once = true;
            assert!(matches!(
                ktls.poll_flush_tls_records(&mut cx),
                Poll::Pending
            ));
            assert!(matches!(
                ktls.poll_flush_tls_records(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(!ktls.wants_write());
            {
                let st = state.lock().unwrap();
                assert_eq!(st.crypto_calls.len(), 3);
                assert_eq!(st.crypto_calls[2].0, TlsDirection::Tx);
                assert_eq!(
                    st.sent_control,
                    vec![(TLS_RECORD_TYPE_HANDSHAKE, vec![24, 0, 0, 1, 1])]
                );
            }

            // 4. Staged writes respect set_buffer_limit and drain cleanly.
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

            // 5. Interleaved record type during fragmented alert sends fatal alert
            // [2, 10] and fails with InvalidData.
            {
                let mut st = state.lock().unwrap();
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1], false));
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_DATA, b"bad".to_vec(), true));
            }
            let mut rb = ReadBuf::new(&mut buf);
            let err = match Pin::new(&mut ktls).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected InvalidData, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                state.lock().unwrap().sent_control.last(),
                Some(&(TLS_RECORD_TYPE_ALERT, vec![2, 10]))
            );

            // 6. Oversized handshake (> 256 B) sends decode_error alert and fails.
            let ops_big = MockKtlsOps::default();
            let st_big = Arc::clone(&ops_big.state);
            let (mut ktls_big, _c2) = mock_ktls_stream(true, ops_big).await;
            st_big.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![0u8; 300],
                true,
            ));
            let mut big_buf = [0u8; 512];
            let mut rb = ReadBuf::new(&mut big_buf);
            let err = match Pin::new(&mut ktls_big).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected InvalidData, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_big.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 50])]
            );

            // 7. Confidentiality limit without kernel rekey support sends close_notify
            // and latches ConnectionAborted.
            let ops_lim = MockKtlsOps::default();
            let st_lim = Arc::clone(&ops_lim.state);
            let (mut ktls_lim, _c3) = mock_ktls_stream(false, ops_lim).await;
            assert_eq!(
                ktls_lim.refresh_traffic_keys().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            ktls_lim.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let err = match ktls_lim.poll_write_vectored_ktls(&mut cx, &[IoSlice::new(b"x")]) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected ConnectionAborted at limit without rekey, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(
                st_lim.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![1, 0])]
            );

            // 8. TX rekey EBUSY poisons TX and RX without sending data or close_notify
            // under the stale key.
            let ops_tx_ebusy = MockKtlsOps::default();
            let st_tx_ebusy = Arc::clone(&ops_tx_ebusy.state);
            st_tx_ebusy.lock().unwrap().fail_tx_rekey_errno = Some(16); // EBUSY
            let (mut ktls_tx_ebusy, _c4) = mock_ktls_stream(true, ops_tx_ebusy).await;
            ktls_tx_ebusy.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let err = match ktls_tx_ebusy.poll_write_vectored_ktls(&mut cx, &[IoSlice::new(b"x")]) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected ConnectionAborted on TX EBUSY, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(!ktls_tx_ebusy.core.peer_closed);
            assert!(ktls_tx_ebusy.core.close_sent);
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

    fn seal_tls12_aes_gcm_record(
        secrets: &ConnectionTrafficSecrets,
        seq: u64,
        content_type: u8,
        plaintext: &[u8],
    ) -> Vec<u8> {
        use ::aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};

        let (alg, key_bytes, fixed_iv) = match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                (&aead::AES_128_GCM, key.as_ref(), &iv.as_ref()[..4])
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                (&aead::AES_256_GCM, key.as_ref(), &iv.as_ref()[..4])
            }
            _ => panic!("unexpected TLS 1.2 cipher secrets"),
        };
        let explicit_nonce = seq.to_be_bytes();
        let mut full_nonce = [0u8; 12];
        full_nonce[..4].copy_from_slice(fixed_iv);
        full_nonce[4..12].copy_from_slice(&explicit_nonce);

        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq.to_be_bytes());
        aad[8] = content_type;
        aad[9] = 0x03;
        aad[10] = 0x03;
        aad[11..13].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());

        let key = LessSafeKey::new(UnboundKey::new(alg, key_bytes).unwrap());
        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(full_nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .unwrap();

        let total_len = explicit_nonce.len() + in_out.len();
        let mut record = Vec::with_capacity(5 + total_len);
        record.push(content_type);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&(total_len as u16).to_be_bytes());
        record.extend_from_slice(&explicit_nonce);
        record.extend_from_slice(&in_out);
        record
    }

    async fn establish_tls12_unbuffered_with_client_tx_secrets() -> (
        UnbufferedServerTls<TcpStream>,
        TcpStream,
        u64,
        ConnectionTrafficSecrets,
    ) {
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

        let mut server_cfg =
            ServerConfig::builder_with_provider(Arc::new(config::server_crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(store);
        server_cfg.enable_secret_extraction = true;

        let tls12_provider = rustls::crypto::CryptoProvider {
            cipher_suites: vec![
                aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ],
            ..aws_lc_rs::default_provider()
        };
        let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(tls12_provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.enable_secret_extraction = true;

        let (mut client_io, server_io) = tcp_pair().await;
        let client_task = tokio::spawn(async move {
            let mut conn = rustls::ClientConnection::new(
                Arc::new(client_cfg),
                ServerName::try_from("ktls.test").unwrap(),
            )
            .unwrap();
            let mut out = Vec::new();
            let mut inc = [0u8; 4096];
            while conn.is_handshaking() {
                while conn.wants_write() {
                    out.clear();
                    conn.write_tls(&mut out).unwrap();
                    write_all(&mut client_io, &out).await.unwrap();
                }
                if !conn.is_handshaking() {
                    break;
                }
                let n = poll_fn(|cx| {
                    let mut rb = ReadBuf::new(&mut inc);
                    ready!(Pin::new(&mut client_io).poll_read(cx, &mut rb))?;
                    Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
                })
                .await
                .unwrap();
                assert!(n > 0);
                let mut cursor = io::Cursor::new(&inc[..n]);
                conn.read_tls(&mut cursor).unwrap();
                conn.process_new_packets().unwrap();
            }
            while conn.wants_write() {
                out.clear();
                conn.write_tls(&mut out).unwrap();
                write_all(&mut client_io, &out).await.unwrap();
            }
            let secrets = conn.dangerous_extract_secrets().unwrap();
            (client_io, secrets.tx.0, secrets.tx.1)
        });

        let server = match accept_unbuffered_generic(
            server_io,
            &[],
            Arc::new(server_cfg),
            all_ktls_support(true),
            MockKtlsOps::default(),
        )
        .await
        .unwrap()
        {
            UnbufferedHandshakeOutcome::Unbuffered(u) => u,
            UnbufferedHandshakeOutcome::Ktls(_) => panic!("TLS 1.2 must use UnbufferedServerTls"),
        };
        let (client_io, tx_seq, tx_secrets) = client_task.await.unwrap();
        (server, client_io, tx_seq, tx_secrets)
    }

    #[test]
    fn opus_h1_trigger_a_unaligned_client_hello_trailing_byte_returns_err_without_panic() {
        block_on(async {
            let (server_cfg, client_cfg) = make_configs(true, false);
            let mut client_conn = rustls::ClientConnection::new(
                client_cfg,
                ServerName::try_from("ktls.test").unwrap(),
            )
            .unwrap();
            let mut ch_record = Vec::new();
            client_conn.write_tls(&mut ch_record).unwrap();
            assert_eq!(ch_record[0], TLS_RECORD_TYPE_HANDSHAKE);
            let orig_len = u16::from_be_bytes([ch_record[3], ch_record[4]]) as usize;
            assert_eq!(ch_record.len(), 5 + orig_len);
            // Append 1 trailing garbage byte inside the same ClientHello TLS record.
            let new_len = (orig_len + 1) as u16;
            ch_record[3..5].copy_from_slice(&new_len.to_be_bytes());
            ch_record.push(0x42);

            let (mut client_io, server_io) = tcp_pair().await;
            let writer = tokio::spawn(async move {
                write_all(&mut client_io, &ch_record).await.unwrap();
                let mut reply = Vec::new();
                while read_buf(&mut client_io, &mut reply).await.unwrap_or(0) > 0 {}
                reply
            });

            let err = accept_unbuffered_generic(
                server_io,
                &[],
                server_cfg,
                all_ktls_support(true),
                MockKtlsOps::default(),
            )
            .await
            .err()
            .expect("unaligned ClientHello with trailing byte must fail cleanly");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            let alert_wire = writer.await.unwrap();
            assert!(
                alert_wire.len() >= 7 && alert_wire[0] == TLS_RECORD_TYPE_ALERT,
                "server must transmit TLS fatal alert without panicking, got {alert_wire:?}"
            );
        });
    }

    #[test]
    fn opus_h1_trigger_b_unbuffered_tls12_partial_handshake_write_flush_shutdown_no_panic() {
        block_on(async {
            let (mut server, mut client_io, tx_seq, tx_secrets) =
                establish_tls12_unbuffered_with_client_tx_secrets().await;

            // Send an encrypted TLS 1.2 Handshake record holding a partial
            // handshake message so rustls retains non zero `hs_deframer` progress.
            let partial_hs = [0x01u8, 0x00, 0x00, 0x40, 0xAA, 0xBB];
            let rec = seal_tls12_aes_gcm_record(
                &tx_secrets,
                tx_seq,
                TLS_RECORD_TYPE_HANDSHAKE,
                &partial_hs,
            );
            write_all(&mut client_io, &rec).await.unwrap();

            // Drive server read until the encrypted partial handshake record is
            // ingested into `incoming_tls` and `hs_deframer`.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut cx = Context::from_waker(Waker::noop());
            let mut tmp = [0u8; 64];
            loop {
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut server).poll_read(&mut cx, &mut rb) {
                    Poll::Pending if !server.incoming_tls.is_empty() => break,
                    Poll::Pending => {
                        assert!(tokio::time::Instant::now() < deadline);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Poll::Ready(other) => {
                        panic!("expected Pending while partial handshake buffered, got {other:?}")
                    }
                }
            }
            assert!(!server.incoming_tls.is_empty());

            // Previously, write / flush / shutdown all called `process_tls_records(&mut [])`
            // and panicked out of bounds in rustls `process_more_input`.
            write_all(&mut server, b"still-alive").await.unwrap();
            flush(&mut server).await.unwrap();
            shutdown(&mut server).await.unwrap();

            // Client receives the encrypted response + close_notify cleanly.
            let mut wire = Vec::new();
            while read_buf(&mut client_io, &mut wire).await.unwrap() > 0 {}
            assert!(
                wire.len() > 20 && wire[0] == TLS_RECORD_TYPE_DATA,
                "expected encrypted TLS 1.2 data from server"
            );
        });
    }

    #[test]
    fn opus_m3_unbuffered_post_handshake_incoming_tls_cap_enforced() {
        block_on(async {
            let (mut server, mut client_io, mut tx_seq, tx_secrets) =
                establish_tls12_unbuffered_with_client_tx_secrets().await;

            // Stream encrypted 1024 byte fragments of a huge incomplete TLS 1.2
            // handshake message until `incoming_tls` hits `MAX_HANDSHAKE_BUF`.
            let sender = tokio::spawn(async move {
                let mut first = vec![0x01u8, 0x03, 0xFF, 0xFF]; // claims ~262 KiB handshake body
                first.resize(1024, 0xAB);
                let rec0 = seal_tls12_aes_gcm_record(
                    &tx_secrets,
                    tx_seq,
                    TLS_RECORD_TYPE_HANDSHAKE,
                    &first,
                );
                tx_seq += 1;
                if write_all(&mut client_io, &rec0).await.is_err() {
                    return;
                }
                let chunk = vec![0xCDu8; 1024];
                for _ in 0..160 {
                    let rec = seal_tls12_aes_gcm_record(
                        &tx_secrets,
                        tx_seq,
                        TLS_RECORD_TYPE_HANDSHAKE,
                        &chunk,
                    );
                    tx_seq += 1;
                    if write_all(&mut client_io, &rec).await.is_err() {
                        break;
                    }
                }
            });

            let mut out = Vec::new();
            let err = loop {
                match read_buf(&mut server, &mut out).await {
                    Ok(0) => panic!("expected InvalidData cap error, got EOF"),
                    Ok(_) => {}
                    Err(e) => break e,
                }
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(server.incoming_tls.len() <= MAX_HANDSHAKE_BUF);
            drop(server);
            let _ = sender.await;
        });
    }

    #[test]
    fn nexus_h1_h2_opus_l2_l3_poison_enomem_staged_clear_deferred_close_notify_and_near_limit() {
        block_on(async {
            let mut cx = Context::from_waker(Waker::noop());
            let mut buf = [0u8; 32];

            // 1. Failed TX set_tls_crypto with ENOMEM (12) after sending KeyUpdate
            // poisons both reads and writes, clears staged_tx, and blocks stale close_notify.
            let ops_tx = MockKtlsOps::default();
            let st_tx = Arc::clone(&ops_tx.state);
            st_tx.lock().unwrap().fail_tx_rekey_errno = Some(12); // ENOMEM
            let (mut ktls_tx, _c1) = mock_ktls_stream(true, ops_tx).await;
            assert_eq!(
                ktls_tx
                    .stage_write_vectored(&[IoSlice::new(b"staged-data")])
                    .unwrap(),
                11
            );
            ktls_tx.refresh_traffic_keys().unwrap();
            let err = match ktls_tx.poll_flush_tls_records(&mut cx) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected OutOfMemory on TX ENOMEM, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
            assert!(!ktls_tx.core.peer_closed);
            assert!(ktls_tx.core.tx_closed);
            assert!(ktls_tx.core.close_sent);
            assert!(ktls_tx.core.staged_tx.is_empty());
            assert!(ktls_tx.core.pending_tx_key_update.is_none());
            assert!(st_tx.lock().unwrap().sent_data.is_empty());
            // Every read, write, and flush path propagates OutOfMemory.
            let mut rb = ReadBuf::new(&mut buf);
            assert_eq!(
                match Pin::new(&mut ktls_tx).poll_read(&mut cx, &mut rb) {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected OutOfMemory on poll_read, got {other:?}"),
                },
                io::ErrorKind::OutOfMemory
            );
            assert_eq!(
                match Pin::new(&mut ktls_tx).poll_write(&mut cx, b"nope") {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected OutOfMemory on poll_write, got {other:?}"),
                },
                io::ErrorKind::OutOfMemory
            );
            assert_eq!(
                match Pin::new(&mut ktls_tx).poll_write_vectored(&mut cx, &[IoSlice::new(b"nope")])
                {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected OutOfMemory on poll_write_vectored, got {other:?}"),
                },
                io::ErrorKind::OutOfMemory
            );
            assert_eq!(
                match Pin::new(&mut ktls_tx).poll_flush(&mut cx) {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected OutOfMemory on poll_flush, got {other:?}"),
                },
                io::ErrorKind::OutOfMemory
            );
            assert_eq!(
                match ktls_tx.poll_flush_staged(&mut cx) {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected OutOfMemory on poll_flush_staged, got {other:?}"),
                },
                io::ErrorKind::OutOfMemory
            );
            // poll_shutdown must NOT transmit close_notify under the stale TX key
            // and must still surface the latched fatal error after TCP shutdown!
            let shutdown_err = shutdown(&mut ktls_tx).await.unwrap_err();
            assert_eq!(shutdown_err.kind(), io::ErrorKind::OutOfMemory);
            assert_eq!(
                st_tx.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_HANDSHAKE, vec![24, 0, 0, 1, 1])]
            );

            // 2. Failed RX set_tls_crypto with ENOMEM (12) poisons stream and clears staged_tx.
            let ops_rx = MockKtlsOps::default();
            let st_rx = Arc::clone(&ops_rx.state);
            st_rx.lock().unwrap().fail_rx_rekey_errno = Some(12); // ENOMEM
            let (mut ktls_rx, _c2) = mock_ktls_stream(true, ops_rx).await;
            ktls_rx
                .stage_write_vectored(&[IoSlice::new(b"never-sent")])
                .unwrap();
            st_rx.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![24, 0, 0, 1, 0],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_rx).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
            assert!(!ktls_rx.core.peer_closed);
            assert!(ktls_rx.core.tx_closed);
            assert!(ktls_rx.core.staged_tx.is_empty());
            assert_eq!(
                match ktls_rx.poll_flush_tls_records(&mut cx) {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected OutOfMemory on flush after RX ENOMEM, got {other:?}"),
                },
                io::ErrorKind::OutOfMemory
            );
            assert!(st_rx.lock().unwrap().sent_data.is_empty());

            // 3. Staged TX data is cleared and never flushed when TX limit hits without rekey.
            let ops_st = MockKtlsOps::default();
            let st_st = Arc::clone(&ops_st.state);
            let (mut ktls_st, _c3) = mock_ktls_stream(false, ops_st).await;
            ktls_st
                .stage_write_vectored(&[IoSlice::new(b"blocked")])
                .unwrap();
            ktls_st.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            let err = match ktls_st.poll_flush_tls_records(&mut cx) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected ConnectionAborted at limit, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(ktls_st.core.staged_tx.is_empty());
            assert!(st_st.lock().unwrap().sent_data.is_empty());

            // 4. best_effort_send_close_notify leaves close_sent = false on WouldBlock
            // so poll_shutdown finishes sending the 2 byte close_notify alert.
            let ops_wb = MockKtlsOps::default();
            let st_wb = Arc::clone(&ops_wb.state);
            let (mut ktls_wb, _c4) = mock_ktls_stream(false, ops_wb).await;
            {
                let mut st = st_wb.lock().unwrap();
                st.tx_pending_once = true;
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 0],
                    true,
                ));
            }
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_wb).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(
                !ktls_wb.core.close_sent,
                "WouldBlock during best_effort_send_close_notify must keep close_sent = false"
            );
            assert!(st_wb.lock().unwrap().sent_control.is_empty());
            let wb_shutdown_err = shutdown(&mut ktls_wb).await.unwrap_err();
            assert_eq!(wb_shutdown_err.kind(), io::ErrorKind::ConnectionAborted);
            assert!(ktls_wb.core.close_sent);
            assert_eq!(
                st_wb.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![1, 0])]
            );

            // 5. near_rekey_limit() boundary checks on KtlsStream and ServerTcpTls.
            let (mut ktls_rekey, _c5) = mock_ktls_stream(true, MockKtlsOps::default()).await;
            ktls_rekey.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            assert!(!ktls_rekey.near_rekey_limit());

            let (mut ktls_no_rekey, _c6) = mock_ktls_stream(false, MockKtlsOps::default()).await;
            ktls_no_rekey.core.tx_records = KEY_UPDATE_RECORD_LIMIT - 65_537;
            assert!(!ktls_no_rekey.near_rekey_limit());
            ktls_no_rekey.core.tx_records = KEY_UPDATE_RECORD_LIMIT - 65_536;
            assert!(ktls_no_rekey.near_rekey_limit());
            ktls_no_rekey.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            assert!(ktls_no_rekey.near_rekey_limit());
        });
    }

    #[test]
    fn nexus_m2_no_split_control_records_on_short_writes() {
        block_on(async {
            let mut cx = Context::from_waker(Waker::noop());

            // 1. Short positive write (2 of 5 bytes) on KeyUpdate terminates with
            // WriteZero and never issues a second split sendmsg.
            let ops_ku = MockKtlsOps::default();
            let st_ku = Arc::clone(&ops_ku.state);
            let (mut ktls_ku, _c1) = mock_ktls_stream(true, ops_ku).await;
            st_ku.lock().unwrap().tx_chunk_limit = Some(2);
            ktls_ku.refresh_traffic_keys().unwrap();
            let err = match ktls_ku.poll_flush_tls_records(&mut cx) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected WriteZero on short KeyUpdate write, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            assert_eq!(ktls_ku.core.fatal_err, Some(io::ErrorKind::WriteZero));
            assert!(ktls_ku.core.tx_closed);
            assert_eq!(
                st_ku.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_HANDSHAKE, vec![24, 0])]
            );
            assert_eq!(st_ku.lock().unwrap().crypto_calls.len(), 2);

            // 2. Short positive write (1 of 2 bytes) on close_notify terminates
            // with WriteZero and never issues a second split alert record.
            let ops_cn = MockKtlsOps::default();
            let st_cn = Arc::clone(&ops_cn.state);
            let (mut ktls_cn, _c2) = mock_ktls_stream(true, ops_cn).await;
            st_cn.lock().unwrap().tx_chunk_limit = Some(1);
            let err = shutdown(&mut ktls_cn).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            assert_eq!(ktls_cn.core.fatal_err, Some(io::ErrorKind::WriteZero));
            assert!(ktls_cn.core.tx_closed);
            assert_eq!(
                st_cn.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![1])]
            );
        });
    }

    #[test]
    fn nexus_m7_l3_fragmented_key_update_zero_len_records_half_closed_and_dos_bound() {
        block_on(async {
            let mut buf = [0u8; 32];

            // 1. RFC 8446 section 5.1: KeyUpdate(1) fragmented across TWO distinct
            // TLS handshake records (both with eor=true) succeeds cleanly.
            let ops_frag = MockKtlsOps::default();
            let st_frag = Arc::clone(&ops_frag.state);
            let (mut ktls_frag, _c1) = mock_ktls_stream(true, ops_frag).await;
            {
                let mut st = st_frag.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0],
                    true,
                ));
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_HANDSHAKE, vec![1, 1], true));
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"after-two-records".to_vec(),
                    true,
                ));
            }
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_frag).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"after-two-records");
            assert_eq!(st_frag.lock().unwrap().crypto_calls.len(), 4);

            // 2. Unaligned KeyUpdate (trailing byte in same TLS record) rejected
            // with fatal unexpected_message alert [2, 10].
            let ops_unaligned = MockKtlsOps::default();
            let st_unaligned = Arc::clone(&ops_unaligned.state);
            let (mut ktls_unaligned, _c2) = mock_ktls_stream(true, ops_unaligned).await;
            st_unaligned
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 0, 0],
                    true,
                ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_unaligned).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_unaligned.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 10])]
            );

            // 3. Unexpected post handshake message type [4, 0, 0, 1, 0] rejected with [2, 10].
            let ops_unexp = MockKtlsOps::default();
            let st_unexp = Arc::clone(&ops_unexp.state);
            let (mut ktls_unexp, _c3) = mock_ktls_stream(true, ops_unexp).await;
            st_unexp.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![4, 0, 0, 1, 0],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_unexp).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_unexp.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 10])]
            );

            // 4. Malformed KeyUpdate body length != 1 rejected with [2, 50].
            let ops_mal = MockKtlsOps::default();
            let st_mal = Arc::clone(&ops_mal.state);
            let (mut ktls_mal, _c4) = mock_ktls_stream(true, ops_mal).await;
            st_mal.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![24, 0, 0, 2, 0, 0],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_mal).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_mal.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 50])]
            );

            // 5. Zero length non DATA control record (has_record_type_cmsg = true)
            // fails with fatal alert [2, 10] + InvalidData (never UnexpectedEof!).
            for ctrl_type in [TLS_RECORD_TYPE_ALERT, TLS_RECORD_TYPE_HANDSHAKE] {
                let ops_z = MockKtlsOps::default();
                let st_z = Arc::clone(&ops_z.state);
                let (mut ktls_z, _cz) = mock_ktls_stream(true, ops_z).await;
                st_z.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                    ctrl_type,
                    Vec::new(),
                    true,
                ));
                let err = poll_fn(|cx| {
                    let mut rb = ReadBuf::new(&mut buf);
                    Pin::new(&mut ktls_z).poll_read(cx, &mut rb)
                })
                .await
                .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert_eq!(
                    st_z.lock().unwrap().sent_control,
                    vec![(TLS_RECORD_TYPE_ALERT, vec![2, 10])]
                );
            }

            // 6. Zero length ApplicationData record (has_record_type_cmsg = true)
            // is skipped cleanly (not treated as EOF) until real payload arrives.
            let ops_empty_data = MockKtlsOps::default();
            let st_empty_data = Arc::clone(&ops_empty_data.state);
            let (mut ktls_ed, _ced) = mock_ktls_stream(true, ops_empty_data).await;
            {
                let mut st = st_empty_data.lock().unwrap();
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_DATA, Vec::new(), true));
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"ok-after-empty".to_vec(),
                    true,
                ));
            }
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_ed).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"ok-after-empty");

            // 7. Half closed TX (shutdown completed): RX KeyUpdate(1) still rotates
            // RX secret and skips queuing KeyUpdate(0) onto the closed write half.
            let ops_hc = MockKtlsOps::default();
            let st_hc = Arc::clone(&ops_hc.state);
            let (mut ktls_hc, _chc) = mock_ktls_stream(true, ops_hc).await;
            shutdown(&mut ktls_hc).await.unwrap();
            assert!(ktls_hc.core.tx_closed && ktls_hc.core.close_sent);
            {
                let mut st = st_hc.lock().unwrap();
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 1],
                    true,
                ));
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"rx-after-half-close".to_vec(),
                    true,
                ));
            }
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_hc).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"rx-after-half-close");
            {
                let st = st_hc.lock().unwrap();
                // Initial Tx+Rx (2) + Rx rekey only (1) = 3; no KeyUpdate(0) sent!
                assert_eq!(st.crypto_calls.len(), 3);
                assert_eq!(st.crypto_calls[2].0, TlsDirection::Rx);
                assert_eq!(st.sent_control, vec![(TLS_RECORD_TYPE_ALERT, vec![1, 0])]);
            }

            // 8. Consecutive KeyUpdate DoS bound: 32 succeed, non empty AppData resets
            // counter, then 32 more succeed and the 33rd fails with fatal alert [2, 10].
            let ops_dos = MockKtlsOps::default();
            let st_dos = Arc::clone(&ops_dos.state);
            let (mut ktls_dos, _cdos) = mock_ktls_stream(true, ops_dos).await;
            {
                let mut st = st_dos.lock().unwrap();
                for _ in 0..32 {
                    st.rx_queue.push_back(MockRxItem::rec(
                        TLS_RECORD_TYPE_HANDSHAKE,
                        vec![24, 0, 0, 1, 0],
                        true,
                    ));
                }
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"reset".to_vec(),
                    true,
                ));
                for _ in 0..33 {
                    st.rx_queue.push_back(MockRxItem::rec(
                        TLS_RECORD_TYPE_HANDSHAKE,
                        vec![24, 0, 0, 1, 0],
                        true,
                    ));
                }
            }
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_dos).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n], b"reset");
            assert_eq!(ktls_dos.core.consecutive_key_updates, 0);

            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_dos).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_dos.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 10])]
            );
        });
    }

    #[test]
    fn nexus_m5_read_one_tls_record_rejects_bad_headers_strictly_without_stalling() {
        block_on(async {
            let cases: &[(&str, [u8; 5])] = &[
                ("Heartbeat 0x18", [0x18, 0x03, 0x03, 0x00, 0x20]),
                ("SSLv2 0x0002", [0x16, 0x00, 0x02, 0x00, 0x20]),
                ("DTLS 0xFEFD", [0x16, 0xFE, 0xFD, 0x00, 0x20]),
                ("Empty Handshake", [0x16, 0x03, 0x01, 0x00, 0x00]),
                ("Exact 18432 payload", [0x16, 0x03, 0x03, 0x48, 0x00]),
            ];
            for (name, header) in cases {
                // Only 5 header bytes are supplied in prefix and peer never writes
                // payload bytes: must fail immediately without blocking on TCP!
                let (_c, mut s) = tcp_pair().await;
                let mut ppos = 0usize;
                let mut inc = Vec::new();
                let mut sni = ClientHelloSniParser::new();
                let err = read_one_tls_record(&mut s, header, &mut ppos, &mut inc, &mut sni)
                    .await
                    .expect_err(name);
                assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}");
            }

            // MAX_HANDSHAKE_BUF cap enforced before reading even a 5 byte header.
            let (_c, mut s) = tcp_pair().await;
            let mut ppos = 0usize;
            let mut inc = vec![0u8; MAX_HANDSHAKE_BUF - 2];
            let mut sni = ClientHelloSniParser::new();
            let err = read_one_tls_record(
                &mut s,
                &[0x16, 0x03, 0x01, 0x00, 0x05],
                &mut ppos,
                &mut inc,
                &mut sni,
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn nexus_l2_per_cipher_rekey_support_flows_into_ktls_stream() {
        let cap = KtlsSupport {
            enabled: true,
            aes_128_gcm: true,
            aes_256_gcm: true,
            chacha20_poly1305: true,
            aes128_rekey: false,
            aes256_rekey: true,
            chacha20_rekey: true,
            supports_rekey: true,
        };
        assert!(!suite_supports_rekey(
            cap,
            Some(ProtocolVersion::TLSv1_3),
            Some(aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256)
        ));
        assert!(suite_supports_rekey(
            cap,
            Some(ProtocolVersion::TLSv1_3),
            Some(aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        ));
        assert!(suite_supports_rekey(
            cap,
            Some(ProtocolVersion::TLSv1_3),
            Some(aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256)
        ));
        assert!(!suite_supports_rekey(
            cap,
            Some(ProtocolVersion::TLSv1_2),
            Some(aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        ));

        // End to end handshake negotiates AES 128 GCM and must inherit
        // `aes128_rekey == false` even though `cap.supports_rekey == true`.
        block_on(async {
            let (server_cfg, client_cfg) = make_configs(true, false);
            let (client_io, server_io) = tcp_pair().await;
            let (server_res, client_res) = join(
                accept_unbuffered_generic(server_io, &[], server_cfg, cap, MockKtlsOps::default()),
                connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            let _client = client_res.unwrap();
            let mut ktls = match server_res.unwrap() {
                UnbufferedHandshakeOutcome::Ktls(k) => k,
                UnbufferedHandshakeOutcome::Unbuffered(_) => panic!("expected kTLS"),
            };
            assert!(!ktls.core.supports_rekey);
            ktls.core.tx_records = KEY_UPDATE_RECORD_LIMIT - 65_536;
            assert!(ktls.near_rekey_limit());
        });
    }

    #[test]
    fn ktls_illegal_parameter_user_canceled_prefix_cap_and_unbuffered_eof_under_backpressure() {
        block_on(async {
            let mut buf = [0u8; 64];

            // 1. Invalid KeyUpdateRequest value (2) sends RFC 8446 section 4.6.3
            //    illegal_parameter [2, 47] rather than decode_error [2, 50].
            let ops_inv = MockKtlsOps::default();
            let st_inv = Arc::clone(&ops_inv.state);
            let (mut ktls_inv, _c1) = mock_ktls_stream(true, ops_inv).await;
            st_inv.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_HANDSHAKE,
                vec![24, 0, 0, 1, 2],
                true,
            ));
            let err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_inv).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_inv.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 47])]
            );

            // 2. Warning user_canceled [1, 90] is ignored up to MAX_WARNING_ALERTS (4)
            //    over the connection lifetime (never reset by AppData), and the 5th
            //    alert fails closed with [2, 10] + InvalidData.
            let ops_uc = MockKtlsOps::default();
            let st_uc = Arc::clone(&ops_uc.state);
            let (mut ktls_uc, _c2) = mock_ktls_stream(true, ops_uc).await;
            {
                let mut st = st_uc.lock().unwrap();
                for _ in 0..2 {
                    st.rx_queue.push_back(MockRxItem::rec(
                        TLS_RECORD_TYPE_ALERT,
                        vec![1, 90],
                        true,
                    ));
                }
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"after-two-warnings".to_vec(),
                    true,
                ));
                for _ in 0..2 {
                    st.rx_queue.push_back(MockRxItem::rec(
                        TLS_RECORD_TYPE_ALERT,
                        vec![1, 90],
                        true,
                    ));
                }
                st.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"after-four-warnings".to_vec(),
                    true,
                ));
                // 5th warning alert must fail closed even after intervening AppData.
                st.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1, 90], true));
            }
            let n1 = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_uc).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n1], b"after-two-warnings");
            let n2 = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut ktls_uc).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(&buf[..n2], b"after-four-warnings");
            assert!(st_uc.lock().unwrap().sent_control.is_empty());
            let err5 = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut ktls_uc).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(err5.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                st_uc.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_ALERT, vec![2, 10])]
            );

            // 3. UnbufferedServerTls (TLS 1.3) under write backpressure + peer
            //    close_notify + TCP FIN flushes pending TX first and returns
            //    clean EOF (Ok(0)), not UnexpectedEof.
            let (server_cfg13, client_cfg13) = make_configs(true, false);
            let (client_io, server_io) = tcp_pair().await;
            let (server_res, client_res) = join(
                accept_unbuffered_generic(
                    server_io,
                    &[],
                    server_cfg13,
                    KtlsSupport::default(),
                    MockKtlsOps::default(),
                ),
                connect(
                    client_io,
                    client_cfg13,
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            let mut client_tls = client_res.unwrap();
            let server = match server_res.unwrap() {
                UnbufferedHandshakeOutcome::Unbuffered(u) => u,
                UnbufferedHandshakeOutcome::Ktls(_) => panic!("expected UnbufferedServerTls"),
            };

            // Wrap server.io with a gated writer that blocks poll_write until released.
            struct GatedIo<T> {
                inner: T,
                allow_write: bool,
            }
            impl<T: AsyncRead + Unpin> AsyncRead for GatedIo<T> {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_read(cx, buf)
                }
            }
            impl<T: AsyncWrite + Unpin> AsyncWrite for GatedIo<T> {
                fn poll_write(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    data: &[u8],
                ) -> Poll<io::Result<usize>> {
                    if !self.allow_write {
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_write(cx, data)
                }
                fn poll_flush(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    if !self.allow_write {
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_flush(cx)
                }
                fn poll_shutdown(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_shutdown(cx)
                }
            }
            impl<T: caph_http::io::ReadReady> caph_http::io::ReadReady for GatedIo<T> {
                fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    self.inner.poll_read_ready(cx)
                }
            }

            let mut gated = UnbufferedServerTls {
                io: GatedIo {
                    inner: server.io,
                    allow_write: false,
                },
                conn: server.conn,
                server_name: server.server_name,
                incoming_tls: server.incoming_tls,
                incoming_plain: server.incoming_plain,
                incoming_plain_off: server.incoming_plain_off,
                outgoing_tls: server.outgoing_tls,
                outgoing_tls_off: server.outgoing_tls_off,
                buffer_limit: server.buffer_limit,
                read_eof: server.read_eof,
                peer_closed: server.peer_closed,
                close_sent: server.close_sent,
                transmit_pending: server.transmit_pending,
                fatal_err: server.fatal_err,
                written_to_io: server.written_to_io,
            };
            // Trigger rustls TransmitTlsData pending state (TLS 1.3 KeyUpdate)
            // while io write is blocked.
            gated.refresh_traffic_keys().unwrap();
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                gated.poll_flush_tls_records(&mut cx),
                Poll::Pending
            ));
            assert!(gated.transmit_pending);

            // Peer half closes its write half (sends authenticated close_notify +
            // TCP FIN while keeping its read half open to accept the in flight KeyUpdate).
            shutdown(&mut client_tls).await.unwrap();

            // Poll read while write is blocked: must stay Pending after observing
            // TCP FIN (NOT spurious UnexpectedEof!).
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let mut rb = ReadBuf::new(&mut buf);
                match Pin::new(&mut gated).poll_read(&mut cx, &mut rb) {
                    Poll::Pending if gated.read_eof => break,
                    Poll::Pending => {
                        assert!(tokio::time::Instant::now() < deadline);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Poll::Ready(other) => {
                        panic!(
                            "expected Pending while transmit_pending blocks PeerClosed, got {other:?}"
                        );
                    }
                }
            }
            assert!(gated.read_eof && gated.transmit_pending && !gated.peer_closed);
            // Readiness check must ALSO stay Pending (matching poll_read) instead of
            // returning Ready(Ok(())) and triggering a busy repoll loop!
            assert!(matches!(
                caph_http::io::ReadReady::poll_read_ready(&mut gated, &mut cx),
                Poll::Pending
            ));

            // Unblock writes: poll_read_ready flushes TransmitTlsData and returns Ready,
            // and poll_read reveals PeerClosed and returns clean EOF Ok(0)!
            gated.io.allow_write = true;
            assert!(matches!(
                caph_http::io::ReadReady::poll_read_ready(&mut gated, &mut cx),
                Poll::Ready(Ok(()))
            ));
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                ready!(Pin::new(&mut gated).poll_read(cx, &mut rb))?;
                Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
            })
            .await
            .unwrap();
            assert_eq!(n, 0);
            assert!(gated.peer_closed);

            // 4. UnbufferedServerTls fatal TLS error latches fatal_err so subsequent
            //    poll_read, poll_read_ready, and poll_shutdown ALL surface InvalidData
            //    immediately (even with empty buffers) without double fatal alerts.
            let (mut bad_server, mut bad_client_io, _seq, _sec) =
                establish_tls12_unbuffered_with_client_tx_secrets().await;
            // Send a corrupted TLS 1.2 AppData record to trigger BadRecordMac.
            let mut bad_rec = vec![TLS_RECORD_TYPE_DATA, 0x03, 0x03, 0x00, 0x20];
            bad_rec.extend_from_slice(&[0xde; 32]);
            write_all(&mut bad_client_io, &bad_rec).await.unwrap();
            let bad_err = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                Pin::new(&mut bad_server).poll_read(cx, &mut rb)
            })
            .await
            .unwrap_err();
            assert_eq!(bad_err.kind(), io::ErrorKind::InvalidData);
            // Drain/clear buffers and verify poll_read_ready and poll_read STILL
            // fail immediately with InvalidData instead of polling self.io.
            bad_server.incoming_tls.clear();
            bad_server.outgoing_tls.clear();
            bad_server.outgoing_tls_off = 0;
            assert_eq!(
                match caph_http::io::ReadReady::poll_read_ready(&mut bad_server, &mut cx) {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected InvalidData from poll_read_ready, got {other:?}"),
                },
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                match Pin::new(&mut bad_server).poll_read(&mut cx, &mut ReadBuf::new(&mut buf)) {
                    Poll::Ready(Err(e)) => e.kind(),
                    other => panic!("expected InvalidData from repeated poll_read, got {other:?}"),
                },
                io::ErrorKind::InvalidData
            );
            let shut_err = shutdown(&mut bad_server).await.unwrap_err();
            assert_eq!(shut_err.kind(), io::ErrorKind::InvalidData);

            // 5. Leftover prefix cap enforces exact MAX_HANDSHAKE_BUF boundary
            //    (accepts exact limit, rejects MAX_HANDSHAKE_BUF + 1 with InvalidData).
            let mut exact_buf = vec![0xaa; 1024];
            let exact_rest = vec![0xbb; MAX_HANDSHAKE_BUF - 1024];
            append_bounded_incoming_tls(&mut exact_buf, &exact_rest).unwrap();
            assert_eq!(exact_buf.len(), MAX_HANDSHAKE_BUF);
            let over_err = append_bounded_incoming_tls(&mut exact_buf, &[0xcc]).unwrap_err();
            assert_eq!(over_err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(exact_buf.len(), MAX_HANDSHAKE_BUF);
        });
    }

    fn encode_alpn_ext(protos: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut payload = Vec::with_capacity(2 + list.len());
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        payload
    }

    fn build_synthetic_client_hello(
        record_ver: u16,
        exts: &[(u16, Vec<u8>)],
        trailing_body: &[u8],
        record_splits: &[usize],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // legacy_session_id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
        if !exts.is_empty() || !trailing_body.is_empty() {
            let mut ext_block = Vec::new();
            for (typ, data) in exts {
                ext_block.extend_from_slice(&typ.to_be_bytes());
                ext_block.extend_from_slice(&(data.len() as u16).to_be_bytes());
                ext_block.extend_from_slice(data);
            }
            body.extend_from_slice(&(ext_block.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext_block);
            body.extend_from_slice(trailing_body);
        }
        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        hs.push(((body.len() >> 16) & 0xff) as u8);
        hs.push(((body.len() >> 8) & 0xff) as u8);
        hs.push((body.len() & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut wire = Vec::new();
        let mut off = 0usize;
        for &chunk_len in record_splits {
            let end = (off + chunk_len).min(hs.len());
            if end > off {
                wire.push(TLS_RECORD_TYPE_HANDSHAKE);
                wire.extend_from_slice(&record_ver.to_be_bytes());
                wire.extend_from_slice(&((end - off) as u16).to_be_bytes());
                wire.extend_from_slice(&hs[off..end]);
                off = end;
            }
        }
        if off < hs.len() {
            let rem = &hs[off..];
            wire.push(TLS_RECORD_TYPE_HANDSHAKE);
            wire.extend_from_slice(&record_ver.to_be_bytes());
            wire.extend_from_slice(&(rem.len() as u16).to_be_bytes());
            wire.extend_from_slice(rem);
        }
        wire
    }

    #[test]
    fn predict_h2_alpn_rfc7301_rfc8446_edge_cases() {
        let srv_h2_h1 = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let srv_h1_h2 = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        let srv_h1_only = vec![b"http/1.1".to_vec()];

        // 1. Server without h2 always returns false.
        let ch_h2 =
            build_synthetic_client_hello(0x0301, &[(0x0010, encode_alpn_ext(&[b"h2"]))], &[], &[]);
        assert!(!predict_h2_alpn(&ch_h2, &srv_h1_only));
        assert!(!predict_h2_alpn(&ch_h2, &[]));
        assert!(predict_h2_alpn(&ch_h2, &srv_h2_h1));

        // 2. Missing ALPN extension returns false.
        let ch_no_alpn = build_synthetic_client_hello(0x0301, &[], &[], &[]);
        assert!(!predict_h2_alpn(&ch_no_alpn, &srv_h2_h1));
        let ch_other_ext =
            build_synthetic_client_hello(0x0301, &[(0x002b, vec![2, 0x03, 0x04])], &[], &[]);
        assert!(!predict_h2_alpn(&ch_other_ext, &srv_h2_h1));

        // 3. http/1.1 only returns false; h2 + http/1.1 respects exact server order.
        let ch_h1 = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, encode_alpn_ext(&[b"http/1.1"]))],
            &[],
            &[],
        );
        assert!(!predict_h2_alpn(&ch_h1, &srv_h2_h1));

        let ch_h1_then_h2 = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, encode_alpn_ext(&[b"http/1.1", b"h2"]))],
            &[],
            &[],
        );
        assert!(predict_h2_alpn(&ch_h1_then_h2, &srv_h2_h1));
        assert!(!predict_h2_alpn(&ch_h1_then_h2, &srv_h1_h2));

        let ch_h2_then_h1 = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, encode_alpn_ext(&[b"h2", b"http/1.1"]))],
            &[],
            &[],
        );
        assert!(predict_h2_alpn(&ch_h2_then_h1, &srv_h2_h1));
        assert!(!predict_h2_alpn(&ch_h2_then_h1, &srv_h1_h2));
        // Server prefers http/1.1 over h2, but client offers only h2 -> selects h2!
        assert!(predict_h2_alpn(&ch_h2, &srv_h1_h2));

        // 4. Unknown ALPN returns false.
        let ch_unknown = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, encode_alpn_ext(&[b"spdy/3.1", b"h3"]))],
            &[],
            &[],
        );
        assert!(!predict_h2_alpn(&ch_unknown, &srv_h2_h1));

        // 5. Legacy record versions 0x0300..=0x0303 accepted; others rejected.
        for ver in 0x0300u16..=0x0303 {
            let wire =
                build_synthetic_client_hello(ver, &[(0x0010, encode_alpn_ext(&[b"h2"]))], &[], &[]);
            assert!(predict_h2_alpn(&wire, &srv_h2_h1), "version {ver:#06x}");
        }
        for bad_ver in [0x0200u16, 0x0304, 0xFEFD] {
            let wire = build_synthetic_client_hello(
                bad_ver,
                &[(0x0010, encode_alpn_ext(&[b"h2"]))],
                &[],
                &[],
            );
            assert!(
                !predict_h2_alpn(&wire, &srv_h2_h1),
                "bad version {bad_ver:#06x}"
            );
        }

        // 6. GREASE and padding extensions before and after 0x0010.
        let ch_grease = build_synthetic_client_hello(
            0x0301,
            &[
                (0x0a0a, vec![]),
                (0x1a1a, vec![0x00]),
                (0x0010, encode_alpn_ext(&[b"h2", b"http/1.1"])),
                (0x0015, vec![0u8; 64]),
                (0xfafa, vec![1, 2, 3]),
            ],
            &[],
            &[],
        );
        assert!(predict_h2_alpn(&ch_grease, &srv_h2_h1));

        // 7. Fragmented ClientHello across 2 records (and split right through "h2").
        let ch_frag2 = build_synthetic_client_hello(
            0x0301,
            &[
                (0x0a0a, vec![0x42; 16]),
                (0x0010, encode_alpn_ext(&[b"http/1.1", b"h2"])),
                (0x0015, vec![0u8; 32]),
            ],
            &[],
            &[30],
        );
        assert!(predict_h2_alpn(&ch_frag2, &srv_h2_h1));
        // Split every 1 byte across records to stress boundary crossing inside every field!
        let single_byte_splits = vec![1usize; 120];
        let ch_frag_1b = build_synthetic_client_hello(
            0x0303,
            &[(0x0010, encode_alpn_ext(&[b"http/1.1", b"h2"]))],
            &[],
            &single_byte_splits,
        );
        assert!(predict_h2_alpn(&ch_frag_1b, &srv_h2_h1));

        // 8. Duplicate 0x0010 extension rejected even when both offer h2.
        let ch_dup = build_synthetic_client_hello(
            0x0301,
            &[
                (0x0010, encode_alpn_ext(&[b"h2"])),
                (0x0010, encode_alpn_ext(&[b"h2"])),
            ],
            &[],
            &[],
        );
        assert!(!predict_h2_alpn(&ch_dup, &srv_h2_h1));

        // 9. Malformed ALPN lengths and trailing bytes rejected strictly.
        // 9a. list_len != ext_len - 2 (extra trailing byte inside 0x0010)
        let mut bad_alpn_trail = encode_alpn_ext(&[b"h2"]);
        bad_alpn_trail.push(0x00);
        let ch_bad_trail =
            build_synthetic_client_hello(0x0301, &[(0x0010, bad_alpn_trail)], &[], &[]);
        assert!(!predict_h2_alpn(&ch_bad_trail, &srv_h2_h1));

        // 9b. list_len == 0 (< 2)
        let ch_empty_list =
            build_synthetic_client_hello(0x0301, &[(0x0010, vec![0x00, 0x00])], &[], &[]);
        assert!(!predict_h2_alpn(&ch_empty_list, &srv_h2_h1));

        // 9c. proto_len == 0
        let ch_zero_proto = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, vec![0x00, 0x04, 0x00, 0x02, b'h', b'2'])],
            &[],
            &[],
        );
        assert!(!predict_h2_alpn(&ch_zero_proto, &srv_h2_h1));

        // 9d. proto_len overflows list_len
        let ch_overflow_proto = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, vec![0x00, 0x03, 0x05, b'h', b'2'])],
            &[],
            &[],
        );
        assert!(!predict_h2_alpn(&ch_overflow_proto, &srv_h2_h1));

        // 9e. Trailing byte after extensions block inside ClientHello body
        let ch_body_trail = build_synthetic_client_hello(
            0x0301,
            &[(0x0010, encode_alpn_ext(&[b"h2"]))],
            &[0xFF],
            &[],
        );
        assert!(!predict_h2_alpn(&ch_body_trail, &srv_h2_h1));

        // 9f. Truncated input (missing last byte of ClientHello)
        assert!(!predict_h2_alpn(&ch_h2[..ch_h2.len() - 1], &srv_h2_h1));

        // 10. SSLv2 ClientHello, plain HTTP, and non ClientHello handshake type rejected.
        let sslv2 = [
            0x80u8, 0x2e, 0x01, 0x03, 0x01, 0x00, 0x15, 0x00, 0x00, 0x00, 0x10,
        ];
        assert!(!predict_h2_alpn(&sslv2, &srv_h2_h1));
        assert!(!predict_h2_alpn(
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            &srv_h2_h1
        ));
        let mut server_hello_hdr = ch_h2.clone();
        server_hello_hdr[5] = 0x02; // ServerHello instead of ClientHello
        assert!(!predict_h2_alpn(&server_hello_hdr, &srv_h2_h1));

        // 11. Exact 16 KiB bound passes; 16 KiB + 1 fails safely.
        // Overhead without padding: 4 (hs hdr) + 2 + 32 + 1 + 4 + 2 + 2 (exts_len) + (4 + 5) (alpn) + 4 (pad hdr) = 60 B.
        let pad_exact = MAX_PREDICT_ALPN_BYTES - 60;
        let ch_exact_16k = build_synthetic_client_hello(
            0x0301,
            &[
                (0x0010, encode_alpn_ext(&[b"h2"])),
                (0x0015, vec![0u8; pad_exact]),
            ],
            &[],
            &[8192],
        );
        assert!(predict_h2_alpn(&ch_exact_16k, &srv_h2_h1));
        let ch_over_16k = build_synthetic_client_hello(
            0x0301,
            &[
                (0x0010, encode_alpn_ext(&[b"h2"])),
                (0x0015, vec![0u8; pad_exact + 1]),
            ],
            &[],
            &[8192],
        );
        assert!(!predict_h2_alpn(&ch_over_16k, &srv_h2_h1));

        // 12. Real rustls ClientConnection ClientHello wire bytes.
        let real_ch = |alpn: &[&[u8]]| -> Vec<u8> {
            let mut cfg =
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth();
            cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            let mut conn = rustls::ClientConnection::new(
                Arc::new(cfg),
                ServerName::try_from("ktls.test").unwrap(),
            )
            .unwrap();
            let mut wire = Vec::new();
            conn.write_tls(&mut wire).unwrap();
            wire
        };
        assert!(predict_h2_alpn(&real_ch(&[b"h2", b"http/1.1"]), &srv_h2_h1));
        assert!(!predict_h2_alpn(
            &real_ch(&[b"h2", b"http/1.1"]),
            &srv_h1_h2
        ));
        assert!(!predict_h2_alpn(&real_ch(&[b"http/1.1"]), &srv_h2_h1));
        assert!(!predict_h2_alpn(&real_ch(&[]), &srv_h2_h1));
    }

    #[test]
    fn post_handshake_ulp_guard_blocks_ktls_on_non_h2_alpn_and_into_buffered_unwraps_rustls() {
        block_on(async {
            // Helper building TLS 1.3 configs with custom server and client ALPN lists.
            let build_pair_cfgs = |server_alpn: &[&[u8]], client_alpn: &[&[u8]]| {
                let store = Arc::new(CertStore::new());
                let issued =
                    selfsigned::generate(&["ktls.test"], Duration::from_secs(3600), &[]).unwrap();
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
                server.enable_secret_extraction = true;
                server.alpn_protocols = server_alpn.iter().map(|p| p.to_vec()).collect();
                let client = config::client_config(roots, client_alpn).unwrap();
                (Arc::new(server), client)
            };

            // 1. Client offers http/1.1 only (empty prefix into accept_unbuffered_generic):
            //    0 set_tcp_ulp_tls calls and stays on UnbufferedServerTls!
            for (srv_alpn, cli_alpn, expected_alpn) in [
                (
                    &[b"h2".as_slice(), b"http/1.1"][..],
                    &[b"http/1.1".as_slice()][..],
                    Some(&b"http/1.1"[..]),
                ),
                (&[b"h2".as_slice(), b"http/1.1"][..], &[][..], None),
                (
                    &[b"http/1.1".as_slice(), b"h2"][..],
                    &[b"h2".as_slice(), b"http/1.1"][..],
                    Some(&b"http/1.1"[..]),
                ),
            ] {
                let (server_cfg, client_cfg) = build_pair_cfgs(srv_alpn, cli_alpn);
                let (client_io, server_io) = tcp_pair().await;
                let ops = MockKtlsOps::default();
                let st = Arc::clone(&ops.state);
                let (server_res, client_res) = join(
                    accept_unbuffered_generic(
                        server_io,
                        &[],
                        server_cfg,
                        all_ktls_support(true),
                        ops,
                    ),
                    connect(
                        client_io,
                        client_cfg,
                        ServerName::try_from("ktls.test").unwrap(),
                    ),
                )
                .await;
                assert_eq!(
                    st.lock().unwrap().ulp_calls,
                    0,
                    "non h2 ALPN ({expected_alpn:?}) must never call set_tcp_ulp_tls"
                );
                let mut server = match server_res.unwrap() {
                    UnbufferedHandshakeOutcome::Unbuffered(u) => ServerTcpTls {
                        inner: ServerTcpTlsInner::Unbuffered(u),
                    },
                    UnbufferedHandshakeOutcome::Ktls(_) => {
                        panic!("non h2 ALPN must never upgrade to kTLS")
                    }
                };
                let mut client = client_res.unwrap();
                assert!(!server.is_ktls());
                assert_eq!(server.alpn_protocol(), expected_alpn);

                // `into_buffered` returns `Err(self)` on Unbuffered.
                server = server
                    .into_buffered()
                    .err()
                    .expect("Unbuffered must return Err");
                write_all(&mut client, b"h1-unbuf").await.unwrap();
                let mut got = Vec::with_capacity(32);
                while got.len() < 8 {
                    let n = poll_fn(|cx| server.poll_read_vec_ktls(cx, &mut got))
                        .await
                        .unwrap();
                    assert!(n > 0);
                }
                assert_eq!(got, b"h1-unbuf");
            }

            // 2. Stage 1 HTTP/1.1 prefix through `accept_tcp_with_prefix` routes
            //    straight to buffered `ServerTcpTlsInner::Rustls`, and `into_buffered`
            //    returns `Ok(ServerTls<TcpStream>)`.
            let (server_cfg, client_cfg) = build_pair_cfgs(&[b"h2", b"http/1.1"], &[b"http/1.1"]);
            let (client_io, mut server_io) = tcp_pair().await;
            let client_task = tokio::spawn(async move {
                let mut tls = connect(
                    client_io,
                    client_cfg,
                    ServerName::try_from("ktls.test").unwrap(),
                )
                .await
                .unwrap();
                write_all(&mut tls, b"h1-buffered").await.unwrap();
                shutdown(&mut tls).await.unwrap();
            });
            let mut prefix = Vec::new();
            while prefix.len() < 5 {
                assert!(read_buf(&mut server_io, &mut prefix).await.unwrap() > 0);
            }
            let rec_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
            while prefix.len() < 5 + rec_len {
                assert!(read_buf(&mut server_io, &mut prefix).await.unwrap() > 0);
            }
            let server_tls = accept_tcp_with_prefix(server_io, &prefix, server_cfg)
                .await
                .unwrap();
            assert!(!server_tls.is_ktls());
            assert_eq!(server_tls.alpn_protocol(), Some(&b"http/1.1"[..]));
            let mut buffered = server_tls
                .into_buffered()
                .ok()
                .expect("HTTP/1.1 Stage 1 prefix must route to buffered ServerTls");
            let mut got = Vec::new();
            while read_buf(&mut buffered, &mut got).await.unwrap() > 0 {}
            assert_eq!(got, b"h1-buffered");
            client_task.await.unwrap();

            // 3. `into_buffered` on a kTLS stream returns `Err(self)`.
            let (server_cfg_h2, client_cfg_h2) =
                build_pair_cfgs(&[b"h2", b"http/1.1"], &[b"h2", b"http/1.1"]);
            let (client_io, server_io) = tcp_pair().await;
            let (srv_res, cli_res) = join(
                accept_tcp(server_io, server_cfg_h2),
                connect(
                    client_io,
                    client_cfg_h2,
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            let mut srv = srv_res.unwrap();
            let mut cli = cli_res.unwrap();
            if support().enabled && support().aes_128_gcm {
                assert!(srv.is_ktls());
                srv = srv.into_buffered().err().expect("kTLS must return Err");
            }
            write_all(&mut cli, b"h2-vec-ok").await.unwrap();
            let mut got_vec = Vec::with_capacity(64);
            while got_vec.len() < 9 {
                let n = poll_fn(|cx| srv.poll_read_vec_ktls(cx, &mut got_vec))
                    .await
                    .unwrap();
                assert!(n > 0);
            }
            assert_eq!(got_vec, b"h2-vec-ok");
        });
    }

    #[test]
    fn ktls_poll_read_vec_and_uninit_read_buf_parity_for_data_control_eof_and_truncation() {
        block_on(async {
            let mut cx = Context::from_waker(Waker::noop());

            // 1. poll_read_vec: preserves prefix, handles empty AppData, user_canceled,
            //    fragmented KeyUpdate(1), AppData, and fragmented close_notify -> Ok(0).
            let ops = MockKtlsOps::default();
            let st = Arc::clone(&ops.state);
            let (mut ktls, _client) = mock_ktls_stream(true, ops).await;
            {
                let mut q = st.lock().unwrap();
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_DATA, Vec::new(), true));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1, 90], true));
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0],
                    true,
                ));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_HANDSHAKE, vec![1, 1], true));
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"vec-body".to_vec(),
                    true,
                ));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1], false));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![0], true));
            }

            // Zero spare capacity returns Ready(Ok(0)) without popping the queue.
            let mut zero_cap = Vec::new();
            assert!(matches!(
                ktls.poll_read_vec(&mut cx, &mut zero_cap),
                Poll::Ready(Ok(0))
            ));

            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(b"hdr:");
            let n = poll_fn(|cx| ktls.poll_read_vec(cx, &mut out))
                .await
                .unwrap();
            assert_eq!(n, 8);
            assert_eq!(out, b"hdr:vec-body");
            assert_eq!(st.lock().unwrap().crypto_calls.len(), 4);

            // Fragmented close_notify returns clean EOF Ok(0) without changing `out`.
            let eof = poll_fn(|cx| ktls.poll_read_vec(cx, &mut out))
                .await
                .unwrap();
            assert_eq!(eof, 0);
            assert_eq!(out, b"hdr:vec-body");
            assert!(ktls.core.peer_closed);

            // 2. poll_read_vec: bare TCP EOF without close_notify -> UnexpectedEof.
            let ops_eof = MockKtlsOps::default();
            ops_eof
                .state
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::TcpEof);
            let (mut ktls_eof, _c2) = mock_ktls_stream(true, ops_eof).await;
            let mut v = Vec::with_capacity(32);
            let err = poll_fn(|cx| ktls_eof.poll_read_vec(cx, &mut v))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert!(v.is_empty());

            // 3. poll_read_vec: oversized Handshake (> 64 B ctrl_buf but <= 256 B) and
            //    > 256 B both fail closed cleanly without modifying `v`.
            for (len, payload_first_4, expected_alert) in [
                (100usize, [24u8, 0, 0, 1], vec![2, 10]), // unaligned KeyUpdate > 5 B
                (100usize, [24u8, 0, 0, 96], vec![2, 50]), // malformed KeyUpdate body_len
                (100usize, [4u8, 0, 0, 96], vec![2, 10]), // unexpected handshake type
                (300usize, [24u8, 0, 0, 1], vec![2, 50]), // > MAX_POST_HANDSHAKE_LEN
            ] {
                let ops_hs = MockKtlsOps::default();
                let st_hs = Arc::clone(&ops_hs.state);
                let (mut ktls_hs, _chs) = mock_ktls_stream(true, ops_hs).await;
                let mut payload = vec![0u8; len];
                payload[..4].copy_from_slice(&payload_first_4);
                st_hs.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    payload,
                    true,
                ));
                let mut v = Vec::with_capacity(512);
                v.extend_from_slice(b"stay");
                let err = poll_fn(|cx| ktls_hs.poll_read_vec(cx, &mut v))
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert_eq!(v, b"stay", "failed control record must not alter buf");
                assert_eq!(
                    st_hs.lock().unwrap().sent_control,
                    vec![(TLS_RECORD_TYPE_ALERT, expected_alert)]
                );
            }

            // 4. poll_read_vec: interleaved AppData during fragmented alert rolls back
            //    `v` to `old_len` and fails closed with [2, 10].
            let ops_int = MockKtlsOps::default();
            let st_int = Arc::clone(&ops_int.state);
            let (mut ktls_int, _cint) = mock_ktls_stream(true, ops_int).await;
            {
                let mut q = st_int.lock().unwrap();
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1], false));
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"leaked?".to_vec(),
                    true,
                ));
            }
            let mut v = Vec::with_capacity(64);
            v.extend_from_slice(b"clean");
            let err = poll_fn(|cx| ktls_int.poll_read_vec(cx, &mut v))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(v, b"clean", "interleaved AppData must not leak into buf");

            // 5. AsyncRead::poll_read with uninitialized `ReadBuf::uninit` (via `read_buf`):
            //    verifies zero `memset` path for data, KeyUpdate, close_notify, and truncation.
            let ops_u = MockKtlsOps::default();
            let st_u = Arc::clone(&ops_u.state);
            let (mut ktls_u, _cu) = mock_ktls_stream(true, ops_u).await;
            {
                let mut q = st_u.lock().unwrap();
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 0],
                    true,
                ));
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"uninit-read-buf".to_vec(),
                    true,
                ));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1, 0], true));
            }
            let mut uout = Vec::new();
            assert_eq!(read_buf(&mut ktls_u, &mut uout).await.unwrap(), 15);
            assert_eq!(uout, b"uninit-read-buf");
            assert_eq!(read_buf(&mut ktls_u, &mut uout).await.unwrap(), 0);
            assert!(ktls_u.core.peer_closed);

            // 6. CloseNotify at fatal alert level [2, 0] is accepted as clean EOF
            //    (matching rustls 0.23.45), and peer KeyUpdate(1) normalizes any
            //    unsent self initiated KeyUpdate(1) to update_not_requested (0).
            let ops_cn2 = MockKtlsOps::default();
            let st_cn2 = Arc::clone(&ops_cn2.state);
            let (mut ktls_cn2, _ccn2) = mock_ktls_stream(true, ops_cn2).await;
            ktls_cn2.refresh_traffic_keys().unwrap(); // queues PendingKeyUpdate(1)
            {
                let mut q = st_cn2.lock().unwrap();
                // Block prepare_read's initial flush so PendingKeyUpdate(1) is
                // still unsent when peer KeyUpdate(1) arrives and normalizes it to 0.
                q.tx_pending_once = true;
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 1],
                    true,
                ));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![2, 0], true));
            }
            let mut cn2_out = Vec::new();
            assert_eq!(read_buf(&mut ktls_cn2, &mut cn2_out).await.unwrap(), 0);
            assert!(ktls_cn2.core.peer_closed);
            assert_eq!(
                st_cn2.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_HANDSHAKE, vec![24, 0, 0, 1, 0])]
            );

            // 7. predict_h2_alpn rejects trailing garbage inside the same final
            //    ClientHello TLS record while allowing a subsequent framed record.
            let h2_alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let mut ch_rec = build_synthetic_client_hello(
                0x0301,
                &[(0x0010, encode_alpn_ext(&[b"h2", b"http/1.1"]))],
                &[],
                &[],
            );
            assert!(predict_h2_alpn(&ch_rec, &h2_alpn));
            // Trailing framed record after exact ClientHello still predicts true.
            let mut with_next_rec = ch_rec.clone();
            with_next_rec.extend_from_slice(&[TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
            assert!(predict_h2_alpn(&with_next_rec, &h2_alpn));
            // Extending the SAME ClientHello TLS record payload by 1 trailing byte must return false.
            let rec_len = u16::from_be_bytes([ch_rec[3], ch_rec[4]]) + 1;
            ch_rec[3..5].copy_from_slice(&rec_len.to_be_bytes());
            ch_rec.push(0x00);
            assert!(!predict_h2_alpn(&ch_rec, &h2_alpn));
        });
    }

    #[test]
    fn raw_ktls_stream_full_control_plane_io_rekey_and_tokio_round_trip() {
        block_on(async {
            // 1. Convert mock `KtlsStream` -> `RawKtlsStream` (deregistering from Tokio),
            //    verify `as_raw_fd`, `unsent_bytes`, `try_read_vec` (including max_len,
            //    empty AppData, user_canceled, peer KeyUpdate(1) with blocked reply,
            //    and close_notify EOF), `try_flush_control`, `try_write`,
            //    `try_write_vectored`, and `try_shutdown`.
            let ops = MockKtlsOps::default();
            let st = Arc::clone(&ops.state);
            let (ktls, _client) = mock_ktls_stream(true, ops).await;
            let orig_fd = ktls.get_ref().as_raw_fd();
            let mut raw = ktls.into_raw().expect("into_raw succeeds");
            assert_eq!(raw.as_raw_fd(), orig_fd);
            assert_eq!(raw.alpn_protocol(), Some(&b"h2"[..]));
            assert_eq!(raw.server_name(), Some("ktls.test"));
            assert!(!raw.near_rekey_limit());
            assert!(!raw.has_pending_control());
            // Loopback TCP socket supports SIOCOUTQNSD on Linux.
            assert_eq!(raw.unsent_bytes().expect("SIOCOUTQNSD on loopback"), 0);

            // Empty RX queue returns WouldBlock cleanly.
            let mut rx = Vec::with_capacity(64);
            assert_eq!(
                raw.try_read_vec(&mut rx, 64).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(rx.is_empty());

            // Queue control records + AppData; force TX WouldBlock on KeyUpdate(1) reply
            // so `has_pending_control()` stays true until `try_flush_control()`.
            {
                let mut q = st.lock().unwrap();
                q.tx_pending_once = true;
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_DATA, vec![], true));
                q.rx_queue
                    .push_back(MockRxItem::rec(TLS_RECORD_TYPE_ALERT, vec![1, 90], true));
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_HANDSHAKE,
                    vec![24, 0, 0, 1, 1],
                    true,
                ));
                q.rx_queue.push_back(MockRxItem::rec(
                    TLS_RECORD_TYPE_DATA,
                    b"hello-raw-ktls".to_vec(),
                    true,
                ));
            }
            // Enforce strict `max_len` smaller than `rx.capacity()`.
            assert_eq!(raw.try_read_vec(&mut rx, 5).unwrap(), 5);
            assert_eq!(rx, b"hello");
            assert!(
                raw.has_pending_control(),
                "blocked KeyUpdate reply must stay pending for reactor EPOLLOUT"
            );

            // While KeyUpdate reply is pending, `try_write` flushes it first and
            // advances TX keys cleanly before sending application data.
            assert_eq!(raw.try_write(b"resp-1").unwrap(), 6);
            assert!(!raw.has_pending_control());
            assert!(raw.take_written_bytes() >= 11); // 5B KeyUpdate + 6B appdata
            assert_eq!(
                st.lock().unwrap().sent_control,
                vec![(TLS_RECORD_TYPE_HANDSHAKE, vec![24, 0, 0, 1, 0])]
            );

            // Remaining AppData reads via direct spare capacity path (`spare <= max_len`).
            assert_eq!(raw.try_read_vec(&mut rx, 64).unwrap(), 9);
            assert_eq!(rx, b"hello-raw-ktls");

            // Vectored write + staged write + `try_flush_control` with WouldBlock.
            assert_eq!(
                raw.try_write_vectored(&[IoSlice::new(b"-part2"), IoSlice::new(b"-part3")])
                    .unwrap(),
                12
            );
            assert_eq!(st.lock().unwrap().sent_data, b"resp-1-part2-part3");

            assert_eq!(
                raw.stage_write_vectored(&[IoSlice::new(b"-staged")])
                    .unwrap(),
                7
            );
            assert!(raw.has_pending_control());
            st.lock().unwrap().tx_pending_once = true;
            assert_eq!(
                raw.try_flush_control().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(raw.has_pending_control());
            raw.try_flush_control().unwrap();
            assert!(!raw.has_pending_control());
            assert_eq!(st.lock().unwrap().sent_data, b"resp-1-part2-part3-staged");

            // Round trip back to Tokio `KtlsStream` (`into_ktls_stream`) and back to `RawKtlsStream`.
            let ktls_again = raw.into_ktls_stream().expect("into_ktls_stream succeeds");
            assert_eq!(ktls_again.get_ref().as_raw_fd(), orig_fd);
            let mut raw = ktls_again.into_raw().expect("second into_raw succeeds");

            // Clean close_notify EOF -> Ok(0), then `try_shutdown` (WouldBlock then Ok).
            st.lock().unwrap().rx_queue.push_back(MockRxItem::rec(
                TLS_RECORD_TYPE_ALERT,
                vec![1, 0],
                true,
            ));
            assert_eq!(raw.try_read_vec(&mut rx, 64).unwrap(), 0);
            assert!(raw.core.peer_closed);

            st.lock().unwrap().tx_pending_once = true;
            assert_eq!(
                raw.try_shutdown().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            raw.try_shutdown().unwrap();
            assert!(raw.core.close_sent);
            assert_eq!(
                st.lock().unwrap().sent_control.last(),
                Some(&(TLS_RECORD_TYPE_ALERT, vec![1, 0]))
            );

            // 2. Fail closed on MSG_CTRUNC, EIO, and no-rekey confidentiality limit.
            let ops_ct = MockKtlsOps::default();
            let st_ct = Arc::clone(&ops_ct.state);
            let (ktls_ct, _c_ct) = mock_ktls_stream(true, ops_ct).await;
            let mut raw_ct = ktls_ct.into_raw().unwrap();
            st_ct
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Record {
                    record_type: TLS_RECORD_TYPE_DATA,
                    data: b"bad".to_vec(),
                    eor: true,
                    ctrunc: true,
                    has_record_type_cmsg: true,
                });
            let mut dst = Vec::with_capacity(32);
            dst.extend_from_slice(b"keep");
            assert_eq!(
                raw_ct.try_read_vec(&mut dst, 0).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(dst, b"keep");
            dst.clear();
            assert_eq!(
                raw_ct.try_read_vec(&mut dst, 32).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(dst.is_empty());

            let ops_eio = MockKtlsOps::default();
            let st_eio = Arc::clone(&ops_eio.state);
            let (ktls_eio, _c_eio) = mock_ktls_stream(true, ops_eio).await;
            let mut raw_eio = ktls_eio.into_raw().unwrap();
            st_eio
                .lock()
                .unwrap()
                .rx_queue
                .push_back(MockRxItem::Err(5)); // EIO
            assert_eq!(
                raw_eio.try_read_vec(&mut dst, 32).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );

            let ops_lim = MockKtlsOps::default();
            let (ktls_lim, _c_lim) = mock_ktls_stream(false, ops_lim).await;
            let mut raw_lim = ktls_lim.into_raw().unwrap();
            raw_lim.core.tx_records = KEY_UPDATE_RECORD_LIMIT - REKEY_NEAR_LIMIT_HEADROOM;
            assert!(raw_lim.near_rekey_limit());
            raw_lim.core.tx_records = KEY_UPDATE_RECORD_LIMIT;
            assert_eq!(
                raw_lim.try_write(b"x").unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );

            // 3. `ServerTcpTls::into_raw_ktls` returns `Err(self)` cleanly for non kTLS
            //    variants (`Rustls` and `Unbuffered`), and round trips via
            //    `RawKtlsStream::into_tokio_ktls` when kTLS is active.
            let (server_cfg, client_cfg) = make_configs(false, false);
            let (c_io, s_io) = tcp_pair().await;
            let (srv_res, _cli_res) = join(
                accept_tcp(s_io, server_cfg),
                connect(c_io, client_cfg, ServerName::try_from("ktls.test").unwrap()),
            )
            .await;
            let srv = srv_res.unwrap();
            assert!(!srv.is_ktls());
            let srv = srv
                .into_raw_ktls()
                .err()
                .expect("non kTLS ServerTcpTls must return Err(self)");
            assert_eq!(srv.alpn_protocol(), Some(&b"h2"[..]));

            let (server_cfg_k, client_cfg_k) = make_configs(true, false);
            let (c_io2, s_io2) = tcp_pair().await;
            let (srv_res2, cli_res2) = join(
                accept_tcp(s_io2, server_cfg_k),
                connect(
                    c_io2,
                    client_cfg_k,
                    ServerName::try_from("ktls.test").unwrap(),
                ),
            )
            .await;
            let srv2 = srv_res2.unwrap();
            let mut cli2 = cli_res2.unwrap();
            if srv2.is_ktls() {
                let raw2 = srv2
                    .into_raw_ktls()
                    .ok()
                    .expect("kTLS variant must return Ok")
                    .expect("into_std succeeds");
                let mut tokio_again = raw2.into_tokio_ktls().expect("into_tokio_ktls succeeds");
                assert!(tokio_again.is_ktls());
                write_all(&mut cli2, b"roundtrip-ktls").await.unwrap();
                let mut got = Vec::with_capacity(32);
                while got.len() < 14 {
                    assert!(
                        poll_fn(|cx| tokio_again.poll_read_vec_ktls(cx, &mut got))
                            .await
                            .unwrap()
                            > 0
                    );
                }
                assert_eq!(got, b"roundtrip-ktls");
            } else {
                let _ = srv2
                    .into_raw_ktls()
                    .err()
                    .expect("non kTLS fallback must return Err(self)");
            }
        });
    }

    #[test]
    fn ktls_opt_in_env_gate_defaults_off_and_parses_explicit_opt_in() {
        assert!(!ktls_env_enabled(None));
        assert!(!ktls_env_enabled(Some(OsStr::new(""))));
        assert!(!ktls_env_enabled(Some(OsStr::new("0"))));
        assert!(!ktls_env_enabled(Some(OsStr::new("false"))));
        assert!(!ktls_env_enabled(Some(OsStr::new("no"))));
        assert!(ktls_env_enabled(Some(OsStr::new("1"))));
        assert!(ktls_env_enabled(Some(OsStr::new("true"))));
        assert!(ktls_env_enabled(Some(OsStr::new("TRUE"))));
        assert!(ktls_env_enabled(Some(OsStr::new("yes"))));
        assert!(ktls_env_enabled(Some(OsStr::new("YES"))));

        if !ktls_opt_in() {
            assert_eq!(support(), KtlsSupport::disabled());
        }
    }
}
