//! Batched UDP I/O (`recvmmsg_batch` / `sendmmsg_batch`) and Linux
//! `UDP_SEGMENT` GSO transmit queue with runtime error fallback.
//!
//! Invariants kept here:
//! - Zero heap allocation on the steady-state transmit path: up to
//!   [`TX_BATCH`] (`MAX_UDP_BATCH = 64`) reusable buffers grow lazily to
//!   [`MAX_GSO_BYTES`] (`65,487` B) on first use and are recycled via an O(1)
//!   free list.
//! - Partial `sendmmsg_batch` returns `Ok(k)` advance the queue by `k` slots.
//! - On permanent GSO rejection (`is_gso_permanent_err`: `EIO | ENOPROTOOPT`)
//!   for a GSO slot (`segment_size > 0`), GSO is permanently latched off,
//!   logged once, and every sealed QUIC packet in `buf[offset..len]` is sent
//!   individually via plain `sendmmsg_batch` with zero packet loss (even
//!   across `WouldBlock` mid-split).
//! - On per-burst/per-flow rejection (`is_gso_transient_err`: `EINVAL | EPERM`)
//!   for a GSO slot, only that burst is split and resent as plain datagrams
//!   while GSO stays enabled globally; if a plain split chunk then returns
//!   `EMSGSIZE` (e.g. Linux 6.1 smaller path MTU), `on_emsgsize()` clamps only
//!   that connection's PMTU back to 1200 B.
//! - On `is_emsgsize`, only the owning connection's `on_emsgsize()` callback
//!   fires (dropping its PMTU back to 1200 B); GSO stays enabled globally.

use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use caph_quic::conn::{GsoTransmit, MAX_GSO_BYTES, MAX_GSO_SEGMENTS};
use caph_sys::{
    MAX_UDP_BATCH, UdpRxSlot, UdpTxSlot, is_emsgsize, is_gso_permanent_err, is_gso_transient_err,
};
use tokio::{io::Interest, net::UdpSocket};

/// Maximum queued transmit slots per worker (matches `MAX_UDP_BATCH`).
pub(super) const TX_BATCH: usize = MAX_UDP_BATCH;

/// Process-wide GSO latch: starts `true` and flips permanently to `false` on
/// the first kernel/NIC `EIO | ENOPROTOOPT` for a `UDP_SEGMENT` send.
/// Per-burst `EINVAL | EPERM` splits only that burst without flipping this.
static GSO_ENABLED: AtomicBool = AtomicBool::new(true);
static GSO_FALLBACK_LOGGED: AtomicBool = AtomicBool::new(false);

/// Abstract batched UDP transport used by [`super::reactor::Reactor`].
/// Production uses [`UdpBatchSocket`] (`recvmmsg_batch` / `sendmmsg_batch`);
/// unit tests inject deterministic mock sockets to verify GSO fallback,
/// `EMSGSIZE`, backpressure, and cross-worker migration.
pub(super) trait BatchSend {
    fn local_port(&self, fallback: u16) -> u16;
    fn try_recv_batch(
        &self,
        cx: &mut Context<'_>,
        slots: &mut [UdpRxSlot],
    ) -> Poll<io::Result<usize>>;
    fn try_send_batch(
        &self,
        cx: &mut Context<'_>,
        slots: &[UdpTxSlot<'_>],
    ) -> Poll<io::Result<usize>>;
}

/// Real Tokio `UdpSocket` backed by zero-alloc Linux `recvmmsg` / `sendmmsg`
/// and `UDP_SEGMENT` GSO.
pub(super) struct UdpBatchSocket {
    socket: Arc<UdpSocket>,
    dual_stack_v6: bool,
}

impl UdpBatchSocket {
    pub(super) fn new(socket: Arc<UdpSocket>) -> Self {
        let dual_stack_v6 = socket.local_addr().is_ok_and(|addr| addr.is_ipv6());
        Self {
            socket,
            dual_stack_v6,
        }
    }
}

impl BatchSend for UdpBatchSocket {
    fn local_port(&self, fallback: u16) -> u16 {
        self.socket
            .local_addr()
            .ok()
            .map_or(fallback, |addr| addr.port())
    }

    fn try_recv_batch(
        &self,
        cx: &mut Context<'_>,
        slots: &mut [UdpRxSlot],
    ) -> Poll<io::Result<usize>> {
        let fd = self.socket.as_raw_fd();
        for attempt in 0..2 {
            match self
                .socket
                .try_io(Interest::READABLE, || caph_sys::recvmmsg_batch(fd, slots))
            {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    match self.socket.poll_recv_ready(cx) {
                        Poll::Ready(Ok(())) if attempt == 0 => continue,
                        Poll::Ready(Ok(())) => {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Pending
    }

    fn try_send_batch(
        &self,
        cx: &mut Context<'_>,
        slots: &[UdpTxSlot<'_>],
    ) -> Poll<io::Result<usize>> {
        let fd = self.socket.as_raw_fd();
        let dual_stack_v6 = self.dual_stack_v6;
        for attempt in 0..2 {
            match self.socket.try_io(Interest::WRITABLE, || {
                caph_sys::sendmmsg_batch(fd, dual_stack_v6, slots)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    match self.socket.poll_send_ready(cx) {
                        Poll::Ready(Ok(())) if attempt == 0 => continue,
                        Poll::Ready(Ok(())) => {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Pending
    }
}

#[derive(Clone, Copy, Debug)]
struct TxEntry {
    /// Owning connection handle, or `None` for best-effort stateless replies.
    conn_handle: Option<u64>,
    to: SocketAddr,
    buf_idx: usize,
    /// Valid payload byte range inside `bufs[buf_idx]`: `offset..len`.
    offset: usize,
    len: usize,
    /// `0` = plain single datagram; `> 0` = `UDP_SEGMENT` GSO segment size.
    segment_size: u16,
    /// Set on per-burst `EINVAL | EPERM` so only this entry splits into plain
    /// datagrams without disabling GSO globally.
    split_plain: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FlushOutcome {
    pub sent_any: bool,
    pub blocked: bool,
}

/// Reusable TX slab and pending send ring for one worker reactor.
pub(super) struct TxQueue {
    bufs: Vec<Vec<u8>>,
    free_bufs: Vec<usize>,
    pending: VecDeque<TxEntry>,
    /// Optional per-instance GSO latch for isolated unit tests (`None` uses
    /// the process-wide `GSO_ENABLED` atomic).
    gso_override: Option<Arc<AtomicBool>>,
}

impl TxQueue {
    pub(super) fn with_gso_override(gso_override: Option<Arc<AtomicBool>>) -> Self {
        let mut bufs = Vec::with_capacity(TX_BATCH);
        let mut free_bufs = Vec::with_capacity(TX_BATCH);
        for i in 0..TX_BATCH {
            bufs.push(Vec::new());
            free_bufs.push(TX_BATCH - 1 - i);
        }
        Self {
            bufs,
            free_bufs,
            pending: VecDeque::with_capacity(TX_BATCH),
            gso_override,
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[inline]
    pub(super) fn has_room(&self) -> bool {
        !self.free_bufs.is_empty()
    }

    pub(super) fn has_for_conn(&self, handle: u64) -> bool {
        self.pending
            .iter()
            .any(|entry| entry.conn_handle == Some(handle))
    }

    /// Drops every unsent entry belonging to `handle` (used on `Closing`
    /// transitions to clear pre-close application data, and on `Draining` /
    /// `Closed` per RFC 9000 section 10.2.2).
    pub(super) fn drop_for_conn(&mut self, handle: u64) {
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].conn_handle == Some(handle) {
                if let Some(removed) = self.pending.remove(i) {
                    self.free_bufs.push(removed.buf_idx);
                }
            } else {
                i += 1;
            }
        }
    }

    #[inline]
    pub(super) fn gso_enabled(&self) -> bool {
        match &self.gso_override {
            Some(flag) => flag.load(Ordering::Relaxed),
            None => GSO_ENABLED.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub(super) fn max_gso_segments(&self) -> usize {
        if self.gso_enabled() {
            MAX_GSO_SEGMENTS
        } else {
            1
        }
    }

    fn disable_gso(&self, err: &io::Error) {
        match &self.gso_override {
            Some(flag) => {
                flag.store(false, Ordering::Relaxed);
            }
            None => {
                GSO_ENABLED.store(false, Ordering::Relaxed);
                if !GSO_FALLBACK_LOGGED.swap(true, Ordering::Relaxed) {
                    caph_obs::warn!(
                        "UDP_SEGMENT GSO unsupported ({err}); falling back to plain sendmmsg"
                    );
                }
            }
        }
    }

    /// Claims one reusable TX buffer sized to [`MAX_GSO_BYTES`]. Call either
    /// [`Self::push_gso`] or [`Self::release_unused_buf`] before claiming
    /// another slot.
    pub(super) fn alloc_buf(&mut self) -> Option<(usize, &mut [u8])> {
        let idx = self.free_bufs.pop()?;
        let buf = &mut self.bufs[idx];
        if buf.len() < MAX_GSO_BYTES {
            buf.resize(MAX_GSO_BYTES, 0);
        }
        Some((idx, &mut buf[..MAX_GSO_BYTES]))
    }

    pub(super) fn release_unused_buf(&mut self, buf_idx: usize) {
        self.free_bufs.push(buf_idx);
    }

    pub(super) fn push_gso(&mut self, conn_handle: u64, buf_idx: usize, tx: GsoTransmit) {
        debug_assert!(tx.len > 0 && tx.len <= self.bufs[buf_idx].len());
        self.pending.push_back(TxEntry {
            conn_handle: Some(conn_handle),
            to: tx.to,
            buf_idx,
            offset: 0,
            len: tx.len,
            segment_size: tx.segment_size,
            split_plain: false,
        });
    }

    /// Enqueues a best-effort stateless reply (Version Negotiation, Retry,
    /// `INVALID_TOKEN`, stateless reset). Drops silently if the TX ring is
    /// full so stateless replies never stall active connections.
    pub(super) fn try_push_stateless(&mut self, to: SocketAddr, data: &[u8]) {
        if data.is_empty() || data.len() > MAX_GSO_BYTES {
            return;
        }
        let Some((buf_idx, buf)) = self.alloc_buf() else {
            return;
        };
        buf[..data.len()].copy_from_slice(data);
        self.pending.push_back(TxEntry {
            conn_handle: None,
            to,
            buf_idx,
            offset: 0,
            len: data.len(),
            segment_size: 0,
            split_plain: false,
        });
    }

    /// Flushes queued datagrams through `socket`, handling partial sends,
    /// `WouldBlock`, runtime GSO chunk-split fallback (zero packet loss), and
    /// per-connection `EMSGSIZE` PMTU clamping.
    pub(super) fn flush<S: BatchSend>(
        &mut self,
        cx: &mut Context<'_>,
        socket: &S,
        on_emsgsize: &mut impl FnMut(u64),
    ) -> FlushOutcome {
        let mut outcome = FlushOutcome::default();
        while !self.pending.is_empty() {
            let gso_ok = self.gso_enabled();
            let front = *self.pending.front().expect("checked non-empty");

            // Case 1: queued GSO burst after GSO was latched off globally OR
            // marked `split_plain` after a per-burst `EINVAL | EPERM` -> split
            // `buf[offset..len]` into individual `segment_size` plain datagrams
            // with zero packet loss (resumable across partial sends / WouldBlock).
            if front.segment_size > 0 && (!gso_ok || front.split_plain) {
                let seg = usize::from(front.segment_size);
                let payload = &self.bufs[front.buf_idx][front.offset..front.len];
                let mut plain_slots = [UdpTxSlot::plain(front.to, &[]); MAX_UDP_BATCH];
                let mut count = 0usize;
                for chunk in payload.chunks(seg).take(MAX_UDP_BATCH) {
                    plain_slots[count] = UdpTxSlot::plain(front.to, chunk);
                    count += 1;
                }
                if count == 0 {
                    let done = self.pending.pop_front().expect("checked");
                    self.free_bufs.push(done.buf_idx);
                    continue;
                }
                match socket.try_send_batch(cx, &plain_slots[..count]) {
                    Poll::Pending | Poll::Ready(Ok(0)) => {
                        outcome.blocked = true;
                        return outcome;
                    }
                    Poll::Ready(Ok(k)) => {
                        outcome.sent_any = true;
                        let sent_bytes: usize = plain_slots[..k.min(count)]
                            .iter()
                            .map(|slot| slot.data.len())
                            .sum();
                        let entry = self.pending.front_mut().expect("checked");
                        entry.offset += sent_bytes;
                        if entry.offset >= entry.len {
                            let done = self.pending.pop_front().expect("checked");
                            self.free_bufs.push(done.buf_idx);
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        outcome.sent_any = true;
                        if is_emsgsize(&err) {
                            if let Some(handle) = front.conn_handle {
                                on_emsgsize(handle);
                            }
                            let dropped = self.pending.pop_front().expect("checked");
                            self.free_bufs.push(dropped.buf_idx);
                        } else {
                            let skip = plain_slots[0].data.len();
                            let entry = self.pending.front_mut().expect("checked");
                            entry.offset += skip;
                            if entry.offset >= entry.len {
                                let dropped = self.pending.pop_front().expect("checked");
                                self.free_bufs.push(dropped.buf_idx);
                            }
                        }
                    }
                }
                continue;
            }

            // Case 2: normal batched send (plain or GSO while enabled).
            let mut batch = [UdpTxSlot::plain(front.to, &[]); MAX_UDP_BATCH];
            let mut count = 0usize;
            for entry in &self.pending {
                if count >= MAX_UDP_BATCH
                    || (entry.segment_size > 0 && (!gso_ok || entry.split_plain))
                {
                    break;
                }
                batch[count] = UdpTxSlot {
                    to: entry.to,
                    data: &self.bufs[entry.buf_idx][entry.offset..entry.len],
                    segment_size: entry.segment_size,
                };
                count += 1;
            }
            match socket.try_send_batch(cx, &batch[..count]) {
                Poll::Pending | Poll::Ready(Ok(0)) => {
                    outcome.blocked = true;
                    return outcome;
                }
                Poll::Ready(Ok(k)) => {
                    outcome.sent_any = true;
                    for _ in 0..k.min(count) {
                        if let Some(done) = self.pending.pop_front() {
                            self.free_bufs.push(done.buf_idx);
                        }
                    }
                }
                Poll::Ready(Err(err)) => {
                    if front.segment_size > 0 && is_gso_permanent_err(&err) {
                        // Permanently disable GSO on EIO / ENOPROTOOPT and
                        // immediately re-enter Case 1 to split `front` losslessly.
                        self.disable_gso(&err);
                        continue;
                    }
                    if front.segment_size > 0 && is_gso_transient_err(&err) {
                        // Per-flow / per-burst EINVAL (e.g. Linux 6.1 path MTU
                        // below segment size) or EPERM (firewall rule): split
                        // ONLY this burst without disabling GSO globally. If a
                        // plain split chunk hits EMSGSIZE, Case 1 clamps this
                        // connection's PMTU via `on_emsgsize`.
                        self.pending.front_mut().expect("checked").split_plain = true;
                        continue;
                    }
                    outcome.sent_any = true;
                    if is_emsgsize(&err)
                        && let Some(handle) = front.conn_handle
                    {
                        on_emsgsize(handle);
                    }
                    if let Some(dropped) = self.pending.pop_front() {
                        self.free_bufs.push(dropped.buf_idx);
                    }
                }
            }
        }
        outcome
    }
}
