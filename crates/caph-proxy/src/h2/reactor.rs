//! Dedicated per worker active HTTP/2 Linux kTLS epoll slab reactor
//! (`H2KtlsReactor`).
//!
//! Integrated directly into each worker's `run_worker_accept_root` alongside
//! `PlainH1Reactor` via Tokio `AsyncFd<caph_sys::Epoll>`:
//! - Generation tagged 64 bit epoll tokens (`(gen << 32) | idx`, nonzero
//!   wrapping 32 bit `gen`) preventing ABA mutation on closed or reused slots.
//! - Compact `H2SlotMeta` table paired with lazily `Box`ed `H2ConnSlot<T>`
//!   storage so 0 live H2 connections allocate 0 `H2ConnSlot` boxes (retaining
//!   only the fixed 128 entry events box and reused slab vector capacity).
//! - Deduplicated FIFO `deferred: VecDeque<(usize, u32)>` with per slot
//!   `in_deferred` membership and amortized O(1) tombstone compaction.
//! - Conditional `EPOLLOUT`: enrolls with persistent `EPOLLIN | EPOLLRDHUP`,
//!   switches to `EPOLLIN | EPOLLOUT | EPOLLRDHUP` ONLY after real `WouldBlock`
//!   on write or control flush, and switches back to `EPOLLIN | EPOLLRDHUP`
//!   immediately when output drains.
//! - `BatchClock`: captures `Instant::now()` ONCE per reactor tick instead of
//!   per read/write `clock_gettime`.
//! - Adaptive bounded `15 us` active `epoll_wait(0)` window gated strictly on
//!   `live_slots > 0 && h2_activity_this_tick && no live deferred work &&
//!   tick_tx_bytes < 64 KiB && !shutdown && no_accept_or_timer_due` and a fresh
//!   clock check confirming no deadline is due, cutting wakeup latency on low
//!   byte multiplexed workloads (`baseline-h2`), automatically suppressing
//!   spinning on bulk workloads (`static-h2`) and unrelated wakes, and sleeping
//!   at `0%` CPU when idle.
//! - Seamless zero loss escalation to Tokio [`super::Driver`] (`epoll.del(fd)`
//!   verified `Ok` or `ENOENT` strictly BEFORE `RawKtlsStream::into_tokio_ktls()`)
//!   whenever a request needs an async `MuxStream` slow path (`reverseProxy`,
//!   `POST`, cache miss, `access_log`), level stuck backpressured `EPOLLIN`,
//!   half closed blocked EOF drain, or blocked TLS `close_notify` shutdown.

use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    io::{self, IoSlice},
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use caph_http::h2::{Connection, Event};
use caph_sys::{Epoll, EpollEvent};
use caph_tls::{RawKtlsStream, ServerTcpTls};
use tokio::io::unix::AsyncFd;

use super::drive::{
    ABORT_FLUSH, EscalatedDeadlines, H2_KTLS_INPUT_CAP, H2_KTLS_PLAINTEXT_BATCH,
    H2_KTLS_TCP_NOTSENT_LOWAT, H2_SERVICE_BUDGET, H2_TLS_BUFFER_LIMIT, H2_TLS_RECORD_LEN,
    H2ConnCore, KTLS_OUTPUT_IOV_LIMIT, SHUTDOWN_GRACE, StallNotsent, StallPoll, plan_backward_trim,
    report_connection_failure,
};
use crate::{
    admission::Admitted, conn::deadline_after, downstream::ConnInfo, runtime::Shared,
    server::ConnGuard,
};

/// Maximum active kTLS HTTP/2 connections held in one worker's `H2KtlsReactor`
/// slab; excess connections seamlessly fall back to Tokio `h2::serve`.
const MAX_H2_REACTOR_SLOTS: usize = 4096;
/// Maximum epoll events retrieved per `epoll_wait(0)` call.
const MAX_EPOLL_EVENTS: usize = 128;
/// Maximum ready/deferred H2 slots serviced in one `poll_drive` batch before
/// yielding to sibling accept, plain H1, TLS, and H3 work on the same worker.
const MAX_SLOTS_PER_DRIVE: usize = 64;
/// Maximum deferred slots drained in Step 1 so deep deferred queues never
/// starve newly ready Step 2 epoll sockets.
const MAX_DEFERRED_PER_DRIVE: usize = 32;
/// Maximum wall time spent in one `poll_drive` batch before yielding.
const MAX_DRIVE_WALL_TIME: Duration = Duration::from_micros(250);
/// Bounded adaptive active `epoll_wait(0)` window (`15 us`) used only on low
/// byte active ticks (`tick_tx_bytes < ACTIVE_POLL_TX_THRESHOLD`) when no
/// deferred work, accept work, shutdown, or due timer is pending.
const ACTIVE_POLL_WINDOW: Duration = Duration::from_micros(15);
/// Per tick TX byte threshold (`64 KiB`) at or above which the active poll
/// spin window is automatically suppressed (preventing wasted CPU on bulk
/// `static-h2` traffic).
const ACTIVE_POLL_TX_THRESHOLD: usize = 64 * 1024;
/// Maximum consecutive non EINTR epoll errors retried immediately before
/// backing off to a timer tick.
const MAX_CONSECUTIVE_EPOLL_ERRS: u8 = 4;
/// Timer backoff delay (ms) after persistent non EINTR epoll errors.
const EPOLL_ERR_BACKOFF_MS: u64 = 10;

/// Packs `(slot_idx, nonzero_gen)` into a 64 bit epoll token.
#[inline]
pub(crate) const fn encode_token(slot_idx: usize, generation: u32) -> u64 {
    ((generation as u64) << 32) | ((slot_idx as u32) as u64)
}

/// Unpacks `(slot_idx, gen)` from a 64 bit epoll token.
#[inline]
pub(crate) const fn decode_token(token: u64) -> (usize, u32) {
    ((token as u32) as usize, (token >> 32) as u32)
}

/// Captures monotonic time ONCE per bounded reactor tick.
#[derive(Clone, Copy, Debug)]
struct BatchClock {
    now: Instant,
    now_ms: u64,
}

impl BatchClock {
    #[inline]
    fn capture(epoch: Instant) -> Self {
        let now = Instant::now();
        let now_ms = now
            .saturating_duration_since(epoch)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        Self { now, now_ms }
    }
}

/// Nonblocking kTLS transport contract driven by [`H2Reactor`]. Implemented for
/// [`RawKtlsStream`] in production and for loopback mock transports in unit
/// tests so every reactor invariant runs on hosts with or without `tls.ko`.
trait H2ReactorTransport: Unpin + 'static {
    fn as_raw_fd(&self) -> RawFd;

    fn try_read_vec(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<usize>;

    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize>;

    fn try_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize>;

    fn try_flush_control(&mut self) -> io::Result<()>;

    fn try_shutdown(&mut self) -> io::Result<()>;

    fn near_rekey_limit(&self) -> bool;

    fn has_pending_control(&self) -> bool;

    fn take_written_bytes(&mut self) -> usize;

    fn unsent_bytes(&self) -> io::Result<usize>;

    /// Hands ownership of the already deregistered transport and live
    /// [`H2ConnCore`] to Tokio's async HTTP/2 [`super::Driver`].
    fn escalate_to_tokio(
        self,
        core: H2ConnCore,
        admitted: Admitted,
        conn_guard: ConnGuard,
        deadlines: EscalatedDeadlines,
        initial_event: Option<Event>,
    );
}

impl H2ReactorTransport for RawKtlsStream {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        RawKtlsStream::as_raw_fd(self)
    }

    #[inline]
    fn try_read_vec(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
        RawKtlsStream::try_read_vec(self, dst, max_len)
    }

    #[inline]
    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        RawKtlsStream::try_write(self, buf)
    }

    #[inline]
    fn try_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        RawKtlsStream::try_write_vectored(self, bufs)
    }

    #[inline]
    fn try_flush_control(&mut self) -> io::Result<()> {
        RawKtlsStream::try_flush_control(self)
    }

    #[inline]
    fn try_shutdown(&mut self) -> io::Result<()> {
        RawKtlsStream::try_shutdown(self)
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        RawKtlsStream::near_rekey_limit(self)
    }

    #[inline]
    fn has_pending_control(&self) -> bool {
        RawKtlsStream::has_pending_control(self)
    }

    #[inline]
    fn take_written_bytes(&mut self) -> usize {
        RawKtlsStream::take_written_bytes(self)
    }

    #[inline]
    fn unsent_bytes(&self) -> io::Result<usize> {
        RawKtlsStream::unsent_bytes(self)
    }

    fn escalate_to_tokio(
        self,
        core: H2ConnCore,
        admitted: Admitted,
        conn_guard: ConnGuard,
        deadlines: EscalatedDeadlines,
        initial_event: Option<Event>,
    ) {
        match self.into_tokio_ktls() {
            Ok(tls) => {
                tokio::spawn(super::serve_escalated(
                    core,
                    tls,
                    admitted,
                    conn_guard,
                    deadlines,
                    initial_event,
                ));
            }
            Err(e) => {
                caph_obs::warn!("h2 reactor escalation into_tokio_ktls failed: {e}");
            }
        }
    }
}

/// Established kTLS HTTP/2 connection queued for enrollment on the current
/// worker's [`H2KtlsReactor`].
pub(crate) struct EnrolledH2Conn<T = RawKtlsStream> {
    stream: T,
    shared: Arc<Shared>,
    info: ConnInfo,
    admitted: Admitted,
    conn_guard: ConnGuard,
}

struct H2ReactorIngress<T = RawKtlsStream> {
    pending: Vec<EnrolledH2Conn<T>>,
    root_waker: Option<Waker>,
    active: bool,
    capacity_remaining: usize,
}

impl<T> H2ReactorIngress<T> {
    fn new(capacity: usize) -> Self {
        Self {
            pending: Vec::new(),
            root_waker: None,
            active: true,
            capacity_remaining: capacity,
        }
    }

    fn register_waker(&mut self, waker: &Waker) {
        match self.root_waker.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => self.root_waker = Some(waker.clone()),
        }
    }
}

thread_local! {
    static H2_WORKER_INGRESS: RefCell<Option<Rc<RefCell<H2ReactorIngress<RawKtlsStream>>>>> =
        const { RefCell::new(None) };
}

struct H2ReactorScope {
    ingress: Option<Rc<RefCell<H2ReactorIngress<RawKtlsStream>>>>,
}

impl Drop for H2ReactorScope {
    fn drop(&mut self) {
        let Some(ingress) = self.ingress.take() else {
            return;
        };
        {
            let mut ing = ingress.borrow_mut();
            ing.active = false;
            ing.root_waker = None;
            ing.pending.clear();
        }
        let _ = H2_WORKER_INGRESS.try_with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.as_ref().is_some_and(|cur| Rc::ptr_eq(cur, &ingress)) {
                *slot = None;
            }
        });
    }
}

/// Attempts to enroll an established `h2` TLS connection onto the current
/// worker's [`H2KtlsReactor`].
///
/// Returns `None` when the reactor took ownership (or the fd failed
/// deregistration cleanly, dropping all guards), or `Some((tls, info, admitted,
/// conn_guard))` untouched when the connection is not kTLS (e.g. userspace
/// `rustls`), no reactor is active on this thread, the slab is full, or
/// shutdown has begun.
pub(crate) fn try_enroll(
    shared: Arc<Shared>,
    mut tls: ServerTcpTls,
    info: ConnInfo,
    admitted: Admitted,
    conn_guard: ConnGuard,
) -> Option<(ServerTcpTls, ConnInfo, Admitted, ConnGuard)> {
    if !tls.is_ktls() || shared.is_shutting_down() {
        return Some((tls, info, admitted, conn_guard));
    }
    let reserved = H2_WORKER_INGRESS.with(|slot| {
        let borrow = slot.borrow();
        let rc = borrow.as_ref()?;
        let mut ing = rc.borrow_mut();
        if !ing.active || ing.capacity_remaining == 0 {
            return None;
        }
        ing.capacity_remaining -= 1;
        Some(Rc::clone(rc))
    });
    let Some(ingress) = reserved else {
        return Some((tls, info, admitted, conn_guard));
    };

    tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
    let _ = tls.take_written_bytes();
    let fd = tls.get_ref().as_raw_fd();
    let _ = caph_sys::set_tcp_notsent_lowat(fd, H2_KTLS_TCP_NOTSENT_LOWAT);

    // Strictly deregister from Tokio BEFORE enrolling in the reactor epoll
    // (`slot_owner_unique`).
    let raw = match tls.into_raw_ktls() {
        Ok(Ok(raw)) => raw,
        Ok(Err(e)) => {
            caph_obs::warn!("h2 reactor enrollment into_raw_ktls failed: {e}");
            ingress.borrow_mut().capacity_remaining += 1;
            return None;
        }
        Err(tls) => {
            ingress.borrow_mut().capacity_remaining += 1;
            return Some((tls, info, admitted, conn_guard));
        }
    };

    let enrolled = EnrolledH2Conn {
        stream: raw,
        shared,
        info,
        admitted,
        conn_guard,
    };
    let waker = {
        let mut ing = ingress.borrow_mut();
        if !ing.active {
            caph_obs::warn!("h2 reactor ingress inactive during enrollment; closing connection");
            return None;
        }
        ing.pending.push(enrolled);
        ing.root_waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
    None
}

/// Compact per slot scheduling and generation metadata (`32 B`).
struct H2SlotMeta {
    next_deadline_ms: u64,
    fd: RawFd,
    generation: u32,
    shared_idx: u16,
    in_deferred: bool,
    deferred_readable_or_hup: bool,
    epoll_out_armed: bool,
}

impl H2SlotMeta {
    const fn vacant() -> Self {
        Self {
            next_deadline_ms: u64::MAX,
            fd: -1,
            generation: 0,
            shared_idx: 0,
            in_deferred: false,
            deferred_readable_or_hup: false,
            epoll_out_armed: false,
        }
    }

    #[inline]
    const fn is_occupied(&self) -> bool {
        self.generation != 0
    }
}

/// Lazily `Box`ed live HTTP/2 kTLS connection state (0 live H2 conns = 0 boxes).
struct H2ConnSlot<T> {
    stream: T,
    core: H2ConnCore,
    admitted: Admitted,
    conn_guard: ConnGuard,
    grace_deadline: Option<Instant>,
    abort_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl<T> H2ConnSlot<T> {
    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };
        if let Some(d) = self.abort_deadline {
            consider(d);
            return earliest;
        }
        if let Some(d) = self.core.next_header_deadline() {
            consider(d);
        }
        if let Some(d) = self.write_deadline {
            consider(d);
        }
        if let Some(d) = self.grace_deadline {
            consider(d);
        }
        if self.core.conn.active_streams() == 0
            && !self.core.closing
            && !self.core.aborted_slow
            && let Some(last) = self.core.last_fast_activity
        {
            if let Some(idle_dl) = last.checked_add(self.core.idle) {
                consider(idle_dl);
            }
            let output_idle =
                !self.core.conn.has_buffered_output() && !self.core.conn.has_pending_output();
            let trim_delay = self.core.idle_cache_trim_delay();
            if output_idle
                && self.core.has_trimmable_caches()
                && !trim_delay.is_zero()
                && let Some(trim_dl) = last.checked_add(trim_delay)
            {
                consider(trim_dl);
            }
        }
        earliest
    }
}

struct ReactorShared {
    shared: Arc<Shared>,
    shutdown_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    shutting_down: bool,
    live_slots: usize,
}

fn make_shutdown_wait(shared: &Shared) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let mut rx = shared.shutdown_signal();
    Box::pin(async move {
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
}

#[cold]
#[inline(never)]
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    }
}

/// Segmented vectored raw kTLS TX helper kept `#[inline(never)]` so the pure
/// inline single slice fast path never reserves a 1 KiB `[IoSlice; 64]` stack
/// frame.
#[inline(never)]
fn write_segmented_raw_ktls_once<T: H2ReactorTransport>(
    conn: &mut Connection,
    stream: &mut T,
    allow_tail_hold: bool,
) -> io::Result<usize> {
    let pending = conn.pending_output_len();
    let last_holder;
    let mut slices = [IoSlice::new(&[]); KTLS_OUTPUT_IOV_LIMIT];
    let (mut count, offered) = conn.fill_output_slices_capped(&mut slices, H2_KTLS_PLAINTEXT_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let should_align = offered >= H2_TLS_RECORD_LEN && (allow_tail_hold || pending > offered);
    if should_align {
        let rem = offered % H2_TLS_RECORD_LEN;
        if rem != 0 {
            let aligned = offered - rem;
            let (trimmed_count, last_keep) = plan_backward_trim(&slices, count, offered, aligned);
            count = trimmed_count;
            if count > 0 && last_keep < slices[count - 1].len() {
                last_holder = slices[count - 1];
                slices[count - 1] = IoSlice::new(&last_holder[..last_keep]);
            }
        }
    }
    stream.try_write_vectored(&slices[..count])
}

enum RawFlushOutcome {
    Done {
        wrote_bytes: usize,
    },
    Running {
        wrote_bytes: usize,
        out_empty: bool,
        flush_pending: bool,
        tail_held: bool,
    },
}

/// Zero copy nonblocking kTLS TX flush for [`H2Reactor`]: pure inline single
/// slice `send(2)` without `[IoSlice; 64]` stack init, single pass backward
/// `IoSlice` trim to `16 KiB` multiples, and same poll `allow_tail_hold`.
fn flush_output_raw_ktls<T: H2ReactorTransport>(
    conn: &mut Connection,
    stream: &mut T,
    allow_tail_hold: bool,
    aborted_slow: bool,
    force_linger_abort: &mut bool,
) -> RawFlushOutcome {
    let mut wrote_bytes = stream.take_written_bytes();

    if stream.has_pending_control() {
        match stream.try_flush_control() {
            Ok(()) => {
                wrote_bytes += stream.take_written_bytes();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wrote_bytes += stream.take_written_bytes();
                return RawFlushOutcome::Running {
                    wrote_bytes,
                    out_empty: !conn.has_buffered_output(),
                    flush_pending: true,
                    tail_held: false,
                };
            }
            Err(_) => {
                wrote_bytes += stream.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return RawFlushOutcome::Done { wrote_bytes };
            }
        }
    }

    let mut flush_pending = false;
    let mut tail_held = false;
    while conn.has_buffered_output() {
        let write_res = if let Some(inline) = conn.inline_output_slice() {
            let mut send_len = inline.len().min(H2_KTLS_PLAINTEXT_BATCH);
            if allow_tail_hold {
                if inline.len() < H2_TLS_RECORD_LEN {
                    tail_held = true;
                    break;
                }
                let rem = send_len % H2_TLS_RECORD_LEN;
                if rem != 0 {
                    send_len -= rem;
                }
            } else if inline.len() > send_len && send_len >= H2_TLS_RECORD_LEN {
                send_len -= send_len % H2_TLS_RECORD_LEN;
            }
            stream.try_write(&inline[..send_len])
        } else {
            if allow_tail_hold && conn.pending_output_len() < H2_TLS_RECORD_LEN {
                tail_held = true;
                break;
            }
            write_segmented_raw_ktls_once(conn, stream, allow_tail_hold)
        };
        match write_res {
            Ok(0) => {
                wrote_bytes += stream.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return RawFlushOutcome::Done { wrote_bytes };
            }
            Ok(n) => {
                conn.advance_output(n);
                let io_bytes = stream.take_written_bytes();
                wrote_bytes += io_bytes.max(n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wrote_bytes += stream.take_written_bytes();
                flush_pending = true;
                break;
            }
            Err(_) => {
                wrote_bytes += stream.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return RawFlushOutcome::Done { wrote_bytes };
            }
        }
    }

    let out_empty = !conn.has_buffered_output();
    if out_empty && !flush_pending && !stream.has_pending_control() && conn.is_finished() {
        return RawFlushOutcome::Done { wrote_bytes };
    }
    RawFlushOutcome::Running {
        wrote_bytes,
        out_empty,
        flush_pending,
        tail_held,
    }
}

/// Dedicated per worker active HTTP/2 kTLS epoll slab reactor.
pub(crate) struct H2KtlsReactor(H2Reactor<RawKtlsStream>);

impl H2KtlsReactor {
    /// Creates a new per worker `H2KtlsReactor` and installs its thread local
    /// enrollment queue for the lifetime of this reactor.
    pub(crate) fn new() -> io::Result<Self> {
        H2Reactor::new().map(Self)
    }

    /// Drives one bounded batch of active HTTP/2 kTLS connections inside
    /// `run_worker_accept_root`.
    pub(crate) fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut tokio::time::Sleep>,
        timer_armed: &mut Option<tokio::time::Instant>,
        no_accept_or_timer_due: bool,
    ) -> bool {
        self.0
            .poll_drive(cx, timer, timer_armed, no_accept_or_timer_due)
    }

    /// Drains and closes all remaining slots on worker teardown.
    pub(crate) fn shutdown_drain(&mut self) {
        self.0.shutdown_drain();
    }
}

/// Generic HTTP/2 epoll slab reactor monomorphized over [`RawKtlsStream`] in
/// production and over loopback test transports in unit tests.
struct H2Reactor<T: H2ReactorTransport = RawKtlsStream> {
    epoll_fd: AsyncFd<Epoll>,
    epoch: Instant,
    meta: Vec<H2SlotMeta>,
    slots: Vec<Option<Box<H2ConnSlot<T>>>>,
    free_list: Vec<usize>,
    shareds: Vec<ReactorShared>,
    deferred: VecDeque<(usize, u32)>,
    stale_deferred: usize,
    events: Box<[EpollEvent; MAX_EPOLL_EVENTS]>,
    ingress: Rc<RefCell<H2ReactorIngress<T>>>,
    _scope: H2ReactorScope,
    next_gen: u32,
    live_count: usize,
    earliest_deadline_ms: u64,
    max_slots: usize,
    max_drive_wall_time: Duration,
    active_poll_window: Duration,
    epoll_err_streak: u8,
    epoll_retry_at_ms: Option<u64>,
    #[cfg(test)]
    active_poll_entered: usize,
    #[cfg(test)]
    epoll_out_arms: usize,
    #[cfg(test)]
    epoll_out_disarms: usize,
    #[cfg(test)]
    escalations: usize,
}

impl H2Reactor<RawKtlsStream> {
    /// Creates a new per worker `H2KtlsReactor` and installs its thread local
    /// enrollment queue for the lifetime of this reactor.
    pub(crate) fn new() -> io::Result<Self> {
        let epoll = Epoll::new()?;
        let epoll_fd = AsyncFd::new(epoll)?;
        let ingress = Rc::new(RefCell::new(H2ReactorIngress::new(MAX_H2_REACTOR_SLOTS)));
        H2_WORKER_INGRESS.with(|slot| {
            *slot.borrow_mut() = Some(Rc::clone(&ingress));
        });
        let scope = H2ReactorScope {
            ingress: Some(Rc::clone(&ingress)),
        };
        Ok(Self::from_parts(
            epoll_fd,
            ingress,
            scope,
            MAX_H2_REACTOR_SLOTS,
        ))
    }
}

impl<T: H2ReactorTransport> H2Reactor<T> {
    fn from_parts(
        epoll_fd: AsyncFd<Epoll>,
        ingress: Rc<RefCell<H2ReactorIngress<T>>>,
        scope: H2ReactorScope,
        max_slots: usize,
    ) -> Self {
        Self {
            epoll_fd,
            epoch: Instant::now(),
            meta: Vec::new(),
            slots: Vec::new(),
            free_list: Vec::new(),
            shareds: Vec::new(),
            deferred: VecDeque::new(),
            stale_deferred: 0,
            events: Box::new([EpollEvent::default(); MAX_EPOLL_EVENTS]),
            ingress,
            _scope: scope,
            next_gen: 1,
            live_count: 0,
            earliest_deadline_ms: u64::MAX,
            max_slots,
            max_drive_wall_time: MAX_DRIVE_WALL_TIME,
            active_poll_window: ACTIVE_POLL_WINDOW,
            epoll_err_streak: 0,
            epoll_retry_at_ms: None,
            #[cfg(test)]
            active_poll_entered: 0,
            #[cfg(test)]
            epoll_out_arms: 0,
            #[cfg(test)]
            epoll_out_disarms: 0,
            #[cfg(test)]
            escalations: 0,
        }
    }

    #[cfg(test)]
    fn new_detached(max_slots: usize) -> io::Result<Self> {
        let epoll = Epoll::new()?;
        let epoll_fd = AsyncFd::new(epoll)?;
        let ingress = Rc::new(RefCell::new(H2ReactorIngress::new(max_slots)));
        let scope = H2ReactorScope { ingress: None };
        Ok(Self::from_parts(epoll_fd, ingress, scope, max_slots))
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline]
    fn alloc_gen(&mut self) -> u32 {
        let g = self.next_gen;
        let next = g.wrapping_add(1);
        self.next_gen = if next == 0 { 1 } else { next };
        g
    }

    /// Rounds `at` UP to the nearest whole millisecond since `self.epoch` so a
    /// timer armed at `epoch + ms` is ALWAYS `>= at`, preventing sub millisecond
    /// busy loops between `clock.now_ms >= next_deadline_ms` and `clock.now >= dl`.
    #[inline]
    fn instant_to_ms_ceil(&self, at: Instant) -> u64 {
        let dur = at.saturating_duration_since(self.epoch);
        let ms = dur.as_millis();
        let ceil_ms = if !dur.subsec_nanos().is_multiple_of(1_000_000) {
            ms.saturating_add(1)
        } else {
            ms
        };
        ceil_ms.min(u128::from(u64::MAX)) as u64
    }

    fn intern_shared(&mut self, shared: &Arc<Shared>) -> u16 {
        if let Some(pos) = self
            .shareds
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.shared, shared))
        {
            let entry = &mut self.shareds[pos];
            entry.live_slots += 1;
            return pos as u16;
        }
        let shutting_down = shared.is_shutting_down();
        let shutdown_wait = make_shutdown_wait(shared);
        if let Some(pos) = self.shareds.iter().position(|entry| entry.live_slots == 0) {
            self.shareds[pos] = ReactorShared {
                shared: Arc::clone(shared),
                shutdown_wait,
                shutting_down,
                live_slots: 1,
            };
            return pos as u16;
        }
        let idx = self.shareds.len();
        self.shareds.push(ReactorShared {
            shared: Arc::clone(shared),
            shutdown_wait,
            shutting_down,
            live_slots: 1,
        });
        idx as u16
    }

    /// Deduplicates `deferred` membership per live slot (`deferred_unique`).
    #[inline]
    fn enqueue_deferred(&mut self, idx: usize, generation: u32, readable_or_hup: bool) {
        let Some(meta) = self.meta.get_mut(idx) else {
            return;
        };
        if !meta.is_occupied() || meta.generation != generation {
            return;
        }
        if readable_or_hup {
            meta.deferred_readable_or_hup = true;
        }
        if !meta.in_deferred {
            meta.in_deferred = true;
            self.deferred.push_back((idx, generation));
        }
    }

    fn maybe_compact_deferred(&mut self) {
        if self.stale_deferred > 0 && self.stale_deferred.saturating_mul(2) >= self.deferred.len() {
            let meta = &self.meta;
            self.deferred.retain(|&(idx, generation)| {
                meta.get(idx)
                    .is_some_and(|m| m.is_occupied() && m.generation == generation && m.in_deferred)
            });
            self.stale_deferred = 0;
        }
    }

    fn enroll_one(&mut self, enrolled: EnrolledH2Conn<T>, now: Instant) -> Option<(usize, u32)> {
        if enrolled.shared.is_shutting_down() {
            self.ingress.borrow_mut().capacity_remaining += 1;
            let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
            enrolled.stream.escalate_to_tokio(
                core,
                enrolled.admitted,
                enrolled.conn_guard,
                EscalatedDeadlines::default(),
                None,
            );
            return None;
        }
        if self.live_count >= self.max_slots {
            self.ingress.borrow_mut().capacity_remaining += 1;
            let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
            enrolled.stream.escalate_to_tokio(
                core,
                enrolled.admitted,
                enrolled.conn_guard,
                EscalatedDeadlines::default(),
                None,
            );
            return None;
        }
        let idx = match self.free_list.pop() {
            Some(idx) => idx,
            None => {
                let idx = self.meta.len();
                self.meta.push(H2SlotMeta::vacant());
                self.slots.push(None);
                idx
            }
        };
        let generation = self.alloc_gen();
        let fd = enrolled.stream.as_raw_fd();
        let token = encode_token(idx, generation);
        if let Err(e) = self.epoll_fd.get_ref().add_persistent_in_rdhup(fd, token) {
            caph_obs::warn!("h2 reactor epoll_ctl ADD failed: {e}");
            self.free_list.push(idx);
            self.ingress.borrow_mut().capacity_remaining += 1;
            let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
            enrolled.stream.escalate_to_tokio(
                core,
                enrolled.admitted,
                enrolled.conn_guard,
                EscalatedDeadlines::default(),
                None,
            );
            return None;
        }

        let shared_idx = self.intern_shared(&enrolled.shared);
        let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
        let slot = Box::new(H2ConnSlot {
            stream: enrolled.stream,
            core,
            admitted: enrolled.admitted,
            conn_guard: enrolled.conn_guard,
            grace_deadline: None,
            abort_deadline: None,
            write_deadline: None,
        });
        let next_deadline_ms = slot
            .next_deadline()
            .map_or(u64::MAX, |d| self.instant_to_ms_ceil(d));

        self.meta[idx] = H2SlotMeta {
            next_deadline_ms,
            fd,
            generation,
            shared_idx,
            in_deferred: false,
            deferred_readable_or_hup: false,
            epoll_out_armed: false,
        };
        self.slots[idx] = Some(slot);
        self.live_count += 1;
        if next_deadline_ms < self.earliest_deadline_ms {
            self.earliest_deadline_ms = next_deadline_ms;
        }
        Some((idx, generation))
    }

    fn enroll_pending(&mut self, now: Instant) -> usize {
        let pending = {
            let mut ing = self.ingress.borrow_mut();
            if ing.pending.is_empty() {
                return 0;
            }
            std::mem::take(&mut ing.pending)
        };
        let mut added = 0usize;
        for conn in pending {
            if let Some((idx, generation)) = self.enroll_one(conn, now) {
                self.enqueue_deferred(idx, generation, false);
                added += 1;
            }
        }
        added
    }

    /// Atomically removes slot `idx`, deregistering `fd` from epoll STRICTLY
    /// FIRST (`slot_owner_unique`) before returning ownership of `H2ConnSlot`
    /// along with the `epoll.del` result.
    fn remove_slot(&mut self, idx: usize) -> (H2SlotMeta, Box<H2ConnSlot<T>>, io::Result<()>) {
        let meta = std::mem::replace(&mut self.meta[idx], H2SlotMeta::vacant());
        debug_assert!(meta.is_occupied(), "removing vacant h2 reactor slot");
        let del_res = self.epoll_fd.get_ref().del(meta.fd);
        let slot = self.slots[idx]
            .take()
            .expect("occupied h2 reactor slot has state");
        if let Some(shared_entry) = self.shareds.get_mut(usize::from(meta.shared_idx)) {
            shared_entry.live_slots = shared_entry.live_slots.saturating_sub(1);
        }
        if meta.in_deferred {
            self.stale_deferred += 1;
        }
        self.live_count = self.live_count.saturating_sub(1);
        if self.live_count == 0 {
            self.shareds.clear();
            self.deferred.clear();
            self.stale_deferred = 0;
            self.earliest_deadline_ms = u64::MAX;
        } else {
            self.maybe_compact_deferred();
        }
        self.free_list.push(idx);
        self.ingress.borrow_mut().capacity_remaining += 1;
        (meta, slot, del_res)
    }

    fn close_slot(&mut self, idx: usize, apply_linger: bool) {
        let (meta, slot, del_res) = self.remove_slot(idx);
        if let Err(e) = del_res
            && e.kind() != io::ErrorKind::NotFound
        {
            caph_obs::warn!("h2 reactor epoll_ctl DEL failed on close: {e}");
        }
        if let Some((error, location)) = slot.core.conn.failure() {
            report_connection_failure(
                error,
                location,
                &slot.core.info.remote,
                slot.core.conn.trace(),
            );
        }
        if apply_linger || slot.core.force_linger_abort {
            let _ = caph_sys::set_linger_abort(meta.fd);
        }
        drop(slot);
    }

    fn escalate_slot(
        &mut self,
        idx: usize,
        eof_deadline: Option<Instant>,
        initial_event: Option<Event>,
    ) {
        let (_meta, slot, del_res) = self.remove_slot(idx);
        if let Err(e) = del_res
            && e.kind() != io::ErrorKind::NotFound
        {
            caph_obs::warn!(
                "h2 reactor epoll_ctl DEL failed before escalation; closing cleanly: {e}"
            );
            if let Some((error, location)) = slot.core.conn.failure() {
                report_connection_failure(
                    error,
                    location,
                    &slot.core.info.remote,
                    slot.core.conn.trace(),
                );
            }
            drop(slot);
            return;
        }
        #[cfg(test)]
        {
            self.escalations += 1;
        }
        let deadlines = EscalatedDeadlines {
            grace_deadline: slot.grace_deadline,
            eof_deadline,
            abort_deadline: slot.abort_deadline,
            write_deadline: slot.write_deadline,
        };
        slot.stream.escalate_to_tokio(
            slot.core,
            slot.admitted,
            slot.conn_guard,
            deadlines,
            initial_event,
        );
    }

    /// Closes every live connection cleanly on worker shutdown (deregistering
    /// every fd from epoll before dropping transports and linear guards).
    pub(crate) fn shutdown_drain(&mut self) {
        let now = Instant::now();
        let pending = {
            let mut ing = self.ingress.borrow_mut();
            std::mem::take(&mut ing.pending)
        };
        drop(pending);
        for idx in 0..self.meta.len() {
            if self.meta[idx].is_occupied() {
                self.close_slot(idx, false);
            }
        }
        let _ = now;
        self.shareds.clear();
        self.deferred.clear();
        self.stale_deferred = 0;
        self.earliest_deadline_ms = u64::MAX;
        self.epoll_err_streak = 0;
        self.epoll_retry_at_ms = None;
    }

    fn refresh_shareds(&mut self, cx: &mut Context<'_>) -> bool {
        let mut any_shutting_down = false;
        for entry in &mut self.shareds {
            if entry.live_slots == 0 {
                continue;
            }
            if !entry.shutting_down
                && (entry.shared.is_shutting_down()
                    || entry.shutdown_wait.as_mut().poll(cx).is_ready())
            {
                entry.shutting_down = true;
            }
            if entry.shutting_down {
                any_shutting_down = true;
            }
        }
        any_shutting_down
    }

    fn update_slot_epoll_out(&mut self, idx: usize, need_out: bool) -> bool {
        let meta = &mut self.meta[idx];
        if need_out == meta.epoll_out_armed {
            return true;
        }
        let token = encode_token(idx, meta.generation);
        let res = if need_out {
            #[cfg(test)]
            {
                self.epoll_out_arms += 1;
            }
            self.epoll_fd.get_ref().modify_rw_rdhup(meta.fd, token)
        } else {
            #[cfg(test)]
            {
                self.epoll_out_disarms += 1;
            }
            self.epoll_fd.get_ref().modify_in_rdhup(meta.fd, token)
        };
        match res {
            Ok(()) => {
                self.meta[idx].epoll_out_armed = need_out;
                true
            }
            Err(_) => false,
        }
    }

    fn update_slot_deadline(&mut self, idx: usize) {
        let next_ms = self.slots[idx]
            .as_deref()
            .and_then(H2ConnSlot::next_deadline)
            .map_or(u64::MAX, |d| self.instant_to_ms_ceil(d));
        self.meta[idx].next_deadline_ms = next_ms;
        if next_ms < self.earliest_deadline_ms {
            self.earliest_deadline_ms = next_ms;
        }
    }

    fn wait_zero_retry_eintr(epoll: &Epoll, events: &mut [EpollEvent]) -> io::Result<usize> {
        loop {
            match epoll.wait(events, 0) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn epoll_wait_zero(&mut self) -> io::Result<usize> {
        Self::wait_zero_retry_eintr(self.epoll_fd.get_ref(), &mut *self.events)
    }

    fn record_epoll_err(&mut self, clock: BatchClock, more_work: &mut bool) {
        self.epoll_err_streak = self.epoll_err_streak.saturating_add(1);
        if self.epoll_err_streak >= MAX_CONSECUTIVE_EPOLL_ERRS {
            self.epoll_retry_at_ms = Some(clock.now_ms.saturating_add(EPOLL_ERR_BACKOFF_MS));
        } else {
            *more_work = true;
        }
    }

    fn handle_write_stall(
        slot: &mut H2ConnSlot<T>,
        now: Instant,
        socket_stalled: bool,
        wrote_bytes: usize,
        progress_bytes: usize,
    ) -> StallPoll {
        let limit = if slot.core.closing {
            slot.core.idle.min(SHUTDOWN_GRACE)
        } else {
            slot.core.idle
        };
        if progress_bytes > 0 {
            let net_progress =
                slot.core
                    .take_net_progress_with(progress_bytes, wrote_bytes, true, || {
                        slot.stream.unsent_bytes().ok().map(|n| n as u32)
                    });
            if let Some(started) = slot.core.write_stall_at.take() {
                if !slot
                    .core
                    .write_watch
                    .account_progress(now.saturating_duration_since(started), net_progress)
                {
                    slot.core.mark_aborted_slow(false);
                    slot.write_deadline = None;
                    slot.abort_deadline = Some(now + ABORT_FLUSH);
                    return StallPoll::Aborted;
                }
            } else {
                slot.core.write_watch.credit_bytes(net_progress);
            }
            let wait = slot.core.write_watch.next_wait(limit);
            slot.core.write_stall_at = Some(now);
            let arm_wait = slot.core.stall_timer_wait(wait, true);
            slot.write_deadline = Some(deadline_after(now, arm_wait));
        } else if slot.core.write_stall_at.is_none() {
            let wait = slot.core.write_watch.next_wait(limit);
            slot.core.write_stall_at = Some(now);
            slot.core.stall_notsent = if !slot.core.closing && slot.core.write_watch.is_enabled() {
                match slot.stream.unsent_bytes().ok().map(|n| n as u32) {
                    Some(n) => StallNotsent::Baseline(n),
                    None => StallNotsent::Unavailable,
                }
            } else {
                StallNotsent::Unavailable
            };
            slot.write_deadline = Some(deadline_after(now, wait));
        }

        if let Some(deadline) = slot.write_deadline
            && now >= deadline
        {
            slot.write_deadline = None;
            let started = slot.core.write_stall_at.take();
            if !slot.core.closing
                && let Some(started) = started
            {
                let elapsed = now.saturating_duration_since(started);
                match slot.core.stall_notsent {
                    StallNotsent::Unsampled => {
                        if slot.core.write_watch.charge(elapsed) {
                            slot.core.stall_notsent =
                                match slot.stream.unsent_bytes().ok().map(|n| n as u32) {
                                    Some(n) => StallNotsent::Baseline(n),
                                    None => StallNotsent::Unavailable,
                                };
                            let wait = slot.core.write_watch.next_wait(limit);
                            if !wait.is_zero() {
                                slot.core.write_stall_at = Some(now);
                                slot.write_deadline = Some(deadline_after(now, wait));
                                return StallPoll::Continue;
                            }
                        }
                        slot.core.mark_aborted_slow(false);
                        slot.abort_deadline = Some(now + ABORT_FLUSH);
                        return StallPoll::Aborted;
                    }
                    StallNotsent::Baseline(baseline) => {
                        let now_notsent = slot.stream.unsent_bytes().ok().map(|n| n as u32);
                        slot.core.stall_notsent = match now_notsent {
                            Some(n) => StallNotsent::Baseline(n),
                            None => StallNotsent::Unavailable,
                        };
                        let kernel_drained =
                            now_notsent.map_or(0, |cur| baseline.saturating_sub(cur) as usize);
                        if kernel_drained > 0 {
                            slot.core.notsent_credited_bytes = slot
                                .core
                                .notsent_credited_bytes
                                .saturating_add(kernel_drained);
                            if slot
                                .core
                                .write_watch
                                .account_progress(elapsed, kernel_drained)
                            {
                                let wait = slot.core.write_watch.next_wait(limit);
                                if !wait.is_zero() {
                                    slot.core.write_stall_at = Some(now);
                                    slot.write_deadline = Some(deadline_after(now, wait));
                                    return StallPoll::Continue;
                                }
                            }
                            slot.core.mark_aborted_slow(false);
                            slot.abort_deadline = Some(now + ABORT_FLUSH);
                            return StallPoll::Aborted;
                        }
                        let _ = slot.core.write_watch.charge(elapsed);
                        slot.core.mark_aborted_slow(false);
                        slot.abort_deadline = Some(now + ABORT_FLUSH);
                        return StallPoll::Aborted;
                    }
                    StallNotsent::Unavailable => {
                        let _ = slot.core.write_watch.charge(elapsed);
                        slot.core.mark_aborted_slow(false);
                        slot.abort_deadline = Some(now + ABORT_FLUSH);
                        return StallPoll::Aborted;
                    }
                }
            }
            if let Some(started) = started {
                let _ = slot
                    .core
                    .write_watch
                    .charge(now.saturating_duration_since(started));
            }
            if slot.core.closing {
                if socket_stalled {
                    slot.core.force_linger_abort = true;
                }
                return StallPoll::Close;
            }
            slot.core.mark_aborted_slow(false);
            slot.abort_deadline = Some(now + ABORT_FLUSH);
            return StallPoll::Aborted;
        }
        StallPoll::Continue
    }

    #[allow(clippy::too_many_arguments)]
    fn service_slot_guarded(
        &mut self,
        idx: usize,
        generation: u32,
        ev_readable_or_hup: bool,
        clock: BatchClock,
        budget_remaining: &mut usize,
        tick_tx_bytes: &mut usize,
    ) -> bool {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.service_slot(
                idx,
                generation,
                ev_readable_or_hup,
                clock,
                budget_remaining,
                tick_tx_bytes,
            )
        })) {
            Ok(deferred) => deferred,
            Err(payload) => {
                let msg = panic_payload_message(&*payload);
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Ours,
                    "h2_reactor: slot service panicked",
                    &format!("slot {idx} gen {generation}: {msg}"),
                    None,
                );
                if let Err(nested) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        drop(payload);
                    }))
                {
                    std::mem::forget(nested);
                }
                if self
                    .meta
                    .get(idx)
                    .is_some_and(|m| m.is_occupied() && m.generation == generation)
                {
                    self.close_slot(idx, false);
                }
                false
            }
        }
    }

    /// Services one live HTTP/2 kTLS slot up to [`H2_SERVICE_BUDGET`]
    /// cooperative passes. Returns `true` if the slot was re queued in
    /// `self.deferred` for fairness.
    fn service_slot(
        &mut self,
        idx: usize,
        generation: u32,
        ev_readable_or_hup: bool,
        clock: BatchClock,
        budget_remaining: &mut usize,
        tick_tx_bytes: &mut usize,
    ) -> bool {
        let Some(meta) = self.meta.get(idx) else {
            return false;
        };
        if !meta.is_occupied() || meta.generation != generation {
            return false;
        }
        let shared_shutting_down = self
            .shareds
            .get(usize::from(meta.shared_idx))
            .is_some_and(|s| s.shutting_down);

        *budget_remaining = budget_remaining.saturating_sub(1);

        enum PostSlotAction {
            Keep {
                need_epoll_out: bool,
                defer: bool,
            },
            Close {
                linger: bool,
            },
            Escalate {
                eof_deadline: Option<Instant>,
                initial_event: Option<Event>,
            },
        }

        let action = {
            let slot = self.slots[idx]
                .as_deref_mut()
                .expect("occupied h2 reactor slot has state");

            if shared_shutting_down {
                slot.core.shutting_down = true;
            }
            if slot.grace_deadline.is_none()
                && !slot.core.closing
                && !slot.core.aborted_slow
                && (slot.core.shutting_down || slot.stream.near_rekey_limit())
            {
                slot.core.conn.shutdown();
                slot.grace_deadline = Some(deadline_after(clock.now, SHUTDOWN_GRACE));
            }

            let mut service_iters = 0usize;
            let mut read_would_block = false;
            let mut force_flush_tail = false;
            let mut read_any_bytes = false;
            let mut wrote_any_bytes = false;
            let mut final_socket_stalled = false;
            let mut final_defer = false;
            let mut terminal_action: Option<PostSlotAction> = None;

            if slot.abort_deadline.is_some_and(|dl| clock.now >= dl) {
                slot.core.force_linger_abort = true;
                terminal_action = Some(PostSlotAction::Close { linger: true });
            }

            while terminal_action.is_none() {
                let mut progress = false;

                slot.core.conn.flush_batched();
                slot.core.flush_pending_altsvc();
                let direct_drained = slot.core.conn.take_direct_drained();
                let drained_bytes = direct_drained;

                let mut escalate_ev: Option<Event> = None;
                while let Some(event) = slot.core.conn.poll_event() {
                    match event {
                        Event::GoAway { code } => {
                            slot.core.dispatch_goaway(code);
                            progress = true;
                        }
                        other => {
                            // Slow path stream (`reverseProxy`, `POST`,
                            // cache miss, `access_log`, etc.): escalate
                            // seamlessly to Tokio `Driver`.
                            escalate_ev = Some(other);
                            break;
                        }
                    }
                }
                if let Some(ev) = escalate_ev {
                    terminal_action = Some(PostSlotAction::Escalate {
                        eof_deadline: None,
                        initial_event: Some(ev),
                    });
                    break;
                }

                let read_paused = !slot.core.conn.wants_read();
                let allow_tail_hold = slot.core.allow_tail_hold(
                    service_iters,
                    force_flush_tail,
                    slot.grace_deadline.is_some(),
                );
                let (wrote_bytes, out_empty, flush_pending, tail_held) = match flush_output_raw_ktls(
                    &mut slot.core.conn,
                    &mut slot.stream,
                    allow_tail_hold,
                    slot.core.aborted_slow,
                    &mut slot.core.force_linger_abort,
                ) {
                    RawFlushOutcome::Done { wrote_bytes } => {
                        if wrote_bytes > 0 {
                            wrote_any_bytes = true;
                            *tick_tx_bytes = tick_tx_bytes.saturating_add(wrote_bytes);
                        }
                        if slot.core.force_linger_abort {
                            terminal_action = Some(PostSlotAction::Close { linger: true });
                        } else if slot.core.conn.is_finished()
                            && !slot.core.conn.has_buffered_output()
                            && !slot.stream.has_pending_control()
                        {
                            match slot.stream.try_shutdown() {
                                Ok(()) => {
                                    terminal_action = Some(PostSlotAction::Close { linger: false });
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    // Escalate cleanly to edge triggered Tokio
                                    // `serve_escalated` so blocked `close_notify`
                                    // shutdown never spins on level triggered
                                    // `EPOLLIN` / `EPOLLRDHUP`.
                                    let eof_deadline = slot.core.eof.then(|| {
                                        deadline_after(
                                            clock.now,
                                            slot.core.idle.min(SHUTDOWN_GRACE),
                                        )
                                    });
                                    terminal_action = Some(PostSlotAction::Escalate {
                                        eof_deadline,
                                        initial_event: None,
                                    });
                                }
                                Err(_) => {
                                    terminal_action = Some(PostSlotAction::Close {
                                        linger: slot.core.aborted_slow,
                                    });
                                }
                            }
                        } else {
                            terminal_action = Some(PostSlotAction::Close {
                                linger: slot.core.force_linger_abort,
                            });
                        }
                        break;
                    }
                    RawFlushOutcome::Running {
                        wrote_bytes,
                        out_empty,
                        flush_pending,
                        tail_held,
                    } => (wrote_bytes, out_empty, flush_pending, tail_held),
                };

                if wrote_bytes > 0 {
                    wrote_any_bytes = true;
                    *tick_tx_bytes = tick_tx_bytes.saturating_add(wrote_bytes);
                }

                let socket_stalled = (!out_empty && !tail_held) || flush_pending;
                final_socket_stalled = socket_stalled;
                let runnable_output = !socket_stalled
                    && (wrote_bytes > 0 || tail_held)
                    && slot.core.conn.has_runnable_output();
                if runnable_output {
                    progress = true;
                }

                if slot.core.aborted_slow {
                    if let Some(dl) = slot.abort_deadline
                        && clock.now >= dl
                    {
                        slot.core.force_linger_abort = true;
                        terminal_action = Some(PostSlotAction::Close { linger: true });
                        break;
                    }
                } else {
                    let pending_output = slot.core.conn.has_pending_output();
                    let genuinely_stalled = socket_stalled || (pending_output && !runnable_output);
                    let was_socket_stalled = slot.core.was_socket_stalled;
                    slot.core.was_socket_stalled = socket_stalled;
                    let progress_bytes = if genuinely_stalled
                        && !socket_stalled
                        && !was_socket_stalled
                        && !read_paused
                    {
                        drained_bytes
                    } else {
                        wrote_bytes
                    };
                    if !genuinely_stalled {
                        if wrote_bytes > 0 || !tail_held {
                            let net_progress = slot.core.take_net_progress_with(
                                progress_bytes,
                                wrote_bytes,
                                false,
                                || slot.stream.unsent_bytes().ok().map(|n| n as u32),
                            );
                            if let Some(started) = slot.core.write_stall_at.take() {
                                if !slot.core.write_watch.account_progress(
                                    clock.now.saturating_duration_since(started),
                                    net_progress,
                                ) {
                                    slot.core.mark_aborted_slow(false);
                                    slot.write_deadline = None;
                                    slot.abort_deadline =
                                        Some(deadline_after(clock.now, ABORT_FLUSH));
                                    force_flush_tail = true;
                                    continue;
                                }
                            } else if net_progress > 0 {
                                slot.core.write_watch.credit_bytes(net_progress);
                            }
                            slot.write_deadline = None;
                            if slot.core.conn.active_streams() == 0 {
                                slot.core.write_watch.reset();
                                slot.core.notsent_credited_bytes = 0;
                                slot.core.stall_notsent = StallNotsent::Unavailable;
                            }
                        }
                    } else {
                        match Self::handle_write_stall(
                            slot,
                            clock.now,
                            socket_stalled,
                            wrote_bytes,
                            progress_bytes,
                        ) {
                            StallPoll::Continue => {}
                            StallPoll::Aborted => {
                                force_flush_tail = true;
                                continue;
                            }
                            StallPoll::Close => {
                                terminal_action = Some(PostSlotAction::Close {
                                    linger: slot.core.force_linger_abort,
                                });
                                break;
                            }
                        }
                    }
                }

                // Recheck `near_rekey_limit()` after flushing output so a TX
                // burst that crosses the confidentiality lead window emits
                // graceful `GOAWAY` immediately on the same turn.
                if slot.grace_deadline.is_none()
                    && !slot.core.closing
                    && !slot.core.aborted_slow
                    && slot.stream.near_rekey_limit()
                {
                    slot.core.conn.shutdown();
                    slot.grace_deadline = Some(deadline_after(clock.now, SHUTDOWN_GRACE));
                    force_flush_tail = true;
                    progress = true;
                    if !socket_stalled {
                        service_iters += 1;
                        if service_iters >= H2_SERVICE_BUDGET {
                            debug_assert!(!tail_held);
                            final_defer = true;
                            break;
                        }
                        continue;
                    }
                }

                service_iters += 1;
                if service_iters >= H2_SERVICE_BUDGET {
                    debug_assert!(!tail_held);
                    let can_process_buf = slot.core.can_process_buffered_input();
                    let may_continue = progress
                        || runnable_output
                        || (slot.core.conn.wants_read()
                            && (can_process_buf
                                || (!slot.core.buffered_input_ready
                                    && !slot.core.eof
                                    && !read_would_block)));
                    if may_continue {
                        final_defer = true;
                    }
                    break;
                }

                // Skip wasted `recvmsg -> EAGAIN` on pass 1 while runnable
                // output is draining, then allow bounded reads on later passes
                // so RST_STREAM, PING, GOAWAY, WINDOW_UPDATE, KeyUpdate, and
                // close_notify never starve.
                if runnable_output && service_iters == 1 {
                    continue;
                }

                let mut consumed_input = false;
                if slot.core.conn.wants_read() {
                    let can_process_buffered = slot.core.can_process_buffered_input()
                        || (slot.core.buffered_has_complete_frame()
                            && !force_flush_tail
                            && slot.core.conn.pending_output_len()
                                < caph_http::h2::server::INTAKE_PAUSE_WATER);
                    if can_process_buffered {
                        slot.core.buffered_input_ready = false;
                        let used = slot
                            .core
                            .process_input_with_grace(clock.now, slot.grace_deadline.is_some());
                        if used > 0 {
                            consumed_input = true;
                            progress = true;
                        } else {
                            force_flush_tail = true;
                        }
                    } else if !slot.core.buffered_input_ready && !slot.core.eof && !read_would_block
                    {
                        let max_add = slot.core.prepare_input_for_read(H2_KTLS_INPUT_CAP);
                        if max_add > 0 {
                            match slot.stream.try_read_vec(&mut slot.core.input, max_add) {
                                Ok(0) => {
                                    slot.core.eof = true;
                                    slot.core.closing = true;
                                    slot.core.trim_idle_caches();
                                    slot.core.write_stall_at = None;
                                    slot.core.was_socket_stalled = false;
                                    slot.core.stall_notsent = StallNotsent::Unavailable;
                                    slot.core.notsent_credited_bytes = 0;
                                    slot.write_deadline = None;
                                    slot.core.partial_frame_started = None;
                                    slot.core.conn.shutdown_now();
                                    force_flush_tail = true;
                                    progress = true;
                                }
                                Ok(_) => {
                                    read_any_bytes = true;
                                    let used = slot.core.process_input_with_grace(
                                        clock.now,
                                        slot.grace_deadline.is_some(),
                                    );
                                    if used > 0 {
                                        consumed_input = true;
                                    } else {
                                        force_flush_tail = true;
                                    }
                                    progress = true;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    read_would_block = true;
                                }
                                Err(_) => {
                                    slot.core.eof = true;
                                    terminal_action = Some(PostSlotAction::Close { linger: false });
                                    break;
                                }
                            }
                        }
                    }
                }

                // Critical liveness guard: NEVER break out while a tail is held!
                if tail_held {
                    if !consumed_input && !runnable_output {
                        force_flush_tail = true;
                    }
                    progress = true;
                }

                if !progress {
                    debug_assert!(!tail_held);
                    break;
                }
            }

            if let Some(act) = terminal_action {
                act
            } else if slot.core.eof {
                // Half closed peer EOF still has unsent output: escalate to
                // edge triggered Tokio Driver so level triggered EPOLLRDHUP
                // never busy spins.
                PostSlotAction::Escalate {
                    eof_deadline: Some(deadline_after(
                        clock.now,
                        slot.core.idle.min(SHUTDOWN_GRACE),
                    )),
                    initial_event: None,
                }
            } else if final_socket_stalled
                && ev_readable_or_hup
                && !read_any_bytes
                && !wrote_any_bytes
                && !read_would_block
            {
                // Level triggered EPOLLIN/EPOLLRDHUP could not be drained while
                // output is TCP backpressured: escalate to edge triggered Tokio
                // Driver with zero spin.
                PostSlotAction::Escalate {
                    eof_deadline: None,
                    initial_event: None,
                }
            } else {
                let need_epoll_out = final_socket_stalled || slot.stream.has_pending_control();
                PostSlotAction::Keep {
                    need_epoll_out,
                    defer: final_defer,
                }
            }
        };

        match action {
            PostSlotAction::Close { linger } => {
                self.close_slot(idx, linger);
                false
            }
            PostSlotAction::Escalate {
                eof_deadline,
                initial_event,
            } => {
                self.escalate_slot(idx, eof_deadline, initial_event);
                false
            }
            PostSlotAction::Keep {
                need_epoll_out,
                defer,
            } => {
                if !self.update_slot_epoll_out(idx, need_epoll_out) {
                    self.close_slot(idx, false);
                    return false;
                }
                self.update_slot_deadline(idx);
                if defer {
                    self.enqueue_deferred(idx, generation, false);
                    true
                } else {
                    false
                }
            }
        }
    }

    fn sweep_deadlines(
        &mut self,
        clock: BatchClock,
        drive_start: Instant,
        budget_remaining: &mut usize,
        wall_hit: &mut bool,
        tick_tx_bytes: &mut usize,
    ) {
        let mut earliest = u64::MAX;
        for idx in 0..self.meta.len() {
            if !self.meta[idx].is_occupied() {
                continue;
            }
            if clock.now_ms < self.meta[idx].next_deadline_ms {
                earliest = earliest.min(self.meta[idx].next_deadline_ms);
                continue;
            }
            let generation = self.meta[idx].generation;
            let mut close_linger: Option<bool> = None;
            let mut need_service = false;
            {
                let slot = self.slots[idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");

                if let Some(dl) = slot.abort_deadline
                    && clock.now >= dl
                {
                    slot.core.force_linger_abort = true;
                    close_linger = Some(true);
                } else {
                    if let Some(hdr_dl) = slot.core.next_header_deadline()
                        && clock.now >= hdr_dl
                    {
                        let already_failed = slot
                            .core
                            .conn
                            .expire_continuation(clock.now, slot.core.read_header);
                        slot.core.mark_aborted_slow(already_failed);
                        slot.write_deadline = None;
                        slot.abort_deadline = Some(deadline_after(clock.now, ABORT_FLUSH));
                        need_service = true;
                    }
                    if !slot.core.aborted_slow
                        && let Some(wd) = slot.write_deadline
                        && clock.now >= wd
                    {
                        need_service = true;
                    }
                    if !slot.core.aborted_slow
                        && !slot.core.closing
                        && let Some(gd) = slot.grace_deadline
                        && clock.now >= gd
                    {
                        slot.core.closing = true;
                        slot.core.write_stall_at = None;
                        slot.core.was_socket_stalled = false;
                        slot.core.stall_notsent = StallNotsent::Unavailable;
                        slot.core.notsent_credited_bytes = 0;
                        slot.write_deadline = None;
                        slot.grace_deadline = None;
                        slot.core.conn.shutdown_now();
                        need_service = true;
                    }
                    if !slot.core.aborted_slow
                        && !slot.core.closing
                        && slot.core.conn.active_streams() == 0
                        && let Some(last) = slot.core.last_fast_activity
                    {
                        let idle_dl = deadline_after(last, slot.core.idle);
                        if clock.now >= idle_dl {
                            slot.core.trim_idle_caches();
                            slot.core.closing = true;
                            slot.core.write_stall_at = None;
                            slot.core.was_socket_stalled = false;
                            slot.core.stall_notsent = StallNotsent::Unavailable;
                            slot.core.notsent_credited_bytes = 0;
                            slot.write_deadline = None;
                            slot.core.conn.shutdown_now();
                            need_service = true;
                        } else {
                            let trim_delay = slot.core.idle_cache_trim_delay();
                            let output_idle = !slot.core.conn.has_buffered_output()
                                && !slot.core.conn.has_pending_output();
                            if output_idle
                                && slot.core.has_trimmable_caches()
                                && !trim_delay.is_zero()
                                && clock.now >= deadline_after(last, trim_delay)
                            {
                                slot.core.trim_idle_caches();
                            }
                        }
                    }
                }
            }
            if let Some(linger) = close_linger {
                if *budget_remaining > 0 && !*wall_hit {
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    self.close_slot(idx, linger);
                    if drive_start.elapsed() >= self.max_drive_wall_time {
                        *wall_hit = true;
                    }
                } else {
                    self.update_slot_deadline(idx);
                    self.enqueue_deferred(idx, generation, false);
                    earliest = earliest.min(self.meta[idx].next_deadline_ms);
                }
                continue;
            }
            if need_service {
                if *budget_remaining > 0 && !*wall_hit {
                    let _ = self.service_slot_guarded(
                        idx,
                        generation,
                        false,
                        clock,
                        budget_remaining,
                        tick_tx_bytes,
                    );
                    if drive_start.elapsed() >= self.max_drive_wall_time {
                        *wall_hit = true;
                    }
                    if self.meta.get(idx).is_some_and(H2SlotMeta::is_occupied) {
                        earliest = earliest.min(self.meta[idx].next_deadline_ms);
                    }
                } else {
                    // Shared drive budget or wall clock cap hit: defer cleanly
                    // into deduplicated `self.deferred` without allocating.
                    self.update_slot_deadline(idx);
                    self.enqueue_deferred(idx, generation, false);
                    earliest = earliest.min(self.meta[idx].next_deadline_ms);
                }
            } else {
                self.update_slot_deadline(idx);
                earliest = earliest.min(self.meta[idx].next_deadline_ms);
            }
        }
        self.earliest_deadline_ms = earliest;
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_epoll_events(
        &mut self,
        ready_count: usize,
        drive_start: Instant,
        clock: BatchClock,
        budget_remaining: &mut usize,
        wall_hit: &mut bool,
        tick_tx_bytes: &mut usize,
        more_work: &mut bool,
    ) {
        for i in 0..ready_count {
            let ev = self.events[i];
            let (idx, generation) = decode_token(ev.token());
            let readable_or_hup = ev.is_readable() || ev.is_error_or_hup();
            if self
                .meta
                .get(idx)
                .is_some_and(|m| m.is_occupied() && m.generation == generation && m.in_deferred)
            {
                self.enqueue_deferred(idx, generation, readable_or_hup);
                *more_work = true;
                continue;
            }
            if *budget_remaining == 0 || *wall_hit {
                self.enqueue_deferred(idx, generation, readable_or_hup);
                *more_work = true;
                continue;
            }
            if self.service_slot_guarded(
                idx,
                generation,
                readable_or_hup,
                clock,
                budget_remaining,
                tick_tx_bytes,
            ) {
                *more_work = true;
            }
            if (i & 7) == 7 && drive_start.elapsed() >= self.max_drive_wall_time {
                *wall_hit = true;
            }
        }
    }

    /// Drives one bounded batch of active HTTP/2 kTLS connections inside
    /// `run_worker_accept_root`. Returns `true` when more reactor work remains
    /// and the caller should schedule another poll.
    pub(crate) fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        mut timer: Pin<&mut tokio::time::Sleep>,
        timer_armed: &mut Option<tokio::time::Instant>,
        no_accept_or_timer_due: bool,
    ) -> bool {
        self.ingress.borrow_mut().register_waker(cx.waker());
        let mut clock = BatchClock::capture(self.epoch);
        let drive_start = clock.now;
        let newly_enrolled = self.enroll_pending(clock.now);

        if self.live_count == 0 {
            self.deferred.clear();
            self.stale_deferred = 0;
            *timer_armed = None;
            return false;
        }

        let any_shutting_down = self.refresh_shareds(cx);
        let mut budget_remaining = MAX_SLOTS_PER_DRIVE;
        let mut tick_tx_bytes = 0usize;
        let mut more_work = false;
        let mut wall_hit = false;

        // If any shared entered graceful shutdown, trigger two step GOAWAY
        // across its live slots right away.
        if any_shutting_down {
            for idx in 0..self.meta.len() {
                if !self.meta[idx].is_occupied() {
                    continue;
                }
                let shared_idx = usize::from(self.meta[idx].shared_idx);
                if self
                    .shareds
                    .get(shared_idx)
                    .is_some_and(|s| s.shutting_down)
                    && self.slots[idx]
                        .as_deref()
                        .is_some_and(|s| !s.core.shutting_down)
                {
                    let generation = self.meta[idx].generation;
                    self.enqueue_deferred(idx, generation, false);
                }
            }
        }

        // 1. Drain deduplicated FIFO `deferred` slots up to `MAX_DEFERRED_PER_DRIVE`
        //    so deep deferred bursts never starve newly ready Step 2 epoll sockets.
        let step1_cap = MAX_DEFERRED_PER_DRIVE.min(budget_remaining);
        let mut deferred_budget = step1_cap;
        let deferred_len = self.deferred.len();
        for _ in 0..deferred_len {
            if deferred_budget == 0 || wall_hit {
                more_work = true;
                break;
            }
            let Some((idx, generation)) = self.deferred.pop_front() else {
                break;
            };
            let readable_or_hup = match self.meta.get_mut(idx) {
                Some(meta) if meta.is_occupied() && meta.generation == generation => {
                    let rh = meta.deferred_readable_or_hup;
                    meta.in_deferred = false;
                    meta.deferred_readable_or_hup = false;
                    rh
                }
                _ => {
                    self.stale_deferred = self.stale_deferred.saturating_sub(1);
                    continue;
                }
            };
            if self.service_slot_guarded(
                idx,
                generation,
                readable_or_hup,
                clock,
                &mut deferred_budget,
                &mut tick_tx_bytes,
            ) {
                more_work = true;
            }
            if drive_start.elapsed() >= self.max_drive_wall_time {
                wall_hit = true;
            }
        }
        budget_remaining -= step1_cap - deferred_budget;

        // 2. Drain epoll ready sockets (also polling directly when newly
        //    enrolled sockets may already hold buffered ClientPreface bytes
        //    before Tokio's outer epoll has observed the new inner edge).
        if let Some(retry_at) = self.epoll_retry_at_ms
            && clock.now_ms >= retry_at
        {
            self.epoll_retry_at_ms = None;
        }
        let epoll_backed_off = self.epoll_retry_at_ms.is_some();
        let mut async_fd_armed = false;
        if self.live_count > 0 && !epoll_backed_off {
            if budget_remaining > 0 && !wall_hit {
                if newly_enrolled > 0 {
                    match self.epoll_wait_zero() {
                        Ok(n) if n > 0 => {
                            self.epoll_err_streak = 0;
                            self.epoll_retry_at_ms = None;
                            self.dispatch_epoll_events(
                                n,
                                drive_start,
                                clock,
                                &mut budget_remaining,
                                &mut wall_hit,
                                &mut tick_tx_bytes,
                                &mut more_work,
                            );
                        }
                        Ok(_) => {}
                        Err(e) => {
                            caph_obs::warn!("h2 reactor epoll_wait failed: {e}");
                            self.record_epoll_err(clock, &mut more_work);
                        }
                    }
                }
                if self.live_count > 0
                    && budget_remaining > 0
                    && !wall_hit
                    && self.epoll_retry_at_ms.is_none()
                {
                    let mut zero_spins = 0u8;
                    let ready_count = loop {
                        match self.epoll_fd.poll_read_ready(cx) {
                            Poll::Pending => {
                                self.epoll_err_streak = 0;
                                self.epoll_retry_at_ms = None;
                                async_fd_armed = true;
                                break 0;
                            }
                            Poll::Ready(Ok(mut guard)) => {
                                match Self::wait_zero_retry_eintr(
                                    self.epoll_fd.get_ref(),
                                    &mut self.events[..],
                                ) {
                                    Ok(0) => {
                                        self.epoll_err_streak = 0;
                                        self.epoll_retry_at_ms = None;
                                        guard.clear_ready();
                                        zero_spins += 1;
                                        if zero_spins >= 4 {
                                            more_work = true;
                                            break 0;
                                        }
                                        continue;
                                    }
                                    Ok(n) => {
                                        self.epoll_err_streak = 0;
                                        self.epoll_retry_at_ms = None;
                                        break n;
                                    }
                                    Err(e) => {
                                        drop(guard);
                                        caph_obs::warn!("h2 reactor epoll_wait failed: {e}");
                                        self.record_epoll_err(clock, &mut more_work);
                                        break 0;
                                    }
                                }
                            }
                            Poll::Ready(Err(e)) => {
                                caph_obs::warn!("h2 reactor AsyncFd readiness failed: {e}");
                                self.record_epoll_err(clock, &mut more_work);
                                break 0;
                            }
                        }
                    };
                    if ready_count > 0 {
                        self.dispatch_epoll_events(
                            ready_count,
                            drive_start,
                            clock,
                            &mut budget_remaining,
                            &mut wall_hit,
                            &mut tick_tx_bytes,
                            &mut more_work,
                        );
                    }
                }
            } else {
                more_work = true;
            }
        }

        // 3. Adaptive bounded active poll window (`15 us` of `epoll_wait(0)`):
        //    ONLY when live_slots > 0 && h2_activity_this_tick && no live
        //    deferred work && tick_tx_bytes < 64 KiB && !shutdown &&
        //    no_accept_or_timer_due && fresh clock confirms no deadline is due!
        let h2_activity_this_tick = newly_enrolled > 0 || budget_remaining < MAX_SLOTS_PER_DRIVE;
        if self.live_count > 0
            && h2_activity_this_tick
            && self.deferred.len() == self.stale_deferred
            && tick_tx_bytes < ACTIVE_POLL_TX_THRESHOLD
            && !any_shutting_down
            && no_accept_or_timer_due
            && !more_work
            && !wall_hit
            && budget_remaining > 0
            && self.epoll_retry_at_ms.is_none()
            && !self.active_poll_window.is_zero()
            && self.ingress.borrow().pending.is_empty()
        {
            clock = BatchClock::capture(self.epoch);
            if clock.now_ms < self.earliest_deadline_ms {
                #[cfg(test)]
                {
                    self.active_poll_entered += 1;
                }
                let spin_deadline = clock.now + self.active_poll_window;
                while self.live_count > 0
                    && self.deferred.len() == self.stale_deferred
                    && tick_tx_bytes < ACTIVE_POLL_TX_THRESHOLD
                    && budget_remaining > 0
                    && !wall_hit
                    && !more_work
                    && clock.now_ms < self.earliest_deadline_ms
                {
                    if !self.ingress.borrow().pending.is_empty() {
                        more_work = true;
                        break;
                    }
                    match self.epoll_wait_zero() {
                        Ok(0) => {
                            clock = BatchClock::capture(self.epoch);
                            if clock.now >= spin_deadline {
                                break;
                            }
                            std::hint::spin_loop();
                        }
                        Ok(n) => {
                            clock = BatchClock::capture(self.epoch);
                            async_fd_armed = false;
                            self.dispatch_epoll_events(
                                n,
                                drive_start,
                                clock,
                                &mut budget_remaining,
                                &mut wall_hit,
                                &mut tick_tx_bytes,
                                &mut more_work,
                            );
                            clock = BatchClock::capture(self.epoch);
                            if clock.now >= spin_deadline {
                                break;
                            }
                        }
                        Err(e) => {
                            caph_obs::warn!("h2 reactor active epoll_wait failed: {e}");
                            self.record_epoll_err(clock, &mut more_work);
                            break;
                        }
                    }
                }
            }
        }

        // 4. Before sleeping (`!more_work`), ensure Tokio `AsyncFd` has a fresh
        //    registered waker after observing `epoll_wait(0) == 0` (`no_lost_wakeup`).
        if self.live_count > 0 && !more_work && !async_fd_armed && self.epoll_retry_at_ms.is_none()
        {
            let mut zero_spins = 0u8;
            loop {
                match self.epoll_fd.poll_read_ready(cx) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(mut guard)) => {
                        match Self::wait_zero_retry_eintr(
                            self.epoll_fd.get_ref(),
                            &mut self.events[..],
                        ) {
                            Ok(0) => {
                                guard.clear_ready();
                                zero_spins += 1;
                                if zero_spins >= 4 {
                                    more_work = true;
                                    break;
                                }
                            }
                            Ok(n) => {
                                drop(guard);
                                for i in 0..n {
                                    let ev = self.events[i];
                                    let (idx, generation) = decode_token(ev.token());
                                    let readable_or_hup = ev.is_readable() || ev.is_error_or_hup();
                                    self.enqueue_deferred(idx, generation, readable_or_hup);
                                }
                                more_work = true;
                                break;
                            }
                            Err(e) => {
                                drop(guard);
                                caph_obs::warn!("h2 reactor epoll_wait failed: {e}");
                                self.record_epoll_err(clock, &mut more_work);
                                break;
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        caph_obs::warn!("h2 reactor AsyncFd readiness failed: {e}");
                        self.record_epoll_err(clock, &mut more_work);
                        break;
                    }
                }
            }
        }

        // 5. Worker local lazy deadline sweep (header, idle, cache trim, write
        //    stall, abort flush, and graceful GOAWAY deadlines).
        let timer_fired = timer_armed.is_some() && timer.as_mut().poll(cx).is_ready();
        if timer_fired {
            *timer_armed = None;
            clock = BatchClock::capture(self.epoch);
        }
        if self.live_count > 0 && (timer_fired || clock.now_ms >= self.earliest_deadline_ms) {
            self.sweep_deadlines(
                clock,
                drive_start,
                &mut budget_remaining,
                &mut wall_hit,
                &mut tick_tx_bytes,
            );
        }
        if let Some(retry_at) = self.epoll_retry_at_ms
            && self.live_count > 0
        {
            if clock.now_ms >= retry_at {
                more_work = true;
            } else if retry_at < self.earliest_deadline_ms {
                self.earliest_deadline_ms = retry_at;
            }
        }

        // 6. Arm one lazy worker timer for the earliest deadline.
        if self.live_count > 0 && self.earliest_deadline_ms < u64::MAX {
            let due = tokio::time::Instant::from_std(deadline_after(
                self.epoch,
                Duration::from_millis(self.earliest_deadline_ms),
            ));
            let need_reset = match *timer_armed {
                None => true,
                Some(armed) => due < armed,
            };
            if need_reset {
                timer.as_mut().reset(due);
                *timer_armed = Some(due);
                if timer.as_mut().poll(cx).is_ready() {
                    *timer_armed = None;
                    more_work = true;
                }
            }
        } else {
            *timer_armed = None;
        }

        if self.live_count > 0 && self.deferred.len() > self.stale_deferred {
            more_work = true;
        }
        if self.live_count == 0 {
            more_work = false;
        }
        if !self.ingress.borrow().pending.is_empty() {
            more_work = true;
        }
        more_work
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        os::fd::AsRawFd,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::Poll,
        time::{Duration, Instant},
    };

    use caph_http::{
        h2::{
            PREFACE,
            frame::{self, HEADER_LEN},
            setting,
        },
        hpack::{Decoder, Encoder, FieldList},
        io::{read_buf, write_all},
    };
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{
        admission::Caps,
        module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
        runtime::Shared,
    };

    struct LoopbackMockTransport {
        io: std::net::TcpStream,
        written_to_io: usize,
        near_rekey: Arc<AtomicBool>,
        flip_rekey_after_written: Option<usize>,
        total_written: usize,
        block_writes_remaining: Arc<AtomicUsize>,
        block_shutdown_remaining: Arc<AtomicUsize>,
        max_write_chunk: Option<usize>,
        pending_control: bool,
    }

    impl LoopbackMockTransport {
        fn new(io: std::net::TcpStream) -> Self {
            Self {
                io,
                written_to_io: 0,
                near_rekey: Arc::new(AtomicBool::new(false)),
                flip_rekey_after_written: None,
                total_written: 0,
                block_writes_remaining: Arc::new(AtomicUsize::new(0)),
                block_shutdown_remaining: Arc::new(AtomicUsize::new(0)),
                max_write_chunk: None,
                pending_control: false,
            }
        }
    }

    impl H2ReactorTransport for LoopbackMockTransport {
        fn as_raw_fd(&self) -> RawFd {
            self.io.as_raw_fd()
        }

        fn try_read_vec(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
            if max_len == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let want = max_len.min(H2_TLS_RECORD_LEN);
            if dst.capacity() - dst.len() < want {
                dst.reserve(want);
            }
            loop {
                match caph_sys::recv_spare(self.io.as_raw_fd(), dst) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    other => return other,
                }
            }
        }

        fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let slices = [IoSlice::new(buf)];
            self.try_write_vectored(&slices)
        }

        fn try_write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            if self
                .block_writes_remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = if let Some(cap) = self.max_write_chunk {
                let mut sent = 0usize;
                for slice in bufs {
                    if slice.is_empty() {
                        continue;
                    }
                    let take = slice.len().min(cap);
                    sent = caph_sys::send_nonblocking(self.io.as_raw_fd(), &slice[..take])?;
                    break;
                }
                sent
            } else {
                caph_sys::ktls::send_vectored_nonblocking(self.io.as_raw_fd(), bufs)?
            };
            self.written_to_io = self.written_to_io.saturating_add(n);
            self.total_written = self.total_written.saturating_add(n);
            if let Some(threshold) = self.flip_rekey_after_written
                && self.total_written >= threshold
            {
                self.near_rekey.store(true, Ordering::Release);
            }
            Ok(n)
        }

        fn try_flush_control(&mut self) -> io::Result<()> {
            if !self.pending_control {
                return Ok(());
            }
            if self
                .block_writes_remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.pending_control = false;
            Ok(())
        }

        fn try_shutdown(&mut self) -> io::Result<()> {
            if self
                .block_shutdown_remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.io.shutdown(std::net::Shutdown::Write)
        }

        fn near_rekey_limit(&self) -> bool {
            self.near_rekey.load(Ordering::Acquire)
        }

        fn has_pending_control(&self) -> bool {
            self.pending_control
        }

        fn take_written_bytes(&mut self) -> usize {
            std::mem::take(&mut self.written_to_io)
        }

        fn unsent_bytes(&self) -> io::Result<usize> {
            caph_sys::tcp_notsent_bytes(self.io.as_raw_fd()).map(|n| n as usize)
        }

        fn escalate_to_tokio(
            self,
            core: H2ConnCore,
            admitted: Admitted,
            conn_guard: ConnGuard,
            deadlines: EscalatedDeadlines,
            initial_event: Option<Event>,
        ) {
            if let Ok(tcp) = TcpStream::from_std(self.io) {
                tokio::spawn(super::super::serve_escalated(
                    core,
                    tcp,
                    admitted,
                    conn_guard,
                    deadlines,
                    initial_event,
                ));
            }
        }
    }

    struct FastMod {
        calls: Arc<AtomicUsize>,
        body: Vec<u8>,
    }

    impl Module for FastMod {
        fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            resp.set_status(200);
            resp.set_content_type(b"text/plain");
            resp.set_body(&self.body);
        }
    }

    fn make_shared(caphfile: &str, calls: Arc<AtomicUsize>, body: Vec<u8>) -> Arc<Shared> {
        let mut reg = ModuleRegistry::new();
        reg.register("fast", Arc::new(FastMod { calls, body }));
        let cfg = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
        Shared::new_with_modules(cfg, reg).unwrap()
    }

    async fn tcp_pair() -> (TcpStream, std::net::TcpStream, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        client.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        (client, server.into_std().unwrap(), peer)
    }

    fn make_enrolled(
        shared: &Arc<Shared>,
        transport: LoopbackMockTransport,
        peer: SocketAddr,
    ) -> EnrolledH2Conn<LoopbackMockTransport> {
        let caps = Caps {
            total: 512,
            per_client: None,
        };
        let admitted = shared.admission.admit(peer.ip(), caps, false).unwrap();
        let conn_guard = ConnGuard::new(Arc::clone(shared));
        let info = ConnInfo::new(peer, 8443, false, None).with_local_port(8443);
        EnrolledH2Conn {
            stream: transport,
            shared: Arc::clone(shared),
            info,
            admitted,
            conn_guard,
        }
    }

    fn encode_get_request(enc: &mut Encoder, sid: u32, path: &[u8]) -> Vec<u8> {
        let mut block = Vec::new();
        enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"http"),
                (b":authority", b"localhost:8443"),
                (b":path", path),
            ]
            .into_iter(),
            &mut block,
        );
        let mut out = Vec::new();
        frame::headers(&mut out, sid, &block, true, 16_384);
        out
    }

    fn parse_h2_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut out = Vec::new();
        while bytes.len() >= HEADER_LEN {
            let hdr = frame::FrameHeader::parse(bytes[..HEADER_LEN].try_into().unwrap());
            let total = HEADER_LEN + hdr.length as usize;
            if bytes.len() < total {
                break;
            }
            out.push((
                hdr.kind,
                hdr.flags,
                hdr.stream,
                bytes[HEADER_LEN..total].to_vec(),
            ));
            bytes = &bytes[total..];
        }
        out
    }

    async fn drive_once(
        reactor: &mut H2Reactor<LoopbackMockTransport>,
        timer: &mut Pin<Box<tokio::time::Sleep>>,
        armed: &mut Option<tokio::time::Instant>,
        no_accept_or_timer_due: bool,
    ) -> bool {
        std::future::poll_fn(|cx| {
            Poll::Ready(reactor.poll_drive(cx, timer.as_mut(), armed, no_accept_or_timer_due))
        })
        .await
    }

    #[test]
    fn token_encoding_and_slot_aba_generation_protection() {
        let tok = encode_token(4095, 0xCAFE_BABE);
        assert_eq!(decode_token(tok), (4095, 0xCAFE_BABE));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // Enroll slot 0 with gen1, close it, reuse slot 0 with gen2.
            let (_c1, s1, p1) = tcp_pair().await;
            let (idx1, gen1) = reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            assert_eq!(idx1, 0);
            assert_ne!(gen1, 0);
            reactor.close_slot(0, false);

            let (mut c2, s2, p2) = tcp_pair().await;
            let (idx2, gen2) = reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();
            assert_eq!(idx2, 0);
            assert_ne!(gen2, 0);
            assert_ne!(
                gen1, gen2,
                "reused slot must carry fresh nonzero generation"
            );

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            write_all(&mut c2, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Stale gen1 MUST be completely ignored!
            let clock = BatchClock::capture(reactor.epoch);
            let mut budget = 16;
            let mut tx = 0;
            assert!(!reactor.service_slot_guarded(0, gen1, true, clock, &mut budget, &mut tx));
            assert_eq!(budget, 16);
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Real gen2 services request inline on the reactor!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            let mut buf = Vec::new();
            let mut got_body = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            while got_body.len() < 2 {
                assert!(Instant::now() < dl);
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), read_buf(&mut c2, &mut buf))
                        .await;
                for (kind, _flags, sid, payload) in parse_h2_frames(&buf) {
                    if kind == frame::DATA && sid == 1 {
                        got_body = payload;
                    }
                }
            }
            assert_eq!(got_body, b"ok");

            reactor.shutdown_drain();
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn deduped_fifo_deferred_queue_and_conditional_epollout_arm_disarm() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut c1, s1, p1) = tcp_pair().await;
            let block_writes = Arc::new(AtomicUsize::new(usize::MAX));
            let mut t1 = LoopbackMockTransport::new(s1);
            t1.block_writes_remaining = Arc::clone(&block_writes);
            let (idx, slot_gen) = reactor
                .enroll_one(make_enrolled(&shared, t1, p1), Instant::now())
                .unwrap();

            // 1. Deduplicated FIFO: enqueueing the same live (idx, slot_gen) 5 times
            //    must insert only ONE entry in `reactor.deferred`.
            for _ in 0..5 {
                reactor.enqueue_deferred(idx, slot_gen, true);
            }
            assert_eq!(reactor.deferred.len(), 1);
            assert!(reactor.meta[idx].in_deferred);

            // 2. Conditional EPOLLOUT: writes hit WouldBlock during Drive 1 -> arms EPOLLOUT;
            //    unblocking writes on Drive 2 drains completely -> immediately disarms EPOLLOUT!
            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            write_all(&mut c1, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Drive 1: writes hit injected WouldBlock -> EPOLLOUT armed!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                reactor.meta[idx].epoll_out_armed,
                "real WouldBlock on write MUST arm EPOLLOUT"
            );
            assert_eq!(reactor.epoll_out_arms, 1);
            assert_eq!(reactor.epoll_out_disarms, 0);

            // Drive 2: socket becomes writable -> drains output and immediately disarms EPOLLOUT!
            block_writes.store(0, Ordering::Release);
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                !reactor.meta[idx].epoll_out_armed,
                "draining output MUST disarm EPOLLOUT immediately"
            );
            assert_eq!(reactor.epoll_out_disarms, 1);

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl);
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), read_buf(&mut c1, &mut buf))
                        .await;
                if parse_h2_frames(&buf)
                    .iter()
                    .any(|(k, _, sid, p)| *k == frame::DATA && *sid == 1 && p == b"ok")
                {
                    break;
                }
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn adaptive_active_poll_runs_on_low_byte_ticks_and_suppresses_on_bulk_and_idle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls_small = Arc::new(AtomicUsize::new(0));
            let shared_small = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls_small),
                b"hi".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. Idle (0 live slots): NEVER enters active poll!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.active_poll_entered, 0);

            // 2. Low byte active tick (< 64 KiB TX): enters bounded 15 us active poll!
            let (mut c1, s1, p1) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled(&shared_small, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/small"));
            write_all(&mut c1, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.active_poll_entered, 1,
                "low byte tick with no pending accept/timer must enter bounded active poll"
            );

            // 3. When accept/timer work is pending (`no_accept_or_timer_due == false`),
            //    active poll is suppressed!
            drive_once(&mut reactor, &mut timer, &mut armed, false).await;
            assert_eq!(reactor.active_poll_entered, 1);

            // 3b. Unrelated wake with live idle H2 slot (zero H2 activity this tick):
            //     active poll MUST NOT spin 15 us on plain H1 / accept / heartbeat wakes!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.active_poll_entered, 1,
                "tick with zero H2 activity must not enter 15 us active poll"
            );

            reactor.shutdown_drain();

            // 4. Bulk tick (`>= 64 KiB` TX): automatically suppresses active poll!
            let calls_bulk = Arc::new(AtomicUsize::new(0));
            let shared_bulk = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls_bulk),
                vec![b'B'; 80 * 1024],
            );
            let mut bulk_reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            let (mut c2, s2, p2) = tcp_pair().await;
            bulk_reactor
                .enroll_one(
                    make_enrolled(&shared_bulk, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();
            let mut enc2 = Encoder::new();
            let mut req2 = PREFACE.to_vec();
            frame::settings(&mut req2, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut req2, 0, 1 << 20);
            req2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/bulk"));
            write_all(&mut c2, &req2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            let before = bulk_reactor.active_poll_entered;
            drive_once(&mut bulk_reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                bulk_reactor.active_poll_entered, before,
                "bulk tick >= 64 KiB TX must automatically suppress active poll"
            );

            bulk_reactor.shutdown_drain();
            assert_eq!(shared_small.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared_small.admission.open(), 0);
            assert_eq!(shared_bulk.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared_bulk.admission.open(), 0);
        });
    }

    #[test]
    fn seamless_escalation_to_tokio_preserves_requests_hpack_and_linear_guards() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            // `/fast` uses inline module fast path; `/slow` uses `respond` (non fast -> Event::Request -> escalate!)
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module /fast fast\n respond /slow \"escalated-ok\"\n}\n",
                Arc::clone(&calls),
                b"fast-ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();
            assert_eq!(reactor.live_count(), 1);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 1);
            assert_eq!(shared.admission.open(), 1);

            // Send preface + inline `/fast` (sid 1) + slow `/slow` (sid 3) in ONE burst!
            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[]);
            burst.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            burst.extend_from_slice(&encode_get_request(&mut enc, 3, b"/slow"));
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Reactor serves sid 1 inline, sees Event::Request for sid 3, deregisters
            // from epoll FIRST, and escalates seamlessly to Tokio Driver!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(reactor.escalations, 1);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            // Linear guards MUST still be held by the escalated Tokio task!
            assert_eq!(shared.connections.load(Ordering::Relaxed), 1);
            assert_eq!(shared.admission.open(), 1);

            // Both sid 1 (produced in reactor before escalation) and sid 3 (served
            // by escalated Tokio Driver) arrive intact, plus a subsequent sid 5!
            let mut buf = Vec::new();
            let mut cursor = 0usize;
            let mut dec = Decoder::new(4096);
            let mut got1 = Vec::new();
            let mut got3 = Vec::new();
            let mut got5 = Vec::new();
            let mut sent5 = false;
            let dl = Instant::now() + Duration::from_secs(3);
            while got1 != b"fast-ok" || got3 != b"escalated-ok" || got5 != b"escalated-ok" {
                assert!(Instant::now() < dl, "timed out waiting for escalated responses");
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    read_buf(&mut client, &mut buf),
                )
                .await;
                while buf.len() - cursor >= HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        buf[cursor..cursor + HEADER_LEN].try_into().unwrap(),
                    );
                    let total = HEADER_LEN + hdr.length as usize;
                    if buf.len() - cursor < total {
                        break;
                    }
                    let payload = &buf[cursor + HEADER_LEN..cursor + total];
                    cursor += total;
                    match hdr.kind {
                        frame::HEADERS => {
                            let mut fields = FieldList::default();
                            dec.decode(payload, 64 * 1024, &mut fields).unwrap();
                        }
                        frame::DATA => match hdr.stream {
                            1 => got1.extend_from_slice(payload),
                            3 => got3.extend_from_slice(payload),
                            5 => got5.extend_from_slice(payload),
                            _ => {}
                        },
                        _ => {}
                    }
                }
                if !sent5 && got3 == b"escalated-ok" {
                    sent5 = true;
                    write_all(&mut client, &encode_get_request(&mut enc, 5, b"/slow"))
                        .await
                        .unwrap();
                }
            }
            assert_eq!(got1, b"fast-ok");
            assert_eq!(got3, b"escalated-ok");
            assert_eq!(got5, b"escalated-ok");

            // Dropping client closes the escalated Tokio Driver and releases all linear guards to 0!
            drop(client);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared.connections.load(Ordering::Relaxed) > 0 || shared.admission.open() > 0 {
                assert!(Instant::now() < dl_close, "escalated guards leaked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn near_rekey_limit_triggers_graceful_goaway_and_idle_timeout_drains_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n timeouts {\n idle 120ms\n }\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. near_rekey_limit triggers two step graceful GOAWAY.
            let (mut c1, s1, p1) = tcp_pair().await;
            let near_rekey = Arc::new(AtomicBool::new(false));
            let mut t1 = LoopbackMockTransport::new(s1);
            t1.near_rekey = Arc::clone(&near_rekey);
            let (idx1, gen1) = reactor
                .enroll_one(make_enrolled(&shared, t1, p1), Instant::now())
                .unwrap();

            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            write_all(&mut c1, &init).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;

            // Flip near_rekey_limit and drive -> server emits graceful GOAWAY!
            near_rekey.store(true, Ordering::Release);
            reactor.enqueue_deferred(idx1, gen1, false);
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl, "expected graceful GOAWAY on near_rekey_limit");
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    read_buf(&mut c1, &mut buf),
                )
                .await;
                if parse_h2_frames(&buf).iter().any(|(k, _, _, _)| *k == frame::GOAWAY) {
                    break;
                }
            }

            // 2. Idle timeout closes silent connection and releases guards to 0.
            let (_c2, s2, p2) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();
            reactor.close_slot(idx1, false);
            assert_eq!(reactor.live_count(), 1);
            tokio::time::sleep(Duration::from_millis(180)).await;
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0, "idle slot must close cleanly");
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn reactor_flushes_burst_beyond_turn_frame_budget_and_partial_trailing_frame_without_stall() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'X'; 512],
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Send 150 pipelined GETs (> H2_TURN_FRAME_BUDGET = 128) plus an
            // incomplete 4 byte trailing frame header so `process_input` hits
            // `0` bytes consumed at the end while a sub-16 KiB tail remains:
            // all 150 responses MUST flush immediately with ZERO tail stall!
            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut burst, 0, 2 << 20);
            for i in 0..150u32 {
                let sid = 1 + i * 2;
                burst.extend_from_slice(&encode_get_request(&mut enc, sid, b"/burst"));
            }
            // Append an incomplete 4 byte frame prefix (not a complete frame).
            burst.extend_from_slice(&[0x00, 0x00, 0x10, frame::HEADERS]);
            write_all(&mut client, &burst).await.unwrap();

            let mut received = Vec::new();
            let dl = Instant::now() + Duration::from_secs(3);
            let mut completed_streams = 0usize;
            while completed_streams < 150 {
                assert!(
                    Instant::now() < dl,
                    "timed out after {completed_streams}/150 responses"
                );
                drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(10),
                    read_buf(&mut client, &mut received),
                )
                .await;
                completed_streams = parse_h2_frames(&received)
                    .iter()
                    .filter(|(k, flags, _, _)| {
                        *k == frame::DATA && (*flags & frame::END_STREAM) != 0
                    })
                    .count();
            }
            assert_eq!(completed_streams, 150);
            assert_eq!(calls.load(Ordering::SeqCst), 150);

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn expired_epoll_backoff_recovers_cleanly_without_livelock() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Simulate 4 prior epoll errors whose backoff deadline has now expired.
            reactor.epoll_err_streak = MAX_CONSECUTIVE_EPOLL_ERRS;
            reactor.epoll_retry_at_ms = Some(0);

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/recover"));
            write_all(&mut client, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Expired backoff MUST clear before Step 2, poll epoll, serve the
            // request, and return `more_work == false` when idle (zero livelock!).
            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                reactor.epoll_retry_at_ms.is_none(),
                "expired epoll_retry_at_ms must clear cleanly"
            );
            assert_eq!(reactor.epoll_err_streak, 0);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(!more, "recovered idle reactor must not spin more_work=true");

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn reactor_reads_ping_during_sustained_runnable_output_and_escalates_on_blocked_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Sustained runnable output (2 MiB response): client PING + RST_STREAM
            //    must be read and serviced instead of starving!
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'M'; 2 * 1024 * 1024],
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[(setting::INITIAL_WINDOW_SIZE, 8 << 20)]);
            frame::window_update(&mut req, 0, 8 << 20);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/huge"));
            write_all(&mut client, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Drive 1 starts streaming; send PING + RST_STREAM(1) while runnable output remains.
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            let mut ctrl = Vec::new();
            let opaque = [9, 8, 7, 6, 5, 4, 3, 2];
            frame::ping(&mut ctrl, opaque, false);
            frame::rst_stream(&mut ctrl, 1, caph_http::h2::ErrorCode::Cancel);
            write_all(&mut client, &ctrl).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Drive 2 must read PING + RST_STREAM despite runnable_output!
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                !reactor.slots[idx]
                    .as_deref()
                    .unwrap()
                    .core
                    .conn
                    .has_runnable_output(),
                "RST_STREAM must be read during sustained runnable output"
            );
            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl, "expected PING ACK while draining");
                let _ =
                    tokio::time::timeout(Duration::from_millis(50), read_buf(&mut client, &mut rx))
                        .await;
                if parse_h2_frames(&rx).iter().any(|(k, f, _, p)| {
                    *k == frame::PING && (*f & frame::ACK) != 0 && p.as_slice() == opaque
                }) {
                    break;
                }
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            }
            reactor.shutdown_drain();

            // 2. Blocked `try_shutdown()` (WouldBlock) with unread peer bytes/FIN:
            //    reactor MUST escalate cleanly to Tokio Driver instead of spinning
            //    on level triggered EPOLLIN/EPOLLRDHUP!
            let calls2 = Arc::new(AtomicUsize::new(0));
            let shared2 = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls2),
                b"ok".to_vec(),
            );
            let mut reactor2 = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor2.active_poll_window = Duration::ZERO;
            let (mut c2, s2, p2) = tcp_pair().await;
            let mut t2 = LoopbackMockTransport::new(s2);
            t2.block_shutdown_remaining = Arc::new(AtomicUsize::new(1));
            reactor2
                .enroll_one(make_enrolled(&shared2, t2, p2), Instant::now())
                .unwrap();

            // Send invalid preface -> connection_error(GOAWAY) -> is_finished() == true ->
            // flush drains GOAWAY -> try_shutdown() returns WouldBlock -> MUST escalate!
            write_all(&mut c2, b"NOT_AN_HTTP2_PREFACE_EXTRA_UNREAD_BYTES")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            drive_once(&mut reactor2, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor2.live_count(),
                0,
                "blocked try_shutdown() must escalate slot out of level triggered reactor"
            );
            assert_eq!(reactor2.escalations, 1);

            drop(c2);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared2.connections.load(Ordering::Relaxed) > 0 || shared2.admission.open() > 0 {
                assert!(
                    Instant::now() < dl_close,
                    "escalated shutdown guards leaked"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn sub_ms_deadline_ceil_rounding_and_sweep_deadlines_defer_propagation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(128).unwrap();
            reactor.active_poll_window = Duration::ZERO;

            // 1. Ceiling millisecond rounding: sub millisecond deadlines ALWAYS round UP.
            let exact = reactor.epoch + Duration::from_millis(50);
            let sub_ms = reactor.epoch + Duration::from_millis(50) + Duration::from_micros(1);
            let near_end = reactor.epoch + Duration::from_millis(50) + Duration::from_micros(999);
            assert_eq!(reactor.instant_to_ms_ceil(exact), 50);
            assert_eq!(reactor.instant_to_ms_ceil(sub_ms), 51);
            assert_eq!(reactor.instant_to_ms_ceil(near_end), 51);

            // 2. sweep_deadlines respects shared budget cap and propagates deferred work
            //    into final `more_work` with zero stranded slots!
            let mut clients = Vec::new();
            let past = reactor.epoch;
            for _ in 0..(MAX_SLOTS_PER_DRIVE + 4) {
                let (c, s, p) = tcp_pair().await;
                clients.push(c);
                let (idx, _) = reactor
                    .enroll_one(
                        make_enrolled(&shared, LoopbackMockTransport::new(s), p),
                        Instant::now(),
                    )
                    .unwrap();
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                // Arm an already expired grace_deadline so every slot needs service in sweep.
                slot.grace_deadline = Some(past);
                reactor.update_slot_deadline(idx);
            }
            assert_eq!(reactor.live_count(), MAX_SLOTS_PER_DRIVE + 4);

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                more,
                "overflowing sweep_deadlines beyond MAX_SLOTS_PER_DRIVE must defer remaining slots and return more_work=true"
            );
            assert!(
                reactor.deferred.len() > reactor.stale_deferred,
                "excess due slots must be enqueued into deduplicated deferred queue"
            );

            // Second drive finishes draining the remaining deferred slots!
            let dl = Instant::now() + Duration::from_secs(2);
            while reactor.live_count() > 0 {
                assert!(Instant::now() < dl, "deferred sweep slots stranded");
                drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            drop(clients);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn post_flush_near_rekey_limit_emits_graceful_goaway_on_same_turn() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'R'; 2048],
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let mut transport = LoopbackMockTransport::new(server);
            // Flip near_rekey_limit to true DURING try_write_vectored once 512 bytes are flushed.
            transport.flip_rekey_after_written = Some(512);
            let (idx, _) = reactor
                .enroll_one(make_enrolled(&shared, transport, peer), Instant::now())
                .unwrap();

            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_get_request(&mut enc, 1, b"/rekey"));
            write_all(&mut client, &init).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // ONE SINGLE drive_once MUST flush the response, observe post flush
            // near_rekey_limit(), arm grace_deadline, AND emit graceful GOAWAY immediately!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                reactor.slots[idx]
                    .as_deref()
                    .unwrap()
                    .grace_deadline
                    .is_some(),
                "post flush near_rekey_limit must arm grace_deadline on the same turn"
            );

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(
                    Instant::now() < dl,
                    "graceful GOAWAY must already be written to the socket on the same turn"
                );
                let _ = tokio::time::timeout(
                    Duration::from_millis(100),
                    read_buf(&mut client, &mut buf),
                )
                .await;
                if parse_h2_frames(&buf)
                    .iter()
                    .any(|(k, _, _, _)| *k == frame::GOAWAY)
                {
                    break;
                }
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn backpressured_level_triggered_epollin_escalates_instead_of_spinning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'P'; 220 * 1024],
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let block_writes = Arc::new(AtomicUsize::new(usize::MAX));
            let mut transport = LoopbackMockTransport::new(server);
            transport.block_writes_remaining = Arc::clone(&block_writes);
            reactor
                .enroll_one(make_enrolled(&shared, transport, peer), Instant::now())
                .unwrap();

            // Send preface + wide window + 2 requests (each 220 KiB -> exceeds
            // INTAKE_PAUSE_WATER = 192 KiB and OUTPUT_HIGH_WATER = 256 KiB while
            // writes are blocked with WouldBlock!).
            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut burst, 0, 2 << 20);
            burst.extend_from_slice(&encode_get_request(&mut enc, 1, b"/p1"));
            burst.extend_from_slice(&encode_get_request(&mut enc, 3, b"/p2"));
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Drive 1: reads burst, queues >= 192 KiB output, hits WouldBlock on TX,
            // pauses intake with `buffered_input_ready == true`, arms EPOLLOUT.
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 1);

            // Client sends another frame while output is still blocked: level triggered
            // EPOLLIN fires, cannot read or write -> reactor MUST escalate cleanly to
            // edge triggered Tokio Driver instead of spinning at 100% CPU!
            let extra = encode_get_request(&mut enc, 5, b"/p3");
            write_all(&mut client, &extra).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.live_count(),
                0,
                "stuck backpressured level triggered EPOLLIN must escalate to Tokio Driver"
            );
            assert_eq!(reactor.escalations, 1);

            drop(client);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared.connections.load(Ordering::Relaxed) > 0 || shared.admission.open() > 0 {
                assert!(Instant::now() < dl_close, "escalated guards leaked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn sweep_deadlines_respects_budget_for_expired_abort_closes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2Reactor::<LoopbackMockTransport>::new_detached(64).unwrap();
            reactor.active_poll_window = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (_c1, s1, p1) = tcp_pair().await;
            let (_c2, s2, p2) = tcp_pair().await;
            let now = Instant::now();
            reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(s1), p1),
                    now,
                )
                .unwrap();
            reactor
                .enroll_one(
                    make_enrolled(&shared, LoopbackMockTransport::new(s2), p2),
                    now,
                )
                .unwrap();

            // Mark both slots with already expired abort deadlines (`reactor.epoch`
            // has ceiled ms == 0, guaranteed <= `clock.now_ms` without sleeping).
            for idx in 0..reactor.slots.len() {
                if let Some(slot) = reactor.slots[idx].as_deref_mut() {
                    slot.core.mark_aborted_slow(false);
                    slot.abort_deadline = Some(reactor.epoch);
                    reactor.update_slot_deadline(idx);
                }
            }

            // Sweep with budget_remaining = 1: closes strictly 1 slot and defers the 2nd!
            let clock = BatchClock::capture(reactor.epoch);
            let mut budget = 1usize;
            let mut wall_hit = false;
            let mut tick_tx = 0usize;
            reactor.sweep_deadlines(
                clock,
                Instant::now(),
                &mut budget,
                &mut wall_hit,
                &mut tick_tx,
            );
            assert_eq!(budget, 0);
            assert_eq!(
                reactor.live_count(),
                1,
                "only 1 expired abort close allowed within budget=1"
            );
            assert_eq!(
                reactor.deferred.len(),
                1,
                "excess expired abort slot must be deferred"
            );

            // Next drive tick closes the deferred slot cleanly with zero guard leaks.
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }
}
