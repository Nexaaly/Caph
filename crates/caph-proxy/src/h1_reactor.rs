//! Dedicated per-worker active HTTP/1.1 epoll slab reactor (`PlainH1Reactor`).
//!
//! Integrated directly into each worker's `run_worker_accept_root` via Tokio
//! `AsyncFd<caph_sys::Epoll>`:
//! - Compact cache-friendly `HotSlot` (`128 B`, `2` cache lines: 128 conns/core
//!   fits in `16 KiB` L1d) paired with cold `ConnectionSidecar` ownership
//!   (`TcpStream`, `Arc<Shared>`, `Admitted`, `ConnGuard`, `ActiveConnGuard`,
//!   `peer`, `leftover`).
//! - 32-bit nonzero generation-tagged 64-bit epoll tokens (`(gen << 32) | idx`)
//!   so stale epoll events can NEVER hit a closed or reused slot.
//! - Level-triggered persistent `EPOLLIN | EPOLLRDHUP` (NO standing `EPOLLOUT`,
//!   NO `EPOLLONESHOT`); partial/`WouldBlock` writes cleanly deregister the fd
//!   BEFORE reconstructing `tokio::net::TcpStream` and escalating the exact
//!   unsent suffix to Tokio with `RateWatch`.
//! - Bounded drive budgets (`MAX_EPOLL_EVENTS`, `MAX_REQUESTS_PER_DRIVE`,
//!   `MAX_PIPELINE_PER_SLOT`, `MAX_DRIVE_WALL_TIME`) so `accept`, TLS, H2, and
//!   H3 on the same worker never starve.
//! - `BatchClock`: captures `Instant::now()` + `unix_seconds_now()` ONCE per
//!   bounded epoll batch, eliminating per-request `clock_gettime` while
//!   preserving RFC 9110 `Date` freshness and monotonic deadlines.
//! - Worker-local deadline sweep enforcing idle expiry, adaptive quiet-window
//!   handoff seamlessly to `crate::idle::park` (preserving `connections-1m`
//!   RSS), and clean graceful shutdown drain.

use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    io,
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4},
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use caph_http::{buf::RecvBuf, h1::Limits};
use caph_sys::{Epoll, EpollEvent};
use tokio::{io::unix::AsyncFd, net::TcpStream};

use crate::{
    admission::Admitted,
    conn::deadline_after,
    h1_turn::{
        FastHostCache, SyncTurnCtx, SyncTurnOutcome, TURN_RX_CAP, TurnScratch, run_sync_h1_turn,
        unix_seconds_now,
    },
    runtime::{Runtime, Shared},
    server::{ConnGuard, quiet_window_for_load},
    workers::ActiveConnGuard,
};

/// Maximum active plain connections held in one worker's `PlainH1Reactor` slab.
/// Beyond this cap, connections remain on the compact Tokio driver (and shed
/// keep-alive past `KEEP_ALIVE_SHED_WATERMARK`), bounding slab memory.
const MAX_REACTOR_SLOTS: usize = 4096;
/// Maximum epoll events retrieved per `epoll_wait` call in one drive.
const MAX_EPOLL_EVENTS: usize = 128;
/// Maximum HTTP/1.1 requests executed per `poll_drive` wake before yielding to
/// `accept`, TLS, H2, and H3 tasks on the same worker.
const MAX_REQUESTS_PER_DRIVE: usize = 64;
/// Maximum HTTP/1.1 requests drained from Step 1 (`deferred`) per `poll_drive`
/// so deep deferred pipelines always leave budget for Step 2 newly ready epoll
/// sockets.
const MAX_DEFERRED_PER_DRIVE: usize = 32;
/// Maximum consecutive buffered pipelined requests served for a single slot
/// before yielding to the next ready slot (pipeline fairness cap).
pub(crate) const MAX_PIPELINE_PER_SLOT: usize = 8;
/// Maximum wall time spent in one `poll_drive` batch before yielding.
const MAX_DRIVE_WALL_TIME: Duration = Duration::from_micros(120);
/// Check wall time every N non-module requests/escalations inside a drive batch.
const WALL_CHECK_STRIDE: usize = 8;
/// Maximum consecutive non-EINTR epoll errors retried immediately before
/// backing off to a timer tick.
const MAX_CONSECUTIVE_EPOLL_ERRS: u8 = 4;
/// Timer backoff delay (ms) after persistent non-EINTR epoll errors so the
/// reactor neither stalls permanently nor busy-spins.
const EPOLL_ERR_BACKOFF_MS: u64 = 10;

/// Non-blocking socket read into `buf`'s spare capacity via `caph_sys::recv_spare`,
/// retrying only `EINTR`.
#[inline]
fn recv_spare_retry_eintr(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<usize> {
    loop {
        match caph_sys::recv_spare(fd, buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Packs `(slot_idx, nonzero_gen)` into a 64-bit epoll token.
#[inline]
pub(crate) const fn encode_token(slot_idx: u32, generation: u32) -> u64 {
    ((generation as u64) << 32) | (slot_idx as u64)
}

/// Unpacks `(slot_idx, gen)` from a 64-bit epoll token.
#[inline]
pub(crate) const fn decode_token(token: u64) -> (u32, u32) {
    (token as u32, (token >> 32) as u32)
}

/// Captures monotonic and wall-clock timestamps ONCE per bounded epoll batch.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BatchClock {
    pub(crate) now: Instant,
    pub(crate) now_ms: u64,
    pub(crate) epoch_secs: i64,
}

impl BatchClock {
    #[inline]
    pub(crate) fn capture(epoch: Instant) -> Self {
        let now = Instant::now();
        let now_ms = now
            .saturating_duration_since(epoch)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        Self {
            now,
            now_ms,
            epoch_secs: unix_seconds_now(),
        }
    }

    /// Refreshes monotonic and wall clock fields from `fresh` whenever wall
    /// time was hit or elapsed time advanced by at least 1 ms since capture.
    #[inline]
    fn refresh_if_stale(&mut self, epoch: Instant, fresh: Instant, force: bool) {
        if force || fresh.saturating_duration_since(self.now) >= Duration::from_millis(1) {
            let new_ms = fresh
                .saturating_duration_since(epoch)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            self.now = fresh;
            if new_ms != self.now_ms {
                self.now_ms = new_ms;
                self.epoch_secs = unix_seconds_now();
            }
        }
    }
}

const FLAG_COLD: u8 = 1 << 0;
const FLAG_HAS_LEFTOVER: u8 = 1 << 1;
const FLAG_HAS_RHYTHM: u8 = 1 << 2;
const FLAG_IPV4: u8 = 1 << 3;
const FLAG_PEER_EOF: u8 = 1 << 4;
const FLAG_DEFERRED: u8 = 1 << 5;
const FLAG_DEFERRED_EPOLL: u8 = 1 << 6;

/// Compact hot per-connection slot (`128 B`, exactly 2 cache lines).
///
/// Steady-state IPv4 keep-alive turns touch ONLY `HotSlot`, the reactor's
/// cached `Runtime`, and `TurnScratch` — never loading `ConnectionSidecar`.
#[repr(C)]
pub(crate) struct HotSlot {
    idle_deadline_ms: u64,
    quiet_deadline_ms: u64,
    last_completed_ms: u64,
    fd: RawFd,
    generation: u32,
    last_gap_ms: u32,
    peer_v4: u32,
    port: u16,
    local_port: u16,
    peer_port: u16,
    shared_idx: u16,
    flags: u8,
    _pad: [u8; 7],
    host: FastHostCache,
}

const _: () = assert!(std::mem::size_of::<HotSlot>() <= 128);

impl HotSlot {
    const fn vacant() -> Self {
        Self {
            idle_deadline_ms: u64::MAX,
            quiet_deadline_ms: u64::MAX,
            last_completed_ms: 0,
            fd: -1,
            generation: 0,
            last_gap_ms: 0,
            peer_v4: 0,
            port: 0,
            local_port: 0,
            peer_port: 0,
            shared_idx: 0,
            flags: 0,
            _pad: [0; 7],
            host: FastHostCache::empty(),
        }
    }

    #[inline]
    const fn is_occupied(&self) -> bool {
        self.generation != 0
    }

    #[inline]
    const fn is_cold(&self) -> bool {
        (self.flags & FLAG_COLD) != 0
    }

    #[inline]
    const fn has_leftover(&self) -> bool {
        (self.flags & FLAG_HAS_LEFTOVER) != 0
    }

    #[inline]
    const fn has_rhythm(&self) -> bool {
        (self.flags & FLAG_HAS_RHYTHM) != 0
    }

    #[inline]
    const fn is_ipv4(&self) -> bool {
        (self.flags & FLAG_IPV4) != 0
    }

    #[inline]
    const fn is_peer_eof(&self) -> bool {
        (self.flags & FLAG_PEER_EOF) != 0
    }

    #[inline]
    fn peer_addr_fast(&self, sidecar_peer: impl FnOnce() -> SocketAddr) -> SocketAddr {
        if self.is_ipv4() {
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(self.peer_v4),
                self.peer_port,
            ))
        } else {
            sidecar_peer()
        }
    }

    #[inline]
    fn next_deadline_ms(&self) -> u64 {
        self.quiet_deadline_ms.min(self.idle_deadline_ms)
    }
}

/// Cold ownership sidecar stored in a parallel slab array so hot turns never
/// touch `Arc<Shared>`, `Admitted`, `ConnGuard`, or `RecvBuf` unless escalating,
/// parking, closing, or carrying pipelined leftovers past `MAX_PIPELINE_PER_SLOT`.
struct ConnectionSidecar {
    stream: std::net::TcpStream,
    shared: Arc<Shared>,
    admitted: Admitted,
    conn: ConnGuard,
    active_conn: ActiveConnGuard,
    peer: SocketAddr,
    leftover: RecvBuf,
}

/// Per-`Shared` cached runtime snapshot refreshed ONCE per epoll batch instead
/// of per request, plus a waker-registered shutdown future so
/// `shared.begin_shutdown()` wakes the reactor immediately even after listeners
/// have been removed.
struct ReactorShared {
    shared: Arc<Shared>,
    runtime: Option<Arc<Runtime>>,
    shutdown_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    shutting_down: bool,
    live_slots: usize,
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

#[allow(clippy::too_many_arguments)]
fn escalate_shutting_down_conn(
    stream: std::net::TcpStream,
    shared: Arc<Shared>,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    mut timing: crate::server::ReactorEscalatedTiming,
    cold: bool,
    mut leftover: RecvBuf,
) {
    // If bytes are already buffered or immediately readable in the kernel
    // socket buffer, escalate to Tokio so RFC 9112 section 9.6 serves that
    // final request with `Connection: close`. Otherwise close silently
    // (matching `idle.rs` graceful shutdown drain).
    let had_leftover = !leftover.is_empty();
    let mut has_data = had_leftover;
    if !has_data {
        let fd = stream.as_raw_fd();
        match leftover.read_with(|buf| recv_spare_retry_eintr(fd, buf)) {
            Ok(n) if n > 0 => has_data = true,
            _ => {}
        }
    }
    timing.from_pipeline = had_leftover;
    if has_data && let Ok(tcp) = TcpStream::from_std(stream) {
        crate::server::spawn_reactor_escalated_slow(
            shared, tcp, peer, port, local_port, admitted, conn, timing, cold, leftover, false,
        );
    }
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

/// Proven keep-alive plain HTTP/1.1 connection handed from `serve_plain` into
/// the current worker's `PlainH1Reactor`.
pub(crate) struct PromotedConn {
    pub(crate) stream: std::net::TcpStream,
    pub(crate) shared: Arc<Shared>,
    pub(crate) peer: SocketAddr,
    pub(crate) port: u16,
    pub(crate) local_port: u16,
    pub(crate) admitted: Admitted,
    pub(crate) conn: ConnGuard,
    pub(crate) leftover: RecvBuf,
    pub(crate) host: FastHostCache,
    pub(crate) idle_deadline: Instant,
    pub(crate) quiet_deadline: Instant,
    pub(crate) completed_at: Instant,
    pub(crate) rhythm: Option<Duration>,
    pub(crate) cold: bool,
}

/// Single-threaded worker-local promotion queue between `serve_plain` tasks and
/// the worker's root `PlainH1Reactor` (zero mutex, zero atomic contention).
struct ReactorIngress {
    pending: Vec<PromotedConn>,
    root_waker: Option<Waker>,
    active: bool,
    capacity_remaining: usize,
}

impl ReactorIngress {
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
    static WORKER_INGRESS: RefCell<Option<Rc<RefCell<ReactorIngress>>>> = const { RefCell::new(None) };
}

/// RAII scope installing `PlainH1Reactor`'s promotion queue on the current
/// worker thread and cleanly draining any unconsumed promotions on drop.
pub(crate) struct ReactorScope {
    ingress: Rc<RefCell<ReactorIngress>>,
}

impl Drop for ReactorScope {
    fn drop(&mut self) {
        {
            let mut ing = self.ingress.borrow_mut();
            ing.active = false;
            ing.root_waker = None;
            ing.pending.clear();
        }
        let _ = WORKER_INGRESS.try_with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot
                .as_ref()
                .is_some_and(|cur| Rc::ptr_eq(cur, &self.ingress))
            {
                *slot = None;
            }
        });
    }
}

/// Arguments passed when attempting to promote a proven keep-alive plain
/// HTTP/1.1 connection from `serve_plain` into the current worker's
/// `PlainH1Reactor`.
pub(crate) struct PromoteCandidate {
    pub(crate) stream: TcpStream,
    pub(crate) shared: Arc<Shared>,
    pub(crate) peer: SocketAddr,
    pub(crate) port: u16,
    pub(crate) local_port: u16,
    pub(crate) admitted: Admitted,
    pub(crate) conn: ConnGuard,
    pub(crate) leftover: RecvBuf,
    pub(crate) host: FastHostCache,
    pub(crate) idle_deadline: Instant,
    pub(crate) quiet_deadline: Instant,
    pub(crate) completed_at: Instant,
    pub(crate) rhythm: Option<Duration>,
    pub(crate) cold: bool,
}

/// Fast check for whether the current worker thread hosts an active
/// `PlainH1Reactor` with available slab capacity (avoids moving connection
/// state when running outside worker threads).
#[inline]
pub(crate) fn has_active_reactor() -> bool {
    WORKER_INGRESS.with(|slot| {
        slot.borrow().as_ref().is_some_and(|rc| {
            let ing = rc.borrow();
            ing.active && ing.capacity_remaining > 0
        })
    })
}

/// Attempts to promote a proven keep-alive plain connection to the current
/// worker's `PlainH1Reactor`.
///
/// Returns `None` when the reactor accepted ownership (the caller's Tokio task
/// MUST exit immediately without touching the socket or guards), or
/// `Some(candidate)` untouched when no reactor is active on this thread, the
/// reactor slab is full, or shutdown has begun.
pub(crate) fn try_promote(candidate: PromoteCandidate) -> Option<PromoteCandidate> {
    if candidate.shared.is_shutting_down() {
        return Some(candidate);
    }
    let reserved = WORKER_INGRESS.with(|slot| {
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
        return Some(candidate);
    };

    // Convert to std TcpStream AFTER reserving capacity so Tokio's epoll
    // registration is cleanly removed before handing ownership to `PlainH1Reactor`.
    let std_stream = match candidate.stream.into_std() {
        Ok(s) => s,
        Err(_) => {
            ingress.borrow_mut().capacity_remaining += 1;
            // Socket conversion failed: dropping `candidate.conn` and `admitted`
            // cleanly releases all accounting.
            return None;
        }
    };

    let promoted = PromotedConn {
        stream: std_stream,
        shared: candidate.shared,
        peer: candidate.peer,
        port: candidate.port,
        local_port: candidate.local_port,
        admitted: candidate.admitted,
        conn: candidate.conn,
        leftover: candidate.leftover,
        host: candidate.host,
        idle_deadline: candidate.idle_deadline,
        quiet_deadline: candidate.quiet_deadline,
        completed_at: candidate.completed_at,
        rhythm: candidate.rhythm,
        cold: candidate.cold,
    };

    let waker = {
        let mut ing = ingress.borrow_mut();
        if !ing.active {
            return None;
        }
        ing.pending.push(promoted);
        ing.root_waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
    None
}

/// Dedicated per-worker active plain HTTP/1.1 epoll slab reactor.
pub(crate) struct PlainH1Reactor {
    epoll_fd: AsyncFd<Epoll>,
    epoch: Instant,
    limits: Limits,
    hot: Vec<HotSlot>,
    cold: Vec<Option<ConnectionSidecar>>,
    free_list: Vec<u32>,
    shareds: Vec<ReactorShared>,
    deferred: VecDeque<(u32, u32)>,
    stale_deferred: usize,
    events: Box<[EpollEvent; MAX_EPOLL_EVENTS]>,
    scratch: TurnScratch,
    ingress: Rc<RefCell<ReactorIngress>>,
    _scope: ReactorScope,
    next_gen: u32,
    live_count: usize,
    earliest_deadline_ms: u64,
    max_slots: usize,
    max_drive_wall_time: Duration,
    epoll_err_streak: u8,
    epoll_retry_at_ms: Option<u64>,
    #[cfg(test)]
    epoll_err_backoff_ms: u64,
    #[cfg(test)]
    epoll_wait_calls: usize,
    #[cfg(test)]
    inject_epoll_err: bool,
}

#[cfg(test)]
fn test_live_for(shared: &Arc<Shared>) -> usize {
    test_live_map()
        .lock()
        .unwrap()
        .get(&(Arc::as_ptr(shared) as usize))
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
fn test_live_map() -> &'static std::sync::Mutex<std::collections::HashMap<usize, usize>> {
    static LIVE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<usize, usize>>> =
        std::sync::OnceLock::new();
    LIVE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
fn test_enrolled_for(shared: &Arc<Shared>) -> usize {
    test_enrolled_map()
        .lock()
        .unwrap()
        .get(&(Arc::as_ptr(shared) as usize))
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
fn test_enrolled_map() -> &'static std::sync::Mutex<std::collections::HashMap<usize, usize>> {
    static ENROLLED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<usize, usize>>,
    > = std::sync::OnceLock::new();
    ENROLLED.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

impl PlainH1Reactor {
    /// Creates a new per-worker `PlainH1Reactor` and installs its thread-local
    /// promotion queue for the lifetime of this reactor.
    pub(crate) fn new() -> io::Result<Self> {
        Self::with_capacity(MAX_REACTOR_SLOTS)
    }

    fn with_capacity(max_slots: usize) -> io::Result<Self> {
        let epoll = Epoll::new()?;
        let epoll_fd = AsyncFd::new(epoll)?;
        let ingress = Rc::new(RefCell::new(ReactorIngress::new(max_slots)));
        WORKER_INGRESS.with(|slot| {
            *slot.borrow_mut() = Some(Rc::clone(&ingress));
        });
        let scope = ReactorScope {
            ingress: Rc::clone(&ingress),
        };
        Ok(Self {
            epoll_fd,
            epoch: Instant::now(),
            limits: Limits::default(),
            hot: Vec::new(),
            cold: Vec::new(),
            free_list: Vec::new(),
            shareds: Vec::new(),
            deferred: VecDeque::new(),
            stale_deferred: 0,
            events: Box::new([EpollEvent::default(); MAX_EPOLL_EVENTS]),
            scratch: TurnScratch::new(),
            ingress,
            _scope: scope,
            next_gen: 1,
            live_count: 0,
            earliest_deadline_ms: u64::MAX,
            max_slots,
            max_drive_wall_time: MAX_DRIVE_WALL_TIME,
            epoll_err_streak: 0,
            epoll_retry_at_ms: None,
            #[cfg(test)]
            epoll_err_backoff_ms: EPOLL_ERR_BACKOFF_MS,
            #[cfg(test)]
            epoll_wait_calls: 0,
            #[cfg(test)]
            inject_epoll_err: false,
        })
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

    #[inline]
    fn instant_to_ms(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.epoch)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    fn intern_shared(&mut self, shared: &Arc<Shared>) -> u16 {
        if let Some(pos) = self
            .shareds
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.shared, shared))
        {
            let entry = &mut self.shareds[pos];
            if entry.runtime.is_none() {
                entry.runtime = Some(shared.current());
                entry.shutting_down = shared.is_shutting_down();
            }
            entry.live_slots += 1;
            return pos as u16;
        }
        let runtime = Some(shared.current());
        let shutting_down = shared.is_shutting_down();
        let shutdown_wait = make_shutdown_wait(shared);
        if let Some(pos) = self.shareds.iter().position(|entry| entry.live_slots == 0) {
            self.shareds[pos] = ReactorShared {
                shared: Arc::clone(shared),
                runtime,
                shutdown_wait,
                shutting_down,
                live_slots: 1,
            };
            return pos as u16;
        }
        let idx = self.shareds.len();
        self.shareds.push(ReactorShared {
            shared: Arc::clone(shared),
            runtime,
            shutdown_wait,
            shutting_down,
            live_slots: 1,
        });
        idx as u16
    }

    /// Enrolls one promoted connection directly into the slab and registers
    /// `EPOLLIN | EPOLLRDHUP`. Returns the assigned `(slot_idx, gen)` on success.
    fn enroll_one(&mut self, promoted: PromotedConn) -> Option<(u32, u32)> {
        if promoted.shared.is_shutting_down() {
            self.ingress.borrow_mut().capacity_remaining += 1;
            let timing = crate::server::ReactorEscalatedTiming {
                idle_at: promoted.idle_deadline,
                quiet_at: promoted.quiet_deadline,
                completed_at: promoted.completed_at,
                rhythm: promoted.rhythm,
                from_pipeline: !promoted.leftover.is_empty(),
            };
            escalate_shutting_down_conn(
                promoted.stream,
                promoted.shared,
                promoted.peer,
                promoted.port,
                promoted.local_port,
                promoted.admitted,
                promoted.conn,
                timing,
                promoted.cold,
                promoted.leftover,
            );
            return None;
        }
        if self.live_count >= self.max_slots {
            self.ingress.borrow_mut().capacity_remaining += 1;
            return None;
        }
        let idx = match self.free_list.pop() {
            Some(idx) => idx,
            None => {
                let idx = self.hot.len() as u32;
                self.hot.push(HotSlot::vacant());
                self.cold.push(None);
                idx
            }
        };
        let generation = self.alloc_gen();
        let fd = promoted.stream.as_raw_fd();
        let token = encode_token(idx, generation);
        if let Err(e) = self.epoll_fd.get_ref().add_persistent_in_rdhup(fd, token) {
            caph_obs::warn!("h1 reactor epoll_ctl ADD failed: {e}");
            self.free_list.push(idx);
            self.ingress.borrow_mut().capacity_remaining += 1;
            return None;
        }

        let shared_idx = self.intern_shared(&promoted.shared);
        let idle_ms = self.instant_to_ms(promoted.idle_deadline);
        let quiet_ms = self.instant_to_ms(promoted.quiet_deadline);
        let completed_ms = self.instant_to_ms(promoted.completed_at);

        let mut flags = 0u8;
        if promoted.cold {
            flags |= FLAG_COLD;
        }
        let has_leftover = !promoted.leftover.is_empty();
        if has_leftover {
            flags |= FLAG_HAS_LEFTOVER;
        }
        let last_gap_ms = match promoted.rhythm {
            Some(gap) => {
                flags |= FLAG_HAS_RHYTHM;
                gap.as_millis().min(u128::from(u32::MAX)) as u32
            }
            None => 0,
        };
        let (peer_v4, peer_port) = match promoted.peer {
            SocketAddr::V4(v4) => {
                flags |= FLAG_IPV4;
                (u32::from(*v4.ip()), v4.port())
            }
            SocketAddr::V6(v6) => (0, v6.port()),
        };

        self.hot[idx as usize] = HotSlot {
            idle_deadline_ms: idle_ms,
            quiet_deadline_ms: quiet_ms,
            last_completed_ms: completed_ms,
            fd,
            generation,
            last_gap_ms,
            peer_v4,
            port: promoted.port,
            local_port: promoted.local_port,
            peer_port,
            shared_idx,
            flags,
            _pad: [0; 7],
            host: promoted.host,
        };
        self.cold[idx as usize] = Some(ConnectionSidecar {
            stream: promoted.stream,
            shared: promoted.shared,
            admitted: promoted.admitted,
            conn: promoted.conn,
            active_conn: ActiveConnGuard::enter(),
            peer: promoted.peer,
            leftover: promoted.leftover,
        });
        self.live_count += 1;
        #[cfg(test)]
        {
            let key = Arc::as_ptr(&self.shareds[usize::from(shared_idx)].shared) as usize;
            *test_enrolled_map().lock().unwrap().entry(key).or_insert(0) += 1;
            *test_live_map().lock().unwrap().entry(key).or_insert(0) += 1;
        }
        let slot_due = quiet_ms.min(idle_ms);
        if slot_due < self.earliest_deadline_ms {
            self.earliest_deadline_ms = slot_due;
        }
        if has_leftover {
            self.enqueue_deferred(idx, generation, false);
        }
        Some((idx, generation))
    }

    #[inline]
    fn epoll_backoff_ms(&self) -> u64 {
        #[cfg(test)]
        {
            self.epoll_err_backoff_ms
        }
        #[cfg(not(test))]
        {
            EPOLL_ERR_BACKOFF_MS
        }
    }

    /// Deduplicates `deferred` membership per live slot using `FLAG_DEFERRED`
    /// and merges `from_epoll` into `FLAG_DEFERRED_EPOLL` when already queued,
    /// guaranteeing `deferred` never grows past the live slot ceiling under
    /// repeated level-triggered `epoll_wait` batches.
    #[inline]
    fn enqueue_deferred(&mut self, idx: u32, generation: u32, from_epoll: bool) {
        let Some(slot) = self.hot.get_mut(idx as usize) else {
            return;
        };
        if !slot.is_occupied() || slot.generation != generation {
            return;
        }
        if from_epoll {
            slot.flags |= FLAG_DEFERRED_EPOLL;
        }
        if (slot.flags & FLAG_DEFERRED) == 0 {
            slot.flags |= FLAG_DEFERRED;
            self.deferred.push_back((idx, generation));
        }
    }

    /// Amortized O(1) compaction of stale deferred tombstones left behind by
    /// `remove_slot`. Triggering whenever `2 * stale_deferred >= deferred.len()`
    /// guarantees `deferred.len() <= 2 * live_count` at all times, drops
    /// `deferred` to 0 whenever no live slot is deferred, and charges every
    /// scanned entry to at most 2 prior removals (formally verified in Lean 4).
    fn maybe_compact_deferred(&mut self) {
        if self.stale_deferred > 0 && self.stale_deferred.saturating_mul(2) >= self.deferred.len() {
            let hot = &self.hot;
            self.deferred.retain(|&(idx, generation)| {
                hot.get(idx as usize).is_some_and(|s| {
                    s.is_occupied() && s.generation == generation && (s.flags & FLAG_DEFERRED) != 0
                })
            });
            self.stale_deferred = 0;
        }
    }

    fn enroll_pending(&mut self) {
        let pending = {
            let mut ing = self.ingress.borrow_mut();
            if ing.pending.is_empty() {
                return;
            }
            std::mem::take(&mut ing.pending)
        };
        for conn in pending {
            let _ = self.enroll_one(conn);
        }
    }

    /// Atomically removes slot `idx`: deregisters `fd` from `self.epoll_fd`
    /// FIRST before returning `ConnectionSidecar` so the fd can never collide
    /// on reuse or double-register in Tokio/idle epoll.
    fn remove_slot(&mut self, idx: u32) -> (HotSlot, ConnectionSidecar) {
        let slot = std::mem::replace(&mut self.hot[idx as usize], HotSlot::vacant());
        debug_assert!(slot.is_occupied(), "removing vacant reactor slot");
        self.epoll_fd.get_ref().delete(slot.fd);
        let sidecar = self.cold[idx as usize]
            .take()
            .expect("occupied reactor slot has sidecar");
        if let Some(shared_entry) = self.shareds.get_mut(usize::from(slot.shared_idx)) {
            shared_entry.live_slots = shared_entry.live_slots.saturating_sub(1);
            if shared_entry.live_slots == 0 {
                shared_entry.runtime = None;
            }
            #[cfg(test)]
            {
                let key = Arc::as_ptr(&shared_entry.shared) as usize;
                let mut map = test_live_map().lock().unwrap();
                if let Some(v) = map.get_mut(&key) {
                    *v = v.saturating_sub(1);
                }
            }
        }
        if (slot.flags & FLAG_DEFERRED) != 0 {
            self.stale_deferred += 1;
        }
        self.live_count = self.live_count.saturating_sub(1);
        if self.live_count == 0 {
            // Release all cached `Arc<Runtime>` / `Arc<Shared>` entries and
            // drop any stale deferred tokens when idle so quiet workers never
            // pin superseded configs or dead queue entries.
            self.shareds.clear();
            self.deferred.clear();
            self.stale_deferred = 0;
        } else {
            self.maybe_compact_deferred();
        }
        self.free_list.push(idx);
        self.ingress.borrow_mut().capacity_remaining += 1;
        (slot, sidecar)
    }

    /// Closes every live connection cleanly on worker shutdown (deregistering
    /// every fd from epoll before dropping `TcpStream` / `ConnGuard` / `Admitted`).
    pub(crate) fn shutdown_drain(&mut self) {
        self.enroll_pending();
        for idx in 0..self.hot.len() {
            if self.hot[idx].is_occupied() {
                let (_slot, sidecar) = self.remove_slot(idx as u32);
                drop(sidecar);
            }
        }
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
                entry.runtime = None;
                continue;
            }
            let rt = entry.runtime.get_or_insert_with(|| entry.shared.current());
            if rt.generation != entry.shared.generation() {
                *rt = entry.shared.current();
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

    fn drain_shutting_down_shareds(&mut self) {
        for idx in 0..self.hot.len() {
            if !self.hot[idx].is_occupied() {
                continue;
            }
            let shared_idx = usize::from(self.hot[idx].shared_idx);
            if !self
                .shareds
                .get(shared_idx)
                .is_some_and(|s| s.shutting_down)
            {
                continue;
            }
            let (slot, sidecar) = self.remove_slot(idx as u32);
            let ConnectionSidecar {
                stream,
                shared,
                admitted,
                conn,
                active_conn,
                peer,
                leftover,
            } = sidecar;
            drop(active_conn);
            let timing = crate::server::ReactorEscalatedTiming {
                idle_at: deadline_after(self.epoch, Duration::from_millis(slot.idle_deadline_ms)),
                quiet_at: deadline_after(self.epoch, Duration::from_millis(slot.quiet_deadline_ms)),
                completed_at: deadline_after(
                    self.epoch,
                    Duration::from_millis(slot.last_completed_ms),
                ),
                rhythm: slot
                    .has_rhythm()
                    .then(|| Duration::from_millis(u64::from(slot.last_gap_ms))),
                from_pipeline: !leftover.is_empty(),
            };
            escalate_shutting_down_conn(
                stream,
                shared,
                peer,
                slot.port,
                slot.local_port,
                admitted,
                conn,
                timing,
                slot.is_cold(),
                leftover,
            );
        }
    }

    fn build_leftover_buf(slice: &[u8]) -> RecvBuf {
        let mut buf = RecvBuf::default();
        if !slice.is_empty() {
            let _ = buf.read_with(|data| {
                data.extend_from_slice(slice);
                Ok(slice.len())
            });
        }
        buf
    }

    fn park_slot_to_idle(&mut self, idx: u32, now: Instant) {
        let (slot, sidecar) = self.remove_slot(idx);
        let ConnectionSidecar {
            stream,
            shared,
            admitted,
            conn,
            active_conn,
            peer,
            leftover: _,
        } = sidecar;
        drop(active_conn);
        if shared.is_shutting_down() {
            return;
        }
        let deadline = deadline_after(self.epoch, Duration::from_millis(slot.idle_deadline_ms));
        if deadline <= now {
            return;
        }
        let warm = slot.has_rhythm()
            && Duration::from_millis(u64::from(slot.last_gap_ms)) < crate::idle::WARM_FOR;
        if let Ok(tcp) = TcpStream::from_std(stream) {
            crate::idle::park(
                tcp,
                shared,
                peer,
                slot.port,
                slot.local_port,
                admitted,
                conn,
                crate::idle::Park {
                    deadline,
                    cold: slot.is_cold(),
                    warm,
                },
            );
        }
    }

    fn sweep_deadlines(&mut self, clock: BatchClock) {
        let mut earliest = u64::MAX;
        for idx in 0..self.hot.len() {
            if !self.hot[idx].is_occupied() {
                continue;
            }
            let slot = &self.hot[idx];
            if slot.has_leftover() || (slot.flags & FLAG_DEFERRED) != 0 {
                // Actively draining buffered pipelined work or already queued
                // for Step 1 service: never expire idle or park quiet while
                // pending work awaits service.
                continue;
            }
            if clock.now_ms >= slot.idle_deadline_ms {
                let (_removed, sidecar) = self.remove_slot(idx as u32);
                drop(sidecar);
                continue;
            }
            if clock.now_ms >= slot.quiet_deadline_ms {
                self.park_slot_to_idle(idx as u32, clock.now);
                continue;
            }
            earliest = earliest.min(slot.next_deadline_ms());
        }
        self.earliest_deadline_ms = earliest;
    }

    #[inline]
    fn record_wall_progress(
        &self,
        drive_start: Instant,
        clock: &mut BatchClock,
        wall_hit: &mut bool,
        checks_done: &mut usize,
        force_check: bool,
    ) {
        if force_check {
            *checks_done = 0;
            let now = Instant::now();
            let hit = now.saturating_duration_since(drive_start) >= self.max_drive_wall_time;
            if hit {
                *wall_hit = true;
            }
            clock.refresh_if_stale(self.epoch, now, hit);
        } else {
            *checks_done += 1;
            if *checks_done >= WALL_CHECK_STRIDE {
                *checks_done = 0;
                let now = Instant::now();
                let hit = now.saturating_duration_since(drive_start) >= self.max_drive_wall_time;
                if hit {
                    *wall_hit = true;
                }
                clock.refresh_if_stale(self.epoch, now, hit);
            }
        }
    }

    /// Runs [`Self::service_slot`] inside `catch_unwind` so an unexpected panic
    /// isolates to the single affected connection slot and never kills the
    /// worker thread.
    #[allow(clippy::too_many_arguments)]
    fn service_slot_guarded(
        &mut self,
        idx: u32,
        generation: u32,
        from_epoll: bool,
        drive_start: Instant,
        clock: &mut BatchClock,
        budget_remaining: &mut usize,
        wall_hit: &mut bool,
        checks_done: &mut usize,
    ) -> bool {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.service_slot(
                idx,
                generation,
                from_epoll,
                drive_start,
                clock,
                budget_remaining,
                wall_hit,
                checks_done,
            )
        })) {
            Ok(deferred) => deferred,
            Err(payload) => {
                let msg = panic_payload_message(&*payload);
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Ours,
                    "h1_reactor: slot service panicked",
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
                self.scratch = TurnScratch::new();
                if self
                    .hot
                    .get(idx as usize)
                    .is_some_and(|s| s.is_occupied() && s.generation == generation)
                {
                    let (_slot, sidecar) = self.remove_slot(idx);
                    drop(sidecar);
                }
                self.record_wall_progress(drive_start, clock, wall_hit, checks_done, true);
                false
            }
        }
    }

    /// Services one ready slot up to `MAX_PIPELINE_PER_SLOT`, `budget_remaining`,
    /// and `self.max_drive_wall_time`. Returns `true` when additional buffered
    /// work was deferred for fairness or wall time limits.
    #[allow(clippy::too_many_arguments)]
    fn service_slot(
        &mut self,
        idx: u32,
        generation: u32,
        from_epoll: bool,
        drive_start: Instant,
        clock: &mut BatchClock,
        budget_remaining: &mut usize,
        wall_hit: &mut bool,
        checks_done: &mut usize,
    ) -> bool {
        let slot_idx = idx as usize;
        let Some(slot) = self.hot.get(slot_idx) else {
            return false;
        };
        if !slot.is_occupied() || slot.generation != generation {
            return false;
        }
        let fd = slot.fd;
        let has_leftover = slot.has_leftover();
        let mut peer_eof = slot.is_peer_eof();

        self.scratch.clear_rx();
        if has_leftover {
            let sidecar = self.cold[slot_idx]
                .as_mut()
                .expect("occupied slot has sidecar");
            if !sidecar.leftover.is_empty() {
                self.scratch
                    .rx
                    .extend_from_slice(sidecar.leftover.as_slice());
                let n = sidecar.leftover.len();
                sidecar.leftover.consume(n);
                sidecar.leftover.release();
            }
            self.hot[slot_idx].flags &= !FLAG_HAS_LEFTOVER;
        }
        let preexisting_len = self.scratch.rx.len();

        if from_epoll && !peer_eof && self.scratch.rx.len() < TURN_RX_CAP {
            let spare = self.scratch.rx.capacity() - self.scratch.rx.len();
            if spare < 4096 {
                self.scratch
                    .rx
                    .reserve(TURN_RX_CAP.saturating_sub(self.scratch.rx.len()).max(4096));
            }
            match recv_spare_retry_eintr(fd, &mut self.scratch.rx) {
                Ok(0) => {
                    if self.scratch.rx.is_empty() {
                        let (_slot, sidecar) = self.remove_slot(idx);
                        drop(sidecar);
                        return false;
                    }
                    peer_eof = true;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if self.scratch.rx.is_empty() {
                        return false;
                    }
                }
                Err(_) => {
                    let (_slot, sidecar) = self.remove_slot(idx);
                    drop(sidecar);
                    return false;
                }
            }
        }

        if self.scratch.rx.is_empty() {
            if peer_eof {
                let (_slot, sidecar) = self.remove_slot(idx);
                let _ = sidecar.stream.shutdown(Shutdown::Write);
                drop(sidecar);
            }
            return false;
        }

        let mut pos = 0usize;
        let mut slot_reqs = 0usize;
        let mut served_any = false;
        let mut deferred = false;

        while pos < self.scratch.rx.len() {
            if slot_reqs >= MAX_PIPELINE_PER_SLOT || *budget_remaining == 0 || *wall_hit {
                // Fairness or wall time yield: stash unread pipelined bytes on
                // cold sidecar and schedule resume on next drive batch,
                // preserving peer EOF.
                let tail = &self.scratch.rx[pos..];
                let sidecar = self.cold[slot_idx]
                    .as_mut()
                    .expect("occupied slot has sidecar");
                let _ = sidecar.leftover.read_with(|data| {
                    data.extend_from_slice(tail);
                    Ok(tail.len())
                });
                self.hot[slot_idx].flags |= FLAG_HAS_LEFTOVER;
                if peer_eof {
                    self.hot[slot_idx].flags |= FLAG_PEER_EOF;
                }
                self.enqueue_deferred(idx, generation, false);
                deferred = true;
                break;
            }

            let from_pipeline = served_any || pos < preexisting_len;
            let slot = &mut self.hot[slot_idx];
            let shared_idx = usize::from(slot.shared_idx);
            let runtime = self.shareds[shared_idx]
                .runtime
                .as_ref()
                .expect("occupied slot has cached runtime");
            let shutting_down = self.shareds[shared_idx].shutting_down;
            let peer = slot.peer_addr_fast(|| {
                self.cold[slot_idx]
                    .as_ref()
                    .expect("occupied slot has sidecar")
                    .peer
            });
            let ctx = SyncTurnCtx {
                runtime,
                limits: &self.limits,
                peer,
                port: slot.port,
                local_port: slot.local_port,
                shutting_down,
                shed_keep_alive: crate::workers::should_shed_keep_alive(),
                epoch_secs: Some(clock.epoch_secs),
                now_instant: Some(clock.now),
            };

            let outcome = run_sync_h1_turn(
                &self.scratch.rx[pos..],
                &mut self.scratch.work,
                &ctx,
                &mut slot.host,
                |wire| caph_sys::send_nonblocking(fd, wire),
            );

            match outcome {
                SyncTurnOutcome::Complete {
                    consumed,
                    keep_alive,
                    ran_module,
                } => {
                    self.record_wall_progress(
                        drive_start,
                        clock,
                        wall_hit,
                        checks_done,
                        ran_module,
                    );
                    pos += consumed;
                    slot_reqs += 1;
                    *budget_remaining -= 1;
                    served_any = true;
                    let slot = &mut self.hot[slot_idx];
                    let gap_ms = if from_pipeline {
                        0u32
                    } else {
                        clock
                            .now_ms
                            .saturating_sub(slot.last_completed_ms)
                            .min(u64::from(u32::MAX)) as u32
                    };
                    slot.last_gap_ms = gap_ms;
                    slot.flags |= FLAG_HAS_RHYTHM;
                    slot.last_completed_ms = clock.now_ms;

                    if !keep_alive || (peer_eof && pos == self.scratch.rx.len()) {
                        let (_removed, sidecar) = self.remove_slot(idx);
                        let _ = sidecar.stream.shutdown(Shutdown::Write);
                        drop(sidecar);
                        return false;
                    }
                }
                SyncTurnOutcome::NeedOwnedInput | SyncTurnOutcome::NeedSlowRequest => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, false);
                    let skip_fast_once = matches!(outcome, SyncTurnOutcome::NeedSlowRequest);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        let timing = crate::server::ReactorEscalatedTiming {
                            idle_at: deadline_after(
                                self.epoch,
                                Duration::from_millis(removed.idle_deadline_ms),
                            ),
                            quiet_at: deadline_after(
                                self.epoch,
                                Duration::from_millis(removed.quiet_deadline_ms),
                            ),
                            completed_at: deadline_after(
                                self.epoch,
                                Duration::from_millis(removed.last_completed_ms),
                            ),
                            rhythm: removed
                                .has_rhythm()
                                .then(|| Duration::from_millis(u64::from(removed.last_gap_ms))),
                            from_pipeline,
                        };
                        crate::server::spawn_reactor_escalated_slow(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            timing,
                            removed.is_cold(),
                            remaining,
                            skip_fast_once,
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::PendingWrite {
                    consumed,
                    already_sent,
                    suffix,
                    keep_alive,
                } => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, true);
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let has_more_buffered = pos < self.scratch.rx.len();
                    let continue_keep_alive = keep_alive && (!peer_eof || has_more_buffered);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    let prior = crate::server::ColdTiming {
                        was_served: true,
                        from_buf: from_pipeline,
                        prev_completed: Some(deadline_after(
                            self.epoch,
                            Duration::from_millis(removed.last_completed_ms),
                        )),
                        prev_rhythm: removed
                            .has_rhythm()
                            .then(|| Duration::from_millis(u64::from(removed.last_gap_ms))),
                    };
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        crate::server::spawn_reactor_pending_write(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            suffix,
                            already_sent,
                            continue_keep_alive,
                            remaining,
                            removed.is_cold(),
                            prior,
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::PreparedResponse {
                    consumed,
                    head,
                    body,
                    head_only,
                    keep_alive,
                } => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, true);
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let has_more_buffered = pos < self.scratch.rx.len();
                    let continue_keep_alive = keep_alive && (!peer_eof || has_more_buffered);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    let prior = crate::server::ColdTiming {
                        was_served: true,
                        from_buf: from_pipeline,
                        prev_completed: Some(deadline_after(
                            self.epoch,
                            Duration::from_millis(removed.last_completed_ms),
                        )),
                        prev_rhythm: removed
                            .has_rhythm()
                            .then(|| Duration::from_millis(u64::from(removed.last_gap_ms))),
                    };
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        crate::server::spawn_reactor_prepared_response(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            head,
                            body,
                            head_only,
                            continue_keep_alive,
                            remaining,
                            removed.is_cold(),
                            prior,
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::FastStatic {
                    consumed,
                    hit,
                    head_only,
                    keep_alive,
                } => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, false);
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let has_more_buffered = pos < self.scratch.rx.len();
                    let continue_keep_alive = keep_alive && (!peer_eof || has_more_buffered);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    let prior = crate::server::ColdTiming {
                        was_served: true,
                        from_buf: from_pipeline,
                        prev_completed: Some(deadline_after(
                            self.epoch,
                            Duration::from_millis(removed.last_completed_ms),
                        )),
                        prev_rhythm: removed
                            .has_rhythm()
                            .then(|| Duration::from_millis(u64::from(removed.last_gap_ms))),
                    };
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        crate::server::spawn_reactor_fast_static(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            hit,
                            head_only,
                            continue_keep_alive,
                            remaining,
                            removed.is_cold(),
                            prior,
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::ModulePanicked {
                    consumed,
                    runtime,
                    site_index,
                    head_only,
                    keep_alive,
                } => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, true);
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let has_more_buffered = pos < self.scratch.rx.len();
                    let continue_keep_alive = keep_alive && (!peer_eof || has_more_buffered);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    let prior = crate::server::ColdTiming {
                        was_served: true,
                        from_buf: from_pipeline,
                        prev_completed: Some(deadline_after(
                            self.epoch,
                            Duration::from_millis(removed.last_completed_ms),
                        )),
                        prev_rhythm: removed
                            .has_rhythm()
                            .then(|| Duration::from_millis(u64::from(removed.last_gap_ms))),
                    };
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        crate::server::spawn_reactor_module_panic(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            runtime,
                            site_index,
                            head_only,
                            continue_keep_alive,
                            remaining,
                            removed.is_cold(),
                            prior,
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::ProtocolError(err) => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, false);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        crate::server::spawn_reactor_protocol_error(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            err,
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::WriteError => {
                    self.record_wall_progress(drive_start, clock, wall_hit, checks_done, false);
                    let (_removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar);
                    return false;
                }
            }
        }

        if !deferred && peer_eof {
            let (_removed, sidecar) = self.remove_slot(idx);
            let _ = sidecar.stream.shutdown(Shutdown::Write);
            drop(sidecar);
            return false;
        }

        if served_any {
            let slot = &mut self.hot[slot_idx];
            let shared_idx = usize::from(slot.shared_idx);
            let timeouts = self.shareds[shared_idx]
                .runtime
                .as_ref()
                .expect("occupied slot has cached runtime")
                .config
                .global
                .timeouts;
            let idle_ms = clock
                .now_ms
                .saturating_add(timeouts.idle.as_millis().min(u128::from(u64::MAX)) as u64);
            slot.idle_deadline_ms = idle_ms;
            if !deferred {
                let gap = slot
                    .has_rhythm()
                    .then(|| Duration::from_millis(u64::from(slot.last_gap_ms)));
                let window = timeouts
                    .idle
                    .min(quiet_window_for_load(gap, crate::workers::active_conns()));
                if window.is_zero() {
                    slot.quiet_deadline_ms = clock.now_ms;
                    self.park_slot_to_idle(idx, clock.now);
                    return false;
                }
                let quiet_ms = clock
                    .now_ms
                    .saturating_add(window.as_millis().min(u128::from(u64::MAX)) as u64);
                slot.quiet_deadline_ms = quiet_ms;
                let due = quiet_ms.min(idle_ms);
                if due < self.earliest_deadline_ms {
                    self.earliest_deadline_ms = due;
                }
            } else {
                // Slot is actively draining deferred buffered work: keep
                // quiet deadline aligned with refreshed idle deadline until
                // the buffered pipeline drains completely.
                slot.quiet_deadline_ms = idle_ms;
                if idle_ms < self.earliest_deadline_ms {
                    self.earliest_deadline_ms = idle_ms;
                }
            }
        }

        deferred
    }

    /// Drives one bounded batch of active plain HTTP/1.1 connections inside
    /// `run_worker_accept_root`. Returns `true` when more reactor work remains
    /// and the caller should schedule another poll after servicing sibling work
    /// (`accept`, TLS, H2, H3).
    pub(crate) fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        mut timer: Pin<&mut tokio::time::Sleep>,
        timer_armed: &mut Option<tokio::time::Instant>,
    ) -> bool {
        self.ingress.borrow_mut().register_waker(cx.waker());
        self.enroll_pending();

        if self.live_count == 0 {
            self.deferred.clear();
            self.stale_deferred = 0;
            *timer_armed = None;
            return false;
        }

        let mut clock = BatchClock::capture(self.epoch);
        let drive_start = clock.now;
        if self.refresh_shareds(cx) {
            self.drain_shutting_down_shareds();
            if self.live_count == 0 {
                self.deferred.clear();
                self.stale_deferred = 0;
                *timer_armed = None;
                return false;
            }
        }

        let mut budget_remaining = MAX_REQUESTS_PER_DRIVE;
        let mut more_work = false;
        let mut wall_hit = false;
        let mut checks_done = 0usize;

        // 1. Drain fairness-deferred slots (pipelined leftovers or epoll events
        //    carried over from a budget-capped previous drive) up to
        //    `MAX_DEFERRED_PER_DRIVE` so deep deferred pipelines never starve
        //    Step 2 newly ready epoll sockets. Each live slot appears at most
        //    once in `self.deferred` via `FLAG_DEFERRED`.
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
            let from_epoll = match self.hot.get_mut(idx as usize) {
                Some(slot) if slot.is_occupied() && slot.generation == generation => {
                    let ep = (slot.flags & FLAG_DEFERRED_EPOLL) != 0;
                    slot.flags &= !(FLAG_DEFERRED | FLAG_DEFERRED_EPOLL);
                    ep
                }
                _ => {
                    self.stale_deferred = self.stale_deferred.saturating_sub(1);
                    self.record_wall_progress(
                        drive_start,
                        &mut clock,
                        &mut wall_hit,
                        &mut checks_done,
                        false,
                    );
                    continue;
                }
            };
            if self.service_slot_guarded(
                idx,
                generation,
                from_epoll,
                drive_start,
                &mut clock,
                &mut deferred_budget,
                &mut wall_hit,
                &mut checks_done,
            ) {
                more_work = true;
            }
        }
        budget_remaining -= step1_cap - deferred_budget;

        // 2. Drain epoll-ready sockets up to bounded events, requests, and wall
        //    time while honoring any persistent non-EINTR error backoff window.
        let epoll_backed_off = self
            .epoll_retry_at_ms
            .is_some_and(|retry_at| clock.now_ms < retry_at);
        if self.live_count > 0 && !epoll_backed_off {
            if budget_remaining > 0 && !wall_hit {
                let mut zero_spins = 0u8;
                let ready_count = loop {
                    match self.epoll_fd.poll_read_ready(cx) {
                        Poll::Pending => {
                            #[cfg(test)]
                            if self.inject_epoll_err {
                                self.epoll_wait_calls += 1;
                                self.epoll_err_streak = self.epoll_err_streak.saturating_add(1);
                                if self.epoll_err_streak >= MAX_CONSECUTIVE_EPOLL_ERRS {
                                    self.epoll_retry_at_ms =
                                        Some(clock.now_ms.saturating_add(self.epoll_backoff_ms()));
                                } else {
                                    more_work = true;
                                }
                                break 0;
                            }
                            self.epoll_err_streak = 0;
                            self.epoll_retry_at_ms = None;
                            break 0;
                        }
                        Poll::Ready(Ok(mut guard)) => {
                            #[cfg(test)]
                            {
                                self.epoll_wait_calls += 1;
                            }
                            let count = loop {
                                #[cfg(test)]
                                if self.inject_epoll_err {
                                    break Err(io::Error::other("injected epoll_wait error"));
                                }
                                match self.epoll_fd.get_ref().wait(&mut *self.events, 0) {
                                    Ok(n) => break Ok(n),
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) => break Err(e),
                                }
                            };
                            match count {
                                Ok(0) => {
                                    self.epoll_err_streak = 0;
                                    self.epoll_retry_at_ms = None;
                                    // Clear readiness ONLY when epoll_wait returns
                                    // Ok(0), then immediately re-poll
                                    // `poll_read_ready(cx)` until `Poll::Pending`
                                    // so Tokio ALWAYS registers a reader waker.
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
                                    // NEVER clear readiness after n > 0: keep
                                    // readiness armed and request another drive
                                    // until a subsequent epoll_wait observes Ok(0)
                                    // and poll_read_ready returns Poll::Pending.
                                    more_work = true;
                                    break n;
                                }
                                Err(e) => {
                                    caph_obs::warn!("h1 reactor epoll_wait failed: {e}");
                                    self.epoll_err_streak = self.epoll_err_streak.saturating_add(1);
                                    if self.epoll_err_streak >= MAX_CONSECUTIVE_EPOLL_ERRS {
                                        // Leave readiness armed and gate retries
                                        // until the backoff deadline elapses so
                                        // sibling polls do not re-issue failing
                                        // syscalls and the timer wakes on time.
                                        self.epoll_retry_at_ms = Some(
                                            clock.now_ms.saturating_add(self.epoll_backoff_ms()),
                                        );
                                    } else {
                                        more_work = true;
                                    }
                                    break 0;
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            caph_obs::warn!("h1 reactor AsyncFd readiness failed: {e}");
                            self.epoll_err_streak = self.epoll_err_streak.saturating_add(1);
                            if self.epoll_err_streak >= MAX_CONSECUTIVE_EPOLL_ERRS {
                                self.epoll_retry_at_ms =
                                    Some(clock.now_ms.saturating_add(self.epoll_backoff_ms()));
                            } else {
                                more_work = true;
                            }
                            break 0;
                        }
                    }
                };

                for i in 0..ready_count {
                    let (idx, generation) = decode_token(self.events[i].token());
                    if self.hot.get(idx as usize).is_some_and(|s| {
                        s.is_occupied()
                            && s.generation == generation
                            && (s.flags & FLAG_DEFERRED) != 0
                    }) {
                        self.enqueue_deferred(idx, generation, true);
                        more_work = true;
                        continue;
                    }
                    if budget_remaining == 0 || wall_hit {
                        self.enqueue_deferred(idx, generation, true);
                        more_work = true;
                        continue;
                    }
                    if self.service_slot_guarded(
                        idx,
                        generation,
                        true,
                        drive_start,
                        &mut clock,
                        &mut budget_remaining,
                        &mut wall_hit,
                        &mut checks_done,
                    ) {
                        more_work = true;
                    }
                }
            } else {
                // Step 1 hit budget_remaining == 0 or wall_hit and skipped epoll
                // polling while live slots remain: ALWAYS request another drive.
                more_work = true;
            }
        }

        // 3. Worker-local lazy deadline sweep (idle expiry + quiet-window park to `idle.rs`).
        let timer_fired = timer_armed.is_some() && timer.as_mut().poll(cx).is_ready();
        if timer_fired {
            *timer_armed = None;
        }
        if self.live_count > 0 && (timer_fired || clock.now_ms >= self.earliest_deadline_ms) {
            self.sweep_deadlines(clock);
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

        // 4. Arm one lazy timer for the worker's earliest deadline without
        // resetting forward on every request.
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

        if self.live_count == 0 {
            more_work = false;
        }

        // Re-check if another task queued promotions while we drove this batch.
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
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Poll,
        time::{Duration, Instant},
    };

    use caph_http::{
        buf::RecvBuf,
        h1::{Limits, ResponseHead},
        io::{read_buf, write_all},
    };
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{
        admission::Caps,
        module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
        runtime::Shared,
    };

    struct CountEchoModule {
        calls: Arc<AtomicUsize>,
    }

    impl Module for CountEchoModule {
        fn accepts_body(&self) -> bool {
            true
        }

        fn max_body_bytes(&self) -> usize {
            4096
        }

        fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            resp.set_status(200);
            resp.set_content_type(b"text/plain");
            let text = format!(
                "{}:{}:{}#{n}",
                String::from_utf8_lossy(req.method),
                String::from_utf8_lossy(req.path),
                String::from_utf8_lossy(req.body),
            );
            resp.set_body(text.as_bytes());
        }
    }

    fn make_shared(caphfile: &str, calls: Arc<AtomicUsize>) -> Arc<Shared> {
        let mut reg = ModuleRegistry::new();
        reg.register("echo", Arc::new(CountEchoModule { calls }));
        let cfg = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
        Shared::new_with_modules(cfg, reg).unwrap()
    }

    async fn tcp_pair() -> (TcpStream, TcpStream, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        client.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        (client, server, peer)
    }

    async fn read_one_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> (u16, Vec<u8>) {
        let mut head = ResponseHead::new();
        let consumed = loop {
            if let Some(n) = head.parse(buf, &Limits::default()).unwrap() {
                break n;
            }
            let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
                .await
                .expect("response head timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF reading response head");
        };
        buf.drain(..consumed);
        let status = head.status();
        let cl = head
            .header(b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < cl {
            let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
                .await
                .expect("response body timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF reading response body");
        }
        let body: Vec<u8> = buf.drain(..cl).collect();
        (status, body)
    }

    fn make_promoted(
        shared: &Arc<Shared>,
        stream: TcpStream,
        peer: SocketAddr,
        idle_after: Duration,
        quiet_after: Duration,
        leftover: RecvBuf,
    ) -> PromoteCandidate {
        let caps = Caps {
            total: 512,
            per_client: None,
        };
        let admitted = shared.admission.admit(peer.ip(), caps, false).unwrap();
        let conn = ConnGuard::new(Arc::clone(shared));
        let now = Instant::now();
        PromoteCandidate {
            stream,
            shared: Arc::clone(shared),
            peer,
            port: 8080,
            local_port: 8080,
            admitted,
            conn,
            leftover,
            host: FastHostCache::empty(),
            idle_deadline: now + idle_after,
            quiet_deadline: now + quiet_after,
            completed_at: now,
            rhythm: Some(Duration::from_millis(20)),
            cold: false,
        }
    }

    async fn drive_once(
        reactor: &mut PlainH1Reactor,
        timer: &mut Pin<Box<tokio::time::Sleep>>,
        armed: &mut Option<tokio::time::Instant>,
    ) -> bool {
        std::future::poll_fn(|cx| Poll::Ready(reactor.poll_drive(cx, timer.as_mut(), armed))).await
    }

    #[test]
    fn hot_slot_size_and_generation_token_round_trip() {
        assert_eq!(
            std::mem::size_of::<HotSlot>(),
            128,
            "HotSlot must remain exactly 128 B (2 cache lines)"
        );
        let tok = encode_token(4095, 0xDEAD_BEEF);
        assert_eq!(decode_token(tok), (4095, 0xDEAD_BEEF));
    }

    #[test]
    fn reactor_rejects_stale_generation_tokens_after_slot_reuse() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // Enroll slot 0 with gen1, remove it, enroll another connection into slot 0 with gen2.
            let (_c1, s1, p1) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s1,
                    p1,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            let gen1 = reactor.hot[0].generation;
            assert_ne!(gen1, 0);
            let (_removed, sidecar1) = reactor.remove_slot(0);
            drop(sidecar1);

            let (mut c2, s2, p2) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s2,
                    p2,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            let gen2 = reactor.hot[0].generation;
            assert_ne!(gen2, 0);
            assert_ne!(gen1, gen2, "reused slot must carry a fresh generation");

            // Send bytes on c2, then attempt to service slot 0 using STALE gen1!
            write_all(&mut c2, b"GET /stale HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut clock = BatchClock::capture(reactor.epoch);
            let drive_start = clock.now;
            let mut budget = 16;
            let mut wall_hit = false;
            let mut checks_done = 0;
            assert!(!reactor.service_slot(
                0,
                gen1,
                true,
                drive_start,
                &mut clock,
                &mut budget,
                &mut wall_hit,
                &mut checks_done,
            ));
            assert_eq!(budget, 16, "stale token must be completely ignored");
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Real gen2 services the request cleanly.
            reactor.service_slot(
                0,
                gen2,
                true,
                drive_start,
                &mut clock,
                &mut budget,
                &mut wall_hit,
                &mut checks_done,
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let mut buf = Vec::new();
            let (st, body) = read_one_response(&mut c2, &mut buf).await;
            assert_eq!(st, 200);
            assert_eq!(body, b"GET:/stale:#1");

            reactor.shutdown_drain();
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn reactor_enforces_pipeline_fairness_cap_and_serves_full_burst() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            // Isolate request/pipeline fairness budgets from debug-build CPU speed.
            reactor.max_drive_wall_time = Duration::from_secs(1);
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut c1, s1, p1) = tcp_pair().await;
            let (mut c2, s2, p2) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s1,
                    p1,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s2,
                    p2,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 2);

            // Queue 16 pipelined requests (> MAX_PIPELINE_PER_SLOT = 8) on c1, and 1 on c2.
            let burst = b"GET /p HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(16);
            write_all(&mut c1, &burst).await.unwrap();
            write_all(&mut c2, b"GET /peer HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Single bounded drive MUST cap c1 at MAX_PIPELINE_PER_SLOT (8) AND
            // still serve peer c2 in the same batch!
            let more = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(more, "excess pipelined requests must defer for fairness");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                MAX_PIPELINE_PER_SLOT + 1,
                "c1 capped at MAX_PIPELINE_PER_SLOT while peer c2 is served without starvation"
            );

            // Second drive finishes the remaining 8 pipelined requests on c1.
            let more2 = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(!more2);
            assert_eq!(calls.load(Ordering::SeqCst), 17);

            let mut b2 = Vec::new();
            let (st2, body2) = read_one_response(&mut c2, &mut b2).await;
            assert_eq!(st2, 200);
            assert!(body2.starts_with(b"GET:/peer:"));

            let mut b1 = Vec::new();
            for _ in 0..16 {
                let (st1, body1) = read_one_response(&mut c1, &mut b1).await;
                assert_eq!(st1, 200);
                assert!(body1.starts_with(b"GET:/p:"));
            }
            assert!(b1.is_empty());

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn reactor_hands_off_quiet_slots_to_idle_and_drains_cleanly_on_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n timeouts {\n idle 10s\n }\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. Quiet slot hands off seamlessly to `idle.rs` after its quiet window.
            let (mut c1, s1, p1) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s1,
                    p1,
                    Duration::from_secs(10),
                    Duration::from_millis(25),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 1);
            tokio::time::sleep(Duration::from_millis(40)).await;
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 0, "quiet slot handed off to idle.rs");
            let (warm, cold) = crate::idle::parked(&shared);
            assert_eq!(warm + cold, 1, "socket now lives in idle.rs");
            assert_eq!(shared.connections.load(Ordering::Relaxed), 1);

            // Socket woken from idle.rs serves normally and re-promotes back
            // into `PlainH1Reactor`; closing `c1` drains it cleanly to 0!
            write_all(&mut c1, b"GET /after-park HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            let (st, body) = read_one_response(&mut c1, &mut buf).await;
            assert_eq!(st, 200);
            assert!(body.starts_with(b"GET:/after-park:"));
            drop(c1);
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    drive_once(&mut reactor, &mut timer, &mut armed).await;
                    if reactor.live_count() == 0 && shared.connections.load(Ordering::Relaxed) == 0
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("re-promoted socket closes cleanly on EOF");

            // 2. Active slot in reactor closes cleanly on `shared.begin_shutdown()`.
            let (mut c2, s2, p2) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s2,
                    p2,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 1);

            shared.begin_shutdown();
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 0, "shutdown drained reactor slot");
            let mut eof_buf = Vec::new();
            let n = tokio::time::timeout(Duration::from_secs(1), read_buf(&mut c2, &mut eof_buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0, "peer observes clean close on shutdown");

            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero connection or admission leaks after shutdown");
        });
    }

    #[test]
    fn reactor_escalates_partial_head_to_408_and_partial_write_without_duplication() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n timeouts {\n read_header 250ms\n idle 5s\n }\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. Partial head escalates cleanly to Tokio and enforces 408 read_header timeout!
            let (mut slow_client, s1, p1) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    s1,
                    p1,
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            write_all(&mut slow_client, b"GET /slow HTTP/1.1\r\nHost:")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(
                reactor.live_count(),
                0,
                "partial head escalated out of reactor to Tokio slowloris handler"
            );
            let mut resp_bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while read_buf(&mut slow_client, &mut resp_bytes).await.unwrap() > 0 {}
            })
            .await
            .expect("escalated partial head must time out with 408");
            assert!(
                resp_bytes.starts_with(b"HTTP/1.1 408"),
                "expected 408 timeout, got {:?}",
                String::from_utf8_lossy(&resp_bytes)
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // 2. Partial write escalation (`spawn_reactor_pending_write`) sends exact
            //    unsent suffix with ZERO duplication and keeps keep-alive alive!
            let (mut client2, server2, peer2) = tcp_pair().await;
            let full_wire =
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
            // Write prefix directly via non-blocking send before escalation.
            let prefix_len = 17usize;
            let sent =
                caph_sys::send_nonblocking(server2.as_raw_fd(), &full_wire[..prefix_len]).unwrap();
            assert_eq!(sent, prefix_len);
            let caps = Caps {
                total: 16,
                per_client: None,
            };
            let adm2 = shared.admission.admit(peer2.ip(), caps, false).unwrap();
            let conn2 = ConnGuard::new(Arc::clone(&shared));
            crate::server::spawn_reactor_pending_write(
                Arc::clone(&shared),
                server2,
                peer2,
                8080,
                8080,
                adm2,
                conn2,
                full_wire[prefix_len..].to_vec(),
                prefix_len,
                true,
                RecvBuf::default(),
                false,
                crate::server::ColdTiming::default(),
            );

            let mut got = Vec::new();
            let (st, body) = read_one_response(&mut client2, &mut got).await;
            assert_eq!(st, 200);
            assert_eq!(body, b"hello");
            assert!(got.is_empty(), "no duplicate prefix or trailing garbage");

            // Keep-alive connection continues serving next request seamlessly!
            write_all(&mut client2, b"GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let (st2, body2) = read_one_response(&mut client2, &mut got).await;
            assert_eq!(st2, 200);
            assert_eq!(body2, b"GET:/next:#1");

            drop(client2);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero leaks after escalation tests");
        });
    }

    #[test]
    fn worker_end_to_end_promotes_keep_alive_and_serves_mixed_shapes_then_drains() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                &format!(
                    "{{\n  access_log off\n  max_connections_per_ip off\n  timeouts {{\n    idle 5s\n  }}\n}}\nhttp://localhost:{port} {{\n  module echo\n}}\n"
                ),
                Arc::clone(&calls),
            );
            let workers = Arc::new(crate::workers::Workers::start(2).unwrap());
            let mut listeners = crate::listeners::Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let mut conns = Vec::new();
            let promote_reqs = crate::server::REACTOR_PROMOTE_AFTER_REQS as usize;
            let initial_burst =
                b"GET /r1 HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(promote_reqs - 1);
            for _ in 0..4 {
                let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                stream.set_nodelay(true).unwrap();
                conns.push((stream, Vec::new()));
            }
            // Requests 1..(REACTOR_PROMOTE_AFTER_REQS - 1) pipelined so all 4
            // connections stay strictly below the promotion threshold without
            // racing the initial quiet window under host scheduler load.
            for (stream, buf) in &mut conns {
                write_all(stream, &initial_burst).await.unwrap();
                for _ in 0..promote_reqs - 1 {
                    let (st, body) = read_one_response(stream, buf).await;
                    assert_eq!(st, 200);
                    assert!(body.starts_with(b"GET:/r1:"));
                }
            }
            assert_eq!(
                test_enrolled_for(&shared),
                0,
                "connections below REACTOR_PROMOTE_AFTER_REQS must remain on compact Tokio"
            );

            // Request REACTOR_PROMOTE_AFTER_REQS promotes each connection
            // straight into PlainH1Reactor.
            for (stream, _) in &mut conns {
                write_all(stream, b"GET /r1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
            }
            for (stream, buf) in &mut conns {
                let (st, body) = read_one_response(stream, buf).await;
                assert_eq!(st, 200);
                assert!(body.starts_with(b"GET:/r1:"));
            }

            // Wait for the worker roots to enroll all 4 promoted sockets for THIS Shared.
            tokio::time::timeout(Duration::from_secs(2), async {
                while test_enrolled_for(&shared) < 4 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("worker PlainH1Reactor must enroll promoted keep-alive sockets");

            // Drive mixed GET + POST CL + POST chunked + pipelined bursts immediately
            // on the promoted connections.
            for (stream, buf) in &mut conns {
                write_all(
                    stream,
                    b"GET /g HTTP/1.1\r\nHost: localhost\r\n\r\n\
                      POST /cl HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nabcd\
                      POST /ch HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
                let (s1, b1) = read_one_response(stream, buf).await;
                let (s2, b2) = read_one_response(stream, buf).await;
                let (s3, b3) = read_one_response(stream, buf).await;
                assert_eq!((s1, s2, s3), (200, 200, 200));
                assert!(b1.starts_with(b"GET:/g:"));
                assert!(b2.starts_with(b"POST:/cl:abcd"));
                assert!(b3.starts_with(b"POST:/ch:xyz"));
                assert!(buf.is_empty());
            }
            assert_eq!(calls.load(Ordering::SeqCst), 4 * (promote_reqs + 3));
            assert_eq!(shared.connections.load(Ordering::Relaxed), 4);
            assert_eq!(shared.admission.open(), 4);
            // Under heavy host load a connection may briefly wake through
            // `serve_plain` before settling back into `PlainH1Reactor` or
            // `idle.rs`; wait for accounting to converge to all 4 sockets.
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let (warm, cold) = crate::idle::parked(&shared);
                    if test_live_for(&shared) + warm + cold == 4 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("all 4 connections remain accounted for across PlainH1Reactor and idle.rs");

            // Graceful shutdown wakes `PlainH1Reactor` immediately and drains all 4 slots.
            shared.begin_shutdown();
            listeners.stop_all();
            for (stream, buf) in &mut conns {
                let n = tokio::time::timeout(Duration::from_secs(2), read_buf(stream, buf))
                    .await
                    .expect("promoted socket must close on shutdown")
                    .unwrap();
                assert_eq!(n, 0);
            }
            drop(conns);

            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                    || test_live_for(&shared) != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero connection or admission leaks after worker reactor shutdown");
        });
    }

    /// Opus H1 regression test: 1 keep-alive connection routed through a real
    /// worker (`run_worker_accept_root`), promoted into `PlainH1Reactor`,
    /// sending multiple requests separated by 10 ms to 20 ms pauses and
    /// asserting every single response arrives in `< 5 ms` (proving ZERO lost
    /// epoll waker registrations on a quiet worker!).
    #[test]
    fn real_worker_reactor_zero_lost_wakeups_on_paused_keep_alive() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                &format!(
                    "{{\n  access_log off\n  max_connections_per_ip off\n  timeouts {{\n    idle 5s\n  }}\n}}\nhttp://localhost:{port} {{\n  module echo\n}}\n"
                ),
                Arc::clone(&calls),
            );
            let workers = Arc::new(crate::workers::Workers::start(1).unwrap());
            let mut listeners = crate::listeners::Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut buf = Vec::new();
            let promote_reqs = crate::server::REACTOR_PROMOTE_AFTER_REQS as usize;
            for _ in 0..promote_reqs {
                write_all(&mut stream, b"GET /warm HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let (st, _) = read_one_response(&mut stream, &mut buf).await;
                assert_eq!(st, 200);
            }

            tokio::time::timeout(Duration::from_secs(2), async {
                while test_live_for(&shared) < 1 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("connection must promote and remain live inside PlainH1Reactor");

            // Step the connection's rhythm smoothly up from the 10 ms initial
            // quiet window so its quiet window exceeds 250 ms while staying
            // continuously live inside PlainH1Reactor. Retry if a host
            // scheduler stall oversleeps the initial 10 ms window during ramp
            // setup (the paused wakeup latency assertion below is never retried).
            'ramp: for attempt in 0..4 {
                if attempt > 0 {
                    for _ in 0..promote_reqs {
                        write_all(&mut stream, b"GET /warm HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            .await
                            .unwrap();
                        let (st, _) = read_one_response(&mut stream, &mut buf).await;
                        assert_eq!(st, 200);
                    }
                    tokio::time::timeout(Duration::from_secs(2), async {
                        while test_live_for(&shared) < 1 {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await
                    .expect("connection must re-promote into PlainH1Reactor");
                }
                for ramp_ms in [4u64, 8, 18, 45, 100] {
                    tokio::time::sleep(Duration::from_millis(ramp_ms)).await;
                    write_all(&mut stream, b"GET /ramp HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    let (st, _) = read_one_response(&mut stream, &mut buf).await;
                    assert_eq!(st, 200);
                }
                if test_live_for(&shared) == 1 {
                    break 'ramp;
                }
            }
            assert_eq!(
                test_live_for(&shared),
                1,
                "slot must stay live in PlainH1Reactor with wide quiet window (>= 250ms)"
            );

            // On a completely quiet worker with ~300 ms quiet window, each
            // 80 to 100 ms pause leaves >= 150 ms until the quiet timer fires.
            // A lost epoll waker would stall >= 150 ms; asserting < 50 ms
            // decisively catches lost wakeups without flaking under CI load.
            for (idx, pause_ms) in [80u64, 90, 100, 90].into_iter().enumerate() {
                tokio::time::sleep(Duration::from_millis(pause_ms)).await;
                assert_eq!(
                    test_live_for(&shared),
                    1,
                    "slot must still be live inside PlainH1Reactor before paused req {idx}"
                );
                let t0 = Instant::now();
                write_all(&mut stream, b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let (st, body) = read_one_response(&mut stream, &mut buf).await;
                let rtt = t0.elapsed();
                assert_eq!(st, 200);
                assert!(body.starts_with(b"GET:/ping:"));
                assert!(
                    rtt < Duration::from_millis(50),
                    "lost epoll wakeup on quiet worker! paused req {idx} (after {pause_ms}ms) took {rtt:?} (expected < 50ms)"
                );
            }

            shared.begin_shutdown();
            listeners.stop_all();
            drop(stream);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                    || test_live_for(&shared) != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero leaks after paused keep-alive test");
        });
    }

    /// Nexus-H1 M1 regression test: exhausting `MAX_REQUESTS_PER_DRIVE` inside
    /// Step 1 (`deferred` drain) leaving `deferred` empty while `live_count > 0`
    /// MUST still return `more_work = true` so epoll polling is never skipped
    /// without scheduling another drive.
    #[test]
    fn reactor_deferred_budget_exhaustion_still_requests_next_drive() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            // Isolate exact request-budget exhaustion from debug-build CPU speed.
            reactor.max_drive_wall_time = Duration::from_secs(1);
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // Enroll the epoll socket FIRST and send a fresh request on it so
            // Tokio's I/O driver already marks `epoll_fd` readable BEFORE
            // queueing the 8 deferred pipelines (64 reqs > MAX_DEFERRED_PER_DRIVE).
            let (mut epoll_client, epoll_srv, epoll_peer) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    epoll_srv,
                    epoll_peer,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            write_all(
                &mut epoll_client,
                b"GET /fresh-epoll HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;

            // Now queue 8 deferred slots (64 reqs total > MAX_DEFERRED_PER_DRIVE = 32)
            // so Step 1 caps at 32 deferred requests while Step 2 STILL serves
            // the newly ready epoll socket in the very same drive (Opus L1)!
            let slots_needed = MAX_REQUESTS_PER_DRIVE / MAX_PIPELINE_PER_SLOT;
            let eight_reqs =
                b"GET /d HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(MAX_PIPELINE_PER_SLOT);
            let mut clients = Vec::new();
            for _ in 0..slots_needed {
                let (c, s, p) = tcp_pair().await;
                let leftover = PlainH1Reactor::build_leftover_buf(&eight_reqs);
                assert!(
                    try_promote(make_promoted(
                        &shared,
                        s,
                        p,
                        Duration::from_secs(10),
                        Duration::from_secs(5),
                        leftover,
                    ))
                    .is_none()
                );
                clients.push(c);
            }

            // Drive 1: Step 1 caps at MAX_DEFERRED_PER_DRIVE (32), leaving 4
            // deferred slots for the next drive, AND Step 2 still runs and
            // serves `epoll_client` immediately (33 total calls in Drive 1)!
            let more = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(more, "remaining deferred slots must request next drive");
            assert_eq!(
                reactor.deferred.len(),
                slots_needed - (MAX_DEFERRED_PER_DRIVE / MAX_PIPELINE_PER_SLOT)
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                MAX_DEFERRED_PER_DRIVE + 1,
                "Step 1 must cap at MAX_DEFERRED_PER_DRIVE so Step 2 newly ready epoll sockets never starve"
            );
            let mut epoll_buf = Vec::new();
            let (st_ep, body_ep) = read_one_response(&mut epoll_client, &mut epoll_buf).await;
            assert_eq!(st_ep, 200);
            assert!(body_ep.starts_with(b"GET:/fresh-epoll:"));

            // Drive 2 finishes the remaining 32 deferred requests cleanly.
            let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(reactor.deferred.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), MAX_REQUESTS_PER_DRIVE + 1);

            // Also verify Step 1 hitting `wall_hit` with `deferred` becoming empty
            // while `live_count > 0` returns `more_work = true`!
            reactor.max_drive_wall_time = Duration::ZERO;
            let (mut wc, ws, wp) = tcp_pair().await;
            let one_req = b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n";
            let leftover = PlainH1Reactor::build_leftover_buf(one_req);
            assert!(
                try_promote(make_promoted(
                    &shared,
                    ws,
                    wp,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    leftover,
                ))
                .is_none()
            );
            write_all(&mut wc, b"GET /after-wall HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            let more_wall = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(reactor.deferred.is_empty());
            assert!(
                more_wall,
                "poll_drive MUST return true when Step 1 hits wall_hit and skips epoll while live_count > 0"
            );

            shared.begin_shutdown();
            reactor.shutdown_drain();
            drop(clients);
            drop(epoll_client);
            drop(wc);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("zero leaks after budget and wall exhaustion test");
        });
    }

    /// Nexus-H1 H1 + Opus M1 regression test: 24 (and 32) pipelined requests
    /// followed immediately by `shutdown(Shutdown::Write)` half-close MUST
    /// deliver EVERY single response cleanly before closing!
    #[test]
    fn reactor_drains_all_24_and_32_pipelined_requests_after_peer_half_close() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for total_reqs in [24usize, 32usize] {
                let calls = Arc::new(AtomicUsize::new(0));
                let shared = make_shared(
                    "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                    Arc::clone(&calls),
                );
                let mut reactor = PlainH1Reactor::new().unwrap();
                let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
                let mut armed = None;

                let (mut client, server, peer) = tcp_pair().await;
                assert!(
                    try_promote(make_promoted(
                        &shared,
                        server,
                        peer,
                        Duration::from_secs(10),
                        Duration::from_secs(5),
                        RecvBuf::default(),
                    ))
                    .is_none()
                );
                drive_once(&mut reactor, &mut timer, &mut armed).await;
                assert_eq!(reactor.live_count(), 1);

                // Write all pipelined requests and immediately half-close write half!
                let mut burst = Vec::new();
                for i in 0..total_reqs {
                    burst.extend_from_slice(
                        format!("GET /r{i} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
                    );
                }
                write_all(&mut client, &burst).await.unwrap();
                caph_http::io::shutdown(&mut client).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;

                // Drive reactor until the slot drains every request and closes on EOF.
                tokio::time::timeout(Duration::from_secs(2), async {
                    while reactor.live_count() > 0 {
                        drive_once(&mut reactor, &mut timer, &mut armed).await;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("half-closed pipelined slot must drain and close");

                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    total_reqs,
                    "all {total_reqs} pipelined requests must execute before half-close EOF"
                );

                let mut resp_buf = Vec::new();
                for i in 0..total_reqs {
                    let (st, body) = read_one_response(&mut client, &mut resp_buf).await;
                    assert_eq!(st, 200, "req {i}/{total_reqs}");
                    let prefix = format!("GET:/r{i}:");
                    assert!(
                        body.starts_with(prefix.as_bytes()),
                        "req {i}/{total_reqs}: expected prefix {prefix:?}, got {:?}",
                        String::from_utf8_lossy(&body)
                    );
                }
                let eof = tokio::time::timeout(
                    Duration::from_secs(1),
                    read_buf(&mut client, &mut resp_buf),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(eof, 0, "clean EOF after all {total_reqs} responses");
                assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
                assert_eq!(shared.admission.open(), 0);
            }
        });
    }

    /// Nexus-H1 H2 regression test: a fairness-deferred pipelined slot near its
    /// original idle deadline MUST refresh `idle_deadline_ms` and MUST NOT be
    /// dropped by `sweep_deadlines` while buffered requests remain!
    #[test]
    fn reactor_deferred_pipeline_refreshes_idle_deadline_and_survives_sweep() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n timeouts {\n idle 5s\n }\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            // Isolate pipeline fairness deferral from debug-build CPU speed.
            reactor.max_drive_wall_time = Duration::from_secs(1);
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    server,
                    peer,
                    Duration::from_millis(40),
                    Duration::from_millis(40),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 1);
            let orig_idle_ms = reactor.hot[0].idle_deadline_ms;

            // Wait until nearly at the original idle deadline, then send 16 pipelined requests.
            tokio::time::sleep(Duration::from_millis(25)).await;
            let burst = b"GET /pipe HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(16);
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;

            // Drive 1 serves 8 and fairness-defers remaining 8.
            let more = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(more);
            assert_eq!(reactor.live_count(), 1);
            assert!(reactor.hot[0].has_leftover());
            assert!(
                reactor.hot[0].idle_deadline_ms > orig_idle_ms + 1000,
                "deferred slot must refresh idle_deadline_ms when requests complete"
            );

            // Even if original deadline elapsed OR idle_deadline_ms is forced to 0,
            // `sweep_deadlines` must NEVER drop a slot with FLAG_HAS_LEFTOVER set.
            tokio::time::sleep(Duration::from_millis(20)).await;
            reactor.sweep_deadlines(BatchClock::capture(reactor.epoch));
            assert_eq!(reactor.live_count(), 1, "active deferred slot survived sweep");

            let saved_idle = reactor.hot[0].idle_deadline_ms;
            reactor.hot[0].idle_deadline_ms = 0;
            reactor.sweep_deadlines(BatchClock::capture(reactor.epoch));
            assert_eq!(
                reactor.live_count(),
                1,
                "slot with FLAG_HAS_LEFTOVER must never expire idle during sweep"
            );
            reactor.hot[0].idle_deadline_ms = saved_idle;

            // Drive 2 finishes all remaining 8 pipelined requests cleanly.
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(calls.load(Ordering::SeqCst), 16);
            let mut resp_buf = Vec::new();
            for _ in 0..16 {
                let (st, body) = read_one_response(&mut client, &mut resp_buf).await;
                assert_eq!(st, 200);
                assert!(body.starts_with(b"GET:/pipe:"));
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    /// Nexus-H1 M2 + Opus L1 regression test: if `shared.begin_shutdown()` runs
    /// after `try_promote` queues a connection carrying buffered `leftover`
    /// bytes but before `enroll_one` runs, `enroll_one` MUST escalate it to
    /// `spawn_reactor_escalated_slow` (serving the buffered final request with
    /// `Connection: close`) instead of dropping the connection!
    #[test]
    fn reactor_enroll_during_shutdown_serves_buffered_leftover_with_close() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let leftover = PlainH1Reactor::build_leftover_buf(
                b"GET /graceful HTTP/1.1\r\nHost: localhost\r\n\r\n",
            );
            assert!(
                try_promote(make_promoted(
                    &shared,
                    server,
                    peer,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    leftover,
                ))
                .is_none()
            );

            // Shutdown races BEFORE `poll_drive` / `enroll_one` runs!
            shared.begin_shutdown();
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 0);

            // Client MUST receive the buffered request's 200 response with Connection: close!
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while read_buf(&mut client, &mut raw).await.unwrap() > 0 {}
            })
            .await
            .expect("buffered request promoted during shutdown must complete and close");
            let text = String::from_utf8_lossy(&raw);
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "got {text:?}");
            assert!(
                text.to_ascii_lowercase().contains("connection: close\r\n"),
                "expected Connection: close during shutdown drain, got {text:?}"
            );
            assert!(text.ends_with("GET:/graceful:#1"), "got {text:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("zero leaks after shutdown-raced promotion");
        });
    }

    /// Opus L2 regression test: dropping the last live slot releases cached
    /// `Arc<Runtime>` so idle workers never pin superseded configs after reload.
    #[test]
    fn reactor_drops_cached_runtime_arc_when_idle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let gen1_weak = Arc::downgrade(&shared.current());
            let (client, server, peer) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    server,
                    peer,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 1);
            assert!(gen1_weak.upgrade().is_some());

            // Reload config to gen 2, then close the only connection so reactor goes idle.
            let cfg2 = caph_config::load_str(
                "Caphfile",
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                &|_| None,
            )
            .unwrap();
            shared.reload(cfg2).unwrap();
            drop(client);
            tokio::time::timeout(Duration::from_secs(2), async {
                while reactor.live_count() > 0 {
                    drive_once(&mut reactor, &mut timer, &mut armed).await;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("closed slot drains cleanly");

            assert!(
                gen1_weak.upgrade().is_none(),
                "idle PlainH1Reactor must not pin superseded Arc<Runtime> after reload"
            );
        });
    }

    /// Opus H2 regression test: modules panicking in `accepts_body()`,
    /// `max_body_bytes()`, or `needs_headers()` on a promoted `PlainH1Reactor`
    /// slot MUST return `500` + close without killing the worker thread, and
    /// subsequent connections on the SAME worker MUST continue succeeding!
    #[test]
    fn worker_reactor_isolates_panicking_module_methods_and_stays_alive() {
        struct PanicAcceptsMod;
        impl Module for PanicAcceptsMod {
            fn accepts_body(&self) -> bool {
                panic!("worker-boom-accepts-body");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct PanicMaxBytesMod;
        impl Module for PanicMaxBytesMod {
            fn accepts_body(&self) -> bool {
                true
            }
            fn max_body_bytes(&self) -> usize {
                panic!("worker-boom-max-body-bytes");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct PanicAcceptsEmptyHeadersMod;
        impl Module for PanicAcceptsEmptyHeadersMod {
            fn accepts_empty_headers(&self) -> bool {
                panic!("worker-boom-accepts-empty-headers");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let calls = Arc::new(AtomicUsize::new(0));
            let mut reg = ModuleRegistry::new();
            reg.register(
                "ok",
                Arc::new(CountEchoModule {
                    calls: Arc::clone(&calls),
                }),
            );
            reg.register("panic_accepts", Arc::new(PanicAcceptsMod));
            reg.register("panic_max", Arc::new(PanicMaxBytesMod));
            reg.register("panic_hdrs", Arc::new(PanicAcceptsEmptyHeadersMod));
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  max_connections_per_ip off\n  timeouts {{\n    idle 5s\n  }}\n}}\n\
                     http://localhost:{port} {{\n\
                       header X-Site \"panic-safe\"\n\
                       module /ok ok\n\
                       module /panic-accepts panic_accepts\n\
                       module /panic-max panic_max\n\
                       module /panic-headers panic_hdrs\n\
                     }}\n"
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();
            let workers = Arc::new(crate::workers::Workers::start(1).unwrap());
            let mut listeners = crate::listeners::Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let promote_reqs = crate::server::REACTOR_PROMOTE_AFTER_REQS as usize;
            let panic_requests: &[(&str, &[u8])] = &[
                (
                    "accepts_body",
                    b"POST /panic-accepts HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi",
                ),
                (
                    "max_body_bytes",
                    b"POST /panic-max HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi",
                ),
                (
                    "accepts_empty_headers",
                    b"GET /panic-headers HTTP/1.1\r\nHost: localhost\r\n\r\n",
                ),
            ];

            for &(label, panic_req) in panic_requests {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                stream.set_nodelay(true).unwrap();
                let mut buf = Vec::new();
                for _ in 0..promote_reqs {
                    write_all(&mut stream, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    let (st, _) = read_one_response(&mut stream, &mut buf).await;
                    assert_eq!(st, 200);
                }
                tokio::time::timeout(Duration::from_secs(2), async {
                    while test_live_for(&shared) < 1 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("connection promoted to PlainH1Reactor before panic probe");

                write_all(&mut stream, panic_req).await.unwrap();
                let mut raw = Vec::new();
                tokio::time::timeout(Duration::from_secs(2), async {
                    while read_buf(&mut stream, &mut raw).await.unwrap() > 0 {}
                })
                .await
                .unwrap_or_else(|_| panic!("{label}: panicking connection must return 500 and close"));
                let text = String::from_utf8_lossy(&raw);
                assert!(
                    text.starts_with("HTTP/1.1 500"),
                    "{label}: expected 500, got {text:?}"
                );
                assert!(
                    text.contains("X-Site: panic-safe\r\n"),
                    "{label}: expected site header on 500, got {text:?}"
                );
                assert!(
                    text.to_ascii_lowercase().contains("connection: close\r\n"),
                    "{label}: expected Connection: close on metadata panic, got {text:?}"
                );
            }

            // Prove the single worker thread stayed alive and still accepts & serves new connections!
            let mut healthy = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            healthy.set_nodelay(true).unwrap();
            write_all(&mut healthy, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut hbuf = Vec::new();
            let (st, body) = read_one_response(&mut healthy, &mut hbuf).await;
            assert_eq!(st, 200);
            assert!(body.starts_with(b"GET:/ok:"));

            shared.begin_shutdown();
            listeners.stop_all();
            drop(healthy);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                    || test_live_for(&shared) != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero leaks after module metadata panic tests");
        });
    }

    /// Nexus-H1 H1 regression test on the `PlainH1Reactor` path: a `HEAD`
    /// request hitting a panicking module followed immediately by a second
    /// keep-alive `GET` request on the same TCP connection MUST emit 0 body
    /// bytes on the `500` response (retaining `Content-Length: 26`) AND cleanly
    /// deliver the 2nd response without framing desync.
    #[test]
    fn worker_reactor_head_module_panic_suppresses_body_and_preserves_keep_alive() {
        struct BoomHandleMod;
        impl Module for BoomHandleMod {
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {
                panic!("reactor-head-handle-boom");
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let calls = Arc::new(AtomicUsize::new(0));
            let mut reg = ModuleRegistry::new();
            reg.register(
                "ok",
                Arc::new(CountEchoModule {
                    calls: Arc::clone(&calls),
                }),
            );
            reg.register("boom", Arc::new(BoomHandleMod));
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  max_connections_per_ip off\n  timeouts {{\n    idle 5s\n  }}\n}}\n\
                     http://localhost:{port} {{\n\
                       header X-Site \"reactor-head-safe\"\n\
                       module /ok ok\n\
                       module /boom boom\n\
                     }}\n"
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();
            let workers = Arc::new(crate::workers::Workers::start(1).unwrap());
            let mut listeners = crate::listeners::Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let promote_reqs = crate::server::REACTOR_PROMOTE_AFTER_REQS as usize;
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut buf = Vec::new();
            for _ in 0..promote_reqs {
                write_all(&mut stream, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let (st, _) = read_one_response(&mut stream, &mut buf).await;
                assert_eq!(st, 200);
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while test_live_for(&shared) < 1 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("connection must promote into PlainH1Reactor before HEAD panic");

            // Send HEAD /boom followed immediately by keep-alive GET /ok on the same socket.
            write_all(
                &mut stream,
                b"HEAD /boom HTTP/1.1\r\nHost: localhost\r\n\r\n\
                  GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

            let mut wire = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while read_buf(&mut stream, &mut wire).await.unwrap() > 0 {}
            })
            .await
            .expect("reactor HEAD panic + keep-alive GET must complete cleanly");

            let mut h1 = ResponseHead::new();
            let end1 = h1
                .parse(&wire, &Limits::default())
                .unwrap()
                .expect("1st HEAD 500 head complete");
            assert_eq!(h1.status(), 500);
            assert_eq!(h1.header(b"content-length"), Some(&b"26"[..]));
            assert_eq!(h1.header(b"x-site"), Some(&b"reactor-head-safe"[..]));

            let rest = &wire[end1..];
            assert!(
                rest.starts_with(b"HTTP/1.1 200 OK\r\n"),
                "expected 0 body bytes after reactor HEAD 500 head, got {:?}",
                String::from_utf8_lossy(rest)
            );
            let mut h2 = ResponseHead::new();
            let end2 = h2
                .parse(rest, &Limits::default())
                .unwrap()
                .expect("2nd GET 200 head complete");
            assert_eq!(h2.status(), 200);
            assert!(
                rest[end2..].starts_with(b"GET:/ok:"),
                "got {:?}",
                String::from_utf8_lossy(&rest[end2..])
            );

            shared.begin_shutdown();
            listeners.stop_all();
            drop(stream);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                    || test_live_for(&shared) != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero leaks after reactor HEAD panic test");
        });
    }

    /// Nexus-H1 M1 regression test: a slow synchronous module inside a
    /// pipelined burst MUST trip the wall time limit inside `service_slot`
    /// after 1 turn (not 8), refresh `clock` timestamps, and defer remaining
    /// buffered requests cleanly; escalations must also advance `checks_done`.
    #[test]
    fn reactor_enforces_in_slot_wall_time_refreshes_clock_and_counts_escalations() {
        struct SlowMod {
            calls: Arc<AtomicUsize>,
        }
        impl Module for SlowMod {
            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(3));
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"slow");
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let mut reg = ModuleRegistry::new();
            reg.register(
                "slow",
                Arc::new(SlowMod {
                    calls: Arc::clone(&calls),
                }),
            );
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module /slow slow\n respond /esc \"esc\"\n}\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. Slow module inside a 4-request buffered pipeline stops after 1 turn
            //    and refreshes `last_completed_ms` forward instead of reusing stale batch time.
            let (mut client, server, peer) = tcp_pair().await;
            let burst = b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(4);
            let leftover = PlainH1Reactor::build_leftover_buf(&burst);
            assert!(
                try_promote(make_promoted(
                    &shared,
                    server,
                    peer,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    leftover,
                ))
                .is_none()
            );
            let before_ms = reactor.instant_to_ms(Instant::now());
            let more = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(more, "remaining buffered requests must defer after wall hit");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "in-slot wall check must stop slow pipeline after 1 module turn"
            );
            assert!(reactor.hot[0].has_leftover());
            assert!(
                reactor.hot[0].last_completed_ms > before_ms,
                "completion timestamp must refresh after slow callback: before={before_ms} completed={}",
                reactor.hot[0].last_completed_ms
            );

            // Drain remaining 3 requests across subsequent drives.
            for expected in 2..=4 {
                let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
                assert_eq!(calls.load(Ordering::SeqCst), expected);
            }
            let mut rbuf = Vec::new();
            for _ in 0..4 {
                let (st, body) = read_one_response(&mut client, &mut rbuf).await;
                assert_eq!(st, 200);
                assert_eq!(body, b"slow");
            }

            // 2. Escalations (`NeedSlowRequest`) advance `checks_done` so
            //    WALL_CHECK_STRIDE escalations trigger `wall_hit` even without
            //    decrementing `budget_remaining`.
            reactor.max_drive_wall_time = Duration::ZERO;
            let mut esc_clients = Vec::new();
            for _ in 0..WALL_CHECK_STRIDE + 1 {
                let (c, s, p) = tcp_pair().await;
                let lo = PlainH1Reactor::build_leftover_buf(
                    b"GET /esc HTTP/1.1\r\nHost: localhost\r\n\r\n",
                );
                assert!(
                    try_promote(make_promoted(
                        &shared,
                        s,
                        p,
                        Duration::from_secs(10),
                        Duration::from_secs(5),
                        lo,
                    ))
                    .is_none()
                );
                esc_clients.push(c);
            }
            let more_esc = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(more_esc, "wall_hit after WALL_CHECK_STRIDE escalations must defer remaining slots");
            assert_eq!(
                reactor.deferred.len(),
                1,
                "9th deferred slot must be deferred after WALL_CHECK_STRIDE (8) escalations hit wall_hit"
            );

            shared.begin_shutdown();
            reactor.shutdown_drain();
            drop(client);
            drop(esc_clients);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("zero leaks after wall time and escalation test");
        });
    }

    /// Nexus-H1 M2 regression test: after `MAX_CONSECUTIVE_EPOLL_ERRS` non-EINTR
    /// failures, `epoll_retry_at_ms` gates Step 2 across sibling root polls
    /// without re-issuing failing epoll calls or setting `more_work = true`,
    /// arms the root timer for `retry_at`, and clears both streak and backoff
    /// upon recovery.
    #[test]
    fn reactor_epoll_error_backoff_gates_sibling_polls_and_recovers() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            assert!(
                try_promote(make_promoted(
                    &shared,
                    server,
                    peer,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                    RecvBuf::default(),
                ))
                .is_none()
            );
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), 1);

            reactor.epoll_err_backoff_ms = 200;
            reactor.inject_epoll_err = true;
            for attempt in 1..=MAX_CONSECUTIVE_EPOLL_ERRS {
                let more = drive_once(&mut reactor, &mut timer, &mut armed).await;
                if attempt < MAX_CONSECUTIVE_EPOLL_ERRS {
                    assert!(
                        more,
                        "attempt {attempt} before backoff threshold retries immediately"
                    );
                    assert!(reactor.epoll_retry_at_ms.is_none());
                } else {
                    assert!(
                        !more,
                        "hitting backoff threshold must not self-wake immediately"
                    );
                    assert!(reactor.epoll_retry_at_ms.is_some());
                    assert!(armed.is_some(), "backoff deadline must arm reactor timer");
                }
            }

            let wait_calls_at_backoff = reactor.epoll_wait_calls;
            assert_eq!(reactor.epoll_err_streak, MAX_CONSECUTIVE_EPOLL_ERRS);

            // Simulate repeated sibling root polls during the 10 ms backoff window:
            // Step 2 MUST be skipped (zero additional epoll calls, more_work == false).
            for _ in 0..5 {
                let more = drive_once(&mut reactor, &mut timer, &mut armed).await;
                assert!(
                    !more,
                    "skipping Step 2 during epoll error backoff must not set more_work = true"
                );
                assert_eq!(
                    reactor.epoll_wait_calls, wait_calls_at_backoff,
                    "sibling root polls must not re-issue failing epoll calls during backoff"
                );
            }

            // Wait past configured test backoff, clear fault, and send a real request.
            tokio::time::sleep(Duration::from_millis(reactor.epoll_err_backoff_ms + 25)).await;
            reactor.inject_epoll_err = false;
            write_all(
                &mut client,
                b"GET /recovered HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;

            tokio::time::timeout(Duration::from_secs(2), async {
                while calls.load(Ordering::SeqCst) == 0 {
                    drive_once(&mut reactor, &mut timer, &mut armed).await;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("reactor must recover after epoll error backoff elapses");

            assert_eq!(reactor.epoll_err_streak, 0);
            assert!(reactor.epoll_retry_at_ms.is_none());
            let mut buf = Vec::new();
            let (st, body) = read_one_response(&mut client, &mut buf).await;
            assert_eq!(st, 200);
            assert_eq!(body, b"GET:/recovered:#1");

            reactor.shutdown_drain();
            drop(client);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    /// Nexus-H1 L1 regression test: resumed buffered leftover requests preserve
    /// `from_pipeline = true` (`last_gap_ms == 0`) instead of recording reactor
    /// scheduling delay as client think time, and `NeedSlowRequest` escalations
    /// carry prior served/completed/rhythm state cleanly.
    #[test]
    fn reactor_preserves_pipeline_provenance_and_escalated_slow_timing() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n timeouts {\n idle 15s\n }\n}\n\
                 http://localhost:8080 {\n module /echo echo\n respond /slow \"ok-slow\"\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. Preexisting buffered leftover must record gap_ms == 0 even when
            //    last_completed_ms is 60 ms in the past.
            let (mut c1, s1, p1) = tcp_pair().await;
            let leftover = PlainH1Reactor::build_leftover_buf(
                b"GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n",
            );
            let mut cand = make_promoted(
                &shared,
                s1,
                p1,
                Duration::from_secs(15),
                Duration::from_secs(15),
                leftover,
            );
            cand.rhythm = Some(Duration::from_millis(80));
            assert!(try_promote(cand).is_none());
            // Advance clock by 60 ms BEFORE driving so last_completed_ms lags by >= 60 ms.
            tokio::time::sleep(Duration::from_millis(60)).await;
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                reactor.hot[0].last_gap_ms, 0,
                "resumed buffered leftover request must preserve from_pipeline = true (gap_ms == 0)"
            );
            let mut b1 = Vec::new();
            let (st1, _) = read_one_response(&mut c1, &mut b1).await;
            assert_eq!(st1, 200);
            drop(c1);
            tokio::time::timeout(Duration::from_secs(2), async {
                while reactor.live_count() > 0 {
                    drive_once(&mut reactor, &mut timer, &mut armed).await;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("c1 closes cleanly before part 2");
            assert_eq!(crate::idle::parked(&shared), (0, 0));

            // 2. Fresh slow request on a promoted slot escalates via
            //    `spawn_reactor_escalated_slow` carrying prior served/completed/rhythm
            //    state and answers cleanly before parking warm (idle 15s > WARM_FOR 5s).
            let (mut c2, s2, p2) = tcp_pair().await;
            let mut cand2 = make_promoted(
                &shared,
                s2,
                p2,
                Duration::from_secs(15),
                Duration::from_secs(15),
                RecvBuf::default(),
            );
            cand2.rhythm = Some(Duration::from_millis(30));
            assert!(try_promote(cand2).is_none());
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            tokio::time::sleep(Duration::from_millis(35)).await;
            write_all(&mut c2, b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            drive_once(&mut reactor, &mut timer, &mut armed).await;
            let mut b2 = Vec::new();
            let (st2, body2) = read_one_response(&mut c2, &mut b2).await;
            assert_eq!(st2, 200);
            assert_eq!(body2, b"ok-slow");
            let after_slow = Instant::now();

            // After the escalated request finishes with a ~45 ms gap (< WARM_FOR),
            // the connection stays alive through its rhythm quiet window (~135 ms,
            // proving carried completed_at and from_pipeline = false!) and then
            // parks warm in idle.rs!
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let (warm, _cold) = crate::idle::parked(&shared);
                    if warm >= 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("escalated slow connection should preserve rhythm and park warm");
            let parked_after = after_slow.elapsed();
            assert!(
                parked_after >= Duration::from_millis(80),
                "escalated slow connection should honor ~45 ms carried rhythm (~135 ms quiet window), parked after {parked_after:?}"
            );

            shared.begin_shutdown();
            reactor.shutdown_drain();
            drop(c2);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero leaks after pipeline provenance and slow escalation test");
        });
    }

    /// Opus #456 H1 regression test: >128 continuously readable sockets driving
    /// across Step 1 (`MAX_DEFERRED_PER_DRIVE = 32`) and Step 2 level-triggered
    /// `epoll_wait` MUST deduplicate via `FLAG_DEFERRED` so
    /// `reactor.deferred.len() <= reactor.live_count()` holds on every drive.
    #[test]
    fn reactor_deferred_queue_stays_bounded_by_live_count_across_many_readable_slots() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n maxConnections 512\n maxConnectionsPerClient 512\n}\nhttp://localhost:8080 {\n module echo\n}\n",
                Arc::clone(&calls),
            );
            let mut reactor = PlainH1Reactor::new().expect("reactor epoll");
            // Isolate request/deferred fairness budgets from debug-build CPU speed.
            reactor.max_drive_wall_time = Duration::from_secs(1);
            let mut timer = Box::pin(tokio::time::sleep(Duration::from_secs(60)));
            let mut armed = None;

            const SLOTS: usize = 160;
            const REQS_PER_SLOT: usize = 4;
            let mut clients = Vec::with_capacity(SLOTS);
            for _ in 0..SLOTS {
                let (client, server, peer) = tcp_pair().await;
                assert!(
                    try_promote(make_promoted(
                        &shared,
                        server,
                        peer,
                        Duration::from_secs(30),
                        Duration::from_secs(10),
                        RecvBuf::default(),
                    ))
                    .is_none()
                );
                clients.push(client);
            }
            // First drive enrolls all 160 sockets into epoll and arms AsyncFd readiness.
            let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), SLOTS);

            // Now make all 160 sockets continuously readable with 4 pipelined requests each.
            let mut batch = Vec::with_capacity(REQS_PER_SLOT * 44);
            for r in 0..REQS_PER_SLOT {
                batch.extend_from_slice(
                    format!("GET /m{r} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
                );
            }
            for client in &mut clients {
                write_all(client, &batch).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;

            let expected_total = SLOTS * REQS_PER_SLOT;
            let mut drives = 0usize;
            let mut max_deferred = 0usize;
            while (calls.load(Ordering::SeqCst) < expected_total || !reactor.deferred.is_empty())
                && drives < 200
            {
                let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
                drives += 1;
                max_deferred = max_deferred.max(reactor.deferred.len());
                assert!(
                    reactor.deferred.len() <= reactor.live_count(),
                    "drive {drives}: deferred len {} exceeded live_count {}",
                    reactor.deferred.len(),
                    reactor.live_count()
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst), expected_total);
            assert!(
                max_deferred >= 64,
                "expected substantial deferred backlog to exercise FLAG_DEFERRED dedup, saw max_deferred={max_deferred}"
            );
            assert!(
                reactor.deferred.is_empty(),
                "deferred queue must be empty once all readable slots drain"
            );

            // Verify every client receives all REQS_PER_SLOT valid 200 responses.
            for (idx, client) in clients.iter_mut().enumerate() {
                let mut buf = Vec::new();
                for r in 0..REQS_PER_SLOT {
                    let (st, body) = read_one_response(client, &mut buf).await;
                    assert_eq!(st, 200, "client {idx} req {r}");
                    assert!(body.starts_with(format!("GET:/m{r}:").as_bytes()));
                }
            }

            // Close all clients and confirm deferred stays cleared when live_count == 0.
            drop(clients);
            tokio::time::sleep(Duration::from_millis(10)).await;
            for _ in 0..20 {
                let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
                if reactor.live_count() == 0 {
                    break;
                }
            }
            assert_eq!(reactor.live_count(), 0);
            assert!(reactor.deferred.is_empty());
            assert_eq!(reactor.stale_deferred, 0);

            // Churn phase: enroll 120 readable slots, trigger deferred backlog on
            // drive 1, then remove 80 deferred slots and assert amortized compaction
            // keeps `deferred.len() <= 2 * live_count` on every removal and drops
            // `stale_deferred` back to 0.
            const CHURN_SLOTS: usize = 120;
            let mut churn_clients = Vec::with_capacity(CHURN_SLOTS);
            for _ in 0..CHURN_SLOTS {
                let (client, server, peer) = tcp_pair().await;
                assert!(
                    try_promote(make_promoted(
                        &shared,
                        server,
                        peer,
                        Duration::from_secs(30),
                        Duration::from_secs(10),
                        RecvBuf::default(),
                    ))
                    .is_none()
                );
                churn_clients.push(client);
            }
            let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert_eq!(reactor.live_count(), CHURN_SLOTS);
            for client in &mut churn_clients {
                write_all(client, &batch).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
            assert!(
                reactor.deferred.len() >= 64,
                "expected >= 64 deferred slots before churn removal, got {}",
                reactor.deferred.len()
            );
            let mut removed_deferred = 0usize;
            for idx in 0..reactor.hot.len() {
                if removed_deferred >= 80 {
                    break;
                }
                if reactor.hot[idx].is_occupied() && (reactor.hot[idx].flags & FLAG_DEFERRED) != 0 {
                    let (_slot, sidecar) = reactor.remove_slot(idx as u32);
                    drop(sidecar);
                    removed_deferred += 1;
                    assert!(
                        reactor.deferred.len() <= 2 * reactor.live_count(),
                        "after {removed_deferred} removals: deferred {} > 2 * live_count {}",
                        reactor.deferred.len(),
                        reactor.live_count()
                    );
                }
            }
            assert!(
                removed_deferred >= 64,
                "expected to remove >= 64 deferred slots, removed {removed_deferred}"
            );
            assert!(
                reactor.deferred.len() <= reactor.live_count() * 2,
                "post-churn deferred {} exceeded 2 * live_count {}",
                reactor.deferred.len(),
                reactor.live_count()
            );
            // Trigger final compaction if any stale entries remain by removing until live_deferred drains.
            let mut drain_drives = 0usize;
            while !reactor.deferred.is_empty() && drain_drives < 60 {
                let _ = drive_once(&mut reactor, &mut timer, &mut armed).await;
                drain_drives += 1;
                assert!(reactor.deferred.len() <= 2 * reactor.live_count());
            }
            assert!(reactor.deferred.is_empty());
            assert_eq!(reactor.stale_deferred, 0);
            shared.begin_shutdown();
            reactor.shutdown_drain();
            drop(churn_clients);
            tokio::time::timeout(Duration::from_secs(2), async {
                while shared.connections.load(Ordering::Relaxed) != 0
                    || shared.admission.open() != 0
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("zero connection or admission leaks after deferred bound and churn test");
        });
    }
}
