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
    ffi::{c_int, c_void},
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
/// Maximum consecutive buffered pipelined requests served for a single slot
/// before yielding to the next ready slot (pipeline fairness cap).
pub(crate) const MAX_PIPELINE_PER_SLOT: usize = 8;
/// Maximum wall time spent in one `poll_drive` batch before yielding.
const MAX_DRIVE_WALL_TIME: Duration = Duration::from_micros(120);
/// Check wall time every N requests inside a drive batch (amortizes clock read).
const WALL_CHECK_STRIDE: usize = 16;

// Linux ABI constants (verified on x86_64 and aarch64 Linux).
const EPOLL_CTL_ADD: c_int = 1;
const EPOLLIN: u32 = 0x0000_0001;
const EPOLLRDHUP: u32 = 0x0000_2000;
const MSG_DONTWAIT: c_int = 0x40;
const MSG_NOSIGNAL: c_int = 0x4000;

/// Linux `struct epoll_event` matching `caph_sys::EpollEvent` exactly.
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
struct RawEpollEvent {
    events: u32,
    data: u64,
}

const _: () = assert!(std::mem::size_of::<RawEpollEvent>() == std::mem::size_of::<EpollEvent>());

unsafe extern "C" {
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *const c_void) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
}

/// Registers `fd` in `epoll` with level-triggered persistent
/// `EPOLLIN | EPOLLRDHUP` (NO `EPOLLOUT`, NO `EPOLLONESHOT`).
#[inline]
fn add_persistent_in_rdhup(epoll: &Epoll, fd: RawFd, token: u64) -> io::Result<()> {
    let event = RawEpollEvent {
        events: EPOLLIN | EPOLLRDHUP,
        data: token,
    };
    // SAFETY: `epoll.as_raw_fd()` is a live owned epoll descriptor, `fd` is a
    // live socket descriptor owned by the caller's `TcpStream`, and `event`
    // points to an initialized Linux `struct epoll_event` with matching ABI
    // layout (asserted above against `caph_sys::EpollEvent`).
    let rc = unsafe {
        epoll_ctl(
            epoll.as_raw_fd(),
            EPOLL_CTL_ADD,
            fd,
            (&event as *const RawEpollEvent).cast(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Non-blocking socket write with `MSG_NOSIGNAL | MSG_DONTWAIT` so writing to
/// a closed peer yields `EPIPE` instead of `SIGPIPE` and freshly registered
/// `TcpStream::from_std` sockets write synchronously without waiting for an
/// initial Tokio `EPOLLOUT` readiness tick.
#[inline]
pub(crate) fn send_nonblocking(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    // SAFETY: `fd` is a live socket owned by the active slot's `TcpStream`,
    // and `data.as_ptr()` is valid for `data.len()` readable bytes for the
    // duration of the synchronous `send(2)` call.
    let n = unsafe {
        send(
            fd,
            data.as_ptr().cast(),
            data.len(),
            MSG_DONTWAIT | MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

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
}

const FLAG_COLD: u8 = 1 << 0;
const FLAG_HAS_LEFTOVER: u8 = 1 << 1;
const FLAG_HAS_RHYTHM: u8 = 1 << 2;
const FLAG_IPV4: u8 = 1 << 3;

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
    runtime: Arc<Runtime>,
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
    deferred: VecDeque<(u32, u32, bool)>,
    events: Box<[EpollEvent; MAX_EPOLL_EVENTS]>,
    scratch: TurnScratch,
    ingress: Rc<RefCell<ReactorIngress>>,
    _scope: ReactorScope,
    next_gen: u32,
    live_count: usize,
    earliest_deadline_ms: u64,
    max_slots: usize,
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
            events: Box::new([EpollEvent::default(); MAX_EPOLL_EVENTS]),
            scratch: TurnScratch::new(),
            ingress,
            _scope: scope,
            next_gen: 1,
            live_count: 0,
            earliest_deadline_ms: u64::MAX,
            max_slots,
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
            self.shareds[pos].live_slots += 1;
            return pos as u16;
        }
        let runtime = shared.current();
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
        if promoted.shared.is_shutting_down() || self.live_count >= self.max_slots {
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
        if let Err(e) = add_persistent_in_rdhup(self.epoll_fd.get_ref(), fd, token) {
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
            self.deferred.push_back((idx, generation, false));
        }
        Some((idx, generation))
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
            #[cfg(test)]
            {
                let key = Arc::as_ptr(&shared_entry.shared) as usize;
                let mut map = test_live_map().lock().unwrap();
                if let Some(v) = map.get_mut(&key) {
                    *v = v.saturating_sub(1);
                }
            }
        }
        self.live_count = self.live_count.saturating_sub(1);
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
        self.deferred.clear();
        self.earliest_deadline_ms = u64::MAX;
    }

    fn refresh_shareds(&mut self, cx: &mut Context<'_>) -> bool {
        let mut any_shutting_down = false;
        for entry in &mut self.shareds {
            if entry.live_slots == 0 {
                continue;
            }
            if entry.runtime.generation != entry.shared.generation() {
                entry.runtime = entry.shared.current();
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
            let (slot, mut sidecar) = self.remove_slot(idx as u32);
            // If bytes are already buffered or immediately readable in the
            // kernel socket buffer, escalate to Tokio so RFC 9112 section 9.6
            // serves that last request with `Connection: close`. Otherwise
            // close silently (matching `idle.rs` graceful shutdown drain).
            let mut has_data = !sidecar.leftover.is_empty();
            if !has_data {
                let fd = sidecar.stream.as_raw_fd();
                match sidecar
                    .leftover
                    .read_with(|buf| recv_spare_retry_eintr(fd, buf))
                {
                    Ok(n) if n > 0 => has_data = true,
                    _ => {}
                }
            }
            if has_data {
                drop(sidecar.active_conn);
                if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                    let idle_at =
                        deadline_after(self.epoch, Duration::from_millis(slot.idle_deadline_ms));
                    crate::server::spawn_reactor_escalated_slow(
                        sidecar.shared,
                        tcp,
                        sidecar.peer,
                        slot.port,
                        slot.local_port,
                        sidecar.admitted,
                        sidecar.conn,
                        idle_at,
                        slot.is_cold(),
                        sidecar.leftover,
                        false,
                    );
                }
            } else {
                drop(sidecar);
            }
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
            if clock.now_ms >= slot.idle_deadline_ms {
                let (_removed, sidecar) = self.remove_slot(idx as u32);
                drop(sidecar);
                continue;
            }
            if clock.now_ms >= slot.quiet_deadline_ms && !slot.has_leftover() {
                self.park_slot_to_idle(idx as u32, clock.now);
                continue;
            }
            earliest = earliest.min(slot.next_deadline_ms());
        }
        self.earliest_deadline_ms = earliest;
    }

    /// Services one ready slot up to `MAX_PIPELINE_PER_SLOT` and `budget_remaining`.
    /// Returns `true` when additional buffered work was deferred for fairness.
    fn service_slot(
        &mut self,
        idx: u32,
        generation: u32,
        from_epoll: bool,
        clock: BatchClock,
        budget_remaining: &mut usize,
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

        let mut peer_eof = false;
        if from_epoll && self.scratch.rx.len() < TURN_RX_CAP {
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
            return false;
        }

        let mut pos = 0usize;
        let mut slot_reqs = 0usize;
        let mut served_any = false;
        let mut deferred = false;
        let mut from_pipeline = false;

        while pos < self.scratch.rx.len() {
            if slot_reqs >= MAX_PIPELINE_PER_SLOT || *budget_remaining == 0 {
                // Fairness yield: stash unread pipelined bytes on cold sidecar
                // and schedule resume on next drive batch.
                let tail = &self.scratch.rx[pos..];
                let sidecar = self.cold[slot_idx]
                    .as_mut()
                    .expect("occupied slot has sidecar");
                let _ = sidecar.leftover.read_with(|data| {
                    data.extend_from_slice(tail);
                    Ok(tail.len())
                });
                self.hot[slot_idx].flags |= FLAG_HAS_LEFTOVER;
                self.deferred.push_back((idx, generation, false));
                deferred = true;
                break;
            }

            let slot = &mut self.hot[slot_idx];
            let shared_idx = usize::from(slot.shared_idx);
            let runtime = &self.shareds[shared_idx].runtime;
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
                |wire| send_nonblocking(fd, wire),
            );

            match outcome {
                SyncTurnOutcome::Complete {
                    consumed,
                    keep_alive,
                } => {
                    pos += consumed;
                    slot_reqs += 1;
                    *budget_remaining -= 1;
                    served_any = true;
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
                    from_pipeline = true;

                    if !keep_alive || peer_eof {
                        let (_removed, sidecar) = self.remove_slot(idx);
                        let _ = sidecar.stream.shutdown(Shutdown::Write);
                        drop(sidecar);
                        return false;
                    }
                }
                SyncTurnOutcome::NeedOwnedInput | SyncTurnOutcome::NeedSlowRequest => {
                    let skip_fast_once = matches!(outcome, SyncTurnOutcome::NeedSlowRequest);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        let idle_at = deadline_after(
                            self.epoch,
                            Duration::from_millis(removed.idle_deadline_ms),
                        );
                        crate::server::spawn_reactor_escalated_slow(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            idle_at,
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
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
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
                            keep_alive && !peer_eof,
                            remaining,
                            removed.is_cold(),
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
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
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
                            keep_alive && !peer_eof,
                            remaining,
                            removed.is_cold(),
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
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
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
                            keep_alive && !peer_eof,
                            remaining,
                            removed.is_cold(),
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::ModulePanicked {
                    consumed,
                    site_index,
                    keep_alive,
                } => {
                    pos += consumed;
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    let remaining = Self::build_leftover_buf(&self.scratch.rx[pos..]);
                    let (removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar.active_conn);
                    if let Ok(tcp) = TcpStream::from_std(sidecar.stream) {
                        crate::server::spawn_reactor_module_panic(
                            sidecar.shared,
                            tcp,
                            sidecar.peer,
                            removed.port,
                            removed.local_port,
                            sidecar.admitted,
                            sidecar.conn,
                            site_index,
                            keep_alive && !peer_eof,
                            remaining,
                            removed.is_cold(),
                        );
                    }
                    return false;
                }
                SyncTurnOutcome::ProtocolError(err) => {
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
                    let (_removed, sidecar) = self.remove_slot(idx);
                    drop(sidecar);
                    return false;
                }
            }
        }

        if served_any && !deferred {
            let slot = &mut self.hot[slot_idx];
            let shared_idx = usize::from(slot.shared_idx);
            let timeouts = self.shareds[shared_idx].runtime.config.global.timeouts;
            let gap = slot
                .has_rhythm()
                .then(|| Duration::from_millis(u64::from(slot.last_gap_ms)));
            let window = timeouts
                .idle
                .min(quiet_window_for_load(gap, crate::workers::active_conns()));
            let idle_ms = clock
                .now_ms
                .saturating_add(timeouts.idle.as_millis().min(u128::from(u64::MAX)) as u64);
            slot.idle_deadline_ms = idle_ms;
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
            *timer_armed = None;
            return false;
        }

        let clock = BatchClock::capture(self.epoch);
        if self.refresh_shareds(cx) {
            self.drain_shutting_down_shareds();
            if self.live_count == 0 {
                *timer_armed = None;
                return false;
            }
        }

        let mut budget_remaining = MAX_REQUESTS_PER_DRIVE;
        let mut more_work = false;
        let mut wall_hit = false;
        let mut checks_done = 0usize;

        // 1. Drain fairness-deferred slots (pipelined leftovers or epoll events
        //    carried over from a budget-capped previous drive) first.
        let deferred_len = self.deferred.len();
        for _ in 0..deferred_len {
            if budget_remaining == 0 || wall_hit {
                more_work = true;
                break;
            }
            let Some((idx, generation, from_epoll)) = self.deferred.pop_front() else {
                break;
            };
            let before = budget_remaining;
            if self.service_slot(idx, generation, from_epoll, clock, &mut budget_remaining) {
                more_work = true;
            }
            checks_done += before - budget_remaining;
            if checks_done >= WALL_CHECK_STRIDE {
                checks_done = 0;
                if clock.now.elapsed() >= MAX_DRIVE_WALL_TIME {
                    wall_hit = true;
                }
            }
        }

        // 2. Drain epoll-ready sockets up to bounded events, requests, and wall time.
        if self.live_count > 0 && budget_remaining > 0 && !wall_hit {
            let ready_count = match self.epoll_fd.poll_read_ready(cx) {
                Poll::Ready(Ok(mut guard)) => {
                    let count = loop {
                        match self.epoll_fd.get_ref().wait(&mut *self.events, 0) {
                            Ok(n) => break Ok(n),
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => break Err(e),
                        }
                    };
                    match count {
                        Ok(0) => {
                            guard.clear_ready();
                            0
                        }
                        Ok(n) => {
                            if n < MAX_EPOLL_EVENTS {
                                guard.clear_ready();
                            } else {
                                more_work = true;
                            }
                            n
                        }
                        Err(e) => {
                            caph_obs::warn!("h1 reactor epoll_wait failed: {e}");
                            0
                        }
                    }
                }
                Poll::Ready(Err(e)) => {
                    caph_obs::warn!("h1 reactor AsyncFd readiness failed: {e}");
                    0
                }
                Poll::Pending => 0,
            };

            for i in 0..ready_count {
                let (idx, generation) = decode_token(self.events[i].token());
                if budget_remaining == 0 || wall_hit {
                    self.deferred.push_back((idx, generation, true));
                    more_work = true;
                    continue;
                }
                let before = budget_remaining;
                if self.service_slot(idx, generation, true, clock, &mut budget_remaining) {
                    more_work = true;
                }
                checks_done += before - budget_remaining;
                if checks_done >= WALL_CHECK_STRIDE {
                    checks_done = 0;
                    if clock.now.elapsed() >= MAX_DRIVE_WALL_TIME {
                        wall_hit = true;
                    }
                }
            }
        } else if !self.deferred.is_empty() {
            more_work = true;
        }

        // 3. Worker-local lazy deadline sweep (idle expiry + quiet-window park to `idle.rs`).
        let timer_fired = timer_armed.is_some() && timer.as_mut().poll(cx).is_ready();
        if timer_fired {
            *timer_armed = None;
        }
        if self.live_count > 0 && (timer_fired || clock.now_ms >= self.earliest_deadline_ms) {
            self.sweep_deadlines(clock);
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
            total: 64,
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
        assert!(
            std::mem::size_of::<HotSlot>() <= 128,
            "HotSlot exceeded 128 B cache budget: {} B",
            std::mem::size_of::<HotSlot>()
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
            let clock = BatchClock::capture(reactor.epoch);
            let mut budget = 16;
            assert!(!reactor.service_slot(0, gen1, true, clock, &mut budget));
            assert_eq!(budget, 16, "stale token must be completely ignored");
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Real gen2 services the request cleanly.
            reactor.service_slot(0, gen2, true, clock, &mut budget);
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
            let sent = send_nonblocking(server2.as_raw_fd(), &full_wire[..prefix_len]).unwrap();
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
            for _ in 0..4 {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                stream.set_nodelay(true).unwrap();
                // Request 1 completes in `serve_plain` and promotes into `PlainH1Reactor`.
                write_all(&mut stream, b"GET /r1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                let (st, body) = read_one_response(&mut stream, &mut buf).await;
                assert_eq!(st, 200);
                assert!(body.starts_with(b"GET:/r1:"));
                conns.push((stream, buf));
            }

            // Wait for the worker roots to enroll all 4 promoted sockets for THIS Shared.
            tokio::time::timeout(Duration::from_secs(2), async {
                while test_enrolled_for(&shared) < 4 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("worker PlainH1Reactor must enroll promoted keep-alive sockets");

            // Give each connection a ~150 ms steady rhythm (quiet window ~450 ms)
            // so all 4 remain live inside `PlainH1Reactor` even under heavy test CPU load.
            tokio::time::sleep(Duration::from_millis(150)).await;
            for (stream, buf) in &mut conns {
                write_all(stream, b"GET /r2 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let (st, body) = read_one_response(stream, buf).await;
                assert_eq!(st, 200);
                assert!(body.starts_with(b"GET:/r2:"));
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while test_live_for(&shared) < 4 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("all 4 connections live inside worker PlainH1Reactor");

            // Drive mixed GET + POST CL + POST chunked + pipelined bursts directly on PlainH1Reactor.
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
            assert_eq!(calls.load(Ordering::SeqCst), 20);
            let (warm, cold) = crate::idle::parked(&shared);
            assert_eq!(
                test_live_for(&shared) + warm + cold,
                4,
                "all 4 connections remain accounted for across PlainH1Reactor and idle.rs"
            );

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
}
