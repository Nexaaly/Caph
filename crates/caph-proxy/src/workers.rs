//! Thread per core workers, as nginx and Envoy run: one thread per core,
//! each with its own single threaded tokio runtime and its own
//! `SO_REUSEPORT` socket per port. The kernel spreads new connections over
//! the sockets, and admission time one hop TCP balancing transfers skewed
//! accepts to less loaded peer workers before TLS, HTTP/2, or HTTP/1.1 state
//! is created. Each connection, its HTTP/2 streams, and its upstream
//! connections then live on one thread, so no request wakes another thread.
//! On a multi threaded work stealing runtime those wakeups were 0.84 futex
//! calls per request, about a tenth of the CPU a request costs.
//!
//! Shared state (config, certificates, upstream health, admission) is
//! already `Send + Sync`; what must not cross threads is a socket's
//! registration, so pooled upstream connections are kept per worker
//! (`upstream::Upstream::checkout` uses [`current`]) and handed off sockets
//! deregister via `into_std()` before registering on the target worker via
//! `from_std()`. Control work (ACME, the admin socket, the watchdog, QUIC)
//! stays on the main runtime.

use std::{
    cell::Cell,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use tokio::{
    net::TcpListener,
    runtime::Handle,
    sync::{mpsc, oneshot, watch},
};

use crate::{
    admission::Admitted,
    runtime::Shared,
    server::ConnGuard,
    tls_admission::{
        PeerTlsNotifier, TLS_HANDSHAKE_MAX, TLS_PENDING_MAX, TlsAdmission, TlsPendingPermit,
    },
};

/// Bounded capacity of each worker's admission time handoff channel.
/// Senders use `try_send` exclusively and never block.
pub(crate) const HANDOFF_CAP: usize = 256;

/// Blocking threads allowed per worker runtime, avoiding tokio's 512 default
/// multiplying across every core.
const MAX_BLOCKING_THREADS: usize = 64;
/// Bound how long worker teardown waits on stuck `spawn_blocking` tasks so
/// shutdown cannot hang past the process grace window.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Per-worker active non-parked connection watermark above which HTTP/1.1
/// responses cleanly shed keep-alive (`Connection: close`, RFC 9112 section
/// 9.6) so adversarial active floods self-bound both scheduler queue depth and
/// RSS without dropping legitimate requests.
///
/// Well above normal high-concurrency benchmark profiles (~64 conns/worker on
/// 64 cores) and completely unaffected by parked idle connections (`idle::park`
/// releases the active guard before parking, preserving `connections-1m`).
pub(crate) const KEEP_ALIVE_SHED_WATERMARK: usize = 4_096;

thread_local! {
    static INDEX: Cell<Option<usize>> = const { Cell::new(None) };
    static WORKER_COUNT: Cell<usize> = const { Cell::new(0) };
    static ACTIVE_CONNS: Cell<usize> = const { Cell::new(0) };
    static SHED_WATERMARK: Cell<usize> = const { Cell::new(KEEP_ALIVE_SHED_WATERMARK) };
}

/// Logs at most one warning per process if best effort worker CPU affinity
/// pinning fails (for example inside a restrictive container seccomp policy).
static PIN_WARNED: AtomicBool = AtomicBool::new(false);
/// Logs at most one warning per process if restoring the full inherited CPU
/// affinity mask on Tokio blocking pool threads fails.
static RESTORE_AFFINITY_WARNED: AtomicBool = AtomicBool::new(false);

/// The worker running on this thread, if any.
pub fn current() -> Option<usize> {
    INDEX.with(Cell::get)
}

/// Total worker count for the [`Workers`] pool owning this thread, if any.
#[inline]
pub(crate) fn current_count() -> Option<usize> {
    INDEX.with(Cell::get)?;
    let count = WORKER_COUNT.with(Cell::get);
    (count > 0).then_some(count)
}

/// Active HTTP/1.1 load currently running on this worker thread (`0` outside a
/// worker thread): non-parked active plain connections and in-flight TLS
/// requests, excluding idle TLS keep-alive waits and open WebSocket tunnels.
#[inline]
pub(crate) fn active_conns() -> usize {
    ACTIVE_CONNS.with(Cell::get)
}

/// Whether this worker's active HTTP/1.1 load currently exceeds its keep-alive
/// shedding watermark.
#[inline]
pub(crate) fn should_shed_keep_alive() -> bool {
    ACTIVE_CONNS.with(Cell::get) > SHED_WATERMARK.with(Cell::get)
}

/// RAII guard tracking one active HTTP/1.1 request or active plain burst task
/// on the current `current_thread` worker runtime. Dropping it before idle TLS
/// waits, before entering a WebSocket tunnel, or when a plain connection closes
/// or parks into [`crate::idle`] immediately decrements the worker's active count.
pub(crate) struct ActiveConnGuard(bool);

impl ActiveConnGuard {
    #[inline]
    pub(crate) fn enter() -> ActiveConnGuard {
        let on_worker = INDEX.with(Cell::get).is_some();
        if on_worker {
            ACTIVE_CONNS.with(|c| c.set(c.get().saturating_add(1)));
        }
        ActiveConnGuard(on_worker)
    }
}

impl Drop for ActiveConnGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 {
            ACTIVE_CONNS.with(|c| c.set(c.get().saturating_sub(1)));
        }
    }
}

/// One accepted TCP connection transferred at admission time (strictly one
/// hop maximum) from a loaded worker to a less loaded peer worker before TLS,
/// HTTP/2, or HTTP/1.1 connection state is created.
///
/// General admission (`admitted`) and process/worker connection accounting
/// (`conn`, which owns the target's `WorkerConnGuard`) are acquired on the
/// accepting worker BEFORE handoff so queued sockets immediately obey
/// `max_connections` / `max_connections_per_ip` and survive graceful shutdown
/// (`SIGTERM` / `caph upgrade`) drain loops.
pub(crate) struct HandedOffConn {
    pub(crate) shared: Arc<Shared>,
    pub(crate) stream: std::net::TcpStream,
    pub(crate) peer: SocketAddr,
    pub(crate) port: u16,
    pub(crate) local_port: u16,
    pub(crate) is_tls: bool,
    pub(crate) accepted_at: Instant,
    pub(crate) admitted: Admitted,
    pub(crate) conn: ConnGuard,
    pub(crate) tls_permit: Option<TlsPendingPermit>,
}

/// Cache line padded per worker load and handoff slot so sibling workers never
/// suffer false sharing when updating or scanning live TCP connection counts.
#[repr(align(64))]
pub(crate) struct WorkerSlot {
    active_conns: AtomicUsize,
    tls_admission: Arc<TlsAdmission>,
    handoff_tx: mpsc::Sender<HandedOffConn>,
}

impl std::fmt::Debug for WorkerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerSlot")
            .field("active_conns", &self.active_conns.load(Ordering::Relaxed))
            .field("tls_admission", &self.tls_admission)
            .field("closed", &self.handoff_tx.is_closed())
            .finish()
    }
}

impl WorkerSlot {
    pub(crate) fn new(
        tls_admission: Arc<TlsAdmission>,
        handoff_tx: mpsc::Sender<HandedOffConn>,
    ) -> Self {
        Self {
            active_conns: AtomicUsize::new(0),
            tls_admission,
            handoff_tx,
        }
    }

    /// Current live TCP connection count owned by this worker, including
    /// reserved in flight handoffs queued in its channel.
    #[inline]
    pub(crate) fn active_conns(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn tls_admission(&self) -> &Arc<TlsAdmission> {
        &self.tls_admission
    }

    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        self.handoff_tx.is_closed()
    }

    #[inline]
    pub(crate) fn has_handoff_capacity(&self) -> bool {
        self.handoff_tx.capacity() > 0
    }

    #[inline]
    pub(crate) fn try_reserve(
        &self,
    ) -> Result<mpsc::Permit<'_, HandedOffConn>, mpsc::error::TrySendError<()>> {
        self.handoff_tx.try_reserve()
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn try_send(
        &self,
        conn: HandedOffConn,
    ) -> Result<(), Box<mpsc::error::TrySendError<HandedOffConn>>> {
        self.handoff_tx.try_send(conn).map_err(Box::new)
    }

    /// Reserves one live TCP connection slot on this worker and returns its
    /// linear RAII guard.
    #[inline]
    pub(crate) fn acquire_conn(self: &Arc<Self>) -> WorkerConnGuard {
        self.active_conns.fetch_add(1, Ordering::AcqRel);
        WorkerConnGuard {
            slot: Arc::clone(self),
        }
    }
}

/// Linear RAII guard tracking one live TCP connection owned by a specific
/// worker thread for the full TCP connection lifetime (plain HTTP/1.1 active
/// and idle parked, TLS handshake, TLS HTTP/1.1, and HTTP/2).
#[derive(Debug)]
pub(crate) struct WorkerConnGuard {
    slot: Arc<WorkerSlot>,
}

impl Drop for WorkerConnGuard {
    #[inline]
    fn drop(&mut self) {
        let prev = self.slot.active_conns.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "WorkerConnGuard underflowed active_conns");
    }
}

/// Atomically reserved peer worker handoff slot + Stage 1 TLS pending permit,
/// acquired before `poll_accept` when the accepting worker's local Stage 1 TLS
/// pending cap is saturated so an idle peer continues serving new TLS accepts.
pub(crate) struct PeerTlsReservation<'a> {
    pub(crate) target_idx: usize,
    pub(crate) send_permit: mpsc::Permit<'a, HandedOffConn>,
    pub(crate) tls_permit: TlsPendingPermit,
}

/// Shared per worker load and handoff directory consulted only on TCP accept
/// (zero per request cost).
pub(crate) struct WorkerBalance {
    slots: Box<[Arc<WorkerSlot>]>,
    /// Wakes paused accept roots whenever any worker releases a TLS pending
    /// permit or drains a handoff channel slot while at least one peer waiter
    /// is parked (Dekker `SeqCst` ordering, zero stale pre-release snapshots).
    peer_tls_notify: Arc<PeerTlsNotifier>,
}

impl WorkerBalance {
    pub(crate) fn new(slots: Vec<Arc<WorkerSlot>>) -> Self {
        let peer_tls_notify = Arc::new(PeerTlsNotifier::new());
        for slot in &slots {
            slot.tls_admission
                .attach_peer_notify(Arc::clone(&peer_tls_notify));
        }
        Self {
            slots: slots.into_boxed_slice(),
            peer_tls_notify,
        }
    }

    #[inline]
    pub(crate) fn peer_tls_notify(&self) -> &Arc<PeerTlsNotifier> {
        &self.peer_tls_notify
    }

    #[inline]
    pub(crate) fn notify_peer_tls_capacity(&self) {
        self.peer_tls_notify.notify_capacity_released();
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub(crate) fn slot(&self, index: usize) -> &Arc<WorkerSlot> {
        &self.slots[index]
    }

    /// Picks the least loaded eligible peer worker `j != self_idx` with
    /// strictly lower load (`load_j < my_load`).
    ///
    /// For TLS accepts (`is_tls == true`), ranks workers by
    /// `(active_conns, in_flight_pending)`: every handshaking TLS socket already
    /// holds a `WorkerConnGuard` (`active_conns`), so `active_conns` equals
    /// total live connections (established plus handshaking) without double
    /// counting pending handshakes, while breaking total load ties in favor of
    /// lower pending TLS load.
    ///
    /// Peers are scanned in cyclic order starting from
    /// `(self_idx + probe_cursor) % n`, breaking ties by first visited and
    /// skipping closed peers, full handoff channels, and (when `is_tls`) peers
    /// with zero free Stage 1 TLS pending permits.
    #[cfg(test)]
    #[inline]
    pub(crate) fn select_handoff_target(
        &self,
        self_idx: usize,
        probe_cursor: usize,
        is_tls: bool,
    ) -> Option<usize> {
        self.select_handoff_target_excluding_reserved(self_idx, probe_cursor, is_tls, 0)
    }

    /// Same as [`Self::select_handoff_target`], subtracting
    /// `reserved_local_tls_pending` (typically `1` when the accepting worker
    /// holds a temporary local Stage 1 permit for the socket being evaluated,
    /// before `acquire_conn` attaches a `WorkerConnGuard`) so `(my_active,
    /// my_pending)` matches peer `(active_conns, in_flight_pending)` and an
    /// idle worker keeps its first TLS connection locally.
    #[inline]
    pub(crate) fn select_handoff_target_excluding_reserved(
        &self,
        self_idx: usize,
        probe_cursor: usize,
        is_tls: bool,
        reserved_local_tls_pending: usize,
    ) -> Option<usize> {
        let n = self.slots.len();
        if n <= 1 {
            return None;
        }
        let self_slot = &self.slots[self_idx];
        let my_active = self_slot.active_conns();
        let my_pending = if is_tls {
            self_slot
                .tls_admission
                .in_flight_pending()
                .saturating_sub(reserved_local_tls_pending)
        } else {
            0
        };
        let my_key = if is_tls {
            (my_active, my_pending)
        } else {
            (my_active, 0)
        };
        if my_key == (0, 0) {
            return None;
        }
        let start = (self_idx + (probe_cursor % n)) % n;
        let mut best_idx = None;
        let mut best_key = my_key;
        for offset in 0..n {
            let idx = (start + offset) % n;
            if idx == self_idx {
                continue;
            }
            let slot = &self.slots[idx];
            if slot.is_closed() || !slot.has_handoff_capacity() {
                continue;
            }
            let key = if is_tls {
                if slot.tls_admission.available_pending() == 0 {
                    continue;
                }
                let peer_pending = slot.tls_admission.in_flight_pending();
                let peer_active = slot.active_conns();
                (peer_active, peer_pending)
            } else {
                (slot.active_conns(), 0)
            };
            if key < best_key {
                best_key = key;
                best_idx = Some(idx);
                if key == (0, 0) {
                    break;
                }
            }
        }
        best_idx
    }

    /// When `self_idx`'s local Stage 1 TLS `pending` pool is saturated, picks
    /// the eligible peer worker `j != self_idx` with the lowest
    /// `(in_flight_pending, active_conns)` (prioritizing free handshake
    /// capacity under Stage 1 flood saturation, tie breaking on total
    /// connections) and reserves BOTH a `handoff_tx` channel slot AND a Stage 1
    /// TLS pending permit on that peer before calling `poll_accept`.
    pub(crate) fn try_reserve_peer_tls_handoff(
        &self,
        self_idx: usize,
        probe_cursor: &mut usize,
    ) -> Option<PeerTlsReservation<'_>> {
        let n = self.slots.len();
        if n <= 1 {
            return None;
        }
        let start = (self_idx + (*probe_cursor % n)) % n;
        let mut tried_mask = 0u64;
        let mut overflow_tried = false;
        for _ in 0..(n - 1) {
            let mut best_idx = None;
            let mut best_key = (usize::MAX, usize::MAX);
            for offset in 0..n {
                let idx = (start + offset) % n;
                if idx == self_idx {
                    continue;
                }
                if idx < 64 && (tried_mask & (1u64 << idx)) != 0 {
                    continue;
                }
                let slot = &self.slots[idx];
                if slot.is_closed()
                    || !slot.has_handoff_capacity()
                    || slot.tls_admission.available_pending() == 0
                {
                    continue;
                }
                let peer_pending = slot.tls_admission.in_flight_pending();
                let peer_active = slot.active_conns();
                let key = (peer_pending, peer_active);
                if key < best_key {
                    best_key = key;
                    best_idx = Some(idx);
                    if key == (0, 0) {
                        break;
                    }
                }
            }
            let idx = best_idx?;
            let slot = &self.slots[idx];
            if let Ok(send_permit) = slot.try_reserve()
                && let Some(tls_permit) = slot.tls_admission.try_acquire_pending()
            {
                advance_probe_cursor(probe_cursor, n);
                return Some(PeerTlsReservation {
                    target_idx: idx,
                    send_permit,
                    tls_permit,
                });
            }
            if idx < 64 {
                tried_mask |= 1u64 << idx;
            } else if overflow_tried {
                break;
            } else {
                overflow_tried = true;
            }
        }
        None
    }
}

/// Advances a worker's peer scan cursor across `1..num_workers` so tied peer
/// loads spread uniformly across every peer instead of piling onto one worker.
#[inline]
pub(crate) fn advance_probe_cursor(cursor: &mut usize, num_workers: usize) {
    if num_workers <= 1 {
        return;
    }
    let next = *cursor + 1;
    *cursor = if next >= num_workers { 1 } else { next };
}

/// Specification for one TCP listening socket driven directly inside a
/// worker's `block_on` root future.
pub(crate) struct WorkerListenerSpec {
    pub(crate) id: u64,
    pub(crate) shared: Arc<Shared>,
    pub(crate) listener: Arc<TcpListener>,
    pub(crate) port: u16,
    pub(crate) tls: bool,
    pub(crate) stop: watch::Receiver<bool>,
}

/// Control messages delivered to a worker's `block_on` root accept poller.
pub(crate) enum WorkerCmd {
    AddListener {
        spec: WorkerListenerSpec,
        ready: oneshot::Sender<()>,
    },
    RemoveListener {
        id: u64,
        done: Option<oneshot::Sender<()>>,
    },
}

struct Worker {
    handle: Handle,
    cmd: mpsc::UnboundedSender<WorkerCmd>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

pub struct Workers {
    workers: Vec<Worker>,
    #[cfg(test)]
    balance: Arc<WorkerBalance>,
}

impl Workers {
    /// Starts `count` worker threads, each running until [`Workers`] drops.
    pub fn start(count: usize) -> io::Result<Workers> {
        Self::start_with_limits_inner(count, TLS_PENDING_MAX, TLS_HANDSHAKE_MAX, HANDOFF_CAP)
    }

    #[cfg(test)]
    pub(crate) fn start_with_tls_limits(
        count: usize,
        pending: usize,
        handshakes: usize,
    ) -> io::Result<Workers> {
        Self::start_with_limits_inner(count, pending, handshakes, HANDOFF_CAP)
    }

    fn start_with_limits_inner(
        count: usize,
        pending: usize,
        handshakes: usize,
        handoff_cap: usize,
    ) -> io::Result<Workers> {
        let mut slots = Vec::with_capacity(count);
        let mut handoff_rxs = Vec::with_capacity(count);
        for _ in 0..count {
            // Instantiate one independent `Arc<TlsAdmission>` per worker
            // thread (never global across workers) so every TLS listener on
            // this worker shares its local cap with zero cross core contention.
            let tls_admission = Arc::new(TlsAdmission::with_limits(pending, handshakes));
            let (handoff_tx, handoff_rx) = mpsc::channel(handoff_cap.max(1));
            slots.push(Arc::new(WorkerSlot::new(tls_admission, handoff_tx)));
            handoff_rxs.push(handoff_rx);
        }
        let balance = Arc::new(WorkerBalance::new(slots));
        let allowed_cpus = caph_sys::allowed_cpus();
        crate::files::record_pre_pin_parallelism(allowed_cpus.len());
        let pin_workers = count > 1 && count == allowed_cpus.len();
        let full_mask: Option<Arc<[usize]>> =
            pin_workers.then(|| Arc::from(allowed_cpus.as_slice()));
        let mut workers = Vec::with_capacity(count);
        for (index, handoff_rx) in handoff_rxs.into_iter().enumerate() {
            let (ready, handle) = std::sync::mpsc::channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<WorkerCmd>();
            let (stop, stopped) = oneshot::channel::<()>();
            let worker_balance = Arc::clone(&balance);
            let pin_cpu = pin_workers.then(|| allowed_cpus[index]);
            let worker_full_mask = full_mask.as_ref().map(Arc::clone);
            let thread = thread::Builder::new()
                .name(format!("caph-w{index}"))
                .spawn(move || {
                    if let Some(cpu) = pin_cpu
                        && let Err(e) = caph_sys::pin_current_thread_to_cpu(cpu)
                        && !PIN_WARNED.swap(true, Ordering::Relaxed)
                    {
                        caph_obs::warn!(
                            "worker {index} CPU affinity pinning to CPU {cpu} failed: {e}"
                        );
                    }
                    let mut builder = tokio::runtime::Builder::new_current_thread();
                    builder
                        .max_blocking_threads(MAX_BLOCKING_THREADS)
                        .event_interval(16)
                        .enable_all();
                    if let Some(mask) = worker_full_mask {
                        // Restore the full inherited cpuset on Tokio's
                        // `spawn_blocking` pool threads so file reads,
                        // compression, SWR probes, and DNS do not contend
                        // with this worker's pinned event loop CPU.
                        builder.on_thread_start(move || {
                            if let Err(e) = caph_sys::set_current_thread_affinity(&mask)
                                && !RESTORE_AFFINITY_WARNED.swap(true, Ordering::Relaxed)
                            {
                                caph_obs::warn!(
                                    "restoring blocking pool CPU affinity mask failed: {e}"
                                );
                            }
                        });
                    }
                    let runtime = match builder.build() {
                        Ok(runtime) => runtime,
                        Err(e) => {
                            let _ = ready.send(Err(e));
                            return;
                        }
                    };
                    INDEX.with(|i| i.set(Some(index)));
                    WORKER_COUNT.with(|c| c.set(count));
                    ACTIVE_CONNS.with(|c| c.set(0));
                    SHED_WATERMARK.with(|w| w.set(KEEP_ALIVE_SHED_WATERMARK));
                    let _ = ready.send(Ok(runtime.handle().clone()));
                    // Drive worker TCP accept loops and handed off connection
                    // draining directly inside the `block_on` root future so
                    // Tokio `current_thread` polls them every `event_interval`
                    // (16 tasks) ahead of `core.tasks`, preventing accept FIFO
                    // starvation and reducing tail latency under heavy load.
                    // Bounded teardown afterwards cancels async tasks and
                    // refuses to block forever on stuck blocking threads.
                    runtime.block_on(crate::server::run_worker_accept_root(
                        index,
                        cmd_rx,
                        stopped,
                        worker_balance,
                        handoff_rx,
                    ));
                    runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
                })?;
            let handle = handle
                .recv()
                .map_err(|_| io::Error::other("worker thread died at start"))??;
            workers.push(Worker {
                handle,
                cmd: cmd_tx,
                stop: Some(stop),
                thread: Some(thread),
            });
        }
        Ok(Workers {
            workers,
            #[cfg(test)]
            balance,
        })
    }

    /// One per core the process may run on (its CPU affinity and cgroup
    /// quota, as `available_parallelism` reads them).
    pub fn default_count() -> usize {
        thread::available_parallelism().map_or(1, usize::from)
    }

    pub fn len(&self) -> usize {
        self.workers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    /// Each worker's runtime, in index order.
    pub fn handles(&self) -> impl Iterator<Item = &Handle> {
        self.workers.iter().map(|w| &w.handle)
    }

    /// Sends a control command to worker `index`'s root accept future.
    pub(crate) fn send_cmd(&self, index: usize, cmd: WorkerCmd) -> bool {
        self.workers
            .get(index)
            .is_some_and(|w| w.cmd.send(cmd).is_ok())
    }

    #[cfg(test)]
    pub(crate) fn tls_admission(&self, index: usize) -> Arc<TlsAdmission> {
        Arc::clone(self.balance.slot(index).tls_admission())
    }

    #[cfg(test)]
    pub(crate) fn active_conns_snapshot(&self) -> Vec<usize> {
        (0..self.balance.len())
            .map(|i| self.balance.slot(i).active_conns())
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn balance(&self) -> &Arc<WorkerBalance> {
        &self.balance
    }

    /// Constructs a synthetic worker set backed by caller owned command
    /// channels so listener startup failure and timeout paths can be tested
    /// deterministically without spawning extra threads.
    #[cfg(test)]
    pub(crate) fn with_test_cmd_channels(
        handle: Handle,
        cmds: Vec<mpsc::UnboundedSender<WorkerCmd>>,
    ) -> Workers {
        let slots = (0..cmds.len())
            .map(|_| {
                let (handoff_tx, _handoff_rx) = mpsc::channel(HANDOFF_CAP);
                Arc::new(WorkerSlot::new(Arc::new(TlsAdmission::new()), handoff_tx))
            })
            .collect();
        Workers {
            workers: cmds
                .into_iter()
                .map(|cmd| Worker {
                    handle: handle.clone(),
                    cmd,
                    stop: None,
                    thread: None,
                })
                .collect(),
            balance: Arc::new(WorkerBalance::new(slots)),
        }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        for worker in &mut self.workers {
            if let Some(stop) = worker.stop.take() {
                let _ = stop.send(());
            }
        }
        for worker in &mut self.workers {
            if let Some(thread) = worker.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_run_on_their_own_worker_thread() {
        let workers = Workers::start(3).unwrap();
        assert_eq!(workers.len(), 3);
        assert_eq!(current(), None, "the test thread is no worker");
        let (tx, rx) = std::sync::mpsc::channel();
        for handle in workers.handles() {
            let tx = tx.clone();
            handle.spawn(async move {
                // A task spawned from a worker stays on that worker.
                let outer = current();
                let inner = tokio::spawn(async { current() }).await.unwrap();
                tx.send((outer, inner, thread::current().name().map(str::to_owned)))
                    .unwrap();
            });
        }
        let mut seen: Vec<_> = (0..3).map(|_| rx.recv().unwrap()).collect();
        seen.sort();
        for (i, (outer, inner, name)) in seen.into_iter().enumerate() {
            assert_eq!((outer, inner), (Some(i), Some(i)));
            assert_eq!(name.as_deref(), Some(format!("caph-w{i}").as_str()));
        }
        drop(workers); // joins every thread
    }

    #[test]
    fn drop_completes_even_with_a_sleeping_blocking_task() {
        let workers = Workers::start(1).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let handle = workers.handles().next().unwrap().clone();
        handle.spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(30));
            })
            .await;
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let started = std::time::Instant::now();
        drop(workers);
        let elapsed = started.elapsed();
        drop(release_tx); // let the detached blocking thread exit cleanly
        assert!(
            elapsed < Duration::from_secs(5),
            "worker teardown hung for {elapsed:?} waiting on spawn_blocking"
        );
    }

    #[test]
    fn active_conn_guard_tracks_per_worker_count_and_sheds_above_watermark() {
        assert_eq!(active_conns(), 0, "non-worker thread tracks zero");
        assert!(!should_shed_keep_alive());
        let outside = ActiveConnGuard::enter();
        assert_eq!(
            active_conns(),
            0,
            "outside worker thread does not increment"
        );
        drop(outside);

        let workers = Workers::start(1).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        workers.handles().next().unwrap().spawn(async move {
            assert_eq!(active_conns(), 0);
            assert!(!should_shed_keep_alive());

            let mut guards = Vec::with_capacity(KEEP_ALIVE_SHED_WATERMARK + 1);
            for _ in 0..KEEP_ALIVE_SHED_WATERMARK {
                guards.push(ActiveConnGuard::enter());
            }
            let at_watermark = (active_conns(), should_shed_keep_alive());

            guards.push(ActiveConnGuard::enter());
            let above_watermark = (active_conns(), should_shed_keep_alive());

            guards.pop();
            let back_at_watermark = (active_conns(), should_shed_keep_alive());

            drop(guards);
            let after_drop = (active_conns(), should_shed_keep_alive());
            tx.send((at_watermark, above_watermark, back_at_watermark, after_drop))
                .unwrap();
        });
        let (at, above, back, after) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(at, (KEEP_ALIVE_SHED_WATERMARK, false));
        assert_eq!(above, (KEEP_ALIVE_SHED_WATERMARK + 1, true));
        assert_eq!(back, (KEEP_ALIVE_SHED_WATERMARK, false));
        assert_eq!(after, (0, false));
    }

    struct WorkerIdModule;
    impl crate::module::Module for WorkerIdModule {
        fn handle(
            &self,
            _req: &crate::module::ModuleRequest<'_>,
            resp: &mut crate::module::ModuleResponse,
        ) {
            let id = current().map_or_else(|| "none".to_owned(), |i| i.to_string());
            resp.set_status(200);
            resp.body_mut().extend_from_slice(id.as_bytes());
        }
    }

    struct TempTlsCert {
        dir: std::path::PathBuf,
        cert_path: std::path::PathBuf,
        key_path: std::path::PathBuf,
        client_h1: Arc<rustls::ClientConfig>,
        client_h2: Arc<rustls::ClientConfig>,
    }

    impl TempTlsCert {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("caph-worker-bal-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let issued =
                caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[])
                    .unwrap();
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            std::fs::write(
                &cert_path,
                caph_codec::base64::pem("CERTIFICATE", &issued.cert_der),
            )
            .unwrap();
            std::fs::write(
                &key_path,
                caph_codec::base64::pem("PRIVATE KEY", &issued.key_pkcs8),
            )
            .unwrap();
            let mut roots_h1 = rustls::RootCertStore::empty();
            roots_h1
                .add(rustls::pki_types::CertificateDer::from(
                    issued.cert_der.clone(),
                ))
                .unwrap();
            let mut roots_h2 = rustls::RootCertStore::empty();
            roots_h2
                .add(rustls::pki_types::CertificateDer::from(issued.cert_der))
                .unwrap();
            let client_h1 = caph_tls::config::client_config(roots_h1, &[b"http/1.1"]).unwrap();
            let client_h2 = caph_tls::config::client_config(roots_h2, &[b"h2"]).unwrap();
            Self {
                dir,
                cert_path,
                key_path,
                client_h1,
                client_h2,
            }
        }
    }

    impl Drop for TempTlsCert {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn free_port() -> u16 {
        use std::{
            collections::HashSet,
            sync::{Mutex, OnceLock},
        };
        static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
        let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
        loop {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            if used.lock().unwrap().insert(port) {
                return port;
            }
        }
    }

    async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cond()
    }

    fn shared_with_worker_id(caphfile: &str) -> Arc<Shared> {
        let mut reg = crate::module::ModuleRegistry::new();
        reg.register("who", Arc::new(WorkerIdModule));
        let cfg = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
        Shared::new_with_modules(cfg, reg).unwrap()
    }

    async fn read_http1_body<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
        let mut buf = Vec::new();
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]);
                assert!(
                    head.starts_with("HTTP/1.1 200"),
                    "expected 200 response, got {head}"
                );
                let cl: usize = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .expect("Content-Length header");
                let body_start = pos + 4;
                while buf.len() < body_start + cl {
                    assert!(
                        caph_http::io::read_buf(stream, &mut buf).await.unwrap() > 0,
                        "unexpected EOF reading body"
                    );
                }
                return String::from_utf8(buf[body_start..body_start + cl].to_vec()).unwrap();
            }
            assert!(
                caph_http::io::read_buf(stream, &mut buf).await.unwrap() > 0,
                "unexpected EOF reading headers"
            );
        }
    }

    async fn attach_single_worker_listener(
        workers: &Workers,
        worker_index: usize,
        shared: &Arc<Shared>,
        port: u16,
        tls: bool,
    ) -> watch::Sender<bool> {
        let listener = {
            let _guard = workers.handles().nth(worker_index).unwrap().enter();
            Arc::new(crate::listeners::bind(port).unwrap())
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        static TEST_LISTENER_ID: AtomicUsize = AtomicUsize::new(100_000);
        let id = TEST_LISTENER_ID.fetch_add(1, Ordering::Relaxed) as u64;
        assert!(workers.send_cmd(
            worker_index,
            WorkerCmd::AddListener {
                spec: WorkerListenerSpec {
                    id,
                    shared: Arc::clone(shared),
                    listener,
                    port,
                    tls,
                    stop: stop_rx,
                },
                ready: ready_tx,
            },
        ));
        ready_rx.await.unwrap();
        stop_tx
    }

    async fn h2_request_who(tls: &mut caph_tls::ClientTls<tokio::net::TcpStream>) -> String {
        use caph_http::{
            h2::{PREFACE, frame},
            hpack,
        };
        let mut wire = Vec::new();
        wire.extend_from_slice(PREFACE);
        frame::settings(&mut wire, &[]);
        let mut hpack_enc = hpack::Encoder::new();
        let mut block = Vec::new();
        hpack_enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (&b":scheme"[..], &b"https"[..]),
                (&b":authority"[..], &b"localhost"[..]),
                (&b":path"[..], &b"/who"[..]),
            ]
            .into_iter(),
            &mut block,
        );
        frame::headers(&mut wire, 1, &block, true, 16_384);
        caph_http::io::write_all(tls, &wire).await.unwrap();

        let mut buf = Vec::new();
        let mut body = Vec::new();
        loop {
            while buf.len() >= frame::HEADER_LEN {
                let hdr = frame::FrameHeader::parse(buf[..frame::HEADER_LEN].try_into().unwrap());
                let total = frame::HEADER_LEN + hdr.length as usize;
                if buf.len() < total {
                    break;
                }
                let payload = buf[frame::HEADER_LEN..total].to_vec();
                buf.drain(..total);
                if hdr.kind == frame::SETTINGS && (hdr.flags & frame::ACK) == 0 {
                    let mut ack = Vec::new();
                    frame::settings_ack(&mut ack);
                    caph_http::io::write_all(tls, &ack).await.unwrap();
                } else if hdr.kind == frame::DATA && hdr.stream == 1 {
                    body.extend_from_slice(&payload);
                    if (hdr.flags & frame::END_STREAM) != 0 {
                        return String::from_utf8(body).unwrap();
                    }
                }
            }
            assert!(
                caph_http::io::read_buf(tls, &mut buf).await.unwrap() > 0,
                "unexpected EOF waiting for HTTP/2 DATA frame"
            );
        }
    }

    #[test]
    fn worker_slot_is_cache_line_padded_and_guard_is_compact() {
        assert_eq!(std::mem::align_of::<WorkerSlot>(), 64);
        assert_eq!(std::mem::size_of::<WorkerSlot>() % 64, 0);
        assert_eq!(
            std::mem::size_of::<WorkerConnGuard>(),
            std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::size_of::<Option<WorkerConnGuard>>(),
            std::mem::size_of::<usize>()
        );

        let (tx, _rx) = mpsc::channel(HANDOFF_CAP);
        let slot = Arc::new(WorkerSlot::new(Arc::new(TlsAdmission::new()), tx));
        assert_eq!(slot.active_conns(), 0);
        let g1 = slot.acquire_conn();
        let g2 = slot.acquire_conn();
        assert_eq!(slot.active_conns(), 2);
        drop(g1);
        assert_eq!(slot.active_conns(), 1);
        drop(g2);
        assert_eq!(slot.active_conns(), 0);
    }

    #[test]
    fn select_handoff_target_balances_ties_with_probe_cursor_and_skips_ineligible_peers() {
        // Single worker never hands off.
        let (tx_single, _rx_single) = mpsc::channel(4);
        let single_slot = Arc::new(WorkerSlot::new(Arc::new(TlsAdmission::new()), tx_single));
        let single_guard = single_slot.acquire_conn();
        let single = WorkerBalance::new(vec![Arc::clone(&single_slot)]);
        assert_eq!(single.select_handoff_target(0, 1, false), None);
        drop(single_guard);

        // 4 workers: test strict inequality, tie breaking with probe_cursor,
        // closed peer skip, and TLS pending full skip.
        let mut slots = Vec::new();
        let mut rxs = Vec::new();
        for _ in 0..4 {
            let (tx, rx) = mpsc::channel(4);
            slots.push(Arc::new(WorkerSlot::new(
                Arc::new(TlsAdmission::with_limits(2, 1)),
                tx,
            )));
            rxs.push(Some(rx));
        }
        let bal = WorkerBalance::new(slots);

        // At load 0 on worker 0: never hands off.
        assert_eq!(bal.select_handoff_target(0, 1, false), None);

        // Give worker 0 load 1 while peers are at 0: probe_cursor rotates
        // uniformly across peers 1, 2, 3, 1.
        let _w0 = bal.slot(0).acquire_conn();
        let mut cursor = 1usize;
        let mut picks = Vec::new();
        for _ in 0..6 {
            let target = bal.select_handoff_target(0, cursor, false).unwrap();
            picks.push(target);
            advance_probe_cursor(&mut cursor, bal.len());
        }
        assert_eq!(picks, vec![1, 2, 3, 1, 2, 3]);

        // When all peers match worker 0's load (1 == 1), keep locally.
        let g1 = bal.slot(1).acquire_conn();
        let g2 = bal.slot(2).acquire_conn();
        let g3 = bal.slot(3).acquire_conn();
        assert_eq!(bal.select_handoff_target(0, 1, false), None);

        // Drop g2 so worker 2 has strictly lower load (0 < 1).
        drop(g2);
        assert_eq!(bal.select_handoff_target(0, 1, false), Some(2));
        assert_eq!(bal.select_handoff_target(0, 1, true), Some(2));

        // Exhaust worker 2's TLS pending permits: TLS skips worker 2 while
        // plain HTTP still selects worker 2.
        let _p2a = bal.slot(2).tls_admission().try_acquire_pending().unwrap();
        let _p2b = bal.slot(2).tls_admission().try_acquire_pending().unwrap();
        assert_eq!(bal.select_handoff_target(0, 1, false), Some(2));
        assert_eq!(bal.select_handoff_target(0, 1, true), None);

        // Close worker 2's receiver: both plain and TLS skip worker 2.
        drop(rxs[2].take());
        assert_eq!(bal.select_handoff_target(0, 1, false), None);

        drop(g1);
        drop(g3);
        drop(_w0);
        for i in 0..4 {
            assert_eq!(bal.slot(i).active_conns(), 0);
        }
    }

    #[test]
    fn handoff_full_closed_and_tls_race_fall_back_locally_with_zero_leaks() {
        use crate::server::{TestHandoffResult, test_try_handoff_accepted};

        block_on(async {
            let shared = shared_with_worker_id(
                "{\n  access_log off\n}\nhttp://localhost:8080 {\n  respond \"ok\"\n}\n",
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let (tx0, _rx0) = mpsc::channel(1);
            let (tx1, mut rx1) = mpsc::channel(1);
            let adm0 = Arc::new(TlsAdmission::with_limits(3, 1));
            let adm1 = Arc::new(TlsAdmission::with_limits(2, 1));
            let bal = WorkerBalance::new(vec![
                Arc::new(WorkerSlot::new(Arc::clone(&adm0), tx0)),
                Arc::new(WorkerSlot::new(Arc::clone(&adm1), tx1)),
            ]);

            // Load worker 0 with 3 connections so worker 0 tries to hand off to worker 1.
            let _w0a = bal.slot(0).acquire_conn();
            let _w0b = bal.slot(0).acquire_conn();
            let _w0c = bal.slot(0).acquire_conn();
            let mut cursor = 1usize;
            let caps = shared.admission.caps(&shared.current().config.global);

            // 1. First TLS handoff succeeds and fills worker 1's cap=1 channel.
            let _c1 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s1, p1) = listener.accept().await.unwrap();
            let local_p1 = adm0.try_acquire_pending().unwrap();
            assert_eq!(adm0.available_pending(), 2);
            let adm_g1 = shared.admission.admit(p1.ip(), caps, false).unwrap();
            let conn_g1 = ConnGuard::new(Arc::clone(&shared));
            let res1 = test_try_handoff_accepted(
                &bal,
                0,
                &mut cursor,
                &shared,
                s1,
                p1,
                8443,
                addr.port(),
                true,
                Instant::now(),
                adm_g1,
                conn_g1,
                Some(local_p1),
                None,
            );
            assert!(matches!(res1, TestHandoffResult::HandedOff));
            assert_eq!(
                adm0.available_pending(),
                3,
                "successful handoff must release source temporary TLS pending permit immediately"
            );
            assert_eq!(bal.slot(1).active_conns(), 1);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 1);
            assert_eq!(shared.admission.open(), 1);
            assert_eq!(adm1.available_pending(), 1);

            // 2. Second TLS handoff sees worker 1's channel full (`capacity == 0`):
            //    skips worker 1 before `into_std()` and returns ServeLocal with
            //    source's local permit, admitted, and conn intact.
            let _c2 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s2, p2) = listener.accept().await.unwrap();
            let local_p2 = adm0.try_acquire_pending().unwrap();
            let adm_g2 = shared.admission.admit(p2.ip(), caps, false).unwrap();
            let conn_g2 = ConnGuard::new(Arc::clone(&shared));
            let res2 = test_try_handoff_accepted(
                &bal,
                0,
                &mut cursor,
                &shared,
                s2,
                p2,
                8443,
                addr.port(),
                true,
                Instant::now(),
                adm_g2,
                conn_g2,
                Some(local_p2),
                None,
            );
            match res2 {
                TestHandoffResult::ServeLocal {
                    stream,
                    admitted,
                    conn,
                    local_tls_permit,
                } => {
                    assert!(local_tls_permit.is_some());
                    assert_eq!(bal.slot(1).active_conns(), 1);
                    assert_eq!(adm1.available_pending(), 1);
                    assert_eq!(adm0.available_pending(), 2);
                    drop(stream);
                    drop(local_tls_permit);
                    drop(conn);
                    drop(admitted);
                }
                _ => panic!("expected ServeLocal fallback on Full handoff channel"),
            }
            assert_eq!(adm0.available_pending(), 3);
            assert_eq!(bal.slot(1).active_conns(), 1);
            assert_eq!(adm1.available_pending(), 1);

            // 3. Plain handoff with Full channel also returns ServeLocal cleanly.
            let _c3 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s3, p3) = listener.accept().await.unwrap();
            let adm_g3 = shared.admission.admit(p3.ip(), caps, false).unwrap();
            let conn_g3 = ConnGuard::new(Arc::clone(&shared));
            let res3 = test_try_handoff_accepted(
                &bal,
                0,
                &mut cursor,
                &shared,
                s3,
                p3,
                8080,
                addr.port(),
                false,
                Instant::now(),
                adm_g3,
                conn_g3,
                None,
                None,
            );
            assert!(matches!(res3, TestHandoffResult::ServeLocal { .. }));
            drop(res3);
            assert_eq!(bal.slot(1).active_conns(), 1);

            // 4. Close worker 1 receiver and drain the queued message:
            //    all counts, ConnGuards, Admitted, and TLS permits return cleanly.
            rx1.close();
            let queued = rx1.try_recv().unwrap();
            drop(queued);
            assert_eq!(bal.slot(1).active_conns(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
            assert_eq!(adm1.available_pending(), 2);

            let _c4 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s4, p4) = listener.accept().await.unwrap();
            let local_p4 = adm0.try_acquire_pending().unwrap();
            let adm_g4 = shared.admission.admit(p4.ip(), caps, false).unwrap();
            let conn_g4 = ConnGuard::new(Arc::clone(&shared));
            let res4 = test_try_handoff_accepted(
                &bal,
                0,
                &mut cursor,
                &shared,
                s4,
                p4,
                8443,
                addr.port(),
                true,
                Instant::now(),
                adm_g4,
                conn_g4,
                Some(local_p4),
                None,
            );
            assert!(matches!(res4, TestHandoffResult::ServeLocal { .. }));
            drop(res4);
            assert_eq!(adm0.available_pending(), 3);
            assert_eq!(adm1.available_pending(), 2);
            assert_eq!(bal.slot(1).active_conns(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn four_worker_single_listener_skew_converges_plain_http1_and_conserves_counts() {
        block_on(async {
            let port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  max_connections_per_ip off\n}}\n\
                 http://localhost:{port} {{\n  module /who who\n}}\n"
            ));
            let workers = Arc::new(Workers::start(4).unwrap());
            // Attach ONE listener only to worker 0 to simulate worst case
            // SO_REUSEPORT skew where 100% of accepts land on one worker.
            let stop = attach_single_worker_listener(&workers, 0, &shared, port, false).await;

            // Open 16 persistent connections concurrently.
            let mut tasks = Vec::with_capacity(16);
            for _ in 0..16 {
                tasks.push(tokio::spawn(async move {
                    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .unwrap();
                    caph_http::io::write_all(
                        &mut tcp,
                        b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    let worker_id: usize = read_http1_body(&mut tcp).await.parse().unwrap();
                    (tcp, worker_id)
                }));
            }
            let mut conns = Vec::with_capacity(16);
            let mut per_worker = [0usize; 4];
            for task in tasks {
                let (tcp, worker_id) = task.await.unwrap();
                per_worker[worker_id] += 1;
                conns.push((tcp, worker_id));
            }
            assert_eq!(
                per_worker,
                [4, 4, 4, 4],
                "16 skewed plain connections must converge to exact [4, 4, 4, 4]"
            );
            assert_eq!(workers.active_conns_snapshot(), vec![4, 4, 4, 4]);

            // Wait past the 10ms plain burst window so connections park into
            // each worker's idle registry, proving `WorkerConnGuard` survives
            // idle park and resume while staying pinned to its owning worker.
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert_eq!(workers.active_conns_snapshot(), vec![4, 4, 4, 4]);

            // Keep alive requests stay pinned on their owning worker thread.
            for (tcp, expected_worker) in &mut conns {
                caph_http::io::write_all(tcp, b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let second_id: usize = read_http1_body(tcp).await.parse().unwrap();
                assert_eq!(second_id, *expected_worker);
            }
            assert_eq!(workers.active_conns_snapshot(), vec![4, 4, 4, 4]);

            // Close half via Connection: close and drop half abruptly.
            for (idx, (mut tcp, _)) in conns.into_iter().enumerate() {
                if idx % 2 == 0 {
                    caph_http::io::write_all(
                        &mut tcp,
                        b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    let _ = read_http1_body(&mut tcp).await;
                }
                drop(tcp);
            }
            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0, 0, 0]
                        && shared.connections.load(Ordering::Relaxed) == 0
                })
                .await,
                "active_conns must return to [0, 0, 0, 0], got {:?} (shared={})",
                workers.active_conns_snapshot(),
                shared.connections.load(Ordering::Relaxed)
            );
            stop.send_replace(true);
        });
    }

    #[test]
    fn four_worker_single_listener_skew_converges_tls_http1_and_http2_with_conservation() {
        block_on(async {
            let fx = TempTlsCert::new("tls-converge");
            let tls_port = free_port();
            let redirect_port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  http_port {redirect_port}\n  max_connections_per_ip off\n}}\n\
                 https://localhost:{tls_port} {{\n  tls {} {}\n  module /who who\n}}\n",
                fx.cert_path.display(),
                fx.key_path.display()
            ));
            let workers = Arc::new(Workers::start(4).unwrap());
            let stop = attach_single_worker_listener(&workers, 0, &shared, tls_port, true).await;

            // Part A: 16 concurrent TLS HTTP/1.1 connections on worker 0's listener.
            let mut h1_tasks = Vec::with_capacity(16);
            for _ in 0..16 {
                let cfg = Arc::clone(&fx.client_h1);
                h1_tasks.push(tokio::spawn(async move {
                    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                        .await
                        .unwrap();
                    let mut tls = caph_tls::connect(
                        tcp,
                        cfg,
                        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    )
                    .await
                    .unwrap();
                    caph_http::io::write_all(
                        &mut tls,
                        b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    let worker_id: usize = read_http1_body(&mut tls).await.parse().unwrap();
                    (tls, worker_id)
                }));
            }
            let mut h1_conns = Vec::with_capacity(16);
            let mut h1_counts = [0usize; 4];
            for task in h1_tasks {
                let (tls, worker_id) = task.await.unwrap();
                h1_counts[worker_id] += 1;
                h1_conns.push(tls);
            }
            assert_eq!(
                h1_counts,
                [4, 4, 4, 4],
                "16 skewed TLS HTTP/1.1 connections must converge to [4, 4, 4, 4]"
            );
            assert_eq!(workers.active_conns_snapshot(), vec![4, 4, 4, 4]);
            for i in 0..4 {
                let adm = workers.tls_admission(i);
                assert_eq!(adm.in_flight_pending(), 0);
                assert_eq!(adm.in_flight_handshakes(), 0);
            }
            drop(h1_conns);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0, 0, 0]
                })
                .await,
                "TLS HTTP/1.1 active_conns must return to [0, 0, 0, 0], got {:?}",
                workers.active_conns_snapshot()
            );

            // Part B: 16 concurrent TLS HTTP/2 connections on worker 0's listener.
            let mut h2_tasks = Vec::with_capacity(16);
            for _ in 0..16 {
                let cfg = Arc::clone(&fx.client_h2);
                h2_tasks.push(tokio::spawn(async move {
                    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                        .await
                        .unwrap();
                    let mut tls = caph_tls::connect(
                        tcp,
                        cfg,
                        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    )
                    .await
                    .unwrap();
                    assert_eq!(tls.alpn_protocol(), Some(&b"h2"[..]));
                    let worker_id: usize = h2_request_who(&mut tls).await.parse().unwrap();
                    (tls, worker_id)
                }));
            }
            let mut h2_conns = Vec::with_capacity(16);
            let mut h2_counts = [0usize; 4];
            for task in h2_tasks {
                let (tls, worker_id) = task.await.unwrap();
                h2_counts[worker_id] += 1;
                h2_conns.push(tls);
            }
            assert_eq!(
                h2_counts,
                [4, 4, 4, 4],
                "16 skewed TLS HTTP/2 connections must converge to [4, 4, 4, 4]"
            );
            assert_eq!(workers.active_conns_snapshot(), vec![4, 4, 4, 4]);
            for i in 0..4 {
                let adm = workers.tls_admission(i);
                assert_eq!(adm.in_flight_pending(), 0);
                assert_eq!(adm.in_flight_handshakes(), 0);
            }
            drop(h2_conns);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0, 0, 0]
                        && shared.connections.load(Ordering::Relaxed) == 0
                })
                .await,
                "TLS HTTP/2 active_conns must return to [0, 0, 0, 0], got {:?}",
                workers.active_conns_snapshot()
            );
            stop.send_replace(true);
        });
    }

    #[test]
    fn handed_off_tls_eof_timeout_invalid_and_refusal_conserve_permits_and_counts() {
        block_on(async {
            let fx = TempTlsCert::new("tls-errors");
            let tls_port = free_port();
            let redirect_port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  http_port {redirect_port}\n  max_connections_per_ip 8\n  timeouts {{\n    readHeader 150ms\n  }}\n}}\n\
                 https://localhost:{tls_port} {{\n  tls {} {}\n  module /who who\n}}\n",
                fx.cert_path.display(),
                fx.key_path.display()
            ));
            let workers = Arc::new(Workers::start_with_tls_limits(4, 8, 4).unwrap());
            let stop = attach_single_worker_listener(&workers, 0, &shared, tls_port, true).await;

            // 1. 8 silent sockets hit EOF before ClientHello across all 4 workers.
            {
                let mut socks = Vec::new();
                for _ in 0..8 {
                    socks.push(
                        tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                            .await
                            .unwrap(),
                    );
                }
                assert!(
                    wait_until(Duration::from_secs(1), || {
                        workers.active_conns_snapshot() == vec![2, 2, 2, 2]
                    })
                    .await,
                    "expected [2, 2, 2, 2] silent TLS sockets, got {:?}",
                    workers.active_conns_snapshot()
                );
                drop(socks);
                assert!(
                    wait_until(Duration::from_secs(1), || {
                        workers.active_conns_snapshot() == vec![0, 0, 0, 0]
                            && (0..4).all(|i| {
                                let adm = workers.tls_admission(i);
                                adm.available_pending() == 8 && adm.available_handshakes() == 4
                            })
                    })
                    .await
                );
            }

            // 2. 12 silent sockets: 8 admitted across 4 workers (timeout at 150ms)
            //    and 4 refused by max_connections_per_ip = 8 on the accepting worker
            //    before handoff.
            {
                let mut socks = Vec::new();
                for _ in 0..12 {
                    socks.push(
                        tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                            .await
                            .unwrap(),
                    );
                }
                assert!(
                    wait_until(Duration::from_secs(1), || {
                        shared.admission.stats().refused_per_client >= 4
                    })
                    .await
                );
                // Wait for the 150ms readHeader timeout to abort all 8 silent sockets.
                assert!(
                    wait_until(Duration::from_secs(2), || {
                        workers.active_conns_snapshot() == vec![0, 0, 0, 0]
                            && (0..4).all(|i| {
                                let adm = workers.tls_admission(i);
                                adm.available_pending() == 8 && adm.available_handshakes() == 4
                            })
                    })
                    .await,
                    "timeout + refusal must conserve all counts and permits: active={:?}",
                    workers.active_conns_snapshot()
                );
                drop(socks);
            }

            // 3. 8 invalid ClientHello sockets across all 4 workers.
            {
                let mut bad = Vec::new();
                for _ in 0..8 {
                    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                        .await
                        .unwrap();
                    caph_http::io::write_all(&mut s, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    bad.push(s);
                }
                assert!(
                    wait_until(Duration::from_secs(2), || {
                        workers.active_conns_snapshot() == vec![0, 0, 0, 0]
                            && (0..4).all(|i| {
                                let adm = workers.tls_admission(i);
                                adm.available_pending() == 8 && adm.available_handshakes() == 4
                            })
                    })
                    .await
                );
                drop(bad);
            }
            stop.send_replace(true);
        });
    }

    #[test]
    fn handed_off_connection_never_reforwards_strictly_one_hop() {
        block_on(async {
            let fx = TempTlsCert::new("one-hop");
            let plain_port = free_port();
            let tls_port = free_port();
            let redirect_port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  http_port {redirect_port}\n  max_connections_per_ip off\n}}\n\
                 http://localhost:{plain_port} {{\n  module /who who\n}}\n\
                 https://localhost:{tls_port} {{\n  tls {} {}\n  module /who who\n}}\n",
                fx.cert_path.display(),
                fx.key_path.display()
            ));
            let workers = Arc::new(Workers::start(2).unwrap());
            let bal = workers.balance();

            // Hold 5 synthetic connections on worker 1 while worker 0 stays at 0:
            // if worker 1 ever re forwarded a handed off connection, it would
            // immediately send it to worker 0 (6 > 0).
            let held: Vec<_> = (0..5).map(|_| bal.slot(1).acquire_conn()).collect();
            assert_eq!(workers.active_conns_snapshot(), vec![0, 5]);

            // Plain handed off socket injected directly into worker 1.
            let caps = shared.admission.caps(&shared.current().config.global);
            let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let plain_addr = plain_listener.local_addr().unwrap();
            let mut plain_client = tokio::net::TcpStream::connect(plain_addr).await.unwrap();
            let (plain_server, plain_peer) = plain_listener.accept().await.unwrap();
            let plain_server = plain_server.into_std().unwrap();
            bal.slot(1)
                .try_send(HandedOffConn {
                    shared: Arc::clone(&shared),
                    stream: plain_server,
                    peer: plain_peer,
                    port: plain_port,
                    local_port: plain_port,
                    is_tls: false,
                    accepted_at: Instant::now(),
                    admitted: shared
                        .admission
                        .admit(plain_peer.ip(), caps, false)
                        .unwrap(),
                    conn: ConnGuard::with_worker(
                        Arc::clone(&shared),
                        Some(bal.slot(1).acquire_conn()),
                    ),
                    tls_permit: None,
                })
                .unwrap();
            caph_http::io::write_all(
                &mut plain_client,
                b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            assert_eq!(
                read_http1_body(&mut plain_client).await,
                "1",
                "handed off plain socket must execute on worker 1 with strictly 1 hop max"
            );
            assert_eq!(workers.active_conns_snapshot()[0], 0);
            drop(plain_client);

            // TLS handed off socket injected directly into worker 1.
            let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tls_addr = tls_listener.local_addr().unwrap();
            let client_cfg = Arc::clone(&fx.client_h1);
            let tls_client_task = tokio::spawn(async move {
                let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
                let mut tls = caph_tls::connect(
                    tcp,
                    client_cfg,
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                )
                .await
                .unwrap();
                caph_http::io::write_all(
                    &mut tls,
                    b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                read_http1_body(&mut tls).await
            });
            let (tls_server, tls_peer) = tls_listener.accept().await.unwrap();
            let tls_server = tls_server.into_std().unwrap();
            let tls_permit = bal.slot(1).tls_admission().try_acquire_pending().unwrap();
            bal.slot(1)
                .try_send(HandedOffConn {
                    shared: Arc::clone(&shared),
                    stream: tls_server,
                    peer: tls_peer,
                    port: tls_port,
                    local_port: tls_port,
                    is_tls: true,
                    accepted_at: Instant::now(),
                    admitted: shared.admission.admit(tls_peer.ip(), caps, false).unwrap(),
                    conn: ConnGuard::with_worker(
                        Arc::clone(&shared),
                        Some(bal.slot(1).acquire_conn()),
                    ),
                    tls_permit: Some(tls_permit),
                })
                .unwrap();
            assert_eq!(
                tls_client_task.await.unwrap(),
                "1",
                "handed off TLS socket must execute on worker 1 with strictly 1 hop max"
            );
            assert_eq!(workers.active_conns_snapshot()[0], 0);

            drop(held);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0]
                        && workers.tls_admission(0).in_flight_pending() == 0
                        && workers.tls_admission(1).in_flight_pending() == 0
                })
                .await
            );
        });
    }

    #[test]
    fn multi_worker_plain_http_stays_unstarved_under_tls_flood_and_recovers() {
        block_on(async {
            let fx = TempTlsCert::new("multi-flood");
            let plain_port = free_port();
            let tls_port = free_port();
            let redirect_port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  http_port {redirect_port}\n  max_connections_per_ip off\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                 http://localhost:{plain_port} {{\n  respond /ok \"ok\"\n}}\n\
                 https://localhost:{tls_port} {{\n  tls {} {}\n  respond /ok \"tls-ok\"\n}}\n",
                fx.cert_path.display(),
                fx.key_path.display()
            ));
            let workers = Arc::new(Workers::start_with_tls_limits(2, 4, 2).unwrap());
            let adm0 = workers.tls_admission(0);
            let adm1 = workers.tls_admission(1);
            let mut listeners = crate::listeners::Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Saturate active handshakes and pending slots across BOTH workers.
            let mut ch = Vec::new();
            {
                let mut conn = rustls::ClientConnection::new(
                    Arc::clone(&fx.client_h1),
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                )
                .unwrap();
                while conn.wants_write() {
                    conn.write_tls(&mut ch).unwrap();
                }
            }
            let mut stallers = Vec::new();
            for _ in 0..4 {
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                    .await
                    .unwrap();
                caph_http::io::write_all(&mut s, &ch).await.unwrap();
                stallers.push(s);
            }
            let mut flood = Vec::new();
            for _ in 0..28 {
                flood.push(
                    tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                        .await
                        .unwrap(),
                );
            }
            assert!(
                wait_until(Duration::from_secs(2), || {
                    adm0.available_pending() == 0 && adm1.available_pending() == 0
                })
                .await,
                "both workers must saturate pending cleanly: ({}, {})",
                adm0.available_pending(),
                adm1.available_pending()
            );
            assert!(adm0.in_flight_pending() <= 4 && adm1.in_flight_pending() <= 4);
            assert!(adm0.in_flight_handshakes() <= 2 && adm1.in_flight_handshakes() <= 2);

            // Plain HTTP must remain 100% unstarved across the flooded workers.
            let t0 = Instant::now();
            for _ in 0..48 {
                let body = tokio::time::timeout(Duration::from_secs(1), async {
                    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", plain_port))
                        .await
                        .unwrap();
                    caph_http::io::write_all(
                        &mut tcp,
                        b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    read_http1_body(&mut tcp).await
                })
                .await
                .expect("plain HTTP must never starve under multi worker TLS flood");
                assert_eq!(body, "ok");
            }
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "48 plain requests took {:?} under multi worker TLS flood",
                t0.elapsed()
            );

            // Release flood and confirm clean recovery of all counts and permits.
            drop(stallers);
            drop(flood);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    adm0.available_pending() == 4
                        && adm1.available_pending() == 4
                        && adm0.available_handshakes() == 2
                        && adm1.available_handshakes() == 2
                        && workers.active_conns_snapshot() == vec![0, 0]
                })
                .await,
                "workers must recover cleanly after flood: active={:?}, pending=({}, {}), hs=({}, {})",
                workers.active_conns_snapshot(),
                adm0.available_pending(),
                adm1.available_pending(),
                adm0.available_handshakes(),
                adm1.available_handshakes()
            );

            // Real HTTPS request succeeds immediately after recovery.
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                .await
                .unwrap();
            let mut tls = caph_tls::connect(
                tcp,
                Arc::clone(&fx.client_h1),
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            )
            .await
            .unwrap();
            caph_http::io::write_all(
                &mut tls,
                b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            assert_eq!(read_http1_body(&mut tls).await, "tls-ok");
            drop(tls);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0]
                })
                .await
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn worker_shutdown_drains_queued_handoffs_without_leaking_guards_or_permits() {
        let shared = shared_with_worker_id(
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  respond \"ok\"\n}\n",
        );
        let workers = Workers::start_with_tls_limits(2, 4, 2).unwrap();
        let balance = Arc::clone(workers.balance());

        // Briefly block worker 1's event loop so queued handoffs remain in
        // `handoff_rx` when shutdown begins.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        workers.handles().nth(1).unwrap().spawn(async move {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let _c1 = std::net::TcpStream::connect(addr).unwrap();
        let (s1, p1) = l.accept().unwrap();
        s1.set_nonblocking(true).unwrap();
        let _c2 = std::net::TcpStream::connect(addr).unwrap();
        let (s2, p2) = l.accept().unwrap();
        s2.set_nonblocking(true).unwrap();

        let caps = shared.admission.caps(&shared.current().config.global);
        let tls_permit = balance
            .slot(1)
            .tls_admission()
            .try_acquire_pending()
            .unwrap();
        balance
            .slot(1)
            .try_send(HandedOffConn {
                shared: Arc::clone(&shared),
                stream: s1,
                peer: p1,
                port: 8080,
                local_port: 8080,
                is_tls: false,
                accepted_at: Instant::now(),
                admitted: shared.admission.admit(p1.ip(), caps, false).unwrap(),
                conn: ConnGuard::with_worker(
                    Arc::clone(&shared),
                    Some(balance.slot(1).acquire_conn()),
                ),
                tls_permit: None,
            })
            .unwrap();
        balance
            .slot(1)
            .try_send(HandedOffConn {
                shared: Arc::clone(&shared),
                stream: s2,
                peer: p2,
                port: 8443,
                local_port: 8443,
                is_tls: true,
                accepted_at: Instant::now(),
                admitted: shared.admission.admit(p2.ip(), caps, false).unwrap(),
                conn: ConnGuard::with_worker(
                    Arc::clone(&shared),
                    Some(balance.slot(1).acquire_conn()),
                ),
                tls_permit: Some(tls_permit),
            })
            .unwrap();

        assert_eq!(balance.slot(1).active_conns(), 2);
        assert_eq!(shared.connections.load(Ordering::Relaxed), 2);
        assert_eq!(shared.admission.open(), 2);
        assert_eq!(balance.slot(1).tls_admission().in_flight_pending(), 1);

        // Signal stop via `Workers::drop` FIRST while worker 1 is still blocked
        // so `stopped` is guaranteed ready when worker 1 resumes and executes
        // the `handoff_rx.close()` + drain path deterministically.
        let unblocker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            let _ = release_tx.send(());
        });
        drop(workers);
        unblocker.join().unwrap();

        assert!(balance.slot(1).is_closed());
        assert_eq!(balance.slot(1).active_conns(), 0);
        assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
        assert_eq!(shared.admission.open(), 0);
        assert_eq!(balance.slot(1).tls_admission().in_flight_pending(), 0);
    }

    #[test]
    fn select_handoff_target_skips_full_channel_and_try_reserve_avoids_into_std_rollback() {
        use std::os::fd::AsRawFd;

        use crate::server::{TestHandoffResult, test_try_handoff_accepted};

        block_on(async {
            let shared = shared_with_worker_id(
                "{\n  access_log off\n}\nhttp://localhost:8080 {\n  respond \"ok\"\n}\n",
            );
            let caps = shared.admission.caps(&shared.current().config.global);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let (tx0, _rx0) = mpsc::channel(1);
            let (tx1, _rx1) = mpsc::channel(1);
            let (tx2, mut rx2) = mpsc::channel(1);
            let bal = WorkerBalance::new(vec![
                Arc::new(WorkerSlot::new(
                    Arc::new(TlsAdmission::with_limits(4, 2)),
                    tx0,
                )),
                Arc::new(WorkerSlot::new(
                    Arc::new(TlsAdmission::with_limits(4, 2)),
                    tx1,
                )),
                Arc::new(WorkerSlot::new(
                    Arc::new(TlsAdmission::with_limits(4, 2)),
                    tx2,
                )),
            ]);

            // Worker 0 load = 4, worker 1 load = 1 (channel FULL), worker 2 load = 2 (channel OPEN).
            let _w0: Vec<_> = (0..4).map(|_| bal.slot(0).acquire_conn()).collect();
            let _w1 = bal.slot(1).acquire_conn();
            let _w2a = bal.slot(2).acquire_conn();
            let _w2b = bal.slot(2).acquire_conn();

            // Hold the only slot on worker 1 so `capacity() == 0`.
            let _hold_w1 = bal.slot(1).try_reserve().unwrap();
            assert!(!bal.slot(1).has_handoff_capacity());
            assert!(bal.slot(2).has_handoff_capacity());

            // Must skip full worker 1 (load 1) and choose open worker 2 (load 2).
            assert_eq!(bal.select_handoff_target(0, 1, false), Some(2));
            assert_eq!(bal.select_handoff_target(0, 1, true), Some(2));

            // If worker 2's TLS pending is full while channel is open, `try_reserve`
            // succeeds and then drops cleanly on `ServeLocal` without calling `into_std`.
            let _p2: Vec<_> = (0..4)
                .map(|_| bal.slot(2).tls_admission().try_acquire_pending().unwrap())
                .collect();
            assert_eq!(bal.select_handoff_target(0, 1, true), None);
            assert!(bal.slot(2).has_handoff_capacity());
            drop(_p2);

            // Handoff to worker 2 fills worker 2's channel; next attempt sees both
            // peers full and falls back locally without `into_std()` / `from_std()`.
            let mut cursor = 1usize;
            let _c1 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s1, p1) = listener.accept().await.unwrap();
            let res1 = test_try_handoff_accepted(
                &bal,
                0,
                &mut cursor,
                &shared,
                s1,
                p1,
                8080,
                addr.port(),
                false,
                Instant::now(),
                shared.admission.admit(p1.ip(), caps, false).unwrap(),
                ConnGuard::new(Arc::clone(&shared)),
                None,
                None,
            );
            assert!(matches!(res1, TestHandoffResult::HandedOff));
            assert!(!bal.slot(2).has_handoff_capacity());

            let _c2 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s2, p2) = listener.accept().await.unwrap();
            let fd_before = s2.as_raw_fd();
            let res2 = test_try_handoff_accepted(
                &bal,
                0,
                &mut cursor,
                &shared,
                s2,
                p2,
                8080,
                addr.port(),
                false,
                Instant::now(),
                shared.admission.admit(p2.ip(), caps, false).unwrap(),
                ConnGuard::new(Arc::clone(&shared)),
                None,
                None,
            );
            match res2 {
                TestHandoffResult::ServeLocal {
                    stream,
                    admitted,
                    conn,
                    local_tls_permit,
                } => {
                    assert_eq!(stream.as_raw_fd(), fd_before);
                    assert!(local_tls_permit.is_none());
                    drop((stream, conn, admitted));
                }
                _ => panic!("expected ServeLocal when all peer channels are full"),
            }

            // Drain worker 2's queued handoff and confirm zero leaks.
            let queued = rx2.try_recv().unwrap();
            drop(queued);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn pre_handoff_admission_counts_queued_handoffs_rejects_before_handoff_and_survives_shutdown() {
        block_on(async {
            let port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  max_connections_per_ip 2\n}}\n\
                 http://localhost:{port} {{\n  module /who who\n}}\n"
            ));
            let workers = Arc::new(Workers::start(2).unwrap());
            let stop = attach_single_worker_listener(&workers, 0, &shared, port, false).await;

            // Pause worker 1's event loop so sockets handed off to worker 1 sit
            // queued in `handoff_rx` while we inspect admission / connection counts
            // and trigger `shared.begin_shutdown()`.
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            workers.handles().nth(1).unwrap().spawn(async move {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            });
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

            // Socket 1 stays local on worker 0; Socket 2 hands off to blocked worker 1.
            let mut c1 = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || {
                    workers.active_conns_snapshot() == vec![1, 0]
                })
                .await
            );
            let mut c2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || {
                    workers.active_conns_snapshot() == vec![1, 1]
                })
                .await,
                "second socket must hand off to worker 1 while worker 1 is blocked"
            );

            // Queued handoff MUST ALREADY be counted in `shared.connections` and
            // `shared.admission.open()` before worker 1 drains `handoff_rx`.
            assert_eq!(shared.connections.load(Ordering::Relaxed), 2);
            assert_eq!(shared.admission.open(), 2);

            // Sockets 3 and 4 exceed `max_connections_per_ip 2` and MUST be
            // refused on accepting worker 0 BEFORE handoff (never touching worker 1).
            let c3 = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let c4 = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || {
                    shared.admission.stats().refused_per_client >= 2
                })
                .await,
                "excess sockets must be refused immediately on the accepting worker"
            );
            assert_eq!(workers.active_conns_snapshot(), vec![1, 1]);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 2);
            assert_eq!(shared.admission.open(), 2);
            drop((c3, c4));

            // Trigger graceful shutdown (`SIGTERM` / `caph upgrade`) WHILE Socket 2
            // is STILL sitting unread in worker 1's `handoff_rx`.
            shared.begin_shutdown();
            assert_eq!(
                shared.connections.load(Ordering::Relaxed),
                2,
                "shutdown drain loop must still see queued handoffs in shared.connections"
            );

            // Write request on queued Socket 2 and unblock worker 1: it MUST be
            // served cleanly with `Connection: close` rather than dropped unread.
            caph_http::io::write_all(&mut c2, b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let _ = release_tx.send(());

            let mut resp2 = Vec::new();
            while tokio::time::timeout(
                Duration::from_secs(2),
                caph_http::io::read_buf(&mut c2, &mut resp2),
            )
            .await
            .expect("queued handoff must be served and closed cleanly after begin_shutdown")
            .unwrap()
                > 0
            {}
            let text2 = String::from_utf8_lossy(&resp2);
            assert!(
                text2.starts_with("HTTP/1.1 200")
                    && text2.to_ascii_lowercase().contains("connection: close")
                    && text2.ends_with("\r\n\r\n1"),
                "expected 200 Connection: close from worker 1 on queued handoff, got: {text2:?}"
            );
            drop(c2);

            // Socket 1 also finishes cleanly with Connection: close.
            caph_http::io::write_all(&mut c1, b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut resp1 = Vec::new();
            while tokio::time::timeout(
                Duration::from_secs(2),
                caph_http::io::read_buf(&mut c1, &mut resp1),
            )
            .await
            .unwrap()
            .unwrap()
                > 0
            {}
            assert!(String::from_utf8_lossy(&resp1).ends_with("\r\n\r\n0"));
            drop(c1);

            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0]
                        && shared.connections.load(Ordering::Relaxed) == 0
                        && shared.admission.open() == 0
                })
                .await,
                "all counts must return to zero after graceful drain"
            );
            stop.send_replace(true);
        });
    }

    #[test]
    fn locally_tls_saturated_worker_forwards_new_tls_accepts_to_idle_peer() {
        block_on(async {
            // 1. Unit check: realistic `active >= pending` semantics (every
            //    handshaking TLS socket already holds a WorkerConnGuard).
            //    TLS target selection breaks total load ties `(active, pending)`
            //    in favor of lower `pending` without double counting pending
            //    handshakes 2x, and never turns a loaded peer into a magnet.
            {
                let (tx0, _rx0) = mpsc::channel(4);
                let (tx1, _rx1) = mpsc::channel(4);
                let bal = WorkerBalance::new(vec![
                    Arc::new(WorkerSlot::new(
                        Arc::new(TlsAdmission::with_limits(4, 2)),
                        tx0,
                    )),
                    Arc::new(WorkerSlot::new(
                        Arc::new(TlsAdmission::with_limits(4, 2)),
                        tx1,
                    )),
                ]);
                // Worker 0: 1 handshaking TLS socket -> (active=1, pending=1).
                // Worker 1: 1 established socket -> (active=1, pending=0).
                let _w0_active = bal.slot(0).acquire_conn();
                let _w0_pending = bal.slot(0).tls_admission().try_acquire_pending().unwrap();
                let _w1_tied = bal.slot(1).acquire_conn();
                assert_eq!(
                    bal.select_handoff_target(0, 1, false),
                    None,
                    "plain HTTP sees equal active_conns (1 == 1)"
                );
                assert_eq!(
                    bal.select_handoff_target(0, 1, true),
                    Some(1),
                    "TLS breaks tied total load (1, 0) < (1, 1) in favor of 0 pending"
                );
                // Add 1 more established socket to worker 1 -> (active=2, pending=0).
                // With zero 2x pending double count, (2, 0) > (1, 1) keeps locally!
                let _w1_second = bal.slot(1).acquire_conn();
                assert_eq!(
                    bal.select_handoff_target(0, 1, true),
                    None,
                    "TLS must NOT double count pending: (2, 0) > (1, 1) keeps locally"
                );
            }

            // 2. End-to-end 2-worker test: attach TLS + plain listeners ONLY to
            //    worker 0, saturate worker 0's local TLS pending pool (2/2),
            //    and prove new HTTPS connections accepted on worker 0 forward
            //    straight to idle worker 1 instead of stalling!
            let fx = TempTlsCert::new("sat-peer-fwd");
            let plain_port = free_port();
            let tls_port = free_port();
            let redirect_port = free_port();
            let shared = shared_with_worker_id(&format!(
                "{{\n  access_log off\n  http_port {redirect_port}\n  max_connections_per_ip off\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                 http://localhost:{plain_port} {{\n  module /who who\n}}\n\
                 https://localhost:{tls_port} {{\n  tls {} {}\n  module /who who\n}}\n",
                fx.cert_path.display(),
                fx.key_path.display()
            ));
            let workers = Arc::new(Workers::start_with_tls_limits(2, 2, 1).unwrap());
            let adm0 = workers.tls_admission(0);
            let adm1 = workers.tls_admission(1);

            // Saturate worker 0's local TLS pending permits completely (2/2)
            // before attaching listeners so worker 0 is deterministically at
            // 0/2 free local permits while worker 1 stays 100% idle (2/2 free).
            let held0_a = adm0.try_acquire_pending().unwrap();
            let held0_b = adm0.try_acquire_pending().unwrap();
            assert_eq!(adm0.available_pending(), 0);
            assert_eq!(adm1.available_pending(), 2);

            let stop_plain =
                attach_single_worker_listener(&workers, 0, &shared, plain_port, false).await;
            let stop_tls =
                attach_single_worker_listener(&workers, 0, &shared, tls_port, true).await;

            // Real HTTPS requests arriving on worker 0's listener MUST be
            // accepted via peer reservation and served by worker 1!
            for _ in 0..4 {
                let body = tokio::time::timeout(Duration::from_secs(2), async {
                    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                        .await
                        .unwrap();
                    let mut tls = caph_tls::connect(
                        tcp,
                        Arc::clone(&fx.client_h1),
                        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    )
                    .await
                    .unwrap();
                    caph_http::io::write_all(
                        &mut tls,
                        b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    read_http1_body(&mut tls).await
                })
                .await
                .expect("locally TLS saturated worker must forward new TLS accepts to idle peer");
                assert_eq!(
                    body, "1",
                    "forwarded TLS connection must be served by idle peer worker 1"
                );
            }

            // Now saturate worker 1 too (BOTH workers TLS saturated): new TLS
            // connection pauses cleanly, plain HTTP on worker 0 stays unstarved!
            let held1_a = adm1.try_acquire_pending().unwrap();
            let held1_b = adm1.try_acquire_pending().unwrap();
            assert_eq!(adm1.available_pending(), 0);

            let paused_tls = tokio::spawn({
                let client_cfg = Arc::clone(&fx.client_h1);
                async move {
                    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
                        .await
                        .unwrap();
                    let mut tls = caph_tls::connect(
                        tcp,
                        client_cfg,
                        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    )
                    .await
                    .unwrap();
                    caph_http::io::write_all(
                        &mut tls,
                        b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    read_http1_body(&mut tls).await
                }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !paused_tls.is_finished(),
                "TLS accept must pause when both local and peer workers are TLS saturated"
            );

            // Plain HTTP on worker 0 stays unstarved while all TLS workers are saturated.
            let plain_body = tokio::time::timeout(Duration::from_secs(1), async {
                let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", plain_port))
                    .await
                    .unwrap();
                caph_http::io::write_all(
                    &mut tcp,
                    b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                read_http1_body(&mut tcp).await
            })
            .await
            .expect("plain HTTP must stay unstarved when all workers are TLS saturated");
            assert!(plain_body == "0" || plain_body == "1");

            // Release ONLY worker 1 permits while keeping worker 0 completely
            // saturated (`held0_a`, `held0_b` still held!) -> worker 0's paused
            // accept root MUST wake immediately via `peer_tls_notify` (well
            // under TICK = 5s) and forward `paused_tls` to worker 1!
            drop((held1_a, held1_b));
            let woke_body = tokio::time::timeout(Duration::from_secs(1), paused_tls)
                .await
                .expect("paused TLS client must wake promptly when peer worker 1 frees permits while worker 0 stays full")
                .unwrap();
            assert_eq!(
                woke_body, "1",
                "woken paused TLS client must be served by peer worker 1 while worker 0 remains saturated"
            );
            drop((held0_a, held0_b));

            assert!(
                wait_until(Duration::from_secs(2), || {
                    workers.active_conns_snapshot() == vec![0, 0]
                        && adm0.available_pending() == 2
                        && adm1.available_pending() == 2
                        && adm0.available_handshakes() == 1
                        && adm1.available_handshakes() == 1
                })
                .await
            );
            stop_plain.send_replace(true);
            stop_tls.send_replace(true);
        });
    }

    #[test]
    fn peer_handoff_drain_wakes_paused_tls_accept_root_without_stale_full_snapshot() {
        use std::future::Future;
        use std::sync::atomic::AtomicBool;
        use std::task::{Context, Wake, Waker};

        struct FlagWaker(AtomicBool);
        impl Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        block_on(async {
            let shared = shared_with_worker_id(
                "{\n  access_log off\n  max_connections_per_ip off\n}\n\
                 http://localhost:8080 {\n  module /who who\n}\n",
            );
            let (tx0, _rx0) = mpsc::channel(1);
            let (tx1, rx1) = mpsc::channel(1);
            let adm0 = Arc::new(TlsAdmission::with_limits(1, 1));
            let adm1 = Arc::new(TlsAdmission::with_limits(2, 1));
            let bal = Arc::new(WorkerBalance::new(vec![
                Arc::new(WorkerSlot::new(Arc::clone(&adm0), tx0)),
                Arc::new(WorkerSlot::new(Arc::clone(&adm1), tx1)),
            ]));

            // Worker 0 is locally TLS-saturated; worker 1 has free TLS permits
            // but its handoff channel (cap 1) is filled with one real handed-off
            // TCP connection BEFORE worker 1's accept root drains it.
            let _held0 = adm0.try_acquire_pending().unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _client_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (srv_tcp, peer) = listener.accept().await.unwrap();
            let global = &shared.current().config.global;
            let caps = shared.admission.caps(global);
            let admitted = shared.admission.admit(peer.ip(), caps, true).unwrap();
            let mut conn_guard = ConnGuard::new(Arc::clone(&shared));
            conn_guard.attach_worker(bal.slot(1).acquire_conn());
            bal.slot(1)
                .try_send(HandedOffConn {
                    shared: Arc::clone(&shared),
                    stream: srv_tcp.into_std().unwrap(),
                    peer,
                    port: addr.port(),
                    local_port: addr.port(),
                    is_tls: false,
                    accepted_at: Instant::now(),
                    admitted,
                    conn: conn_guard,
                    tls_permit: None,
                })
                .unwrap();
            assert!(!bal.slot(1).has_handoff_capacity());
            let mut cursor = 1usize;
            assert!(
                bal.try_reserve_peer_tls_handoff(0, &mut cursor).is_none(),
                "full peer handoff channel must block peer TLS reservation"
            );

            // Worker 0 registers its peer waiter and rechecks peers -> still None.
            let flag = Arc::new(FlagWaker(AtomicBool::new(false)));
            let waker = Waker::from(Arc::clone(&flag));
            let mut cx = Context::from_waker(&waker);
            let waiter = bal.peer_tls_notify().register_waiter(&mut cx);
            assert!(bal.try_reserve_peer_tls_handoff(0, &mut cursor).is_none());

            // Drive worker 1's REAL `run_worker_accept_root` once so its own
            // `drain_handoff_rx` branch drains the queued socket and triggers
            // `balance.notify_peer_tls_capacity()` (zero manual notification!).
            let (_cmd1_tx, cmd1_rx) = mpsc::unbounded_channel();
            let (stop1_tx, stop1_rx) = oneshot::channel();
            let mut root1 = Box::pin(crate::server::run_worker_accept_root(
                1,
                cmd1_rx,
                stop1_rx,
                Arc::clone(&bal),
                rx1,
            ));
            let noop = Waker::noop();
            let mut root_cx = Context::from_waker(noop);
            let _ = root1.as_mut().poll(&mut root_cx);

            assert!(
                flag.0.load(Ordering::SeqCst),
                "real run_worker_accept_root handoff drain must wake paused peer TLS accept root"
            );
            let res = bal.try_reserve_peer_tls_handoff(0, &mut cursor).expect(
                "peer TLS reservation must succeed once run_worker_accept_root drains channel",
            );
            assert_eq!(res.target_idx, 1);
            drop(res);
            drop(waiter);
            assert_eq!(bal.peer_tls_notify().waiter_count(), 0);
            let _ = stop1_tx.send(());
            let _ = root1.await;
        });
    }

    #[test]
    fn tls_handoff_prevents_magnet_skew_while_preserving_stage1_flood_skip() {
        let mut slots = Vec::new();
        let mut _rxs = Vec::new();
        for _ in 0..3 {
            let (tx, rx) = mpsc::channel(4);
            slots.push(Arc::new(WorkerSlot::new(
                Arc::new(TlsAdmission::with_limits(2, 1)),
                tx,
            )));
            _rxs.push(rx);
        }
        let bal = WorkerBalance::new(slots);

        // Realistic `active >= pending` model (every handshaking TLS socket
        // already holds a WorkerConnGuard):
        // Worker 0: 1 handshaking TLS socket -> key (active=1, pending=1).
        // Worker 1: 10 established sockets -> key (active=10, pending=0).
        // Worker 2: 1 handshaking TLS socket -> key (active=1, pending=1).
        let _w0_active = bal.slot(0).acquire_conn();
        let _w0_p1 = bal.slot(0).tls_admission().try_acquire_pending().unwrap();
        let _w1_active: Vec<_> = (0..10).map(|_| bal.slot(1).acquire_conn()).collect();
        let _w2_active = bal.slot(2).acquire_conn();
        let _w2_p1 = bal.slot(2).tls_admission().try_acquire_pending().unwrap();

        // (active=10, pending=0) MUST NEVER beat (active=1, pending=1).
        assert_eq!(
            bal.select_handoff_target(0, 1, true),
            None,
            "(10, 0) must never beat (1, 1) under total plus pending TLS balancing"
        );

        // When worker 0 adds 1 established socket (active=2, pending=1),
        // it chooses worker 2 (active=1, pending=1), NOT worker 1 (active=10, pending=0).
        let _w0_active2 = bal.slot(0).acquire_conn();
        assert_eq!(
            bal.select_handoff_target(0, 1, true),
            Some(2),
            "must select (active=1, pending=1) over (active=10, pending=0)"
        );

        // Stage 1 flood saturation on worker 2 (`available_pending() == 0`):
        // worker 2 must be strictly skipped even though its active count is lower!
        let _w2_active2 = bal.slot(2).acquire_conn();
        let _w2_p2 = bal.slot(2).tls_admission().try_acquire_pending().unwrap();
        assert_eq!(bal.slot(2).tls_admission().available_pending(), 0);
        // Under normal selection, worker 0 (2, 1) still keeps locally rather than
        // handing off to (10, 0), and skips saturated worker 2.
        assert_eq!(bal.select_handoff_target(0, 1, true), None);

        // Under local Stage 1 saturation on worker 0 (`available_pending() == 0`),
        // `try_reserve_peer_tls_handoff` MUST strictly skip saturated worker 2 and
        // route to non saturated worker 1.
        let _w0_active3 = bal.slot(0).acquire_conn();
        let _w0_p2 = bal.slot(0).tls_admission().try_acquire_pending().unwrap();
        assert_eq!(bal.slot(0).tls_admission().available_pending(), 0);
        let mut cursor = 2usize; // start directly on saturated worker 2
        let res = bal
            .try_reserve_peer_tls_handoff(0, &mut cursor)
            .expect("must route to non saturated peer worker 1");
        assert_eq!(
            res.target_idx, 1,
            "Stage 1 flood saturation must skip saturated worker 2 and pick worker 1"
        );
        drop(res);

        // With two non saturated peers under Stage 1 flood saturation,
        // `try_reserve_peer_tls_handoff` prioritizes least pending first, then total.
        drop((_w2_p2, _w2_active2));
        // Now worker 1 has (pending=0, active=10) and worker 2 has (pending=1, active=1).
        let mut cursor2 = 2usize;
        let res2 = bal
            .try_reserve_peer_tls_handoff(0, &mut cursor2)
            .expect("must pick peer with lowest pending under Stage 1 saturation");
        assert_eq!(
            res2.target_idx, 1,
            "under Stage 1 saturation, least pending (0, 10) beats (1, 1)"
        );
        drop(res2);
    }

    #[test]
    fn pinned_workers_do_not_inflate_cache_budget_and_blocking_threads_restore_full_affinity() {
        let allowed = caph_sys::allowed_cpus();
        assert!(!allowed.is_empty());

        // 1. Pinned worker pool (`count = 16`): even when the worker thread pins
        //    itself to a single CPU (so `available_parallelism()` reports 1),
        //    `worker_cache_budget()` uses the true multi worker count (128 MiB / 16 = 8 MiB),
        //    NOT the inflated 16 MiB cap!
        let workers_16 = Workers::start(16).unwrap();
        let target_cpu = allowed[0];
        let (tx, rx) = std::sync::mpsc::channel();
        workers_16.handles().next().unwrap().spawn(async move {
            caph_sys::pin_current_thread_to_cpu(target_cpu).unwrap();
            let seen_avail = std::thread::available_parallelism().map_or(0, usize::from);
            let budget = crate::files::worker_cache_budget();
            let _ = tx.send((seen_avail, budget));
        });
        let (seen_avail, budget_16) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            seen_avail, 1,
            "pinned worker thread observes 1 CPU via available_parallelism"
        );
        assert_eq!(
            budget_16,
            8 * 1024 * 1024,
            "pinned 16 worker pool must keep 8 MiB per worker (128 MiB / 16), never inflate to 16 MiB"
        );
        drop(workers_16);

        // 2. Real `pin_workers == true` pool (`count == allowed.len()` when > 1):
        //    worker event loop thread is pinned to 1 CPU, while Tokio `spawn_blocking`
        //    threads restore the full inherited cpuset via `on_thread_start`, AND
        //    `worker_cache_budget()` uses `allowed.len()`.
        if allowed.len() > 1 {
            let expected_budget =
                ((128 * 1024 * 1024) / allowed.len()).clamp(2 * 1024 * 1024, 16 * 1024 * 1024);
            let workers = Workers::start(allowed.len()).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            workers.handles().next().unwrap().spawn(async move {
                let worker_cpus = caph_sys::allowed_cpus();
                let budget = crate::files::worker_cache_budget();
                let blocking_cpus = tokio::task::spawn_blocking(caph_sys::allowed_cpus)
                    .await
                    .unwrap();
                let _ = tx.send((worker_cpus, blocking_cpus, budget));
            });
            let (worker_cpus, blocking_cpus, budget) =
                rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(
                worker_cpus,
                vec![allowed[0]],
                "worker 0 event loop thread must be pinned to allowed[0]"
            );
            assert_eq!(
                blocking_cpus, allowed,
                "spawn_blocking thread must restore the full inherited CPU affinity mask"
            );
            assert_eq!(
                budget, expected_budget,
                "pinned worker cache budget must match 128 MiB / N clamped 2..16 MiB"
            );
            drop(workers);
        }
    }
}
