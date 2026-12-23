//! Thread-per-core workers, as nginx and Envoy run: one thread per core,
//! each with its own single-threaded tokio runtime and its own
//! `SO_REUSEPORT` socket per port. The kernel spreads new connections over
//! the sockets; each connection, its HTTP/2 streams and its upstream
//! connections then live on one thread, so no request wakes another thread.
//! On a multi-threaded work-stealing runtime those wakeups were 0.84 futex
//! calls per request, about a tenth of the CPU a request costs.
//!
//! Shared state (config, certificates, upstream health, admission) is
//! already `Send + Sync`; what must not cross threads is a socket's
//! registration, so pooled upstream connections are kept per worker
//! (`upstream::Upstream::checkout` uses [`current`]). Control work (ACME,
//! the admin socket, the watchdog, QUIC) stays on the main runtime.

use std::{cell::Cell, io, sync::Arc, thread, time::Duration};

use tokio::{
    net::TcpListener,
    runtime::Handle,
    sync::{mpsc, oneshot, watch},
};

use crate::{
    runtime::Shared,
    tls_admission::{TLS_HANDSHAKE_MAX, TLS_PENDING_MAX, TlsAdmission},
};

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
    static ACTIVE_CONNS: Cell<usize> = const { Cell::new(0) };
    static SHED_WATERMARK: Cell<usize> = const { Cell::new(KEEP_ALIVE_SHED_WATERMARK) };
}

/// The worker running on this thread, if any.
pub fn current() -> Option<usize> {
    INDEX.with(Cell::get)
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
    #[cfg(test)]
    tls_admission: Arc<TlsAdmission>,
}

pub struct Workers {
    workers: Vec<Worker>,
}

impl Workers {
    /// Starts `count` worker threads, each running until [`Workers`] drops.
    pub fn start(count: usize) -> io::Result<Workers> {
        Self::start_with_tls_limits_inner(count, TLS_PENDING_MAX, TLS_HANDSHAKE_MAX)
    }

    #[cfg(test)]
    pub(crate) fn start_with_tls_limits(
        count: usize,
        pending: usize,
        handshakes: usize,
    ) -> io::Result<Workers> {
        Self::start_with_tls_limits_inner(count, pending, handshakes)
    }

    fn start_with_tls_limits_inner(
        count: usize,
        pending: usize,
        handshakes: usize,
    ) -> io::Result<Workers> {
        let mut workers = Vec::with_capacity(count);
        for index in 0..count {
            let (ready, handle) = std::sync::mpsc::channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<WorkerCmd>();
            let (stop, stopped) = oneshot::channel::<()>();
            // Instantiate one independent `Arc<TlsAdmission>` per worker
            // thread (never global across workers) so every TLS listener on
            // this worker shares its local cap with zero cross-core contention.
            let tls_admission = Arc::new(TlsAdmission::with_limits(pending, handshakes));
            let worker_tls_admission = Arc::clone(&tls_admission);
            let thread = thread::Builder::new()
                .name(format!("caph-w{index}"))
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .max_blocking_threads(MAX_BLOCKING_THREADS)
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(e) => {
                            let _ = ready.send(Err(e));
                            return;
                        }
                    };
                    INDEX.with(|i| i.set(Some(index)));
                    ACTIVE_CONNS.with(|c| c.set(0));
                    SHED_WATERMARK.with(|w| w.set(KEEP_ALIVE_SHED_WATERMARK));
                    let _ = ready.send(Ok(runtime.handle().clone()));
                    // Drive worker TCP accept loops directly inside the
                    // `block_on` root future so Tokio `current_thread` polls
                    // them every `event_interval` (61 tasks) ahead of
                    // `core.tasks`, preventing accept FIFO starvation under
                    // heavy connection floods. Bounded teardown afterwards
                    // cancels async tasks and refuses to block forever on
                    // stuck blocking threads.
                    runtime.block_on(crate::server::run_worker_accept_root(
                        index,
                        cmd_rx,
                        stopped,
                        worker_tls_admission,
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
                #[cfg(test)]
                tls_admission,
            });
        }
        Ok(Workers { workers })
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
        Arc::clone(&self.workers[index].tls_admission)
    }

    /// Constructs a synthetic worker set backed by caller-owned command
    /// channels so listener startup failure and timeout paths can be tested
    /// deterministically without spawning extra threads.
    #[cfg(test)]
    pub(crate) fn with_test_cmd_channels(
        handle: Handle,
        cmds: Vec<mpsc::UnboundedSender<WorkerCmd>>,
    ) -> Workers {
        Workers {
            workers: cmds
                .into_iter()
                .map(|cmd| Worker {
                    handle: handle.clone(),
                    cmd,
                    stop: None,
                    thread: None,
                    tls_admission: Arc::new(TlsAdmission::new()),
                })
                .collect(),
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
}
