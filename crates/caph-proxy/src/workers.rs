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

use std::{cell::Cell, io, thread, time::Duration};

use tokio::{runtime::Handle, sync::oneshot};

/// Blocking threads allowed per worker runtime, avoiding tokio's 512 default
/// multiplying across every core.
const MAX_BLOCKING_THREADS: usize = 64;
/// Bound how long worker teardown waits on stuck `spawn_blocking` tasks so
/// shutdown cannot hang past the process grace window.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

thread_local! {
    static INDEX: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The worker running on this thread, if any.
pub fn current() -> Option<usize> {
    INDEX.with(Cell::get)
}

struct Worker {
    handle: Handle,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

pub struct Workers {
    workers: Vec<Worker>,
}

impl Workers {
    /// Starts `count` worker threads, each running until [`Workers`] drops.
    pub fn start(count: usize) -> io::Result<Workers> {
        let mut workers = Vec::with_capacity(count);
        for index in 0..count {
            let (ready, handle) = std::sync::mpsc::channel();
            let (stop, stopped) = oneshot::channel::<()>();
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
                    let _ = ready.send(Ok(runtime.handle().clone()));
                    // Spawned tasks run while this waits; bounded teardown
                    // afterwards cancels async tasks and refuses to block
                    // forever on stuck blocking threads.
                    runtime.block_on(async {
                        let _ = stopped.await;
                    });
                    runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
                })?;
            let handle = handle
                .recv()
                .map_err(|_| io::Error::other("worker thread died at start"))??;
            workers.push(Worker {
                handle,
                stop: Some(stop),
                thread: Some(thread),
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
}
