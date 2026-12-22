//! Keeps long-lived background tasks alive.
//!
//! [`supervise`] runs a task from a factory, one instance at a time. A normal
//! return ends supervision (a stopped listener, or shutdown). A panic is
//! recorded in the task registry and the anomaly registry, then the task is
//! started again after a backoff (1, 5, 30, then 60 seconds, reset after ten
//! quiet minutes). Without this, a panic in the ACME manager would stop
//! renewals for the life of the process while everything else looked fine,
//! and a panic in an accept loop would leave its port unanswered.
//!
//! Only tasks whose state survives a restart are supervised: listeners keep
//! their bound socket (the factory clones an `Arc`), and the ACME manager keeps
//! its state in the shared `Manager`. Per-connection tasks are deliberately
//! not supervised: one bad request must only lose itself.

use std::{
    any::Any,
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use caph_http::io::{Either, race};
use caph_obs::{
    tasks::{self, Heartbeat, State},
    trace::{Blame, anomaly},
};
use tokio::{sync::watch, task::JoinHandle};

/// Waits before successive restarts; the last one repeats.
pub const BACKOFF: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
/// A run this long counts as healthy and resets the backoff.
const STABLE: Duration = Duration::from_secs(10 * 60);
/// How often event-driven loops beat when nothing happens.
pub const TICK: Duration = Duration::from_secs(30);
/// Heartbeat budget for event-driven loops (accept loops, endpoints).
pub const LOOP_BUDGET: Duration = Duration::from_secs(5 * 60);

/// Runs `factory`'s task under supervision. The handle finishes when the task
/// returns normally or is cancelled.
pub fn supervise<F, Fut>(name: impl Into<String>, budget: Duration, factory: F) -> JoinHandle<()>
where
    F: FnMut(Heartbeat) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    supervise_with(name, budget, BACKOFF, factory)
}

/// Aborts the supervised inner task if the outer supervisor handle is aborted
/// or dropped, preventing orphaned background tasks from outliving shutdown,
/// reload mode switches, or handover.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Marks the registered task as [`State::Stopped`] however the supervisor
/// exits (normal return, cancellation, or unwind).
struct StopOnDrop(Arc<tasks::Task>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.set_state(State::Stopped);
    }
}

/// A supervised task whose caller can cancel it and wait until both the
/// supervisor loop and any running inner task have finished dropping (for
/// instance so bound sockets are released before returning).
pub struct Supervised {
    handle: JoinHandle<()>,
    cancel: watch::Sender<bool>,
}

impl Supervised {
    /// Returns `true` once the supervisor task has already exited.
    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Waits until the task exits cleanly before `deadline`; if it has not
    /// exited by then (e.g. sleeping in crash backoff or still running),
    /// signals cancellation so the supervisor aborts AND awaits its inner
    /// task before returning.
    pub async fn await_or_cancel(mut self, deadline: Instant) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if tokio::time::timeout(remaining, &mut self.handle)
            .await
            .is_err()
        {
            self.cancel.send_replace(true);
            let _ = (&mut self.handle).await;
        }
    }
}

/// Runs `factory`'s task under supervision with an explicit cancel+join handle.
pub fn supervise_stoppable<F, Fut>(
    name: impl Into<String>,
    budget: Duration,
    factory: F,
) -> Supervised
where
    F: FnMut(Heartbeat) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    supervise_stoppable_with(name, budget, BACKOFF, factory)
}

/// [`supervise_stoppable`] with an explicit backoff, for tests.
pub fn supervise_stoppable_with<F, Fut>(
    name: impl Into<String>,
    budget: Duration,
    backoff: &'static [Duration],
    factory: F,
) -> Supervised
where
    F: FnMut(Heartbeat) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (cancel, cancelled) = watch::channel(false);
    let handle = supervise_loop(name, budget, backoff, Some(cancelled), factory);
    Supervised { handle, cancel }
}

/// [`supervise`] with an explicit backoff, for tests.
pub fn supervise_with<F, Fut>(
    name: impl Into<String>,
    budget: Duration,
    backoff: &'static [Duration],
    factory: F,
) -> JoinHandle<()>
where
    F: FnMut(Heartbeat) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    supervise_loop(name, budget, backoff, None, factory)
}

fn supervise_loop<F, Fut>(
    name: impl Into<String>,
    budget: Duration,
    backoff: &'static [Duration],
    mut cancel: Option<watch::Receiver<bool>>,
    mut factory: F,
) -> JoinHandle<()>
where
    F: FnMut(Heartbeat) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let task = tasks::register(name, budget);
    tokio::spawn(async move {
        let _stop = StopOnDrop(Arc::clone(&task));
        let mut attempt = 0usize;
        loop {
            if cancel
                .as_mut()
                .is_some_and(|flag| *flag.borrow_and_update())
            {
                break;
            }
            task.set_state(State::Running);
            let started = Instant::now();
            let mut inner = AbortOnDrop(tokio::spawn(factory(task.heartbeat())));
            // Cancel safety: `race` borrows `&mut inner.0`, so when `cancel`
            // wins we retain the handle and explicitly abort + await it so the
            // inner task has dropped before this supervisor exits.
            match race(&mut inner.0, wait_cancel(&mut cancel)).await {
                Either::Left(Ok(())) => break,
                Either::Left(Err(error)) if error.is_panic() => {
                    if started.elapsed() >= STABLE {
                        attempt = 0;
                    }
                    let wait = backoff[attempt.min(backoff.len() - 1)];
                    attempt += 1;
                    let message = panic_message(error.into_panic());
                    task.crashed(&message);
                    // The panic hook has already logged the location and
                    // backtrace; this names the task and what happens next.
                    anomaly(
                        Blame::Ours,
                        &format!("task crashed: {}", task.name()),
                        &format!("{message}; restarting in {}s", wait.as_secs()),
                        None,
                    );
                    if matches!(
                        race(tokio::time::sleep(wait), wait_cancel(&mut cancel)).await,
                        Either::Right(())
                    ) {
                        break;
                    }
                }
                Either::Left(Err(_)) => break, // cancelled
                Either::Right(()) => {
                    inner.0.abort();
                    let _ = (&mut inner.0).await;
                    break;
                }
            }
        }
    })
}

async fn wait_cancel(flag: &mut Option<watch::Receiver<bool>>) {
    let Some(flag) = flag.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            // Dropping a `Supervised` handle without calling `await_or_cancel`
            // (e.g. graceful shutdown letting connections drain) must not
            // force-abort the running task.
            std::future::pending::<()>().await;
        }
    }
}

fn panic_message(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(non-string panic payload)".to_owned())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    const FAST: &[Duration] = &[Duration::from_millis(1)];

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn row(name: &str) -> tasks::TaskStat {
        tasks::snapshot()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap()
    }

    #[test]
    fn a_panicking_task_is_restarted_until_it_returns() {
        block_on(async {
            let runs = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&runs);
            let handle = supervise_with("test flaky", Duration::from_secs(60), FAST, move |_| {
                let run = counter.fetch_add(1, Ordering::SeqCst);
                async move {
                    if run < 2 {
                        panic!("crash number {run}");
                    }
                }
            });
            // Keep the registry entry alive long enough to read it.
            handle.await.unwrap();
            assert_eq!(runs.load(Ordering::SeqCst), 3, "two crashes, one clean run");
        });
    }

    #[test]
    fn the_registry_shows_restarts_and_the_last_crash() {
        block_on(async {
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let runs = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&runs);
            let handle = supervise_with("test visible", Duration::from_secs(60), FAST, move |_| {
                let run = counter.fetch_add(1, Ordering::SeqCst);
                let mut stop = stop_rx.clone();
                async move {
                    if run == 0 {
                        panic!("first run fails");
                    }
                    let _ = stop.wait_for(|stopped| *stopped).await;
                }
            });
            while runs.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let stat = row("test visible");
            assert_eq!((stat.state, stat.restarts), (State::Running, 1));
            assert_eq!(stat.last_crash.unwrap().1, "first run fails");
            stop_tx.send_replace(true);
            handle.await.unwrap();
        });
    }

    #[test]
    fn aborting_an_active_supervised_task_aborts_its_inner_task_and_sets_stopped() {
        use std::sync::atomic::AtomicBool;
        struct FlagOnDrop(Arc<AtomicBool>);
        impl Drop for FlagOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        block_on(async {
            let name = "test abort active";
            let dropped = Arc::new(AtomicBool::new(false));
            let dropped_inner = Arc::clone(&dropped);
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
            let handle = supervise_with(name, Duration::from_secs(60), FAST, move |beat| {
                let dropped = Arc::clone(&dropped_inner);
                let started_tx = Arc::clone(&started_tx);
                async move {
                    let _guard = FlagOnDrop(dropped);
                    if let Some(tx) = started_tx.lock().unwrap().take() {
                        let _ = tx.send(beat.clone());
                    }
                    std::future::pending::<()>().await;
                }
            });
            // Holding a cloned Heartbeat lets us observe the state transition
            // to Stopped before releasing it and verifying registry removal.
            let held_beat = started_rx.await.unwrap();
            assert_eq!(row(name).state, State::Running);
            handle.abort();
            let err = handle.await.unwrap_err();
            assert!(err.is_cancelled());
            for _ in 0..16 {
                if dropped.load(Ordering::SeqCst) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                dropped.load(Ordering::SeqCst),
                "inner task must be aborted when supervisor is aborted"
            );
            assert_eq!(row(name).state, State::Stopped);
            drop(held_beat);
            assert!(
                tasks::snapshot().iter().all(|t| t.name != name),
                "aborted task must unregister once dropped"
            );
        });
    }

    #[test]
    fn aborting_during_crash_backoff_sets_stopped_and_never_restarts() {
        const LONG_BACKOFF: &[Duration] = &[Duration::from_secs(60)];
        block_on(async {
            let name = "test abort backoff";
            let runs = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&runs);
            let (beat_tx, beat_rx) = tokio::sync::oneshot::channel();
            let beat_tx = Arc::new(std::sync::Mutex::new(Some(beat_tx)));
            let handle = supervise_with(name, Duration::from_secs(60), LONG_BACKOFF, move |beat| {
                let run = counter.fetch_add(1, Ordering::SeqCst);
                let beat_tx = Arc::clone(&beat_tx);
                async move {
                    if let Some(tx) = beat_tx.lock().unwrap().take() {
                        let _ = tx.send(beat);
                    }
                    if run == 0 {
                        panic!("intentional crash for backoff abort");
                    }
                }
            });
            let held_beat = beat_rx.await.unwrap();
            while row(name).state != State::Restarting {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let started = Instant::now();
            handle.abort();
            let err = handle.await.unwrap_err();
            assert!(err.is_cancelled());
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "aborting in backoff must not wait out backoff"
            );
            assert_eq!(runs.load(Ordering::SeqCst), 1);
            assert_eq!(row(name).state, State::Stopped);
            drop(held_beat);
            assert!(tasks::snapshot().iter().all(|t| t.name != name));
        });
    }

    #[test]
    fn stoppable_await_or_cancel_joins_inner_task_before_returning() {
        use std::sync::atomic::AtomicBool;
        struct FlagOnDrop(Arc<AtomicBool>);
        impl Drop for FlagOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        block_on(async {
            let name = "test stoppable join";
            let dropped = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&dropped);
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
            let supervised =
                supervise_stoppable_with(name, Duration::from_secs(60), FAST, move |_| {
                    let flag = Arc::clone(&flag);
                    let started_tx = Arc::clone(&started_tx);
                    async move {
                        let _guard = FlagOnDrop(flag);
                        if let Some(tx) = started_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::future::pending::<()>().await;
                    }
                });
            started_rx.await.unwrap();
            supervised
                .await_or_cancel(Instant::now() + Duration::from_millis(10))
                .await;
            // No post-return yields: inner task must already have dropped.
            assert!(
                dropped.load(Ordering::SeqCst),
                "await_or_cancel must wait for inner task drop before returning"
            );
            assert!(tasks::snapshot().iter().all(|t| t.name != name));
        });
    }
}
