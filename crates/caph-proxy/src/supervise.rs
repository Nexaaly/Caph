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
    time::{Duration, Instant},
};

use caph_obs::{
    tasks::{self, Heartbeat, State},
    trace::{Blame, anomaly},
};
use tokio::task::JoinHandle;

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

/// [`supervise`] with an explicit backoff, for tests.
pub fn supervise_with<F, Fut>(
    name: impl Into<String>,
    budget: Duration,
    backoff: &'static [Duration],
    mut factory: F,
) -> JoinHandle<()>
where
    F: FnMut(Heartbeat) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let task = tasks::register(name, budget);
    tokio::spawn(async move {
        let mut attempt = 0usize;
        loop {
            task.set_state(State::Running);
            let started = Instant::now();
            match tokio::spawn(factory(task.heartbeat())).await {
                Ok(()) => break,
                Err(error) if error.is_panic() => {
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
                    tokio::time::sleep(wait).await;
                }
                Err(_) => break, // cancelled
            }
        }
        task.set_state(State::Stopped);
    })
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
}
