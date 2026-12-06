//! The registry of long-lived background tasks (accept loops, the ACME
//! manager, the admin socket, ...): each one's state, restarts, last crash
//! and heartbeat, for `caph status`, the stuck-task check and the systemd
//! watchdog.
//!
//! A supervised loop calls [`Heartbeat::beat`] on every iteration, one relaxed
//! atomic store. A task whose last beat is older than its budget is stuck:
//! alive but making no progress, which a crash counter cannot see. The
//! registry only holds weak references, so a task that is dropped (its port
//! removed on reload) disappears from it.
//!
//! With the `debug-panics` feature (tests and fault-injection builds only),
//! [`inject_panic`] makes a task panic at its next beat, to prove that
//! supervision restarts it.

use std::{
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use crate::trace::{Blame, anomaly};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Running,
    /// Crashed; waiting out the backoff before the next start.
    Restarting,
    /// Running but no heartbeat within its budget.
    Stuck,
    /// Returned normally (its listener was stopped, or shutdown).
    Stopped,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Running => "running",
            State::Restarting => "restarting",
            State::Stuck => "stuck",
            State::Stopped => "stopped",
        }
    }

    fn from_u8(value: u8) -> State {
        match value {
            0 => State::Running,
            1 => State::Restarting,
            2 => State::Stuck,
            _ => State::Stopped,
        }
    }
}

pub struct Task {
    name: String,
    budget: Duration,
    state: AtomicU8,
    restarts: AtomicU64,
    /// Milliseconds since [`epoch`] at the last beat.
    last_beat: AtomicU64,
    last_crash: Mutex<Option<(SystemTime, String)>>,
    #[cfg(feature = "debug-panics")]
    panic_requested: std::sync::atomic::AtomicBool,
}

/// A task's handle for reporting progress; cheap to clone.
#[derive(Clone)]
pub struct Heartbeat(Option<Arc<Task>>);

impl Heartbeat {
    /// A heartbeat that goes nowhere, for tasks run outside supervision
    /// (tests, one-off tools).
    pub fn detached() -> Heartbeat {
        Heartbeat(None)
    }

    pub fn beat(&self) {
        let Some(task) = &self.0 else {
            return;
        };
        task.last_beat.store(now_ms(), Ordering::Relaxed);
        if task.state() == State::Stuck {
            task.set_state(State::Running);
            crate::info!("task {} is making progress again", task.name);
        }
        #[cfg(feature = "debug-panics")]
        if task.panic_requested.swap(false, Ordering::Relaxed) {
            panic!("injected panic in task {}", task.name);
        }
    }
}

impl Task {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn heartbeat(self: &Arc<Self>) -> Heartbeat {
        Heartbeat(Some(Arc::clone(self)))
    }

    pub fn state(&self) -> State {
        State::from_u8(self.state.load(Ordering::Relaxed))
    }

    pub fn set_state(&self, state: State) {
        self.state.store(state as u8, Ordering::Relaxed);
        if state == State::Running {
            self.last_beat.store(now_ms(), Ordering::Relaxed);
        }
    }

    /// Records a crash; the supervisor restarts the task after its backoff.
    pub fn crashed(&self, message: &str) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
        *self.last_crash.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((SystemTime::now(), message.to_owned()));
        self.set_state(State::Restarting);
    }

    fn since_beat(&self) -> Duration {
        Duration::from_millis(now_ms().saturating_sub(self.last_beat.load(Ordering::Relaxed)))
    }
}

/// One task, for `caph status`.
#[derive(Clone, Debug)]
pub struct TaskStat {
    pub name: String,
    pub state: State,
    pub restarts: u64,
    pub last_crash: Option<(SystemTime, String)>,
    pub since_beat: Duration,
}

fn registry() -> &'static Mutex<Vec<Weak<Task>>> {
    static REGISTRY: OnceLock<Mutex<Vec<Weak<Task>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn now_ms() -> u64 {
    epoch().elapsed().as_millis() as u64
}

/// Registers a task that must beat at least every `budget`. The caller (the
/// supervisor) keeps the returned `Arc`; dropping it unregisters the task.
pub fn register(name: impl Into<String>, budget: Duration) -> Arc<Task> {
    let task = Arc::new(Task {
        name: name.into(),
        budget,
        state: AtomicU8::new(State::Running as u8),
        restarts: AtomicU64::new(0),
        last_beat: AtomicU64::new(now_ms()),
        last_crash: Mutex::new(None),
        #[cfg(feature = "debug-panics")]
        panic_requested: std::sync::atomic::AtomicBool::new(false),
    });
    let mut tasks = registry().lock().unwrap_or_else(|p| p.into_inner());
    tasks.retain(|t| t.strong_count() > 0);
    tasks.push(Arc::downgrade(&task));
    task
}

/// Every registered task, in registration order.
///
/// Upgraded `Arc<Task>` handles are never held past the registry lock, so a
/// concurrent `snapshot` or `check_stuck` can never keep an already-dropped
/// task visible to another caller.
pub fn snapshot() -> Vec<TaskStat> {
    let mut tasks = registry().lock().unwrap_or_else(|p| p.into_inner());
    let mut out = Vec::with_capacity(tasks.len());
    tasks.retain(|weak| {
        let Some(task) = weak.upgrade() else {
            return false;
        };
        out.push(TaskStat {
            name: task.name.clone(),
            state: task.state(),
            restarts: task.restarts.load(Ordering::Relaxed),
            last_crash: task
                .last_crash
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            since_beat: task.since_beat(),
        });
        true
    });
    out
}

/// Marks running tasks whose heartbeat is older than their budget as stuck
/// (reported once per episode) and returns every stuck task's name.
pub fn check_stuck() -> Vec<String> {
    let mut stuck = Vec::new();
    let mut newly_stuck = Vec::new();
    {
        let mut tasks = registry().lock().unwrap_or_else(|p| p.into_inner());
        tasks.retain(|weak| {
            let Some(task) = weak.upgrade() else {
                return false;
            };
            match task.state() {
                State::Running if task.since_beat() > task.budget => {
                    task.set_state(State::Stuck);
                    // `set_state` does not touch the beat for Stuck, so the
                    // report shows how long it has been silent.
                    newly_stuck.push((
                        task.name.clone(),
                        task.since_beat().as_secs(),
                        task.budget.as_secs(),
                    ));
                    stuck.push(task.name.clone());
                }
                State::Stuck => stuck.push(task.name.clone()),
                _ => {}
            }
            true
        });
    }
    for (name, silent_s, budget_s) in newly_stuck {
        anomaly(
            Blame::Ours,
            &format!("task stuck: {name}"),
            &format!("no heartbeat for {silent_s}s (budget {budget_s}s)"),
            None,
        );
    }
    stuck
}

/// Makes the named task panic at its next heartbeat. Returns whether a task
/// with that name exists.
#[cfg(feature = "debug-panics")]
pub fn inject_panic(name: &str) -> bool {
    let mut found = false;
    let mut tasks = registry().lock().unwrap_or_else(|p| p.into_inner());
    tasks.retain(|weak| {
        let Some(task) = weak.upgrade() else {
            return false;
        };
        if task.name == name {
            task.panic_requested.store(true, Ordering::Relaxed);
            found = true;
        }
        true
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_task_is_stuck_until_it_beats_again() {
        let task = register("test silent", Duration::from_millis(20));
        let beat = task.heartbeat();
        assert!(!check_stuck().contains(&"test silent".to_owned()));
        std::thread::sleep(Duration::from_millis(40));
        assert!(check_stuck().contains(&"test silent".to_owned()));
        assert_eq!(task.state(), State::Stuck);
        beat.beat();
        assert_eq!(task.state(), State::Running);
        assert!(!check_stuck().contains(&"test silent".to_owned()));
    }

    #[test]
    fn crashes_are_counted_and_dropped_tasks_unregister() {
        let task = register("test crash", Duration::from_secs(60));
        task.crashed("boom");
        let row = snapshot()
            .into_iter()
            .find(|t| t.name == "test crash")
            .unwrap();
        assert_eq!((row.state, row.restarts), (State::Restarting, 1));
        assert_eq!(row.last_crash.unwrap().1, "boom");
        drop(task);
        assert!(snapshot().iter().all(|t| t.name != "test crash"));
    }

    #[test]
    fn restarting_and_stopped_tasks_are_never_stuck() {
        let task = register("test restarting", Duration::from_millis(1));
        task.crashed("boom");
        std::thread::sleep(Duration::from_millis(5));
        assert!(!check_stuck().contains(&"test restarting".to_owned()));
        task.set_state(State::Stopped);
        assert!(!check_stuck().contains(&"test restarting".to_owned()));
    }

    #[test]
    fn dropped_task_is_immediately_absent_despite_concurrent_check_stuck() {
        use std::sync::atomic::AtomicBool;
        let stop = Arc::new(AtomicBool::new(false));
        let bg_stop = Arc::clone(&stop);
        let checker = std::thread::spawn(move || {
            while !bg_stop.load(Ordering::Relaxed) {
                let _ = check_stuck();
                let _ = snapshot();
            }
        });
        for i in 0..200 {
            let name = format!("test drop race {i}");
            let task = register(name.clone(), Duration::from_secs(60));
            drop(task);
            assert!(
                snapshot().iter().all(|t| t.name != name),
                "dropped task {name} remained visible in snapshot"
            );
        }
        stop.store(true, Ordering::Relaxed);
        checker.join().unwrap();
    }
}
