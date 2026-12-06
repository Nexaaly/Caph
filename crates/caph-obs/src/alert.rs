//! Alerts: what the operator must hear about without reading logs.
//!
//! Code reports a one-off [`event`] (a failure that is ours: every
//! `Blame::Ours` anomaly is one, so a panic, a crashed or stuck task or a
//! certificate at risk alerts without code of its own) or a condition that
//! begins ([`raise`]) and ends ([`clear`]), such as an upstream failing its
//! health check. Reporting never blocks: notices go to a bounded queue that
//! the process's alert task drains ([`listen`], [`drain`]); delivery,
//! repeats and the target live there (caph `alerts.rs`). Before anything
//! listens, reporting is a relaxed load and a return.

use std::{
    collections::VecDeque,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::SystemTime,
};

/// Notices waiting for the alert task; more are counted as dropped.
const CAPACITY: usize = 256;
/// Longer texts (a panic's backtrace) are cut: an alert names the problem,
/// the log has the rest.
const MAX_TEXT: usize = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Something happened: alert once, then summarize repeats.
    Event,
    /// A condition began; it holds until the matching [`Kind::Cleared`].
    Raised,
    Cleared,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub kind: Kind,
    /// Stable and free of per-request values, so repeats group and a clear
    /// finds its raise: an anomaly's signature, `upstream down: 10.0.0.2:80`.
    pub key: String,
    pub text: String,
    pub at: SystemTime,
}

static LISTENING: AtomicBool = AtomicBool::new(false);
static QUEUE: Mutex<VecDeque<Notice>> = Mutex::new(VecDeque::new());
static DROPPED: AtomicU64 = AtomicU64::new(0);
static WAKE: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Starts queueing notices; `wake` runs after each one (it must not block).
/// The first caller's `wake` stays for the life of the process.
pub fn listen(wake: Box<dyn Fn() + Send + Sync>) {
    let _ = WAKE.set(wake);
    LISTENING.store(true, Ordering::Release);
}

pub fn event(key: &str, text: &str) {
    push(Kind::Event, key, text);
}

pub fn raise(key: &str, text: &str) {
    push(Kind::Raised, key, text);
}

pub fn clear(key: &str, text: &str) {
    push(Kind::Cleared, key, text);
}

fn push(kind: Kind, key: &str, text: &str) {
    if !LISTENING.load(Ordering::Acquire) {
        return;
    }
    let notice = Notice {
        kind,
        key: key.to_owned(),
        text: cut(text),
        at: SystemTime::now(),
    };
    {
        let mut queue = QUEUE.lock().unwrap_or_else(|p| p.into_inner());
        if queue.len() >= CAPACITY {
            DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        queue.push_back(notice);
    }
    if let Some(wake) = WAKE.get() {
        wake();
    }
}

/// The first line, at most [`MAX_TEXT`] bytes (on a character boundary).
fn cut(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default();
    let mut end = line.len().min(MAX_TEXT);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    if end < line.len() || line.len() < text.trim_end().len() {
        format!("{}…", &line[..end])
    } else {
        line.to_owned()
    }
}

/// Takes every queued notice, oldest first.
pub fn drain() -> Vec<Notice> {
    QUEUE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .drain(..)
        .collect()
}

/// Notices lost to a full queue since start.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_or_multi_line_texts_keep_their_first_line() {
        assert_eq!(cut("short"), "short");
        assert_eq!(cut("first\n  at src/x.rs:1"), "first…");
        let long = "é".repeat(400);
        let cut = cut(&long);
        assert!(cut.len() <= MAX_TEXT + '…'.len_utf8() && cut.ends_with('…'));
    }
}
