//! Evidence for bugs that only show up in production: a per-connection
//! flight recorder, a registry of failure signatures, and panic capture.
//!
//! - [`Trace`] keeps a connection's last [`CAPACITY`] protocol events in a
//!   fixed ring. Recording is a few stores (no allocation, no formatting),
//!   so it is always on; the text is only rendered when something fails.
//! - [`anomaly`] counts a failure under a short signature and logs it with
//!   the connection's trace. Dumps are rate-limited per signature, since a
//!   client can provoke protocol errors at will; the counts always go up
//!   and `caph status` lists them, so a rare failure is never lost.
//! - [`install_panic_hook`] routes panics (with a backtrace) through the
//!   logger and the registry instead of raw stderr.

use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use crate::log::{self, Level};

/// Events one [`Trace`] remembers: enough to see how a failure came about,
/// small enough (about 2.5 KB) to keep for every connection.
pub const CAPACITY: usize = 64;
/// Full dumps per signature per window; the rest are only counted.
const DUMPS_PER_WINDOW: u32 = 3;
const WINDOW: Duration = Duration::from_secs(600);
/// Distinct signatures tracked; beyond this they share one entry.
const MAX_SIGNATURES: usize = 512;

#[derive(Clone, Copy)]
struct Event {
    /// Microseconds since the trace started.
    micros: u64,
    /// Rendered with `{a}` and `{b}` replaced by the values.
    what: &'static str,
    a: u64,
    b: u64,
}

const EMPTY: Event = Event {
    micros: 0,
    what: "",
    a: 0,
    b: 0,
};

/// Sentinel value in [`Trace::batch_micros`] meaning no batch timestamp is active.
const NO_BATCH: u64 = u64::MAX;

#[inline]
fn micros_since(start: Instant, now: Instant) -> u64 {
    let us = now.saturating_duration_since(start).as_micros();
    if us >= u128::from(NO_BATCH) {
        NO_BATCH - 1
    } else {
        us as u64
    }
}

/// Precomputed microsecond offset from a [`Trace`]'s start time for one batch
/// of protocol events, avoiding repeated `Instant::now()` calls and
/// `Duration::as_micros()` conversions in tight frame loops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceStamp(u64);

impl TraceStamp {
    /// Microseconds elapsed since the owning [`Trace`]'s start timestamp.
    #[inline]
    pub const fn micros(self) -> u64 {
        self.0
    }
}

/// A connection's flight recorder.
pub struct Trace {
    start: Instant,
    /// Optional batch scoped microsecond offset (`NO_BATCH` when inactive).
    batch_micros: u64,
    events: Box<[Event; CAPACITY]>,
    /// Events recorded in total; the ring holds the last `CAPACITY`.
    total: u64,
}

impl Default for Trace {
    fn default() -> Trace {
        Trace::new()
    }
}

impl Trace {
    pub fn new() -> Trace {
        Trace::new_at(Instant::now())
    }

    /// Creates a flight recorder anchored at a caller supplied timestamp,
    /// avoiding a clock read on connection creation.
    pub fn new_at(start: Instant) -> Trace {
        Trace {
            start,
            batch_micros: NO_BATCH,
            events: Box::new([EMPTY; CAPACITY]),
            total: 0,
        }
    }

    /// The anchor timestamp this flight recorder measures event offsets from.
    #[inline]
    pub fn start(&self) -> Instant {
        self.start
    }

    /// Precomputes a [`TraceStamp`] for `now` relative to [`Self::start`].
    #[inline]
    pub fn stamp_at(&self, now: Instant) -> TraceStamp {
        TraceStamp(micros_since(self.start, now))
    }

    /// Captures a [`TraceStamp`] at `Instant::now()` for reuse across a batch.
    #[inline]
    pub fn stamp_now(&self) -> TraceStamp {
        self.stamp_at(Instant::now())
    }

    /// Activates a batch scoped timestamp so subsequent [`Self::record`] calls
    /// reuse the same microsecond offset with zero clock reads until
    /// [`Self::clear_batch_now`] is called.
    #[inline]
    pub fn set_batch_now(&mut self, now: Instant) -> TraceStamp {
        let stamp = self.stamp_at(now);
        self.batch_micros = stamp.0;
        stamp
    }

    /// Activates a precomputed [`TraceStamp`] for subsequent [`Self::record`] calls.
    #[inline]
    pub fn set_batch_stamp(&mut self, stamp: TraceStamp) {
        self.batch_micros = stamp.0.min(NO_BATCH - 1);
    }

    /// Ends the active batch timestamp scope so [`Self::record`] reads
    /// `Instant::now()` again.
    #[inline]
    pub fn clear_batch_now(&mut self) {
        self.batch_micros = NO_BATCH;
    }

    /// True while a batch scoped timestamp is active on this trace.
    #[inline]
    pub fn batch_active(&self) -> bool {
        self.batch_micros != NO_BATCH
    }

    /// Runs `f` with `now` active as the batch scoped timestamp, restoring the
    /// prior batch state on normal return or unwind.
    #[inline]
    pub fn with_batch_now<R>(&mut self, now: Instant, f: impl FnOnce(&mut Trace) -> R) -> R {
        struct Restore<'a> {
            trace: &'a mut Trace,
            prev: u64,
        }

        impl Drop for Restore<'_> {
            #[inline]
            fn drop(&mut self) {
                self.trace.batch_micros = self.prev;
            }
        }

        let prev = self.batch_micros;
        self.batch_micros = micros_since(self.start, now);
        let guard = Restore { trace: self, prev };
        f(guard.trace)
    }

    #[inline]
    fn record_micros(&mut self, micros: u64, what: &'static str, a: u64, b: u64) {
        let slot = (self.total % CAPACITY as u64) as usize;
        self.events[slot] = Event { micros, what, a, b };
        self.total += 1;
    }

    /// Records one event using the active batch timestamp if set, or
    /// `Instant::now()` otherwise. `what` names the event and may show the two
    /// values as `{a}` and `{b}` (decimal) or `{a:x}` and `{b:x}` (hex, for
    /// error codes), for example `"rx 1-RTT pn={a} len={b}"`.
    #[inline]
    pub fn record(&mut self, what: &'static str, a: u64, b: u64) {
        if self.batch_micros != NO_BATCH {
            self.record_micros(self.batch_micros, what, a, b);
        } else {
            self.record_at(Instant::now(), what, a, b);
        }
    }

    /// Records one event using a caller supplied timestamp `now`, avoiding a
    /// clock read on hot paths where `now` is already in scope.
    #[inline]
    pub fn record_at(&mut self, now: Instant, what: &'static str, a: u64, b: u64) {
        self.record_micros(micros_since(self.start, now), what, a, b);
    }

    /// Records one event using a precomputed [`TraceStamp`], avoiding both a
    /// clock read and duration division inside tight frame batches.
    #[inline]
    pub fn record_stamp(&mut self, stamp: TraceStamp, what: &'static str, a: u64, b: u64) {
        self.record_micros(stamp.0, what, a, b);
    }

    /// Records one event at `now` when provided, otherwise falling back to
    /// [`Self::record`] (which uses any active batch timestamp or `Instant::now()`).
    #[inline]
    pub fn record_or_now(&mut self, now: Option<Instant>, what: &'static str, a: u64, b: u64) {
        match now {
            Some(ts) => self.record_at(ts, what, a, b),
            None => self.record(what, a, b),
        }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    /// The remembered events, oldest first, one per line.
    pub fn render(&self) -> String {
        let kept = self.total.min(CAPACITY as u64);
        let mut out = String::new();
        if self.total > kept {
            let _ = writeln!(out, "  ... {} earlier events", self.total - kept);
        }
        for i in self.total - kept..self.total {
            let event = &self.events[(i % CAPACITY as u64) as usize];
            let text = event
                .what
                .replace("{a:x}", &format!("{:#x}", event.a))
                .replace("{b:x}", &format!("{:#x}", event.b))
                .replace("{a}", &event.a.to_string())
                .replace("{b}", &event.b.to_string());
            let _ = writeln!(out, "  +{:>9.3}ms {text}", event.micros as f64 / 1000.0);
        }
        out
    }
}

/// Who a failure points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blame {
    /// The peer broke the protocol (or the network did): logged at info.
    Peer,
    /// Something that should not happen on our side: logged as an error.
    Ours,
}

struct Stat {
    count: u64,
    blame: Blame,
    last: SystemTime,
    window: Instant,
    dumped: u32,
}

static ANOMALIES: Mutex<Option<HashMap<String, Stat>>> = Mutex::new(None);
static PANICS: AtomicU64 = AtomicU64::new(0);

/// Counts a failure under `signature` (short and stable, like
/// `"quic close FRAME_ENCODING_ERROR"`) and logs `detail` with `trace`,
/// unless this signature was dumped often enough lately. With the log at
/// debug, every occurrence is dumped.
pub fn anomaly(blame: Blame, signature: &str, detail: &str, trace: Option<&Trace>) {
    let now = Instant::now();
    let (dump, count, first_in_window) = {
        let mut guard = ANOMALIES.lock().unwrap_or_else(|p| p.into_inner());
        let map = guard.get_or_insert_with(HashMap::new);
        let key = if map.len() >= MAX_SIGNATURES && !map.contains_key(signature) {
            "(other signatures)".to_owned()
        } else {
            signature.to_owned()
        };
        let stat = map.entry(key).or_insert(Stat {
            count: 0,
            blame,
            last: SystemTime::now(),
            window: now,
            dumped: 0,
        });
        stat.count += 1;
        stat.last = SystemTime::now();
        if now.duration_since(stat.window) > WINDOW {
            stat.window = now;
            stat.dumped = 0;
        }
        let first_in_window = stat.dumped == 0;
        let dump = stat.dumped < DUMPS_PER_WINDOW || log::enabled(Level::Debug);
        if dump {
            stat.dumped += 1;
        }
        (dump, stat.count, first_in_window)
    };
    // A failure that is ours is the operator's business: at most one notice
    // per signature per window, whatever the log level.
    if blame == Blame::Ours && first_in_window {
        crate::alert::event(signature, detail);
    }
    if !dump {
        return;
    }
    let level = match blame {
        Blame::Peer => Level::Info,
        Blame::Ours => Level::Error,
    };
    let trace = trace.map(|t| {
        format!(
            "\n  last {} events:\n{}",
            t.total().min(CAPACITY as u64),
            t.render()
        )
    });
    log::log(
        level,
        format_args!(
            "{signature} (seen {count}x): {detail}{}",
            trace.unwrap_or_default()
        ),
    );
}

/// One row of the registry, for `caph status`.
#[derive(Clone, Debug)]
pub struct AnomalyStat {
    pub signature: String,
    pub count: u64,
    pub ours: bool,
    pub last: SystemTime,
}

/// Every signature seen, most frequent first.
pub fn anomalies() -> Vec<AnomalyStat> {
    let guard = ANOMALIES.lock().unwrap_or_else(|p| p.into_inner());
    let mut rows: Vec<AnomalyStat> = guard
        .iter()
        .flatten()
        .map(|(signature, stat)| AnomalyStat {
            signature: signature.clone(),
            count: stat.count,
            ours: stat.blame == Blame::Ours,
            last: stat.last,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.signature.cmp(&b.signature))
    });
    rows
}

pub fn panics() -> u64 {
    PANICS.load(Ordering::Relaxed)
}

/// Logs panics through the logger, with the thread, location and a
/// backtrace, and counts them. The runtime keeps serving (tokio isolates
/// the panicking task), so without this a panic would be one raw stderr line.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        let location = info.location().map_or_else(
            || "unknown location".to_owned(),
            |l| format!("{}:{}", l.file(), l.line()),
        );
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "(non-string payload)".to_owned());
        let thread = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_owned();
        let backtrace = std::backtrace::Backtrace::force_capture();
        anomaly(
            Blame::Ours,
            &format!("panic at {location}"),
            &format!("thread {thread}: {message}\n{backtrace}"),
            None,
        );
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_that_is_ours_becomes_one_alert_per_window() {
        crate::alert::listen(Box::new(|| {}));
        let signature = "test: alert hook";
        for detail in ["first\n  at trace.rs", "second"] {
            anomaly(Blame::Ours, signature, detail, None);
        }
        anomaly(Blame::Peer, "test: alert hook (peer)", "their fault", None);
        // Other tests may queue notices meanwhile; only ours are counted.
        let notices: Vec<_> = crate::alert::drain()
            .into_iter()
            .filter(|n| n.key.starts_with("test: alert hook"))
            .collect();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].key, signature);
        assert_eq!(notices[0].text, "first…");
        assert_eq!(notices[0].kind, crate::alert::Kind::Event);
    }

    #[test]
    fn the_ring_keeps_the_last_events_in_order() {
        let mut trace = Trace::new();
        for i in 0..(CAPACITY as u64 + 5) {
            trace.record("rx pn={a} len={b}", i, i * 10);
        }
        let text = trace.render();
        assert!(text.starts_with("  ... 5 earlier events\n"), "{text}");
        assert!(text.contains("rx pn=5 len=50"), "oldest kept");
        assert!(!text.contains("rx pn=4 len"), "dropped");
        assert!(text.trim_end().ends_with(&format!(
            "rx pn={} len={}",
            CAPACITY + 4,
            (CAPACITY + 4) * 10
        )));
        let mut trace = Trace::new();
        trace.record("close code={a:x} frame={b}", 0x131, 6);
        assert!(trace.render().contains("close code=0x131 frame=6"));
    }

    #[test]
    fn anomalies_are_counted_even_when_not_dumped() {
        let signature = "test signature counted";
        for _ in 0..10 {
            anomaly(Blame::Peer, signature, "detail", None);
        }
        let row = anomalies()
            .into_iter()
            .find(|r| r.signature == signature)
            .unwrap();
        assert_eq!(row.count, 10);
        assert!(!row.ours);
    }

    #[test]
    fn record_at_uses_supplied_timestamps_and_saturates() {
        let t0 = Instant::now();
        let mut trace = Trace::new_at(t0);
        trace.record_at(t0 + Duration::from_micros(1_250), "rx pn={a}", 7, 0);
        trace.record_at(t0 + Duration::from_millis(12), "tx pn={a} len={b}", 8, 1200);
        // Earlier timestamp than start saturates to +0.000ms rather than panicking.
        if let Some(before) = t0.checked_sub(Duration::from_millis(5)) {
            trace.record_at(before, "early", 0, 0);
        }
        let rendered = trace.render();
        assert!(rendered.contains("+    1.250ms rx pn=7"), "{rendered}");
        assert!(
            rendered.contains("+   12.000ms tx pn=8 len=1200"),
            "{rendered}"
        );
    }

    #[test]
    fn batch_scope_and_stamps_reuse_timestamps_without_clock_reads() {
        let t0 = Instant::now();
        let mut trace = Trace::new_at(t0);
        assert_eq!(trace.start(), t0);
        assert!(!trace.batch_active());

        let stamp = trace.stamp_at(t0 + Duration::from_micros(2_500));
        assert_eq!(stamp.micros(), 2_500);
        trace.record_stamp(stamp, "rx frame={a}", 1, 0);

        let batch_stamp = trace.set_batch_now(t0 + Duration::from_millis(5));
        assert_eq!(batch_stamp.micros(), 5_000);
        assert!(trace.batch_active());
        trace.record("batch-a id={a}", 10, 0);
        trace.record_or_now(None, "batch-b id={a}", 11, 0);
        // Explicit `record_at` overrides active batch timestamp.
        trace.record_at(t0 + Duration::from_millis(7), "explicit id={a}", 12, 0);
        trace.record_or_now(
            Some(t0 + Duration::from_millis(8)),
            "explicit-opt id={a}",
            13,
            0,
        );
        trace.clear_batch_now();
        assert!(!trace.batch_active());

        // Nested `with_batch_now` restores outer batch timestamp on exit.
        trace.with_batch_now(t0 + Duration::from_millis(20), |t| {
            t.record("outer-1", 0, 0);
            t.with_batch_now(t0 + Duration::from_millis(30), |inner| {
                inner.record("inner-1", 0, 0);
            });
            t.record("outer-2", 0, 0);
        });
        assert!(!trace.batch_active());

        // Panic inside `with_batch_now` still restores the prior batch state.
        trace.set_batch_stamp(stamp);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            trace.with_batch_now(t0 + Duration::from_millis(99), |t| {
                t.record("before-panic", 0, 0);
                panic!("simulated unwind");
            });
        }));
        assert!(unwind.is_err());
        assert!(trace.batch_active());
        trace.record("after-panic", 0, 0);
        trace.clear_batch_now();
        assert!(!trace.batch_active());

        let rendered = trace.render();
        assert!(rendered.contains("+    2.500ms rx frame=1"), "{rendered}");
        assert!(
            rendered.contains("+    5.000ms batch-a id=10"),
            "{rendered}"
        );
        assert!(
            rendered.contains("+    5.000ms batch-b id=11"),
            "{rendered}"
        );
        assert!(
            rendered.contains("+    7.000ms explicit id=12"),
            "{rendered}"
        );
        assert!(
            rendered.contains("+    8.000ms explicit-opt id=13"),
            "{rendered}"
        );
        assert!(rendered.contains("+   20.000ms outer-1"), "{rendered}");
        assert!(rendered.contains("+   30.000ms inner-1"), "{rendered}");
        assert!(rendered.contains("+   20.000ms outer-2"), "{rendered}");
        assert!(rendered.contains("+   99.000ms before-panic"), "{rendered}");
        assert!(rendered.contains("+    2.500ms after-panic"), "{rendered}");
    }
}
