//! Slow-attack sustained throughput meter (`RateWatch`) and zero-overhead
//! watched `AsyncWrite` helpers for R.U.D.Y. (slow POST) and Slow Read defense.
//!
//! `RateWatch` is a 32-byte `Copy`, integer-only (`u128`) capped-credit leaky
//! bucket with zero heap allocations and zero floating-point operations:
//! - Waiting `dt` nanoseconds while actively blocked on a peer costs
//!   `dt * min_rate` credit units (`byte * nanosecond`).
//! - Transferring `n` real HTTP payload bytes earns `n * 1_000_000_000` units,
//!   strictly capped at `max_credit = grace_ns * min_rate`.
//!
//! Capping credit at `grace` (`6s.min(body_idle / 2)`) defeats both kernel
//! `SO_SNDBUF` prefill bursts and burst-then-drip attacks. Metering ONLY
//! active peer blocked wait (never upstream think time or quiet periods)
//! ensures zero false positives on SSE, LLM token streaming, slow upstreams,
//! and quiet WebSockets. Fast `Poll::Ready` writes incur zero `Instant::now()`
//! syscalls, zero timer registrations, and zero heap allocations.

use std::{
    fmt,
    future::{Future, poll_fn},
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{io::AsyncWrite, time::Sleep};

/// Maximum burst/stall credit window (`6s`) before sustained rate enforcement
/// disconnects a stalled or dripping peer.
pub const MAX_RATE_GRACE: Duration = Duration::from_secs(6);

/// Error message used when a watched write or flush aborts a slow client.
pub const SLOW_WRITE_MSG: &str = "client write too slow";

const NS_PER_SEC: u128 = 1_000_000_000;

/// Derives the grace window for [`RateWatch`] from `body_idle`.
///
/// With default `body_idle = 60s` (or anything `>= 12s`), grace is `6s`.
/// When tests or operators set a smaller `body_idle` (for example `1s`),
/// grace shrinks proportionally (`body_idle / 2`, capped by `body_idle`) so
/// slow-drip detection trips well before `body_idle` without test hooks.
pub fn rate_grace(body_idle: Duration) -> Duration {
    let half = body_idle / 2;
    let bounded = if body_idle >= Duration::from_millis(200) {
        half.max(Duration::from_millis(100))
    } else {
        body_idle
    };
    bounded.min(MAX_RATE_GRACE).min(body_idle)
}

/// High bit of `grace_ns`: set whenever `credit == max_credit` OR `min_rate == 0`
/// (disabled), so `credit_bytes` returns immediately in one branch before any
/// `u128` multiply on unstalled writes. Safe because
/// `grace_ns <= MAX_RATE_GRACE.as_nanos() = 6_000_000_000 < (1 << 33)`.
const CREDIT_FULL_BIT: u64 = 1 << 63;
const GRACE_NS_MASK: u64 = !CREDIT_FULL_BIT;

/// Zero-allocation, integer-only sustained throughput meter (32 bytes, `Copy`).
///
/// Credit is tracked in `byte * nanosecond` units:
/// - Blocking `dt` nanoseconds waiting on the peer spends `dt * min_rate`.
/// - Moving `n` payload bytes earns `n * 1_000_000_000`, capped at
///   `grace_ns * min_rate` so bursts cannot bank unbounded stall time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateWatch {
    credit: u128,
    min_rate: u64,
    /// Grace window in nanoseconds (`<= MAX_RATE_GRACE.as_nanos()`) in the low
    /// 63 bits, with [`CREDIT_FULL_BIT`] set in bit 63 iff `min_rate == 0` or
    /// `credit == max_credit()`.
    grace_ns: u64,
}

// Keep `RateWatch` compact so embedding it inline on `Client` and drivers
// adds minimal state size (zero padding: 16 + 8 + 8 = 32 bytes).
const _: () = assert!(std::mem::size_of::<RateWatch>() == 32);

impl RateWatch {
    /// A disabled meter: every wait uses the caller's full `idle` timeout and
    /// `charge` always succeeds.
    #[inline]
    pub const fn disabled() -> Self {
        Self {
            credit: 0,
            min_rate: 0,
            grace_ns: CREDIT_FULL_BIT,
        }
    }

    /// Creates a meter enforcing at least `min_rate` bytes/second after
    /// `grace` (capped at [`MAX_RATE_GRACE`]). `None`, `Some(0)`, or a zero
    /// grace returns [`RateWatch::disabled`].
    pub fn new(min_rate: Option<u64>, grace: Duration) -> Self {
        let Some(rate) = min_rate.filter(|&r| r > 0) else {
            return Self::disabled();
        };
        let grace_ns = grace.min(MAX_RATE_GRACE).as_nanos() as u64;
        if grace_ns == 0 {
            return Self::disabled();
        }
        // `grace_ns <= 6_000_000_000` and `rate <= u64::MAX`, so the product
        // is at most ~9.2e28 << u128::MAX (~3.4e38) and can never overflow.
        let max_credit = u128::from(grace_ns) * u128::from(rate);
        Self {
            credit: max_credit,
            min_rate: rate,
            grace_ns: grace_ns | CREDIT_FULL_BIT,
        }
    }

    /// Convenience constructor deriving `grace` from `body_idle` via
    /// [`rate_grace`].
    pub fn for_body_idle(min_rate: Option<u64>, body_idle: Duration) -> Self {
        Self::new(min_rate, rate_grace(body_idle))
    }

    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.min_rate > 0
    }

    #[inline]
    pub const fn min_rate(&self) -> u64 {
        self.min_rate
    }

    #[inline]
    const fn max_credit(&self) -> u128 {
        ((self.grace_ns & GRACE_NS_MASK) as u128) * (self.min_rate as u128)
    }

    /// Restores credit to the full grace window (for example, at the start of
    /// the next response on a keep-alive connection).
    #[inline]
    pub fn reset(&mut self) {
        self.credit = self.max_credit();
        self.grace_ns |= CREDIT_FULL_BIT;
    }

    /// Remaining wait time before credit runs out, capped by `idle`.
    #[inline(never)]
    pub fn next_wait(&self, idle: Duration) -> Duration {
        if self.min_rate == 0 {
            return idle;
        }
        // `credit <= grace_ns * min_rate` fits in `u64` for every practical
        // `minBodyRate <= 2.86 GiB/s` at 6s grace, so hardware 64-bit `div`
        // handles all normal rates without invoking 128-bit `__udivti3`.
        let capped = if self.credit <= u128::from(u64::MAX) {
            (self.credit as u64).div_ceil(self.min_rate)
        } else {
            // `self.credit > u64::MAX >= 0` and `self.min_rate > 0`, so
            // `ceil(c / r) == (c - 1) / r + 1` cannot underflow or overflow.
            ((self.credit - 1) / u128::from(self.min_rate) + 1).min(u128::from(u64::MAX)) as u64
        };
        Duration::from_nanos(capped).min(idle)
    }

    /// Charges active blocked wait time `dt`. Returns `false` once credit is
    /// exhausted (the peer is slower than `min_rate`).
    #[inline]
    pub fn charge(&mut self, dt: Duration) -> bool {
        if self.min_rate == 0 {
            return true;
        }
        let cost = dt.as_nanos().saturating_mul(u128::from(self.min_rate));
        if cost >= self.credit {
            self.credit = 0;
            self.grace_ns &= GRACE_NS_MASK;
            false
        } else {
            if cost > 0 {
                self.credit -= cost;
                self.grace_ns &= GRACE_NS_MASK;
            }
            true
        }
    }

    /// Credits `bytes` of actual payload progress, capped at `max_credit`.
    #[inline]
    pub fn credit_bytes(&mut self, bytes: usize) {
        if (self.grace_ns & CREDIT_FULL_BIT) != 0 || bytes == 0 {
            return;
        }
        let earned = (bytes as u128).saturating_mul(NS_PER_SEC);
        let max = self.max_credit();
        let updated = self.credit.saturating_add(earned);
        if updated >= max {
            self.credit = max;
            self.grace_ns |= CREDIT_FULL_BIT;
        } else {
            self.credit = updated;
        }
    }

    /// Accounts for `bytes` of actual payload progress delivered after waiting
    /// `dt` while blocked on a peer.
    ///
    /// Nets `bytes * 1s` against `dt * min_rate` BEFORE capping credit at
    /// `max_credit` or declaring exhaustion, so a late `EPOLLOUT` wakeup just
    /// past the grace boundary that writes a real chunk earns credit instead
    /// of falsely aborting, while a sub-rate drip still drains credit cleanly.
    #[inline]
    pub fn account_progress(&mut self, dt: Duration, bytes: usize) -> bool {
        if self.min_rate == 0 {
            return true;
        }
        let earned = (bytes as u128).saturating_mul(NS_PER_SEC);
        let cost = dt.as_nanos().saturating_mul(u128::from(self.min_rate));
        if earned >= cost {
            if (self.grace_ns & CREDIT_FULL_BIT) != 0 {
                return true;
            }
            let max = self.max_credit();
            let updated = self.credit.saturating_add(earned - cost);
            if updated >= max {
                self.credit = max;
                self.grace_ns |= CREDIT_FULL_BIT;
            } else {
                self.credit = updated;
            }
            true
        } else {
            let deficit = cost - earned;
            if deficit >= self.credit {
                self.credit = 0;
                self.grace_ns &= GRACE_NS_MASK;
                false
            } else {
                self.credit -= deficit;
                self.grace_ns &= GRACE_NS_MASK;
                true
            }
        }
    }
}

/// Zero-sized marker payload inside `io::Error` so callers can detect a
/// `RateWatch` slow-client abort by type without string matching.
/// `io::Error::new` boxes a `Custom` wrapper, which only runs on the cold
/// slow-client abort path.
#[derive(Debug)]
struct SlowWrite;

impl fmt::Display for SlowWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SLOW_WRITE_MSG)
    }
}

impl std::error::Error for SlowWrite {}

#[cold]
fn slow_write_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, SlowWrite)
}

/// Returns `true` if `err` was produced by [`write_all_watched`],
/// [`write_all_vectored_watched`], or [`flush_watched`] aborting a slow peer.
pub fn is_slow_write_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::TimedOut
        && err.get_ref().is_some_and(|inner| inner.is::<SlowWrite>())
}

/// Arms or polls the shared stall timer on `Poll::Pending`.
///
/// Kept `#[cold]` and non-generic so every watched write/flush monomorphization
/// shares one timer-arming path and reuses a single `Pin<Box<Sleep>>` across
/// `Pending -> Ready -> Pending` backpressure cycles via `Sleep::reset`.
#[cold]
fn poll_stall(
    cx: &mut Context<'_>,
    watch: &mut RateWatch,
    idle: Duration,
    stalled_since: &mut Option<Instant>,
    sleep: &mut Option<Pin<Box<Sleep>>>,
) -> Poll<io::Result<()>> {
    let started = match *stalled_since {
        Some(started) => started,
        None => {
            let wait = watch.next_wait(idle);
            if wait.is_zero() {
                let _ = watch.charge(Duration::ZERO);
                return Poll::Ready(Err(slow_write_error()));
            }
            let now = Instant::now();
            let deadline = tokio::time::Instant::now() + wait;
            match sleep.as_mut() {
                Some(timer) => timer.as_mut().reset(deadline),
                None => *sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
            *stalled_since = Some(now);
            now
        }
    };
    let Some(timer) = sleep.as_mut() else {
        return Poll::Ready(Err(slow_write_error()));
    };
    if timer.as_mut().poll(cx).is_ready() {
        *stalled_since = None;
        let _ = watch.charge(started.elapsed());
        return Poll::Ready(Err(slow_write_error()));
    }
    Poll::Pending
}

/// Writes all of `data` to `writer` while enforcing `watch` only when
/// `poll_write` returns `Poll::Pending`, reusing `sleep` across stalls.
///
/// Fast `Poll::Ready` writes execute zero `Instant::now()` calls, zero timer
/// registrations, and zero heap allocations. Only real socket backpressure
/// arms `sleep` (bounded by `watch.next_wait(idle)`).
pub async fn write_all_watched_with_sleep<W>(
    writer: &mut W,
    mut data: &[u8],
    watch: &mut RateWatch,
    idle: Duration,
    sleep: &mut Option<Pin<Box<Sleep>>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut stalled_since: Option<Instant> = None;
    poll_fn(|cx| {
        while !data.is_empty() {
            match Pin::new(&mut *writer).poll_write(cx, data) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => {
                    if let Some(started) = stalled_since.take()
                        && !watch.charge(started.elapsed())
                    {
                        return Poll::Ready(Err(slow_write_error()));
                    }
                    watch.credit_bytes(n);
                    data = data.get(n..).unwrap_or(&[]);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if !watch.is_enabled() {
                        return Poll::Pending;
                    }
                    return poll_stall(cx, watch, idle, &mut stalled_since, sleep);
                }
            }
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// Writes all of `data` to `writer` while enforcing `watch` only when
/// `poll_write` returns `Poll::Pending`.
///
/// Fast `Poll::Ready` writes execute zero `Instant::now()` calls, zero timer
/// registrations, and zero heap allocations. Only real socket backpressure
/// arms a timer (bounded by `watch.next_wait(idle)`).
pub async fn write_all_watched<W>(
    writer: &mut W,
    data: &[u8],
    watch: &mut RateWatch,
    idle: Duration,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut sleep = None;
    write_all_watched_with_sleep(writer, data, watch, idle, &mut sleep).await
}

/// Vectored counterpart to [`write_all_watched_with_sleep`], matching
/// `caph_http::io::write_all_vectored` with zero-overhead fast-path polling
/// and reusing `sleep` across stalls.
pub async fn write_all_vectored_watched_with_sleep<W>(
    writer: &mut W,
    parts: &[&[u8]],
    watch: &mut RateWatch,
    idle: Duration,
    sleep: &mut Option<Pin<Box<Sleep>>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut index = 0usize;
    let mut offset = 0usize;
    let mut stalled_since: Option<Instant> = None;
    poll_fn(|cx| {
        while let Some(current) = parts.get(index) {
            if current.len() <= offset {
                index += 1;
                offset = 0;
                continue;
            }
            let mut slices: [IoSlice<'_>; 8] = [IoSlice::new(&[]); 8];
            let mut count = 0usize;
            for (slot, (i, part)) in slices
                .iter_mut()
                .zip(parts.get(index..).unwrap_or(&[]).iter().enumerate())
            {
                let slice = if i == 0 {
                    part.get(offset..).unwrap_or(&[])
                } else {
                    part
                };
                *slot = IoSlice::new(slice);
                count += 1;
            }
            match Pin::new(&mut *writer)
                .poll_write_vectored(cx, slices.get(..count).unwrap_or(&slices))
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) => {
                    if let Some(started) = stalled_since.take()
                        && !watch.charge(started.elapsed())
                    {
                        return Poll::Ready(Err(slow_write_error()));
                    }
                    watch.credit_bytes(written);
                    let mut remaining = written;
                    while remaining > 0 && index < parts.len() {
                        let left = parts[index].len().saturating_sub(offset);
                        if remaining >= left {
                            remaining -= left;
                            index += 1;
                            offset = 0;
                        } else {
                            offset += remaining;
                            remaining = 0;
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if !watch.is_enabled() {
                        return Poll::Pending;
                    }
                    return poll_stall(cx, watch, idle, &mut stalled_since, sleep);
                }
            }
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// Vectored counterpart to [`write_all_watched`], matching
/// `caph_http::io::write_all_vectored` with zero-overhead fast-path polling.
pub async fn write_all_vectored_watched<W>(
    writer: &mut W,
    parts: &[&[u8]],
    watch: &mut RateWatch,
    idle: Duration,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut sleep = None;
    write_all_vectored_watched_with_sleep(writer, parts, watch, idle, &mut sleep).await
}

/// Flushes `writer` while enforcing `watch` only when `poll_flush` returns
/// `Poll::Pending`, reusing `sleep` across stalls.
pub async fn flush_watched_with_sleep<W>(
    writer: &mut W,
    watch: &mut RateWatch,
    idle: Duration,
    sleep: &mut Option<Pin<Box<Sleep>>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut stalled_since: Option<Instant> = None;
    poll_fn(|cx| match Pin::new(&mut *writer).poll_flush(cx) {
        Poll::Ready(Ok(())) => {
            if let Some(started) = stalled_since.take()
                && !watch.charge(started.elapsed())
            {
                return Poll::Ready(Err(slow_write_error()));
            }
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending => {
            if !watch.is_enabled() {
                return Poll::Pending;
            }
            poll_stall(cx, watch, idle, &mut stalled_since, sleep)
        }
    })
    .await
}

/// Flushes `writer` while enforcing `watch` only when `poll_flush` returns
/// `Poll::Pending` (covering buffered writers such as `TlsStream` whose
/// ciphertext drains during flush).
pub async fn flush_watched<W>(
    writer: &mut W,
    watch: &mut RateWatch,
    idle: Duration,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut sleep = None;
    flush_watched_with_sleep(writer, watch, idle, &mut sleep).await
}

#[cfg(test)]
mod tests {
    use std::{
        pin::pin,
        task::{Context, Waker},
    };

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn size_copy_and_rate_grace_scaling() {
        assert_eq!(std::mem::size_of::<RateWatch>(), 32);
        let original = RateWatch::for_body_idle(Some(1024), Duration::from_secs(60));
        let copy = original; // verifies Copy
        assert_eq!(original, copy);
        assert!(original.is_enabled());
        assert_eq!(original.min_rate(), 1024);

        assert_eq!(rate_grace(Duration::from_secs(60)), Duration::from_secs(6));
        assert_eq!(rate_grace(Duration::from_secs(12)), Duration::from_secs(6));
        assert_eq!(rate_grace(Duration::from_secs(10)), Duration::from_secs(5));
        assert_eq!(
            rate_grace(Duration::from_secs(1)),
            Duration::from_millis(500)
        );
        assert_eq!(
            rate_grace(Duration::from_millis(300)),
            Duration::from_millis(150)
        );
        assert_eq!(
            rate_grace(Duration::from_millis(200)),
            Duration::from_millis(100)
        );
        assert_eq!(
            rate_grace(Duration::from_millis(80)),
            Duration::from_millis(80)
        );
        assert_eq!(rate_grace(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn zero_window_stall_trips_at_exact_grace() {
        let mut watch = RateWatch::new(Some(1024), Duration::from_secs(5));
        let idle = Duration::from_secs(60);
        assert_eq!(watch.next_wait(idle), Duration::from_secs(5));
        assert_eq!(
            watch.next_wait(Duration::from_secs(2)),
            Duration::from_secs(2),
            "next_wait must stay capped by idle"
        );
        assert!(watch.charge(Duration::from_millis(4_999)));
        assert_eq!(watch.next_wait(idle), Duration::from_millis(1));
        assert!(!watch.charge(Duration::from_millis(1)));
        assert_eq!(watch.next_wait(idle), Duration::ZERO);

        watch.reset();
        assert_eq!(watch.next_wait(idle), Duration::from_secs(5));
    }

    #[test]
    fn one_byte_drip_half_rate_and_burst_then_drip_all_terminate_promptly() {
        // 1. 1 B/s drip at min_rate = 1024 B/s, grace = 5s trips at ~5.005s.
        let mut drip = RateWatch::new(Some(1024), Duration::from_secs(5));
        let mut elapsed_ms = 0u64;
        for _ in 0..10_000 {
            elapsed_ms += 1;
            if !drip.charge(Duration::from_millis(1)) {
                break;
            }
            if elapsed_ms.is_multiple_of(1000) {
                drip.credit_bytes(1);
            }
        }
        assert!(
            (5_004..=5_006).contains(&elapsed_ms),
            "expected ~5005ms termination on 1 B/s drip, got {elapsed_ms}ms"
        );

        // 2. Continuous 512 B/s (half min_rate: 8 B every 15,625 us) trips at ~10.0s.
        let mut half = RateWatch::new(Some(1024), Duration::from_secs(5));
        let step = Duration::from_micros(15_625);
        let mut elapsed = Duration::ZERO;
        for _ in 0..2_000 {
            elapsed += step;
            if !half.charge(step) {
                break;
            }
            half.credit_bytes(8);
        }
        assert!(
            elapsed >= Duration::from_millis(9_950) && elapsed <= Duration::from_millis(10_050),
            "expected ~10.0s termination on 512 B/s drip, got {elapsed:?}"
        );

        // 3. Bursting 10 MiB before a 1 B/s drip cannot bank extra stall credit.
        let mut burst = RateWatch::new(Some(1024), Duration::from_secs(5));
        burst.credit_bytes(10 * 1024 * 1024);
        assert_eq!(
            burst.next_wait(Duration::from_secs(60)),
            Duration::from_secs(5)
        );
        let mut after_burst_ms = 0u64;
        for _ in 0..10_000 {
            after_burst_ms += 1;
            if !burst.charge(Duration::from_millis(1)) {
                break;
            }
            if after_burst_ms.is_multiple_of(1000) {
                burst.credit_bytes(1);
            }
        }
        assert!(
            (5_004..=5_006).contains(&after_burst_ms),
            "burst must not bank credit: terminated at {after_burst_ms}ms"
        );
    }

    #[test]
    fn steady_legitimate_transfer_runs_indefinitely() {
        let mut watch = RateWatch::new(Some(1024), Duration::from_secs(5));
        for _ in 0..10_000 {
            assert!(watch.charge(Duration::from_secs(1)));
            watch.credit_bytes(1100);
        }
        assert_eq!(
            watch.next_wait(Duration::from_secs(60)),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn account_progress_credits_late_chunk_and_rejects_late_drip() {
        // Late EPOLLOUT wakeup at 6.1s (> 6s grace) writing 32 KiB survives
        // and stays capped at the 6s grace window.
        let mut late_ok = RateWatch::new(Some(1024), Duration::from_secs(6));
        assert!(late_ok.account_progress(Duration::from_millis(6_100), 32 * 1024));
        assert_eq!(
            late_ok.next_wait(Duration::from_secs(60)),
            Duration::from_secs(6)
        );

        // Late wakeup at 6.1s writing only 1 byte still exhausts credit cleanly.
        let mut late_drip = RateWatch::new(Some(1024), Duration::from_secs(6));
        assert!(!late_drip.account_progress(Duration::from_millis(6_100), 1));
        assert_eq!(late_drip.next_wait(Duration::from_secs(60)), Duration::ZERO);

        // Sub-rate 900 B/s drains credit cleanly and trips.
        let mut sub_rate = RateWatch::new(Some(1024), Duration::from_secs(6));
        let mut secs = 0usize;
        while sub_rate.account_progress(Duration::from_secs(1), 900) {
            secs += 1;
            assert!(secs < 100, "900 B/s must exhaust 1024 B/s RateWatch");
        }
        assert!((48..=50).contains(&secs), "unexpected abort at {secs}s");
    }

    #[test]
    fn disabled_and_extreme_values_never_overflow_or_panic() {
        for disabled in [
            RateWatch::disabled(),
            RateWatch::new(None, Duration::from_secs(5)),
            RateWatch::new(Some(0), Duration::from_secs(5)),
            RateWatch::new(Some(1024), Duration::ZERO),
        ] {
            assert!(!disabled.is_enabled());
            assert_eq!(
                disabled.next_wait(Duration::from_secs(42)),
                Duration::from_secs(42)
            );
            let mut w = disabled;
            assert!(w.charge(Duration::MAX));
            w.credit_bytes(usize::MAX);
            assert!(!w.is_enabled());
        }

        let mut extreme = RateWatch::new(Some(u64::MAX), Duration::MAX);
        assert!(extreme.is_enabled());
        assert_eq!(extreme.next_wait(Duration::from_secs(60)), MAX_RATE_GRACE);
        extreme.credit_bytes(usize::MAX);
        assert_eq!(extreme.next_wait(Duration::from_secs(60)), MAX_RATE_GRACE);
        assert!(!extreme.charge(Duration::MAX));
        assert_eq!(extreme.next_wait(Duration::from_secs(60)), Duration::ZERO);

        // Verify exact equivalence across the u64/u128 fast-path boundary
        // (~3.44 GiB/s at 5s grace) and arbitrary remainders.
        let boundary = u64::MAX / 5_000_000_000;
        for rate in [
            1u64,
            3,
            1000,
            1024,
            boundary,
            boundary + 1,
            boundary + 2,
            u64::MAX,
        ] {
            let mut w = RateWatch::new(Some(rate), Duration::from_secs(5));
            for charge in [
                Duration::ZERO,
                Duration::from_nanos(1),
                Duration::from_nanos(17),
                Duration::from_millis(1234),
                Duration::from_secs(5) - Duration::from_nanos(1),
            ] {
                let mut probe = w;
                let _ = probe.charge(charge);
                let expected_ns = probe
                    .credit
                    .div_ceil(u128::from(probe.min_rate))
                    .min(u128::from(u64::MAX)) as u64;
                assert_eq!(
                    probe.next_wait(Duration::from_secs(60)),
                    Duration::from_nanos(expected_ns),
                    "mismatch for rate={rate}, charge={charge:?}"
                );
            }
            w.credit = u128::from(u64::MAX);
            assert_eq!(
                w.next_wait(Duration::MAX),
                Duration::from_nanos(u64::MAX.div_ceil(rate))
            );
            w.credit = u128::from(u64::MAX) + 1;
            let expected_hi = w
                .credit
                .div_ceil(u128::from(rate))
                .min(u128::from(u64::MAX)) as u64;
            assert_eq!(
                w.next_wait(Duration::MAX),
                Duration::from_nanos(expected_hi)
            );
        }
    }

    #[test]
    fn watched_helpers_reuse_single_sleep_allocation_across_stalls() {
        block_on(async {
            let mut sleep: Option<Pin<Box<Sleep>>> = None;
            let mut watch = RateWatch::new(Some(1024), Duration::from_secs(5));
            let mut drip = DripSink {
                interval: Duration::from_millis(5),
                next_ready: None,
                written: 0,
            };
            // Write 3 bytes across 3 Pending -> Ready cycles using one shared Sleep.
            write_all_watched_with_sleep(
                &mut drip,
                b"abc",
                &mut watch,
                Duration::from_secs(5),
                &mut sleep,
            )
            .await
            .unwrap();
            let first_ptr = sleep
                .as_ref()
                .expect("stall lazily allocated one Sleep")
                .as_ref()
                .get_ref() as *const Sleep;

            // A subsequent vectored write and flush must reuse the exact same Box<Sleep>.
            let parts: [&[u8]; 2] = [b"de", b"f"];
            write_all_vectored_watched_with_sleep(
                &mut drip,
                &parts,
                &mut watch,
                Duration::from_secs(5),
                &mut sleep,
            )
            .await
            .unwrap();
            let second_ptr = sleep.as_ref().unwrap().as_ref().get_ref() as *const Sleep;
            assert_eq!(
                first_ptr, second_ptr,
                "shared Sleep must be reused via reset without reallocating"
            );
            assert_eq!(drip.written, 6);
        });
    }

    /// Always-ready writer that never yields `Poll::Pending`.
    struct FastSink(Vec<u8>);

    impl AsyncWrite for FastSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn fast_poll_ready_writes_never_touch_tokio_timer_or_stall() {
        // Polling outside any Tokio runtime panics immediately if `tokio::time::sleep`
        // is ever created. Passing here proves zero timers and zero Box<Sleep>
        // allocations on fast Poll::Ready paths.
        let mut sink = FastSink(Vec::new());
        let mut watch = RateWatch::new(Some(1024), Duration::from_secs(5));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        {
            let mut f1 = pin!(write_all_watched(
                &mut sink,
                b"hello ",
                &mut watch,
                Duration::from_secs(60),
            ));
            assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        }

        let parts: [&[u8]; 3] = [b"fast ", b"", b"world"];
        {
            let mut f2 = pin!(write_all_vectored_watched(
                &mut sink,
                &parts,
                &mut watch,
                Duration::from_secs(60),
            ));
            assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        }

        {
            let mut f3 = pin!(flush_watched(
                &mut sink,
                &mut watch,
                Duration::from_secs(60)
            ));
            assert!(matches!(f3.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        }

        assert_eq!(sink.0, b"hello fast world");
    }

    struct AlwaysPendingSink {
        stall_flush_only: bool,
    }

    impl AsyncWrite for AlwaysPendingSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stall_flush_only {
                Poll::Ready(Ok(buf.len()))
            } else {
                Poll::Pending
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    /// Accepts 1 byte every `interval`, simulating a Slow Read drip client.
    struct DripSink {
        interval: Duration,
        next_ready: Option<Pin<Box<Sleep>>>,
        written: usize,
    }

    impl AsyncWrite for DripSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let interval = self.interval;
            let sleep = self
                .next_ready
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(interval)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.next_ready = None;
            let n = buf.len().min(1);
            self.written += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn watched_helpers_abort_stalls_and_drips_without_penalizing_sse_pauses() {
        block_on(async {
            // 1. Pure write stall aborts at grace (~100ms), not idle (5s).
            let mut stalled = AlwaysPendingSink {
                stall_flush_only: false,
            };
            let mut watch = RateWatch::new(Some(1024), Duration::from_millis(100));
            let started = Instant::now();
            let err = write_all_watched(&mut stalled, b"data", &mut watch, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert!(is_slow_write_error(&err));
            assert!(started.elapsed() < Duration::from_millis(500));

            // 2. Vectored write stall aborts at grace.
            let mut watch = RateWatch::new(Some(1024), Duration::from_millis(100));
            let parts: [&[u8]; 2] = [b"head", b"body"];
            let err = write_all_vectored_watched(
                &mut stalled,
                &parts,
                &mut watch,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert!(is_slow_write_error(&err));

            // 3. Stalled flush (TLS ciphertext blocked on win=0) aborts at grace.
            let mut tls_stalled = AlwaysPendingSink {
                stall_flush_only: true,
            };
            let mut watch = RateWatch::new(Some(1024), Duration::from_millis(100));
            write_all_watched(
                &mut tls_stalled,
                b"encrypted",
                &mut watch,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let err = flush_watched(&mut tls_stalled, &mut watch, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert!(is_slow_write_error(&err));

            // 4. Slow 1-byte drip (~25 B/s << 4 KiB/s) aborts promptly (~120ms).
            let mut drip = DripSink {
                interval: Duration::from_millis(40),
                next_ready: None,
                written: 0,
            };
            let mut watch = RateWatch::new(Some(4096), Duration::from_millis(120));
            let started = Instant::now();
            let payload = vec![b'x'; 1024];
            let err = write_all_watched(&mut drip, &payload, &mut watch, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert!(is_slow_write_error(&err));
            assert!(drip.written > 0 && drip.written < 16);
            assert!(started.elapsed() < Duration::from_millis(500));

            // 5. SSE / LLM token streaming: pauses longer than grace between fast
            //    writes incur zero charge and never false-positive.
            let mut sse = FastSink(Vec::new());
            let mut watch = RateWatch::new(Some(4096), Duration::from_millis(80));
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(120)).await;
                write_all_watched(
                    &mut sse,
                    b"data: token\n\n",
                    &mut watch,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                flush_watched(&mut sse, &mut watch, Duration::from_secs(5))
                    .await
                    .unwrap();
            }
            assert_eq!(sse.0.len(), 3 * b"data: token\n\n".len());
            assert_eq!(
                watch.next_wait(Duration::from_secs(5)),
                Duration::from_millis(80),
                "upstream pauses between fast writes must not drain client credit"
            );
        });
    }

    #[test]
    fn credit_bytes_full_and_disabled_fast_path_preserves_exact_arithmetic() {
        let assert_invariant = |w: &RateWatch| {
            let full_bit = (w.grace_ns & CREDIT_FULL_BIT) != 0;
            let expected_full = w.min_rate == 0 || w.credit == w.max_credit();
            assert_eq!(
                full_bit, expected_full,
                "CREDIT_FULL_BIT invariant broken for {w:?}"
            );
        };

        // 1. Disabled watches always hold CREDIT_FULL_BIT and credit_bytes is a no-op.
        for mut disabled in [
            RateWatch::disabled(),
            RateWatch::new(None, Duration::from_secs(5)),
            RateWatch::new(Some(0), Duration::from_secs(5)),
            RateWatch::new(Some(4096), Duration::ZERO),
        ] {
            assert_invariant(&disabled);
            disabled.credit_bytes(65_536);
            assert_invariant(&disabled);
            assert_eq!(disabled, RateWatch::disabled());
        }

        // 2. Full credit starts with CREDIT_FULL_BIT set; credit_bytes and charge(0)
        //    stay exact and preserve the full bit.
        let fresh = RateWatch::new(Some(4096), Duration::from_secs(6));
        let mut watch = fresh;
        assert_invariant(&watch);
        watch.credit_bytes(1024 * 1024);
        assert_invariant(&watch);
        assert_eq!(watch, fresh);
        assert!(watch.charge(Duration::ZERO));
        assert_invariant(&watch);
        assert_eq!(watch, fresh);

        // 3. Charging clears CREDIT_FULL_BIT; partial credit_bytes preserves exact
        //    arithmetic against naive reference formula; refilling restores equality.
        let mut ref_credit = u128::from(6_000_000_000u64) * u128::from(4096u64);
        let max_credit = ref_credit;
        for (dt_ms, bytes) in [
            (250u64, 512usize),
            (500, 1024),
            (1000, 4096),
            (1500, 0),
            (10, 2000),
            (500, 32_768),
            (100, 64),
        ] {
            let cost = u128::from(dt_ms) * 1_000_000 * 4096;
            let ref_ok = cost < ref_credit;
            ref_credit = ref_credit.saturating_sub(cost);
            assert_eq!(watch.charge(Duration::from_millis(dt_ms)), ref_ok);
            assert_eq!(watch.credit, ref_credit);
            assert_invariant(&watch);

            if bytes > 0 {
                ref_credit = ref_credit
                    .saturating_add(u128::from(bytes as u64) * NS_PER_SEC)
                    .min(max_credit);
            }
            watch.credit_bytes(bytes);
            assert_eq!(watch.credit, ref_credit);
            assert_invariant(&watch);
        }

        // Refilling past max_credit restores the exact fresh RateWatch value.
        watch.credit_bytes(1024 * 1024);
        assert_invariant(&watch);
        assert_eq!(watch, fresh);

        // 4. Exhaustion clears bit; account_progress maintains bit across both
        //    surplus (full and partial) and deficit transitions.
        assert!(!watch.charge(Duration::from_secs(10)));
        assert_eq!(watch.credit, 0);
        assert_invariant(&watch);
        assert!(!watch.charge(Duration::ZERO));
        assert_invariant(&watch);

        assert!(watch.account_progress(Duration::from_millis(500), 4096));
        assert_invariant(&watch);
        assert!(watch.credit < max_credit);
        assert!(watch.account_progress(Duration::from_millis(100), 100_000));
        assert_invariant(&watch);
        assert_eq!(watch, fresh);

        // Surplus while already full stays full.
        assert!(watch.account_progress(Duration::from_millis(10), 4096));
        assert_invariant(&watch);
        assert_eq!(watch, fresh);

        // Deficit clears full bit; reset restores it.
        assert!(watch.account_progress(Duration::from_secs(1), 100));
        assert_invariant(&watch);
        assert!(watch.credit < max_credit);
        watch.reset();
        assert_invariant(&watch);
        assert_eq!(watch, fresh);
    }
}
