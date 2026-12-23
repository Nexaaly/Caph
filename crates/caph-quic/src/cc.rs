//! Congestion control: NewReno as RFC 9002 section 7 and Appendix B
//! describe it, plus a pacer (section 7.7) that spreads the window over the
//! round trip instead of bursting it.

use std::time::{Duration, Instant};

/// Section 7.3: halve on loss.
const LOSS_REDUCTION_DIVISOR: u64 = 2;
/// Section 7.6.1.
pub const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;

pub struct NewReno {
    max_datagram_size: u64,
    window: u64,
    ssthresh: u64,
    in_flight: u64,
    /// Accumulated acknowledged bytes during congestion avoidance (RFC 9002
    /// Appendix B.5), so windows above ~1.44 MB keep growing on single-MSS ACKs.
    congestion_avoidance_bytes: u64,
    /// Section 7.3.2: packets sent before this are part of the recovery
    /// period already reacted to.
    recovery_start: Option<Instant>,
    /// Set by the connection when it stopped sending for lack of data or
    /// flow control credit rather than window (section 7.8).
    pub app_limited: bool,
}

impl NewReno {
    pub fn new(max_datagram_size: u64) -> NewReno {
        NewReno {
            max_datagram_size,
            window: initial_window(max_datagram_size),
            ssthresh: u64::MAX,
            in_flight: 0,
            congestion_avoidance_bytes: 0,
            recovery_start: None,
            app_limited: false,
        }
    }

    pub fn window(&self) -> u64 {
        self.window
    }

    pub fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Bytes that may be sent now.
    pub fn available(&self) -> u64 {
        self.window.saturating_sub(self.in_flight)
    }

    fn minimum_window(&self) -> u64 {
        2 * self.max_datagram_size
    }

    fn in_recovery(&self, sent: Instant) -> bool {
        self.recovery_start.is_some_and(|start| sent <= start)
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.in_flight += bytes;
    }

    /// B.5, for one newly acknowledged in-flight packet.
    pub fn on_acked(&mut self, bytes: u64, sent: Instant) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.app_limited || self.in_recovery(sent) {
            return;
        }
        if self.window < self.ssthresh {
            self.window += bytes;
        } else {
            self.congestion_avoidance_bytes = self.congestion_avoidance_bytes.saturating_add(bytes);
            let prev = self.window.max(1);
            let gain = self.congestion_avoidance_bytes / prev;
            if gain > 0 {
                self.congestion_avoidance_bytes -= gain * prev;
                self.window = self
                    .window
                    .saturating_add(gain.saturating_mul(self.max_datagram_size));
            }
        }
    }

    /// B.6: a loss or ECN-CE mark for a packet sent at `sent`.
    pub fn on_congestion_event(&mut self, sent: Instant, now: Instant) {
        if self.in_recovery(sent) {
            return;
        }
        self.recovery_start = Some(now);
        self.ssthresh = self.window / LOSS_REDUCTION_DIVISOR;
        self.window = self.ssthresh.max(self.minimum_window());
        self.congestion_avoidance_bytes = 0;
    }

    /// B.8: in-flight bytes that were lost (the congestion event is
    /// reported separately).
    pub fn on_lost(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }

    /// Section 7.6.2.
    pub fn on_persistent_congestion(&mut self) {
        self.window = self.minimum_window();
        self.recovery_start = None;
        self.congestion_avoidance_bytes = 0;
    }

    /// B.9: packets of a discarded space leave flight without a signal.
    pub fn on_discarded(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }

    /// Updates `max_datagram_size` after DPLPMTUD promotion or `EMSGSIZE`
    /// fallback without resetting congestion state.
    pub fn set_max_datagram_size(&mut self, max_datagram_size: u64) {
        self.max_datagram_size = max_datagram_size;
    }
}

/// Section 7.2: ten datagrams, capped at max(14720, 2 datagrams).
pub fn initial_window(max_datagram_size: u64) -> u64 {
    (10 * max_datagram_size).min((2 * max_datagram_size).max(14_720))
}

/// Upper ceiling for a single paced GSO burst (64 KiB, matching Linux UDP GSO).
pub const MAX_PACER_BURST: u64 = 65_536;
const ONE_MS_NANOS: u128 = 1_000_000;
/// Fractional precision bits for the cached fixed-point refill rate (`bytes/ns`
/// scaled by `2^48`, supporting rates from `~100 B/s` to `65 TB/s` inside `u64`).
const RATE_FRAC_BITS: u32 = 48;
const RATE_FRAC_MASK: u64 = (1u64 << RATE_FRAC_BITS) - 1;
/// Minimum Q48 floor rate before falling back to exact `u128` division so
/// ceiling rounding error stays below `0.1%` (and `< 1e-7` above 100 B/s).
const MIN_CACHED_RATE_Q48: u128 = 1024;

/// A leaky bucket filled at 1.25 * window / RTT (section 7.7), with a dynamic
/// burst ceiling `initial_window(mss).max(rate_bytes_per_ms).min(65_536)`
/// capped by `cwnd`, so high-throughput flows emit full GSO bursts per 1 ms
/// quantum without stalling every 10 packets.
///
/// Caches the fixed-point refill rate and burst capacity for `(window, srtt)`
/// so refills run in a single `u64 * u64 -> u128` multiply with zero divisions,
/// and exposes [`Pacer::burst_allowance`] for once-per-GSO-burst pacing.
pub struct Pacer {
    tokens: u64,
    /// Sub-byte fractional token remainder in Q48 (`0..2^48`).
    frac_q48: u64,
    min_capacity: u64,
    last: Option<Instant>,
    cached_window: u64,
    cached_srtt_nanos: u128,
    cached_burst_cap: u64,
    cached_rate_q48: Option<u64>,
}

/// Computes `num / den` via hardware 64-bit division when operands fit in
/// `u64`, falling back to a single out-of-line 128-bit division otherwise.
/// Caller guarantees `den > 0`.
#[inline]
fn div_u128_fast(num: u128, den: u128) -> u128 {
    if num <= u128::from(u64::MAX) {
        if den <= u128::from(u64::MAX) {
            u128::from((num as u64) / (den as u64))
        } else {
            0
        }
    } else {
        div_u128_slow(num, den)
    }
}

#[cold]
#[inline(never)]
fn div_u128_slow(num: u128, den: u128) -> u128 {
    num / den
}

impl Pacer {
    pub fn new(max_datagram_size: u64) -> Pacer {
        let min_capacity = initial_window(max_datagram_size);
        Pacer {
            tokens: min_capacity,
            frac_q48: 0,
            min_capacity,
            last: None,
            cached_window: 0,
            cached_srtt_nanos: 0,
            cached_burst_cap: min_capacity,
            cached_rate_q48: None,
        }
    }

    /// Updates the baseline initial-window burst floor when the path MTU changes.
    pub fn set_max_datagram_size(&mut self, max_datagram_size: u64) {
        self.min_capacity = initial_window(max_datagram_size);
        // Invalidate cached burst ceiling so the new min_capacity takes effect.
        self.cached_window = 0;
    }

    /// Remaining byte tokens currently available in the bucket.
    #[inline]
    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    #[inline]
    fn ensure_rate_cache(&mut self, window: u64, srtt_nanos: u128) {
        if self.cached_window == window && self.cached_srtt_nanos == srtt_nanos {
            return;
        }
        self.recompute_rate_cache(window, srtt_nanos);
    }

    #[cold]
    fn recompute_rate_cache(&mut self, window: u64, srtt_nanos: u128) {
        let rate_num = u128::from(window) * 5;
        let rate_den = 4 * srtt_nanos;
        let rate_bytes_per_ms = div_u128_fast(rate_num.saturating_mul(ONE_MS_NANOS), rate_den)
            .min(u128::from(MAX_PACER_BURST)) as u64;
        self.cached_burst_cap = self
            .min_capacity
            .max(rate_bytes_per_ms)
            .min(MAX_PACER_BURST)
            .min(window);

        let scaled = rate_num << RATE_FRAC_BITS;
        let floor_q48 = div_u128_fast(scaled, rate_den);
        self.cached_rate_q48 = if floor_q48 >= MIN_CACHED_RATE_Q48 {
            let ceil_q48 = scaled
                .checked_add(rate_den - 1)
                .map_or(u128::MAX, |n| div_u128_fast(n, rate_den));
            u64::try_from(ceil_q48).ok()
        } else {
            None
        };
        self.cached_window = window;
        self.cached_srtt_nanos = srtt_nanos;
    }

    /// Dynamic burst ceiling for `window` and `srtt`:
    /// `initial_window(mss).max(rate_bytes_per_ms).min(65_536)`, capped by `cwnd`.
    pub fn burst_capacity(&self, window: u64, srtt: Duration) -> u64 {
        let window = window.max(1);
        let srtt_nanos = srtt.as_nanos().max(1);
        if self.cached_window == window && self.cached_srtt_nanos == srtt_nanos {
            return self.cached_burst_cap;
        }
        let rate_num = u128::from(window) * 5;
        let rate_den = 4 * srtt_nanos;
        let rate_bytes_per_ms = div_u128_fast(rate_num.saturating_mul(ONE_MS_NANOS), rate_den)
            .min(u128::from(MAX_PACER_BURST)) as u64;
        self.min_capacity
            .max(rate_bytes_per_ms)
            .min(MAX_PACER_BURST)
            .min(window)
    }

    /// Refills the leaky bucket up to `now` using the cached fixed-point refill
    /// rate (zero divisions on the steady-state hot path).
    #[inline]
    fn refill(&mut self, bytes: u64, window: u64, srtt_nanos: u128, now: Instant) {
        self.ensure_rate_cache(window, srtt_nanos);
        let capacity = self.cached_burst_cap.max(bytes);
        if self.tokens > capacity {
            self.tokens = capacity;
            self.frac_q48 = 0;
        }
        let Some(last) = self.last else {
            self.last = Some(now);
            return;
        };
        if now <= last {
            return;
        }
        if self.tokens >= capacity {
            self.last = Some(now);
            self.frac_q48 = 0;
            return;
        }
        let elapsed_nanos = now.duration_since(last).as_nanos();
        if let (Some(rate_q48), Ok(elapsed_u64)) =
            (self.cached_rate_q48, u64::try_from(elapsed_nanos))
        {
            // Single 64x64->128 hardware multiply + shift: zero divisions, and
            // `frac_q48` preserves sub-byte credit across frequent polls.
            let delta_q48 =
                u128::from(elapsed_u64) * u128::from(rate_q48) + u128::from(self.frac_q48);
            let whole = (delta_q48 >> RATE_FRAC_BITS).min(u128::from(capacity)) as u64;
            let new_tokens = self.tokens.saturating_add(whole);
            if new_tokens >= capacity {
                self.tokens = capacity;
                self.frac_q48 = 0;
            } else {
                self.tokens = new_tokens;
                self.frac_q48 = (delta_q48 as u64) & RATE_FRAC_MASK;
            }
            self.last = Some(now);
            return;
        }
        self.refill_slow(capacity, window, srtt_nanos, last, elapsed_nanos, now);
    }

    #[cold]
    fn refill_slow(
        &mut self,
        capacity: u64,
        window: u64,
        srtt_nanos: u128,
        last: Instant,
        elapsed_nanos: u128,
        now: Instant,
    ) {
        let rate_num = u128::from(window) * 5;
        let rate_den = 4 * srtt_nanos;
        let refill_u128 = div_u128_fast(rate_num.saturating_mul(elapsed_nanos), rate_den)
            .min(u128::from(capacity));
        let refill = refill_u128 as u64;
        if refill > 0 {
            self.tokens = self.tokens.saturating_add(refill).min(capacity);
            self.frac_q48 = 0;
            if self.tokens == capacity {
                self.last = Some(now);
            } else {
                let used_nanos = div_u128_fast(refill_u128.saturating_mul(rate_den), rate_num)
                    .min(elapsed_nanos);
                let step = Duration::from_nanos(used_nanos.min(u128::from(u64::MAX)) as u64);
                self.last = Some(last.checked_add(step).unwrap_or(now).min(now));
            }
        } else if self.tokens >= capacity {
            self.last = Some(now);
            self.frac_q48 = 0;
        }
    }

    #[cold]
    fn wait_until(&self, missing: u64, window: u64, srtt_nanos: u128, now: Instant) -> Instant {
        let rate_num = u128::from(window) * 5;
        let rate_den = 4 * srtt_nanos;
        let wait_nanos = div_u128_fast(u128::from(missing).saturating_mul(rate_den), rate_num)
            .max(1)
            .min(u128::from(u64::MAX));
        now + Duration::from_nanos(wait_nanos as u64)
    }

    /// Refills once at `now` and returns how many full `segment_size`-byte
    /// segments may be transmitted in one GSO burst (`floor(tokens / segment_size)`).
    #[inline]
    pub fn burst_allowance(
        &mut self,
        segment_size: u64,
        window: u64,
        srtt: Duration,
        now: Instant,
    ) -> u64 {
        let seg = segment_size.max(1);
        let window = window.max(1);
        let srtt_nanos = srtt.as_nanos().max(1);
        self.refill(seg, window, srtt_nanos, now);
        self.tokens / seg
    }

    /// Computes when `bytes` will be available assuming the bucket has already
    /// been refilled at `now` (avoids re-running refill checks when a GSO burst
    /// exhausts its precomputed allowance).
    #[inline]
    pub fn delay_without_refill(
        &self,
        bytes: u64,
        window: u64,
        srtt: Duration,
        now: Instant,
    ) -> Option<Instant> {
        if self.tokens >= bytes {
            return None;
        }
        let window = window.max(1);
        let srtt_nanos = srtt.as_nanos().max(1);
        Some(self.wait_until(bytes - self.tokens, window, srtt_nanos, now))
    }

    /// When `bytes` may go out, or `None` for now. Refills first.
    pub fn delay(
        &mut self,
        bytes: u64,
        window: u64,
        srtt: Duration,
        now: Instant,
    ) -> Option<Instant> {
        let window = window.max(1);
        let srtt_nanos = srtt.as_nanos().max(1);
        self.refill(bytes, window, srtt_nanos, now);
        if self.tokens >= bytes {
            return None;
        }
        Some(self.wait_until(bytes - self.tokens, window, srtt_nanos, now))
    }

    #[inline]
    pub fn on_sent(&mut self, bytes: u64) {
        if bytes <= self.tokens {
            self.tokens -= bytes;
        } else {
            self.tokens = 0;
            self.frac_q48 = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_start_then_avoidance_then_halving() {
        let now = Instant::now();
        let mut cc = NewReno::new(1200);
        assert_eq!(cc.window(), 12_000);
        cc.on_sent(1200);
        cc.on_acked(1200, now);
        assert_eq!(cc.window(), 13_200, "slow start grows by bytes acked");
        cc.on_sent(1200);
        cc.on_lost(1200);
        cc.on_congestion_event(now, now + Duration::from_millis(10));
        assert_eq!(cc.window(), 6_600);
        // Packets sent before the recovery started do not grow the window
        // or cause another reduction.
        cc.on_congestion_event(now, now + Duration::from_millis(20));
        cc.on_acked(0, now);
        assert_eq!(cc.window(), 6_600);
        // A later packet grows it by one datagram per window (avoidance).
        cc.on_sent(6_600);
        cc.on_acked(6_600, now + Duration::from_millis(30));
        assert_eq!(cc.window(), 7_800);
        cc.on_persistent_congestion();
        assert_eq!(cc.window(), 2_400);
        assert_eq!(initial_window(1500), 14_720);
    }

    #[test]
    fn pacer_allows_one_burst_then_spreads() {
        let now = Instant::now();
        let srtt = Duration::from_millis(100);
        let mut pacer = Pacer::new(1200);
        for _ in 0..10 {
            assert_eq!(pacer.delay(1200, 12_000, srtt, now), None);
            pacer.on_sent(1200);
        }
        let at = pacer.delay(1200, 12_000, srtt, now).expect("bucket empty");
        // 1200 bytes at 1.25 * 12000 / 100 ms = 8 ms.
        assert_eq!(at - now, Duration::from_millis(8));
        assert_eq!(pacer.delay(1200, 12_000, srtt, at), None);
    }

    #[test]
    fn avoidance_grows_above_large_windows_and_pacer_does_not_starve() {
        let now = Instant::now();
        let mut cc = NewReno::new(1200);
        // Push window past 1.5 MB (> 1200 * 1200) and enter avoidance.
        for _ in 0..2600 {
            cc.on_sent(1200);
            cc.on_acked(1200, now);
        }
        cc.on_congestion_event(now, now + Duration::from_millis(1));
        let after_loss = cc.window();
        assert!(after_loss > 1_440_000);
        let t1 = now + Duration::from_millis(2);
        // Single-MSS ACKs must accumulate and grow the window.
        for _ in 0..2000 {
            cc.on_sent(1200);
            cc.on_acked(1200, t1);
        }
        assert!(cc.window() > after_loss, "window stalled at {after_loss}");

        // Frequent sub-token polls must not discard elapsed time.
        let srtt = Duration::from_secs(1);
        let mut pacer = Pacer::new(1200);
        pacer.on_sent(12_000);
        let mut t = now;
        for _ in 0..500 {
            t += Duration::from_micros(500);
            let _ = pacer.delay(1200, 12_000, srtt, t);
        }
        assert_eq!(
            pacer.delay(1200, 12_000, srtt, t),
            None,
            "250 ms at 15 KB/s must refill >1200 bytes despite 500 us polling"
        );
    }

    #[test]
    fn div_u128_fast_matches_exact_division_across_boundaries() {
        let nums = [
            0u128,
            1,
            5,
            12_345_678,
            u128::from(u64::MAX) - 1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            u128::from(u64::MAX) * 5,
            u128::MAX - 1,
            u128::MAX,
        ];
        let dens = [
            1u128,
            4,
            5,
            400_000_000,
            u128::from(u64::MAX) - 1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            u128::from(u64::MAX) * 4,
            u128::MAX,
        ];
        for num in nums {
            for den in dens {
                assert_eq!(
                    div_u128_fast(num, den),
                    num / den,
                    "mismatch for {num} / {den}"
                );
            }
        }

        // Exercise extreme Pacer inputs hitting both fast u64 and slow u128 paths.
        let now = Instant::now();
        let mut pacer = Pacer::new(1200);
        pacer.on_sent(12_000);
        // window=0 clamps to 1 (rate_num=5), srtt=0 clamps to 1ns (rate_den=4):
        // 1200 * 4 / 5 = 960ns; 1 * 4 / 5 = 0 clamps to 1ns.
        assert_eq!(
            pacer.delay(1200, 0, Duration::ZERO, now),
            Some(now + Duration::from_nanos(960))
        );
        assert_eq!(
            pacer.delay(1, 0, Duration::ZERO, now),
            Some(now + Duration::from_nanos(1))
        );
        // Huge window + huge srtt hits all three `div_u128_slow` fallbacks:
        // refill = (5 * u64::MAX * 1e9) / (4 * (u64::MAX / 1000) * 1e9) == 1250,
        // leaving 750 missing bytes out of 2000.
        let huge_srtt = Duration::from_secs(u64::MAX / 1_000);
        let t1 = now + Duration::from_secs(1);
        let at = pacer
            .delay(2000, u64::MAX, huge_srtt, t1)
            .expect("partial refill leaves 750 bytes missing");
        let rate_num = u128::from(u64::MAX) * 5;
        let rate_den = 4 * huge_srtt.as_nanos();
        let expected_wait = ((750u128 * rate_den) / rate_num) as u64;
        assert_eq!(at.duration_since(t1), Duration::from_nanos(expected_wait));
    }

    #[test]
    fn pacer_burst_scales_above_12k_at_high_cwnd_and_low_rtt() {
        let now = Instant::now();
        let mut pacer = Pacer::new(1200);
        let srtt = Duration::from_millis(1);
        let cwnd = 256_000;
        // rate_bytes_per_ms = 1.25 * 256_000 / 1ms = 320_000 -> capped at 65_536.
        assert_eq!(pacer.burst_capacity(cwnd, srtt), MAX_PACER_BURST);
        // Capped by cwnd when cwnd < 65_536.
        assert_eq!(
            pacer.burst_capacity(32_000, Duration::from_micros(500)),
            32_000
        );
        // Low-rate WAN path stays at initial_window(1200) = 12_000.
        assert_eq!(
            pacer.burst_capacity(200_000, Duration::from_secs(1)),
            12_000
        );

        // Drain initial 12 KiB burst at t0, then advance 1 ms: bucket refills
        // to the full 64 KiB ceiling, allowing 54 x 1200 B packets (64,800 B)
        // in one GSO burst with zero pacing stall!
        assert_eq!(pacer.delay(1200, cwnd, srtt, now), None);
        pacer.on_sent(12_000);
        let t1 = now + Duration::from_millis(1);
        let mut sent = 0;
        for _ in 0..54 {
            assert_eq!(
                pacer.delay(1200, cwnd, srtt, t1),
                None,
                "stalled early after {sent} packets"
            );
            pacer.on_sent(1200);
            sent += 1;
        }
        assert_eq!(sent, 54);
        assert!(
            pacer.delay(1200, cwnd, srtt, t1).is_some(),
            "55th packet exceeds 64 KiB burst ceiling"
        );
    }

    #[test]
    fn pacer_cached_rate_and_burst_allowance_match_per_packet_pacing() {
        let now = Instant::now();
        let srtt = Duration::from_millis(2);
        let cwnd = 256_000;
        let seg = 1452u64;

        let mut burst_pacer = Pacer::new(seg);
        let mut step_pacer = Pacer::new(seg);
        // Drain initial window on both.
        let init = burst_pacer.tokens();
        burst_pacer.on_sent(init);
        step_pacer.on_sent(init);
        let _ = burst_pacer.delay(seg, cwnd, srtt, now);
        let _ = step_pacer.delay(seg, cwnd, srtt, now);

        // Advance 300 us: burst_allowance must equal the exact number of
        // segments step_pacer allows one by one.
        let t1 = now + Duration::from_micros(300);
        let allowed = burst_pacer.burst_allowance(seg, cwnd, srtt, t1);
        assert!(allowed > 0);
        let mut stepped = 0u64;
        while step_pacer.delay(seg, cwnd, srtt, t1).is_none() {
            step_pacer.on_sent(seg);
            stepped += 1;
        }
        assert_eq!(allowed, stepped);
        for _ in 0..allowed {
            burst_pacer.on_sent(seg);
        }
        assert_eq!(
            burst_pacer.delay_without_refill(seg, cwnd, srtt, t1),
            step_pacer.delay(seg, cwnd, srtt, t1)
        );

        // Changing max_datagram_size invalidates cached burst_capacity.
        let mut p = Pacer::new(1200);
        assert_eq!(p.burst_capacity(200_000, Duration::from_secs(1)), 12_000);
        let _ = p.delay(1200, 200_000, Duration::from_secs(1), now);
        p.set_max_datagram_size(1452);
        assert_eq!(p.burst_capacity(200_000, Duration::from_secs(1)), 14_520);
    }

    #[test]
    fn pacer_refill_saturates_when_delta_q48_exceeds_u64_whole_tokens() {
        let now = Instant::now();
        let mut pacer = Pacer::new(1200);
        // cwnd = 13_107_200, srtt = 1 us gives exact rate = 16_384 B/ns (2^14 B/ns),
        // so rate_q48 = 2^62. Over elapsed = 2^50 ns (~13 days), delta_q48 >> 48 == 2^64,
        // which would truncate to 0 without saturating against capacity.
        let cwnd = 13_107_200;
        let srtt = Duration::from_micros(1);
        let init = pacer.tokens();
        pacer.on_sent(init);
        let _ = pacer.delay(1200, cwnd, srtt, now);
        assert_eq!(pacer.tokens(), 0);
        let later = now + Duration::from_nanos(1u64 << 50);
        assert_eq!(pacer.delay(1200, cwnd, srtt, later), None);
        assert_eq!(pacer.tokens(), MAX_PACER_BURST);
    }
}
